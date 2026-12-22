from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from core import ollama
from core.config import settings

RULES_ONLY = "no model configured"

log = logging.getLogger(__name__)
DEFAULT_SYSTEM = "You are a senior security analyst. Respond with a single valid JSON object only."
SUMMARIZE_SYSTEM = (
    "You condense security input for downstream analysis. Preserve verbatim every IOC, IP, domain, URL, "
    "email, hash, CVE ID, username, hostname, file path, timestamp, port, and error code. Plain text only."
)
_FENCE_RE = re.compile(r"^```(?:json)?\s{0,20}|\s{0,20}```$", re.IGNORECASE)


class TTLCache:
    def __init__(self, ttl: int) -> None:
        self.ttl = ttl
        self._store: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def key(*parts: Any) -> str:
        return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()

    def get(self, key: str) -> Any:
        with self._lock:
            hit = self._store.get(key)
            if not hit:
                return None
            if time.monotonic() - hit[0] > self.ttl:
                del self._store[key]
                return None
            return hit[1]

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._store[key] = (time.monotonic(), value)


class Orchestrator:
    def __init__(self, provider: str | None = None, client: Any = None) -> None:
        self.provider = provider or settings.llm_provider
        self.model = {"anthropic": settings.anthropic_model, "openai": settings.openai_model,
                      "ollama": settings.ollama_model}.get(self.provider, "")
        self._client = client
        self.cache = TTLCache(settings.cache_ttl_seconds)

    @property
    def client(self) -> Any:
        if self._client is None:
            api_key = settings.anthropic_api_key if self.provider == "anthropic" else settings.openai_api_key
            if not api_key:
                raise RuntimeError(f"No API key configured for provider '{self.provider}'")
            if self.provider == "anthropic":
                import anthropic
                self._client = anthropic.Anthropic(
                    api_key=api_key, timeout=settings.llm_timeout, max_retries=settings.llm_max_retries
                )
            else:
                import openai
                self._client = openai.OpenAI(
                    api_key=api_key, timeout=settings.llm_timeout, max_retries=settings.llm_max_retries
                )
        return self._client

    def enabled(self) -> bool:
        """False in rules-only mode: no provider, a paid provider without a key, or offline with a remote one."""
        if self._client is not None or self.provider == "ollama":
            return True
        key = {"anthropic": settings.anthropic_api_key, "openai": settings.openai_api_key}.get(self.provider)
        return bool(key) and not settings.offline

    def analyze(
        self,
        prompt: str,
        task_type: str = "analysis",
        system: str | None = None,
        fields: dict[str, str] | None = None,
        compress: bool = True,
    ) -> dict:
        if not self.enabled():
            return self._result("error", error=RULES_ONLY)
        system = system or DEFAULT_SYSTEM
        cache_key = TTLCache.key(self.provider, self.model, task_type, system, prompt, fields, compress)
        if (cached := self.cache.get(cache_key)) is not None:
            return {**cached, "tokens_used": 0, "cached": True}
        try:
            tokens = 0
            # A local model is free, and a second slow call that may lose evidence is not worth it.
            if compress and self.provider != "ollama" and len(prompt.split()) > settings.prompt_word_limit:
                prompt, tokens = self._compress(prompt)
            text, used, truncated = self._call(
                system, prompt + "\n\n" + self._format_instruction(fields), settings.tokens_for(task_type),
                {**fields, "confidence": fields.get("confidence", "float between 0 and 1")} if fields else None,
            )
            tokens += used
        except Exception as exc:
            log.warning("LLM call failed: %r", exc)
            # Our own RuntimeErrors are safe to show; SDK errors can carry request details, so only name them.
            detail = str(exc) if type(exc) is RuntimeError else type(exc).__name__
            return self._result("error", tokens_used=0, error=f"LLM call failed: {detail}")

        data = self._parse_json(text)
        if data is None:
            reason = "output truncated at max_tokens" if truncated else "model returned invalid JSON"
            return self._result("error", data={"raw": text[:2000]}, tokens_used=tokens, error=reason)
        # An unusable reply is an error, so the module falls back to its rule-based result.
        if missing := [k for k in fields or {} if k not in data]:
            return self._result("error", tokens_used=tokens, error=f"model reply lacked fields: {', '.join(missing)}")

        result = self._result(
            "warning" if truncated else "success",
            data=data,
            confidence=data.get("confidence", 0.0),
            tokens_used=tokens,
            error="output truncated at max_tokens" if truncated else None,
        )
        if result["status"] == "success":
            self.cache.set(cache_key, result)
        return result

    def analyze_batch(self, requests: list[dict], max_workers: int = 4) -> list[dict]:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            return list(pool.map(lambda r: self.analyze(**r), requests))

    def _compress(self, prompt: str) -> tuple[str, int]:
        target = settings.prompt_summary_target
        text, tokens, _ = self._call(
            SUMMARIZE_SYSTEM,
            f"Condense the following to under {target} words, keeping every instruction and indicator:\n\n{prompt}",
            settings.tokens_for("summary"),
        )
        return text.strip() or prompt, tokens

    def _call(self, system: str, prompt: str, max_tokens: int,
              fields: dict[str, str] | None = None) -> tuple[str, int, bool]:
        if self.provider == "ollama" and self._client is None:
            return ollama.chat(system, prompt, max_tokens, fields)
        if self.provider == "anthropic":
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                temperature=settings.llm_temperature,
                system=system,
                messages=[{"role": "user", "content": prompt}],
            )
            text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
            tokens = resp.usage.input_tokens + resp.usage.output_tokens
            return text, tokens, resp.stop_reason == "max_tokens"

        resp = self.client.chat.completions.create(
            model=self.model,
            max_completion_tokens=max_tokens,
            temperature=settings.llm_temperature,
            response_format={"type": "json_object"},
            messages=[{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        )
        choice = resp.choices[0]
        return choice.message.content or "", resp.usage.total_tokens, choice.finish_reason == "length"

    @staticmethod
    def _format_instruction(fields: dict[str, str] | None) -> str:
        spec = dict(fields or {})
        spec.setdefault("confidence", "float between 0 and 1")
        body = ", ".join(f'"{k}": {v}' for k, v in spec.items())
        return f"Return ONLY a JSON object with exactly these fields: {{{body}}}. No markdown, no prose."

    @staticmethod
    def _parse_json(text: str) -> dict | None:
        cleaned = _FENCE_RE.sub("", text.strip())
        for candidate in (cleaned, cleaned[cleaned.find("{"): cleaned.rfind("}") + 1]):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except (json.JSONDecodeError, ValueError):
                continue
        return None

    def _result(
        self, status: str, data: dict | None = None, confidence: Any = 0.0,
        tokens_used: int = 0, error: str | None = None,
    ) -> dict:
        return {
            "status": status,
            "module": "orchestrator",
            "data": data or {},
            "confidence": confidence,
            "tokens_used": tokens_used,
            "error": error,
        }


_instance: Orchestrator | None = None
_instance_lock = threading.Lock()


def get_orchestrator() -> Orchestrator:
    global _instance
    with _instance_lock:
        if _instance is None:
            _instance = Orchestrator()
        return _instance
