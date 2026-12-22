"""Local model through Ollama's /api/chat with a JSON schema, so the reply has the shape the modules expect."""
from __future__ import annotations

import re
import threading

import httpx2 as httpx

from core.config import settings

# One request at a time: a small GPU cannot run several generations well, and queued calls would time out.
_lock = threading.Lock()


def _value_schema(spec: str) -> dict:
    """Turn one output_fields description (e.g. '"low" | "high"' or 'list of up to 3 strings') into JSON schema."""
    spec = spec.strip()
    if spec.startswith("list"):
        keys = re.findall(r'[{,]\s*"(\w+)"', spec)
        if not keys:
            return {"type": "array", "items": {"type": "string"}}
        kinds = {"int": "integer", "bool": "boolean"}
        properties = {}
        for key in keys:
            hint = re.search(rf'"{key}":\s*(int|bool)\b', spec)
            properties[key] = {"type": kinds[hint.group(1)] if hint else "string"}
        return {"type": "array", "items": {"type": "object", "properties": properties, "required": keys}}
    if spec.startswith('"'):
        return {"type": "string", "enum": re.findall(r'"([^"]*)"', spec)}
    if spec.startswith("bool"):
        return {"type": "boolean"}
    if spec.startswith(("float", "int")):
        return {"type": "number"}
    return {"type": "string"}


def build_schema(fields: dict[str, str]) -> dict:
    return {"type": "object", "properties": {k: _value_schema(v) for k, v in fields.items()},
            "required": list(fields)}


def chat(system: str, prompt: str, max_tokens: int, fields: dict[str, str] | None) -> tuple[str, int, bool]:
    body = {
        "model": settings.ollama_model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        "stream": False,
        "think": False,
        "format": build_schema(fields) if fields else "json",
        # Floor for the output budget: small values meant for paid APIs would cut local replies off mid-JSON.
        "options": {"temperature": settings.llm_temperature, "num_predict": max(max_tokens, 1500),
                    "num_ctx": settings.ollama_context},
    }
    try:
        # trust_env=False: never route local prompts through a system proxy.
        with _lock, httpx.Client(timeout=settings.ollama_timeout, trust_env=False) as client:
            resp = client.post(f"{settings.ollama_url}/api/chat", json=body)
    except httpx.TimeoutException as exc:
        raise RuntimeError(f"Ollama did not answer within {settings.ollama_timeout}s") from exc
    except httpx.HTTPError as exc:
        raise RuntimeError("cannot reach Ollama; is it running?") from exc
    if resp.status_code == 404:
        raise RuntimeError(f"model '{settings.ollama_model}' not found; run: ollama pull {settings.ollama_model}")
    if resp.status_code != 200:
        raise RuntimeError(f"Ollama returned HTTP {resp.status_code}")
    data = resp.json()
    tokens = data.get("prompt_eval_count", 0) + data.get("eval_count", 0)
    return data.get("message", {}).get("content", ""), tokens, data.get("done_reason") == "length"


def available() -> bool:
    try:
        with httpx.Client(timeout=2, trust_env=False) as client:
            models = client.get(f"{settings.ollama_url}/api/tags").json()["models"]
    except (httpx.HTTPError, KeyError, ValueError):
        return False
    wanted = settings.ollama_model if ":" in settings.ollama_model else f"{settings.ollama_model}:latest"
    return any(m.get("name") == wanted for m in models)
