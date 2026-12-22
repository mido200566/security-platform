from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from core.config import settings
from core.orchestrator import RULES_ONLY

if TYPE_CHECKING:
    from core.orchestrator import Orchestrator

log = logging.getLogger(__name__)
VALID_STATUSES = ("success", "error", "warning")


class ModuleInputError(ValueError):
    pass


class BaseModule(ABC):
    name: str = "base"
    task_type: str = "analysis"
    required_fields: tuple[str, ...] = ()
    output_fields: dict[str, str] = {}
    system_prompt: str = "You are a senior security analyst. Respond with a single valid JSON object only."

    def __init__(self, orchestrator: Orchestrator | None = None) -> None:
        self._orchestrator = orchestrator

    @property
    def orchestrator(self) -> Orchestrator:
        if self._orchestrator is None:
            from core.orchestrator import get_orchestrator
            self._orchestrator = get_orchestrator()
        return self._orchestrator

    @abstractmethod
    def build_prompt(self, input_data: dict) -> str:
        ...

    def run(self, input_data: dict) -> dict:
        prompt = self.build_prompt(input_data)
        return self.orchestrator.analyze(
            prompt,
            task_type=self.task_type,
            system=self.system_prompt,
            fields=self.output_fields,
        )

    def execute(self, input_data: dict) -> dict:
        try:
            self.validate(input_data)
            return self._explain_rules_only(self.normalize(self.run(input_data)))
        except ModuleInputError as exc:
            return self.result("error", error=f"Invalid input: {exc}")
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as exc:
            log.warning("%s could not process input", self.name, exc_info=True)
            return self.result("error", error="Invalid input: a field has the wrong type or format "
                                              f"({type(exc).__name__})")
        except Exception as exc:
            log.exception("%s failed", self.name)
            return self.result("error", error=f"Internal error ({type(exc).__name__}); see the server log")

    @staticmethod
    def _explain_rules_only(result: dict) -> dict:
        """Running without a model is a normal mode, so do not report it as a failed LLM call."""
        if RULES_ONLY in (error := result.get("error") or ""):
            error = error.replace("LLM unavailable", "Rules-only mode").replace(f" ({RULES_ONLY})", "")
            result["error"] = error.replace(RULES_ONLY, "rules-only mode: this needs a model")
        return result

    def validate(self, input_data: Any) -> None:
        if not isinstance(input_data, dict):
            raise ModuleInputError("input_data must be a dict")
        missing = [f for f in self.required_fields if input_data.get(f) in (None, "", [], {})]
        if missing:
            raise ModuleInputError(f"missing required fields: {', '.join(missing)}")
        # Count characters, not JSON escapes (one Arabic letter would otherwise count as six).
        text = json.dumps(input_data, default=str, ensure_ascii=False)
        text.encode()  # a lone surrogate fails here and is reported as bad input, not as a server error
        size = len(text)
        if size > settings.max_input_chars:
            raise ModuleInputError(f"input is {size} chars, limit is {settings.max_input_chars}")

    def json_instruction(self) -> str:
        if not self.output_fields:
            return "Return a single JSON object. No markdown, no prose."
        spec = ", ".join(f'"{k}": {v}' for k, v in self.output_fields.items())
        return f"Return ONLY a JSON object with exactly these fields: {{{spec}}}. No markdown, no prose."

    def normalize(self, raw: Any) -> dict:
        if not isinstance(raw, dict):
            return self.result("error", error=f"module returned {type(raw).__name__}, expected dict")
        if "status" not in raw:
            return self.result("success", data=raw, confidence=raw.get("confidence"))
        data = raw.get("data") or {}
        return self.result(
            raw["status"],
            data=data,
            confidence=raw.get("confidence", data.get("confidence") if isinstance(data, dict) else None),
            tokens_used=raw.get("tokens_used", 0),
            error=raw.get("error"),
        )

    def result(
        self,
        status: str,
        data: dict | None = None,
        confidence: Any = None,
        tokens_used: int = 0,
        error: str | None = None,
    ) -> dict:
        if status not in VALID_STATUSES:
            status, error = "error", error or f"invalid status '{status}'"
        return {
            "status": status,
            "module": self.name,
            "data": data if isinstance(data, dict) else {},
            "confidence": self._clamp(confidence),
            "tokens_used": int(tokens_used or 0),
            "error": error,
        }

    @staticmethod
    def _clamp(value: Any) -> float:
        try:
            return round(min(max(float(value), 0.0), 1.0), 3)
        except (TypeError, ValueError):
            return 0.0
