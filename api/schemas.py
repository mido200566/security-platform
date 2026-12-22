import json
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints, field_validator

from core.config import settings


class ModuleResult(BaseModel):
    status: Literal["success", "error", "warning"]
    module: str
    data: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(0.0, ge=0.0, le=1.0)
    tokens_used: int = Field(0, ge=0)
    error: str | None = None


def _valid_unicode(value):
    """JSON allows a lone surrogate (\\ud800) that cannot be encoded back, which would crash the response."""
    try:
        json.dumps(value, ensure_ascii=False).encode()
    except (UnicodeEncodeError, RecursionError):
        raise ValueError("contains invalid unicode or is nested too deeply") from None
    return value


class ModuleRunRequest(BaseModel):
    input: dict[str, Any] = Field(..., description="Module-specific input payload")
    _check = field_validator("input")(_valid_unicode)


class ModuleInfo(BaseModel):
    name: str
    task_type: str
    required_fields: list[str]
    output_fields: dict[str, str]


class EnrichRequest(BaseModel):
    indicators: list[Annotated[str, StringConstraints(max_length=2048)]] = Field(..., min_length=1, max_length=100)
    _check = field_validator("indicators")(_valid_unicode)


class TextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=settings.max_input_chars)
    _check = field_validator("text")(_valid_unicode)


class EnrichmentResult(BaseModel):
    indicator: str
    type: str
    sources: dict[str, dict[str, Any]] = Field(default_factory=dict)
    risk: float = Field(0.0, ge=0.0, le=1.0)
    error: str | None = None
    cached: bool = False
    note: str | None = None


class IndicatorSet(BaseModel):
    cve: list[str] = Field(default_factory=list)
    url: list[str] = Field(default_factory=list)
    email: list[str] = Field(default_factory=list)
    ip: list[str] = Field(default_factory=list)
    hash: list[str] = Field(default_factory=list)
    domain: list[str] = Field(default_factory=list)


class EnrichTextResponse(BaseModel):
    indicators: IndicatorSet
    enrichment: list[EnrichmentResult]


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    llm_provider: str
    llm_model: str
    llm_configured: bool
    offline: bool
    auth_required: bool
    modules_loaded: int
    enrichment_sources: dict[str, bool]
