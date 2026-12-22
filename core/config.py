import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
# Real environment variables win over .env, so the run.py flags override the file.
load_dotenv(ROOT_DIR / ".env")

PROVIDERS = ("none", "ollama", "anthropic", "openai")


def _str(key: str, default: str = "") -> str:
    return os.getenv(key, "").strip() or default


def _int(key: str, default: int) -> int:
    return int(_str(key, str(default)))


def _float(key: str, default: float) -> float:
    return float(_str(key, str(default)))


def _bool(key: str) -> bool:
    return _str(key).lower() in ("1", "true", "yes", "on")


def _list(key: str) -> list[str]:
    return [item.strip() for item in _str(key).split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    llm_provider: str = field(default_factory=lambda: _str("LLM_PROVIDER", "none").lower())
    anthropic_api_key: str = field(default_factory=lambda: _str("ANTHROPIC_API_KEY"))
    openai_api_key: str = field(default_factory=lambda: _str("OPENAI_API_KEY"))
    anthropic_model: str = field(default_factory=lambda: _str("ANTHROPIC_MODEL", "claude-sonnet-4-5"))
    openai_model: str = field(default_factory=lambda: _str("OPENAI_MODEL", "gpt-4o-mini"))
    ollama_model: str = field(default_factory=lambda: _str("OLLAMA_MODEL", "qwen3:4b"))
    ollama_url: str = field(default_factory=lambda: _str("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"))
    ollama_timeout: int = field(default_factory=lambda: _int("OLLAMA_TIMEOUT", 300))
    ollama_context: int = field(default_factory=lambda: _int("OLLAMA_NUM_CTX", 8192))
    llm_temperature: float = field(default_factory=lambda: _float("LLM_TEMPERATURE", 0.1))
    llm_timeout: int = field(default_factory=lambda: _int("LLM_TIMEOUT", 60))
    llm_max_retries: int = field(default_factory=lambda: _int("LLM_MAX_RETRIES", 2))

    max_tokens: dict[str, int] = field(default_factory=lambda: {
        "classification": _int("MAX_TOKENS_CLASSIFICATION", 400),
        "summary": _int("MAX_TOKENS_SUMMARY", 700),
        "analysis": _int("MAX_TOKENS_ANALYSIS", 1200),
        "report": _int("MAX_TOKENS_REPORT", 2000),
    })
    prompt_word_limit: int = field(default_factory=lambda: _int("PROMPT_WORD_LIMIT", 300))
    prompt_summary_target: int = field(default_factory=lambda: _int("PROMPT_SUMMARY_TARGET", 150))

    virustotal_api_key: str = field(default_factory=lambda: _str("VIRUSTOTAL_API_KEY"))
    abuseipdb_api_key: str = field(default_factory=lambda: _str("ABUSEIPDB_API_KEY"))
    shodan_api_key: str = field(default_factory=lambda: _str("SHODAN_API_KEY"))
    nvd_api_key: str = field(default_factory=lambda: _str("NVD_API_KEY"))
    hibp_api_key: str = field(default_factory=lambda: _str("HIBP_API_KEY"))
    enrichment_timeout: int = field(default_factory=lambda: _int("ENRICHMENT_TIMEOUT", 15))
    cache_ttl_seconds: int = field(default_factory=lambda: _int("CACHE_TTL_SECONDS", 3600))
    offline: bool = field(default_factory=lambda: _bool("OFFLINE"))

    api_host: str = field(default_factory=lambda: _str("API_HOST", "127.0.0.1"))
    api_port: int = field(default_factory=lambda: _int("API_PORT", 8765))
    api_token: str = field(default_factory=lambda: _str("API_TOKEN"))
    allowed_hosts: list[str] = field(default_factory=lambda: _list("ALLOWED_HOSTS"))
    cors_origins: list[str] = field(default_factory=lambda: _list("CORS_ORIGINS"))
    max_input_chars: int = field(default_factory=lambda: _int("MAX_INPUT_CHARS", 50000))
    # Big enough for a 10 MB image sent as base64.
    max_body_bytes: int = field(default_factory=lambda: _int("MAX_BODY_BYTES", 15 * 1024 * 1024))

    def __post_init__(self) -> None:
        if self.llm_provider not in PROVIDERS:
            raise ValueError(f"LLM_PROVIDER must be one of {', '.join(PROVIDERS)}, got '{self.llm_provider}'")

    @property
    def llm_api_key(self) -> str:
        return {"anthropic": self.anthropic_api_key, "openai": self.openai_api_key}.get(self.llm_provider, "")

    @property
    def llm_model(self) -> str:
        return {"anthropic": self.anthropic_model, "openai": self.openai_model,
                "ollama": self.ollama_model}.get(self.llm_provider, "")

    def tokens_for(self, task_type: str) -> int:
        return self.max_tokens.get(task_type, self.max_tokens["analysis"])


settings = Settings()
