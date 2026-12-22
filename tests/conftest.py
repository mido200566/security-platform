"""Tests run offline with no model. Environment is set before the app is imported, so a local .env cannot leak in."""
import os
import socket

import pytest

os.environ.update(LLM_PROVIDER="none", OFFLINE="true", API_TOKEN="", ALLOWED_HOSTS="", CORS_ORIGINS="",
                  MAX_INPUT_CHARS="50000", VIRUSTOTAL_API_KEY="", ABUSEIPDB_API_KEY="", SHODAN_API_KEY="",
                  NVD_API_KEY="", HIBP_API_KEY="", ANTHROPIC_API_KEY="", OPENAI_API_KEY="")

from core.config import settings  # noqa: E402


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail loudly if anything tries to leave this machine."""
    real_connect = socket.socket.connect

    def guarded(sock, address):
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1"):
            raise AssertionError(f"test tried to reach {address}")
        return real_connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


@pytest.fixture
def set_setting():
    """settings is a frozen dataclass; change one value for a single test."""
    original = {}

    def change(name, value):
        original.setdefault(name, getattr(settings, name))
        object.__setattr__(settings, name, value)

    yield change
    for name, value in original.items():
        object.__setattr__(settings, name, value)
