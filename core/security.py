"""Request checks that protect a locally running server.

Threats covered: other machines on the network, malicious web pages in the same browser (cross-site requests
and DNS rebinding), and oversized request bodies.
"""
from __future__ import annotations

import hmac
import ipaddress
import re
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

from core.config import settings

LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")
PROTECTED = ("/api/", "/docs", "/redoc", "/openapi.json")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]{2,45}\]|[^:\[\]/]{1,253})(?::\d{1,5})?")


def is_loopback(address: str) -> bool:
    try:
        return address == "localhost" or ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def host_name(header: str) -> str:
    """'localhost:8765' -> 'localhost', '[::1]:8765' -> '[::1]'."""
    # The whole header must be host[:port]; "[::1].attacker.example" is not the loopback address.
    match = HOST_HEADER.fullmatch(header.strip().lower())
    return match.group(1) if match else ""


def check(client: str, path: str, method: str, headers: Headers) -> tuple[int, str] | None:
    """Return (status, message) when the request must be refused."""
    host = headers.get("host", "")
    allowed = [h.lower() for h in settings.allowed_hosts]
    if settings.api_token:
        if allowed and host_name(host) not in (*LOCAL_HOSTS, *allowed):
            return 400, "Host header not allowed"
        sent = headers.get("authorization", "").removeprefix("Bearer ")
        if path.startswith(PROTECTED) and not hmac.compare_digest(sent.encode(), settings.api_token.encode()):
            return 401, "Missing or wrong API token"
    else:
        if not is_loopback(client):
            return 403, "Remote access is disabled; set API_TOKEN to allow it"
        if host_name(host) not in (*LOCAL_HOSTS, *allowed):
            return 400, "Host header not allowed"
    origin = headers.get("origin")
    if method == "POST" and origin and urlsplit(origin).netloc != host and origin not in settings.cors_origins:
        return 403, "Cross-origin request refused"
    return None


class SecurityMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        client = (scope.get("client") or ("", 0))[0]
        if refused := check(client, scope["path"], scope["method"], headers):
            return await JSONResponse({"detail": refused[1]}, refused[0])(scope, receive, send)

        # Read the whole body first so a chunked upload cannot slip past the size limit.
        messages, size = [], 0
        while True:
            message = await receive()
            messages.append(message)
            size += len(message.get("body", b""))
            if size > settings.max_body_bytes:
                limit = f"Request body is larger than {settings.max_body_bytes} bytes"
                return await JSONResponse({"detail": limit}, 413)(scope, receive, send)
            if message["type"] != "http.request" or not message.get("more_body"):
                break

        async def replay():
            return messages.pop(0) if messages else await receive()

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                extra = MutableHeaders(scope=message)
                extra["X-Content-Type-Options"] = "nosniff"
                extra["X-Frame-Options"] = "DENY"
                extra["Referrer-Policy"] = "no-referrer"
                if scope["path"].startswith("/api/"):
                    extra["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, replay, send_with_headers)
