import importlib
import inspect
import logging
import pkgutil
import socket

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from api.schemas import (
    EnrichRequest, EnrichTextResponse, EnrichmentResult, HealthResponse,
    IndicatorSet, ModuleInfo, ModuleResult, ModuleRunRequest, TextRequest,
)
from core import ollama
from core.base_module import BaseModule
from core.config import ROOT_DIR, settings
from core.enricher import extract_indicators, get_enricher
from core.orchestrator import get_orchestrator
from core.security import SecurityMiddleware, is_loopback


def discover(package: str) -> list:
    pkg = importlib.import_module(package)
    return [importlib.import_module(f"{package}.{m.name}") for m in pkgutil.iter_modules(pkg.__path__)]


def load_modules() -> dict[str, BaseModule]:
    registry: dict[str, BaseModule] = {}
    for mod in discover("modules"):
        for _, cls in inspect.getmembers(mod, inspect.isclass):
            if issubclass(cls, BaseModule) and cls is not BaseModule and not inspect.isabstract(cls):
                registry[cls.name] = cls()
    return registry


log = logging.getLogger(__name__)
# The interactive docs load scripts from a CDN, so they are off; /openapi.json still describes the API.
app = FastAPI(title="AI Security Platform", version="1.1.0", docs_url=None, redoc_url=None)
app.add_middleware(
    CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["GET", "POST"], allow_headers=["*"]
)
app.add_middleware(SecurityMiddleware)
MODULES = load_modules()

for route_mod in discover("api.routes"):
    if hasattr(route_mod, "router"):
        app.include_router(route_mod.router, prefix="/api/v1")


@app.exception_handler(RequestValidationError)
def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
    # Name the bad field without echoing the submitted value back (it may be a secret).
    problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:5])
    return JSONResponse({"detail": f"Invalid request: {problems}"}, 422)


@app.exception_handler(Exception)
def internal_error(_: Request, exc: Exception) -> JSONResponse:
    log.error("unhandled error", exc_info=exc)
    return JSONResponse({"detail": "Internal error; see the server log"}, 500)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    if settings.llm_provider == "ollama":
        llm_ok = ollama.available()
    else:
        llm_ok = get_orchestrator().enabled()
    return HealthResponse(
        status="ok" if llm_ok or settings.llm_provider == "none" else "degraded",
        offline=settings.offline,
        auth_required=bool(settings.api_token),
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
        llm_configured=llm_ok,
        modules_loaded=len(MODULES),
        enrichment_sources={
            "virustotal": bool(settings.virustotal_api_key),
            "abuseipdb": bool(settings.abuseipdb_api_key),
            "shodan": bool(settings.shodan_api_key),
            "nvd": True,
            "hibp": bool(settings.hibp_api_key),
        },
    )


@app.get("/api/v1/modules", response_model=list[ModuleInfo])
def list_modules() -> list[ModuleInfo]:
    return [
        ModuleInfo(name=m.name, task_type=m.task_type,
                   required_fields=list(m.required_fields), output_fields=m.output_fields)
        for m in MODULES.values()
    ]


@app.post("/api/v1/modules/{name}/run", response_model=ModuleResult)
def run_module(name: str, req: ModuleRunRequest) -> ModuleResult:
    module = MODULES.get(name)
    if module is None:
        raise HTTPException(404, f"Unknown module. Available: {sorted(MODULES)}")
    return ModuleResult(**module.execute(req.input))


@app.post("/api/v1/enrich", response_model=list[EnrichmentResult])
def enrich(req: EnrichRequest) -> list[EnrichmentResult]:
    return [EnrichmentResult(**r) for r in get_enricher().enrich_many(req.indicators)]


@app.post("/api/v1/extract", response_model=IndicatorSet)
def extract(req: TextRequest) -> IndicatorSet:
    return IndicatorSet(**extract_indicators(req.text))


@app.post("/api/v1/enrich/text", response_model=EnrichTextResponse)
def enrich_text(req: TextRequest) -> EnrichTextResponse:
    return EnrichTextResponse(**get_enricher().enrich_text(req.text))


dashboard = ROOT_DIR / "dashboard"
if dashboard.is_dir():
    app.mount("/", StaticFiles(directory=dashboard, html=True), name="dashboard")

def free_port(host: str, wanted: int) -> int:
    """The wanted port if it can be bound, else the next free one (some Windows setups reserve ports)."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for port in (wanted, *range(8765, 8785)):
        with socket.socket(family) as sock:
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    raise SystemExit(f"No free port found near {wanted}; pass --port")


def main() -> None:
    import uvicorn
    host = settings.api_host
    if not is_loopback(host) and len(settings.api_token) < 16:
        raise SystemExit("Refusing to listen beyond this machine without API_TOKEN (at least 16 characters).")
    port = free_port(host, settings.api_port)
    if port != settings.api_port:
        print(f"Port {settings.api_port} is not available, using {port}.", flush=True)
    print(f"Dashboard: http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}/   "
          f"model: {settings.llm_provider}{' (offline)' if settings.offline else ''}", flush=True)
    uvicorn.run(app, host=host, port=port, proxy_headers=False)


if __name__ == "__main__":
    main()
