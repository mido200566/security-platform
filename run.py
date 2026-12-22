"""One-command start: creates .venv, installs the pinned dependencies, starts the server.

    python run.py                  use the settings in .env (rules only if there is none)
    python run.py --ollama         use a local Ollama model (free, nothing leaves your machine for the LLM)
    python run.py --rules-only     no model at all
    python run.py --offline        no requests to third-party threat intelligence services
"""
import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = Path(os.environ.get("SECPLAT_VENV") or ROOT / ".venv")


def wanted_provider() -> str:
    if provider := os.environ.get("LLM_PROVIDER"):
        return provider.strip().lower()
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "LLM_PROVIDER":
                return value.strip().strip("'\"").lower()
    return "none"


def ensure_venv(requirement_files: list[str]) -> Path:
    python = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        print(f"Creating virtual environment in {VENV} ...")
        subprocess.check_call([sys.executable, "-m", "venv", str(VENV)])
    for name in requirement_files:
        path = ROOT / name
        stamp, digest = VENV / f"{name}.sha256", hashlib.sha256(path.read_bytes()).hexdigest()
        if not stamp.exists() or stamp.read_text() != digest:
            print(f"Installing {name} (first run can take a few minutes) ...")
            subprocess.check_call([str(python), "-m", "pip", "install", "--disable-pip-version-check", "-q",
                                   "-r", str(path)])
            stamp.write_text(digest)
    return python


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ollama", action="store_true", help="use a local Ollama model")
    mode.add_argument("--rules-only", action="store_true", help="run without any model")
    parser.add_argument("--model", help="Ollama model name (default qwen3:4b)")
    parser.add_argument("--offline", action="store_true", help="disable all third-party lookups")
    parser.add_argument("--host", help="bind address (default 127.0.0.1; anything else needs API_TOKEN)")
    parser.add_argument("--port", help="port (default 8765)")
    args = parser.parse_args()
    if sys.version_info < (3, 12):
        sys.exit("Python 3.12 or newer is required.")

    overrides = {"LLM_PROVIDER": "ollama" if args.ollama else "none" if args.rules_only else None,
                 "OLLAMA_MODEL": args.model, "OFFLINE": "true" if args.offline else None,
                 "API_HOST": args.host, "API_PORT": args.port}
    os.environ.update({k: v for k, v in overrides.items() if v})

    files = ["requirements.txt"]
    if wanted_provider() in ("anthropic", "openai"):
        files.append("requirements-paid.txt")
    python = ensure_venv(files)
    try:
        sys.exit(subprocess.call([str(python), "-m", "api.main"], cwd=ROOT))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
