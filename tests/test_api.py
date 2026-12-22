import pytest
from fastapi.testclient import TestClient

from api.main import app, main
from core import ollama
from core.orchestrator import Orchestrator

TOKEN = "test-token-0123456789"


def client(address="127.0.0.1"):
    return TestClient(app, base_url="http://localhost:8765", client=(address, 5000))


def test_health_and_dashboard():
    health = client().get("/health").json()
    assert health["status"] == "ok" and health["llm_provider"] == "none" and health["offline"] is True
    assert "AI Security Platform" in client().get("/").text
    assert len(client().get("/api/v1/modules").json()) == 18


def test_run_module_and_unknown_module():
    body = {"input": {"logs": "Failed password for root from 203.0.113.1"}}
    assert client().post("/api/v1/modules/log_analyzer/run", json=body).json()["status"] == "warning"
    assert client().post("/api/v1/modules/nope/run", json=body).status_code == 404


def test_malformed_requests_do_not_echo_input():
    response = client().post("/api/v1/modules/uba/run", json={"input": "my-secret-value"})
    assert response.status_code == 422 and "my-secret-value" not in response.text
    bad = client().post("/api/v1/modules/uba/run", content=b"{bad", headers={"content-type": "application/json"})
    assert bad.status_code == 422


def test_body_size_limit(set_setting):
    set_setting("max_body_bytes", 1000)
    assert client().post("/api/v1/extract", json={"text": "a" * 2000}).status_code == 413


def test_dns_rebinding_and_cross_site_requests_refused():
    assert client().get("/health", headers={"host": "attacker.example"}).status_code == 400
    response = client().post("/api/v1/extract", json={"text": "x"}, headers={"origin": "https://attacker.example"})
    assert response.status_code == 403
    same = client().post("/api/v1/extract", json={"text": "x"}, headers={"origin": "http://localhost:8765"})
    assert same.status_code == 200


def test_remote_clients_need_a_token(set_setting):
    assert client("192.0.2.7").get("/api/v1/modules").status_code == 403
    set_setting("api_token", TOKEN)
    remote = client("192.0.2.7")
    assert remote.get("/api/v1/modules").status_code == 401
    assert remote.get("/api/v1/modules", headers={"authorization": f"Bearer {TOKEN}"}).status_code == 200


def test_extract_and_enrich_offline():
    found = client().post("/api/v1/extract", json={"text": "hxxp://bad[.]example/a CVE-2024-3400"}).json()
    assert found["url"] == ["http://bad.example/a"] and found["cve"] == ["CVE-2024-3400"]
    result = client().post("/api/v1/enrich", json={"indicators": ["127.0.0.1"]}).json()
    assert result[0]["sources"] == {}


def test_ollama_schema_follows_output_fields():
    schema = ollama.build_schema({"verdict": '"a" | "b"', "items": 'list of {"id": int, "why"}', "ok": "bool",
                                  "steps": "list of strings"})
    assert schema["properties"]["verdict"]["enum"] == ["a", "b"]
    assert schema["properties"]["items"]["items"]["properties"]["id"] == {"type": "integer"}
    assert schema["required"] == ["verdict", "items", "ok", "steps"]


def test_ollama_provider_path(monkeypatch):
    monkeypatch.setattr(ollama, "chat", lambda *args: ('{"verdict": "a", "confidence": 0.5}', 7, False))
    result = Orchestrator(provider="ollama").analyze("p", fields={"verdict": '"a" | "b"'})
    assert result["status"] == "success" and result["tokens_used"] == 7


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1"])
def test_refuses_public_bind_without_token(set_setting, host):
    set_setting("api_host", host)
    with pytest.raises(SystemExit, match="API_TOKEN"):
        main()
