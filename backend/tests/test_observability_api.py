"""Backend unit tests for Phase 08 read-only observability, auth introspection & telemetry routes."""

from pathlib import Path

from app.config.settings import Settings
from app.main import create_app
from fastapi.testclient import TestClient


def test_phase08_auth_me_platform_health_and_telemetry_endpoints(tmp_path: Path) -> None:
    db_file = tmp_path / "phase08_api.db"
    settings = Settings(
        app_env="test",
        database_url=f"sqlite+pysqlite:///{db_file.as_posix()}",
        nats_enabled=False,
        ollama_base_url="http://127.0.0.1:19999",
        prometheus_base_url="http://127.0.0.1:19991",
        loki_base_url="http://127.0.0.1:19992",
        tempo_base_url="http://127.0.0.1:19993",
        otel_health_url="http://127.0.0.1:19994",
        ingestion_api_key="ingest-secret",
        require_ingestion_auth=True,
        remediation_auth_tokens={
            "tok-v": {"actor_id": "user:viewer-1", "role": "viewer"},
            "tok-a": {"actor_id": "user:approver-alice", "role": "approver"},
            "tok-e": {"actor_id": "user:executor-bob", "role": "executor"},
        },
    )
    app = create_app(settings)
    with TestClient(app) as client:
        # 1. /api/v1/auth/me requires server-verified remediation bearer token (rejects unauth & ingestion key)
        assert client.get("/api/v1/auth/me").status_code == 401
        assert client.get("/api/v1/auth/me", headers={"X-API-Key": "ingest-secret"}).status_code == 401

        me_app = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer tok-a", "X-Actor-Role": "executor"},
        )
        assert me_app.status_code == 200
        body = me_app.json()
        assert body["actor_id"] == "user:approver-alice"
        assert body["role"] == "approver"
        assert "remediation:approve" in body["permissions"]
        assert "remediation:execute" not in body["permissions"]

        # 2. /api/v1/platform/health isolates Ollama outage from deterministic Detection & Recovery
        ph = client.get("/api/v1/platform/health")
        assert ph.status_code == 200
        comps = {c["component"]: c for c in ph.json()["components"]}
        assert comps["FastAPI Backend"]["status"] == "healthy"
        assert comps["Ollama LLM"]["status"] == "unavailable"
        assert comps["Detection Engine"]["status"] == "healthy"
        assert comps["Recovery Subsystem"]["status"] == "healthy"

        # 3. /api/v1/telemetry/* endpoints report unavailable honestly when Prom/Loki/Tempo are down
        ov = client.get("/api/v1/telemetry/overview")
        assert ov.status_code == 200
        assert ov.json()["sources"]["prometheus"] == "unavailable"

        tm = client.get("/api/v1/telemetry/metrics")
        assert tm.status_code == 200 and tm.json()["source_mode"] == "unavailable"

        tl = client.get("/api/v1/telemetry/logs")
        assert tl.status_code == 200 and tl.json()["source_mode"] == "unavailable"

        tt = client.get("/api/v1/telemetry/traces")
        assert tt.status_code == 200 and tt.json()["source_mode"] == "unavailable"
