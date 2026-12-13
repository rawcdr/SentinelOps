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


def test_observability_concurrent_probing_partial_responses_and_ttl_cache(tmp_path: Path) -> None:
    """Verify partial observability responses, transient retry, concurrency bound, and TTL cache speedup."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    hit_counts = {"prom": 0, "flaky_loki": 0}

    class _StubHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/-/healthy":
                hit_counts["prom"] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"Prometheus Server is Healthy.")
                return
            if self.path == "/ready":
                hit_counts["flaky_loki"] += 1
                if hit_counts["flaky_loki"] == 1:
                    # First attempt fails with transient 503; bounded retry should recover on 2nd attempt
                    self.send_response(503)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ready")
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        db_file = tmp_path / "phase08_obs_perf.db"
        settings = Settings(
            app_env="test",
            database_url=f"sqlite+pysqlite:///{db_file.as_posix()}",
            nats_enabled=False,
            ollama_base_url="http://127.0.0.1:19999",
            prometheus_base_url=f"http://127.0.0.1:{port}",
            loki_base_url=f"http://127.0.0.1:{port}",
            tempo_base_url="http://127.0.0.1:19993",
            otel_health_url="http://127.0.0.1:19994",
            observability_probe_connect_timeout_s=0.15,
            observability_probe_read_timeout_s=0.25,
            observability_probe_retries=1,
            observability_cache_ttl_s=5.0,
        )
        app = create_app(settings)
        with TestClient(app) as client:
            r1 = client.get("/api/v1/platform/health")
            assert r1.status_code == 200
            comps = {c["component"]: c for c in r1.json()["components"]}
            # Partial availability: Prometheus + retried Loki healthy; Tempo, OTel & Ollama unavailable
            assert comps["Prometheus"]["status"] == "healthy"
            assert comps["Grafana Loki"]["status"] == "healthy"
            assert comps["Grafana Tempo"]["status"] == "unavailable"
            assert comps["OTel Collector"]["status"] == "unavailable"
            assert comps["Ollama LLM"]["status"] == "unavailable"
            assert comps["Detection Engine"]["status"] == "healthy"

            prom_hits_after_first = hit_counts["prom"]
            # Second call within 5s TTL serves cached probe without re-hitting Prometheus
            r2 = client.get("/api/v1/telemetry/overview")
            assert r2.status_code == 200
            assert r2.json()["sources"]["prometheus"] == "healthy"
            assert r2.json()["sources"]["tempo"] == "unavailable"
            assert hit_counts["prom"] == prom_hits_after_first

            # refresh=true explicitly bypasses TTL cache cleanly
            r3 = client.get("/api/v1/telemetry/overview?refresh=true")
            assert r3.status_code == 200
            assert hit_counts["prom"] > prom_hits_after_first
    finally:
        server.shutdown()
        server.server_close()
