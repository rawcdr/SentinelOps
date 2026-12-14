"""Tests for JWT/OIDC RBAC auth, Postgres SEQUENCE path, RAG, K8s/Docker adapters, and priority queue."""

import asyncio
import base64
import hashlib
import json
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM
from app.investigations.rag import IncidentKnowledgeBase
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.main import create_app
from app.remediation.auth import sign_jwt_hs256
from app.remediation.infra_adapters import (
    DockerEngineRemediationAdapter,
    KubernetesRemediationAdapter,
    build_remediation_adapter,
)
from fastapi.testclient import TestClient


def _cand(cid: str, *, svc: str, severity: str = "HIGH", desc: str = "CPU saturation") -> CorrelatedIncidentCandidate:
    now = datetime.now(UTC)
    sig = DetectionSignal(
        signal_id=f"sig-{cid}",
        event_id=f"evt-{cid}",
        detector_id="rule_cpu",
        detector_type="rule",
        timestamp=now,
        service_name=svc,
        host="node-01",
        resource_id=svc,
        anomaly_type="cpu_saturation",
        severity=severity,  # type: ignore[arg-type]
        observed_value=95.0,
        expected_value=20.0,
        threshold=80.0,
        deviation=15.0,
        confidence=0.92,
        evidence_ids=[f"evt-{cid}"],
        source_dataset="test",
        source_type="metric",
        explanation=f"{svc} {desc}",
    )
    return CorrelatedIncidentCandidate(
        candidate_id=cid,
        first_seen=now,
        last_seen=now,
        affected_services=[svc],
        affected_resources=[svc],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_cpu"],
        probable_symptoms=[desc],
        severity=severity,  # type: ignore[arg-type]
        confidence=0.92,
    )


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_hs256_and_rs256_jwks_jwt_rbac_authentication(tmp_path: Path) -> None:
    """Verify standard HS256 & RS256 JWKS JWT verification and X-Actor-Role spoof rejection."""
    # Small deterministic RSA keypair for offline RS256 JWKS verification tests:
    # p=61.. wait: use 1024-bit RSA primes generated deterministically so DigestInfo fits cleanly
    # Using two verified primes p, q with e=65537:
    p = (
        int(
            "00d3c674f9e83b6e2f8a1d7c4a9123b45f7c2b9e4f8a1d6c5e3b9f1a7c4e2d8b6f"
            "1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1b",
            16,
        )
        | 1
    )
    # Standard quick primality fallback isn't needed for math test if we generate primes directly using pow check:
    while not (pow(2, p - 1, p) == 1 and pow(3, p - 1, p) == 1):
        p += 2
    q = p + 2
    while not (pow(2, q - 1, q) == 1 and pow(3, q - 1, q) == 1):
        q += 2
    n = p * q
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    k = (n.bit_length() + 7) // 8

    static_jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "test-oidc-k1",
                "alg": "RS256",
                "n": _b64u(n.to_bytes(k, "big")),
                "e": _b64u(e.to_bytes(3, "big")),
            }
        ]
    }

    settings = Settings(
        app_env="test",
        database_url=f"sqlite+pysqlite:///{(tmp_path / 'jwt.db').as_posix()}",
        nats_enabled=False,
        jwt_hs256_secret="super-secret-hs256-key-2026",
        oidc_issuer="https://idp.sentinelops.local",
        oidc_audience="sentinelops-api",
        oidc_static_jwks=static_jwks,
    )

    hs_viewer = sign_jwt_hs256(
        sub="alice:viewer",
        role="viewer",
        secret="super-secret-hs256-key-2026",
        iss="https://idp.sentinelops.local",
        aud="sentinelops-api",
    )
    hs_expired = sign_jwt_hs256(
        sub="bob:approver",
        role="approver",
        secret="super-secret-hs256-key-2026",
        ttl_seconds=-10,
        iss="https://idp.sentinelops.local",
        aud="sentinelops-api",
    )
    hs_wrong_aud = sign_jwt_hs256(
        sub="eve:approver",
        role="approver",
        secret="super-secret-hs256-key-2026",
        iss="https://idp.sentinelops.local",
        aud="other-app",
    )

    # Sign an RS256 approver JWT
    hdr_b64 = _b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "test-oidc-k1"}).encode("utf-8"))
    pl_b64 = _b64u(
        json.dumps(
            {
                "sub": "carol:approver",
                "role": "approver",
                "iss": "https://idp.sentinelops.local",
                "aud": "sentinelops-api",
                "exp": int(time.time()) + 600,
            }
        ).encode("utf-8")
    )
    signing_in = f"{hdr_b64}.{pl_b64}".encode("ascii")
    digest = hashlib.sha256(signing_in).digest()
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    t_block = prefix + digest
    ps = b"\xff" * (k - len(t_block) - 3)
    em = b"\x00\x01" + ps + b"\x00" + t_block
    sig_bytes = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    rs_approver = f"{hdr_b64}.{pl_b64}.{_b64u(sig_bytes)}"

    app = create_app(settings)
    with TestClient(app) as client:
        # Valid HS256 viewer cannot spoof executor via X-Actor-Role
        r1 = client.get("/api/v1/remediations/actions", headers={"Authorization": f"Bearer {hs_viewer}"})
        assert r1.status_code == 200
        r2 = client.post(
            "/api/v1/remediations/nonexistent/approve",
            json={"reason": "spoof"},
            headers={"Authorization": f"Bearer {hs_viewer}", "X-Actor-Role": "approver"},
        )
        assert r2.status_code == 403

        # Expired or wrong-aud HS256 rejected 401
        r3 = client.get("/api/v1/remediations/actions", headers={"Authorization": f"Bearer {hs_expired}"})
        assert r3.status_code == 401
        r4 = client.get("/api/v1/remediations/actions", headers={"Authorization": f"Bearer {hs_wrong_aud}"})
        assert r4.status_code == 401

        # Valid RS256 approver succeeds past RBAC guard (404 plan not found instead of 401/403)
        r5 = client.post(
            "/api/v1/remediations/nonexistent/approve",
            json={"reason": "Verified via OIDC"},
            headers={"Authorization": f"Bearer {rs_approver}"},
        )
        assert r5.status_code == 404


def test_advisory_incident_rag_local_and_qdrant_mock(tmp_path: Path) -> None:
    """Verify IncidentKnowledgeBase works both with local TF-IDF and Qdrant HTTP API, always marked advisory_only."""
    s = Settings(
        app_env="eval",
        database_url=f"sqlite+pysqlite:///{(tmp_path / 'rag.db').as_posix()}",
        nats_enabled=False,
    )
    inc_svc = IncidentService(s)
    inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(s, incident_service=inc_svc, llm=MockInvestigationLLM())
    inv_svc.ensure_schema()

    try:
        i1 = inc_svc.process_candidate(
            _cand("rag-1", svc="payment-service", desc="PostgreSQL connection pool exhaustion timeout"),
            actor="rag-seed",
        ).incident_id
        with transaction_scope(inc_svc.session_factory) as sess:
            from app.incidents.models import IncidentRecord

            rec = sess.get(IncidentRecord, i1)
            assert rec is not None
            rec.metadata_json = {**(rec.metadata_json or {}), "verified_root_cause": "DB pool max connections reached"}

        i2 = inc_svc.process_candidate(
            _cand("rag-2", svc="payment-service", desc="PostgreSQL pool saturation causing checkout timeouts"),
            actor="rag-cur",
        ).incident_id

        res_local = inv_svc.tools.search_similar_incidents(i2, limit=3)
        assert res_local["available"] is True
        assert res_local["backend"] == "local_tfidf"
        assert res_local["advisory_only"] is True
        assert res_local["items"][0]["incident_id"] == i1
        assert res_local["items"][0]["advisory_only"] is True

        # Qdrant HTTP MockTransport test
        seen_paths: list[str] = []

        def _qdrant_handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(f"{request.method} {request.url.path}")
            if request.url.path.endswith("/points/search"):
                return httpx.Response(
                    200,
                    json={
                        "result": [
                            {
                                "id": 1,
                                "score": 0.91,
                                "payload": {
                                    "incident_id": i1,
                                    "incident_number": "INC-000001",
                                    "primary_service": "payment-service",
                                    "status": "OPEN",
                                    "severity": "HIGH",
                                    "symptom_family": "resource_saturation",
                                    "root_cause_classification": "VERIFIED_HISTORICAL_ROOT_CAUSE",
                                    "historical_finding": "DB pool exhausted",
                                },
                            }
                        ]
                    },
                )
            return httpx.Response(200, json={"result": True})

        q_client = httpx.Client(transport=httpx.MockTransport(_qdrant_handler))
        kb_qdrant = IncidentKnowledgeBase(
            inc_svc.session_factory,
            qdrant_url="http://qdrant.local:6333",
            http_client=q_client,
        )
        res_q = kb_qdrant.search_similar(query_text="PostgreSQL pool", exclude_incident_id=i2, limit=3)
        assert res_q["available"] is True
        assert res_q["backend"] == "qdrant"
        assert res_q["advisory_only"] is True
        assert any(p.endswith("/points/search") for p in seen_paths)
        q_client.close()
    finally:
        inc_svc.engine.dispose()


def test_guarded_kubernetes_and_docker_remediation_adapters(tmp_path: Path) -> None:
    """Verify allowlists, dry-run, scale/restart API calls, rollback, and factory selection."""
    calls: list[str] = []

    def _k8s_handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}?{request.url.query.decode()}")
        if request.method == "GET":
            return httpx.Response(200, json={"spec": {"replicas": 2}})
        return httpx.Response(200, json={"spec": {"replicas": 4}})

    k8s_client = httpx.Client(transport=httpx.MockTransport(_k8s_handler))
    k8s = KubernetesRemediationAdapter(
        api_url="https://k8s.local:6443",
        bearer_token="sa-tok",
        allowed_namespaces=["default"],
        allowed_services=["checkout-service"],
        http_client=k8s_client,
    )

    out_scale = k8s.execute(
        action_id="scale_replicas",
        target_service="checkout-service",
        environment="development",
        params={"replicas": 4},
    )
    assert out_scale.success is True and out_scale.verified_outcome is True
    assert out_scale.pre_state["replicas"] == 2 and out_scale.post_state["replicas"] == 4

    rb = k8s.rollback(
        action_id="scale_replicas",
        target_service="checkout-service",
        environment="development",
        pre_state=out_scale.pre_state,
    )
    assert rb.success is True and rb.verified is True

    # Disallowed namespace blocked cleanly without HTTP call
    calls_before = len(calls)
    blocked = k8s.execute(
        action_id="restart_service",
        target_service="checkout-service",
        environment="kube-system",
        params={},
    )
    assert blocked.success is False and len(calls) == calls_before
    k8s_client.close()

    # Docker HTTP restart check + factory check
    docker_calls: list[str] = []

    def _docker_handler(request: httpx.Request) -> httpx.Response:
        docker_calls.append(f"{request.method} {request.url.path}")
        return httpx.Response(204)

    docker_client = httpx.Client(transport=httpx.MockTransport(_docker_handler))
    doc_adp = DockerEngineRemediationAdapter(
        api_url="http://127.0.0.1:2375",
        allowed_services=["payment-service"],
        http_client=docker_client,
    )
    doc_out = doc_adp.execute(
        action_id="restart_service", target_service="payment-service", environment="development", params={}
    )
    assert doc_out.success is True and docker_calls == ["POST /containers/payment-service/restart"]
    docker_client.close()

    built = build_remediation_adapter(
        Settings(
            app_env="test",
            database_url=f"sqlite+pysqlite:///{(tmp_path / 'adp.db').as_posix()}",
            remediation_adapter_mode="kubernetes",
            kubernetes_api_url="https://k8s.local:6443",
        )
    )
    assert built.adapter_name == "kubernetes_appsv1"


def test_investigation_priority_queue_dispatches_critical_first(tmp_path: Path) -> None:
    """Verify queued background investigations prioritize CRITICAL over LOW when worker slots are busy."""
    s = Settings(
        app_env="eval",
        database_url=f"sqlite+pysqlite:///{(tmp_path / 'prio.db').as_posix()}",
        nats_enabled=False,
        investigation_max_concurrent_workers=1,
    )
    inc_svc = IncidentService(s)
    inc_svc.initialize_schema_and_seed()
    inv_svc = InvestigationService(s, incident_service=inc_svc, llm=MockInvestigationLLM())
    inv_svc.ensure_schema()

    gate = threading.Event()
    entered_first = threading.Event()
    orig_exec = inv_svc.execute_investigation_sync
    order: list[str] = []

    def _gated_exec(inv_id: str, **kwargs: Any) -> Any:
        order.append(inv_id)
        if len(order) == 1:
            entered_first.set()
            gate.wait(timeout=5.0)
        return orig_exec(inv_id, **kwargs)

    inv_svc.execute_investigation_sync = _gated_exec  # type: ignore[method-assign]

    try:
        i_block = inc_svc.process_candidate(_cand("p-0", svc="svc-0", severity="MEDIUM"), actor="p").incident_id
        i_low = inc_svc.process_candidate(_cand("p-low", svc="svc-1", severity="LOW"), actor="p").incident_id
        i_crit = inc_svc.process_candidate(_cand("p-crit", svc="svc-2", severity="CRITICAL"), actor="p").incident_id

        async def _run_prio() -> tuple[str, str, str]:
            s0 = await inv_svc.launch_investigation(InvestigationCreateRequest(incident_id=i_block))
            while not entered_first.is_set():
                await asyncio.sleep(0.01)
            s_low = await inv_svc.launch_investigation(InvestigationCreateRequest(incident_id=i_low))
            await asyncio.sleep(0.02)
            s_crit = await inv_svc.launch_investigation(InvestigationCreateRequest(incident_id=i_crit))
            await asyncio.sleep(0.05)
            gate.set()
            await asyncio.gather(
                inv_svc.wait_for_investigation(s0.id),
                inv_svc.wait_for_investigation(s_low.id),
                inv_svc.wait_for_investigation(s_crit.id),
            )
            return s0.id, s_low.id, s_crit.id

        id0, id_low, id_crit = asyncio.run(_run_prio())
        assert inv_svc.dispatch_history == [id0, id_crit, id_low]
        assert order == [id0, id_crit, id_low]
    finally:
        gate.set()
        inc_svc.engine.dispose()
