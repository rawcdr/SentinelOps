"""Unit and FastAPI API tests for Phase 04 Incident Management, Lifecycle, Evidence, and Registry."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from app.config.settings import Settings
from app.database.session import transaction_scope
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.incidents.consumer import IncidentCandidateConsumer
from app.incidents.incident_service import DatabaseUnavailableError, IncidentService
from app.incidents.lifecycle import InvalidTransitionError
from app.incidents.models import IncidentEventRecord, IncidentRecord
from app.incidents.schemas.incident import SeverityChangeRequest, TransitionRequest
from app.main import create_app
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select


def _make_candidate(
    *,
    cid: str,
    ts: datetime,
    service: str = "payment-service",
    services: list[str] | None = None,
    anomaly_type: str = "http_error_rate_high",
    detector_type: str = "rule",
    severity: str = "HIGH",
    trace_id: str | None = None,
    signal_suffix: str = "1",
) -> CorrelatedIncidentCandidate:
    sig_meta = {"confidence_method": "heuristic"}
    if trace_id:
        sig_meta["trace_id"] = trace_id
    sig = DetectionSignal(
        signal_id=f"sig-{cid}-{signal_suffix}",
        event_id=f"evt-{cid}-{signal_suffix}",
        detector_id=f"det-{detector_type}",
        detector_type=detector_type,
        timestamp=ts,
        service_name=service,
        host="node-1",
        resource_id=service,
        anomaly_type=anomaly_type,
        severity=severity,
        observed_value=0.35,
        expected_value=0.01,
        threshold=0.20,
        deviation=0.34,
        confidence=0.82,
        evidence_ids=[f"evt-{cid}-{signal_suffix}"],
        source_dataset="live_simulation",
        source_type="metric",
        explanation=f"{service} triggered {anomaly_type}",
        metadata=sig_meta,
    )
    return CorrelatedIncidentCandidate(
        candidate_id=cid,
        first_seen=ts,
        last_seen=ts,
        affected_services=services or [service],
        affected_resources=[service],
        detection_signals=[sig],
        related_event_ids=[sig.event_id],
        correlation_reasons=["rule_threshold_sustained"],
        probable_symptoms=[anomaly_type],
        severity=severity,
        confidence=0.82,
        status="OPEN",
        metadata={"window_seconds": 180},
    )


def _sqlite_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "phase04_unit.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite+pysqlite:///{db_file.as_posix()}",
        nats_enabled=False,
        ingestion_api_key="phase04-test-key",
        require_ingestion_auth=True,
    )


def test_candidate_creation_dedup_merge_and_unrelated_separation(tmp_path: Path) -> None:
    """Covers scenarios 1, 2, 3, 4: create, duplicate redelivery, related merge, unrelated separate."""
    svc = IncidentService(_sqlite_settings(tmp_path), create_schema_on_startup=True)
    assert svc.initialize_schema_and_seed()
    t0 = datetime(2026, 12, 13, 6, 0, 0, tzinfo=UTC)

    c1 = _make_candidate(cid="cand-1", ts=t0, service="payment-service", severity="HIGH")
    r1 = svc.process_candidate(c1)
    assert r1.action == "created"
    assert r1.incident_number == "INC-000001"
    assert r1.evidence_added >= 1

    # Scenario 2: Duplicate redelivery of same candidate_id is strictly idempotent
    r_dup = svc.process_candidate(c1)
    assert r_dup.action == "duplicate_suppressed"
    assert r_dup.incident_id == r1.incident_id
    assert r_dup.evidence_added == 0

    # Scenario 3: Related candidate within window merges and escalates severity + affected services
    c2 = _make_candidate(
        cid="cand-2",
        ts=t0 + timedelta(seconds=20),
        service="checkout-service",
        services=["checkout-service", "payment-service"],
        severity="CRITICAL",
        anomaly_type="log_error_burst",
        detector_type="log",
        signal_suffix="2",
    )
    r2 = svc.process_candidate(c2)
    assert r2.action == "merged"
    assert r2.incident_id == r1.incident_id
    assert r2.severity == "CRITICAL"

    detail = svc.get_incident_detail(r1.incident_id)
    assert detail.occurrence_count == 2
    assert set(detail.affected_services) == {"checkout-service", "payment-service"}
    assert detail.candidate_ids == ["cand-1", "cand-2"]

    # Scenario 4: Unrelated service + unrelated symptom at nearly same timestamp MUST NOT merge
    c3 = _make_candidate(
        cid="cand-3",
        ts=t0 + timedelta(seconds=22),
        service="inventory-worker",
        services=["inventory-worker"],
        anomaly_type="disk_pressure",
        severity="MEDIUM",
        signal_suffix="3",
    )
    r3 = svc.process_candidate(c3)
    assert r3.action == "created"
    assert r3.incident_id != r1.incident_id
    assert r3.incident_number == "INC-000002"


def test_lifecycle_transitions_severity_and_reopen(tmp_path: Path) -> None:
    """Covers scenarios 5, 6, 7, 8, 9, 10: valid/invalid transitions, severity, ack, resolve, reopen."""
    svc = IncidentService(_sqlite_settings(tmp_path), create_schema_on_startup=True)
    svc.initialize_schema_and_seed()
    t0 = datetime(2026, 12, 13, 6, 10, 0, tzinfo=UTC)
    created = svc.process_candidate(_make_candidate(cid="cand-life-1", ts=t0))

    # Scenario 6: Invalid transition OPEN -> CLOSED rejected without first RESOLVED
    with pytest.raises(InvalidTransitionError):
        svc.transition_incident(
            created.incident_id,
            "CLOSED",
            TransitionRequest(actor="operator:alice", reason="Attempting skip"),
        )

    # Untrusted LLM actor cannot authorize lifecycle state changes
    with pytest.raises(ValidationError):
        TransitionRequest(actor="llm_auto", reason="Bypassing approval")

    # Scenario 7: Severity change recorded
    sev_updated = svc.change_severity(
        created.incident_id,
        SeverityChangeRequest(severity="CRITICAL", actor="operator:alice", reason="Customer payment impact"),
    )
    assert sev_updated.severity == "CRITICAL"

    # Scenario 5 & 8: Acknowledge -> Investigate -> Resolve -> Close -> Reopen
    ack = svc.transition_incident(
        created.incident_id, "ACKNOWLEDGED", TransitionRequest(actor="operator:alice", reason="On-call engaged")
    )
    assert ack.status == "ACKNOWLEDGED" and ack.acknowledged_at is not None

    inv = svc.transition_incident(
        created.incident_id, "INVESTIGATING", TransitionRequest(actor="operator:alice", reason="Checking traces")
    )
    assert inv.status == "INVESTIGATING"

    # Scenario 9: Resolve keeps CLOSED distinct
    res = svc.transition_incident(
        created.incident_id, "RESOLVED", TransitionRequest(actor="operator:alice", reason="Error rate normalized")
    )
    assert res.status == "RESOLVED" and res.resolved_at is not None and res.closed_at is None

    # Invalid RESOLVED -> ACKNOWLEDGED rejected
    with pytest.raises(InvalidTransitionError):
        svc.transition_incident(
            created.incident_id, "ACKNOWLEDGED", TransitionRequest(actor="operator:alice", reason="Bad target")
        )

    closed = svc.transition_incident(
        created.incident_id, "CLOSED", TransitionRequest(actor="operator:alice", reason="Postmortem signed off")
    )
    assert closed.status == "CLOSED" and closed.closed_at is not None

    # Scenario 10: Reopen from CLOSED
    reopened = svc.transition_incident(
        created.incident_id, "REOPENED", TransitionRequest(actor="operator:bob", reason="Latency regressed")
    )
    assert reopened.status == "REOPENED"

    # Resolved incident also reopens automatically on matching candidate recurrence
    svc.transition_incident(
        created.incident_id, "RESOLVED", TransitionRequest(actor="operator:bob", reason="Fixed temporarily")
    )
    recurred = svc.process_candidate(
        _make_candidate(cid="cand-life-2", ts=t0 + timedelta(minutes=5), signal_suffix="99")
    )
    assert recurred.action == "reopened"
    assert recurred.status == "REOPENED"


def test_evidence_deduplication_provenance_and_append_only_timeline(tmp_path: Path) -> None:
    """Covers scenarios 11, 12, 13: traceable evidence, duplicate evidence prevention, append-only timeline."""
    svc = IncidentService(_sqlite_settings(tmp_path), create_schema_on_startup=True)
    svc.initialize_schema_and_seed()
    t0 = datetime(2026, 12, 13, 6, 20, 0, tzinfo=UTC)

    c1 = _make_candidate(
        cid="cand-ev-1",
        ts=t0,
        service="payment-service",
        services=["checkout-service", "payment-service"],
        trace_id="trace-abc",
    )
    created = svc.process_candidate(c1)

    ev_page = svc.get_evidence(created.incident_id)
    types = {e.evidence_type for e in ev_page.evidence}
    assert "metric_anomaly" in types
    assert "service_dependency_context" in types
    metric_ev = next(e for e in ev_page.evidence if e.evidence_type == "metric_anomaly")
    assert metric_ev.provenance["candidate_id"] == "cand-ev-1"
    assert metric_ev.structured_payload["observed_value"] == 0.35

    # Attach same signal again inside another candidate ID -> dedup_key prevents duplicate signal evidence
    c_same_sig = _make_candidate(
        cid="cand-ev-1-reemit",
        ts=t0 + timedelta(seconds=10),
        service="payment-service",
        services=["checkout-service", "payment-service"],
        trace_id="trace-abc",
        signal_suffix="1",
    )
    c_same_sig.detection_signals[0].signal_id = c1.detection_signals[0].signal_id
    c_same_sig.detection_signals[0].event_id = c1.detection_signals[0].event_id
    r2 = svc.process_candidate(c_same_sig)
    assert r2.action == "merged"

    sig_page = svc.get_signals_evidence(created.incident_id)
    assert sig_page.total == 1  # Same signal not duplicated in evidence table

    # Scenario 13: Append-only timeline blocks in-place modification at ORM hook level
    with pytest.raises(ValueError, match="append-only"), transaction_scope(svc.session_factory) as session:
        ev = session.scalars(select(IncidentEventRecord)).first()
        assert ev is not None
        ev.reason = "Tampered reason"
        session.flush()


def test_rollback_and_full_rest_api_filters_pagination_and_registry(tmp_path: Path) -> None:
    """Covers scenarios 14, 15 (SQLite rollback), 17: service registry, rollback, API filters & pagination."""
    settings = _sqlite_settings(tmp_path)
    app = create_app(settings)
    headers = {"X-API-Key": "phase04-test-key"}

    with TestClient(app) as client:
        assert client.get("/api/v1/incidents/health").status_code == 200

        # Scenario 14: Default topology seeded consistently (checkout-service -> payment-service -> postgres-db)
        deps_chk = client.get("/api/v1/services/checkout-service/dependencies")
        assert deps_chk.status_code == 200
        downstream_names = {e["target_service_name"] for e in deps_chk.json()["downstream"]}
        assert {"payment-service", "postgres-db"}.issubset(downstream_names)

        # Register & update custom service
        new_svc = client.post(
            "/api/v1/services/",
            headers=headers,
            json={"service_name": "billing-api", "owner": "fin-oncall", "team": "billing", "criticality": "HIGH"},
        )
        assert new_svc.status_code == 201
        upd_svc = client.patch(
            "/api/v1/services/billing-api",
            headers=headers,
            json={"environment": "staging", "criticality_weight": 1.4},
        )
        assert upd_svc.status_code == 200 and upd_svc.json()["environment"] == "staging"

        # Unauthorized mutations rejected cleanly
        unauth = client.post("/api/v1/services/", json={"service_name": "rogue"})
        assert unauth.status_code == 401

        # Ingest 3 distinct incidents for pagination and filter verification
        t0 = datetime(2026, 12, 13, 7, 0, 0, tzinfo=UTC)
        ids: list[str] = []
        for idx, (svc_name, sev) in enumerate(
            [("payment-service", "CRITICAL"), ("billing-api", "HIGH"), ("search-svc", "LOW")]
        ):
            cand = _make_candidate(
                cid=f"api-cand-{idx}", ts=t0 + timedelta(minutes=idx), service=svc_name, severity=sev
            )
            resp = client.post("/api/v1/incidents/candidates", headers=headers, json=cand.model_dump(mode="json"))
            assert resp.status_code == 202
            ids.append(resp.json()["incident_id"])

        # Lifecycle endpoints via HTTP
        ack_resp = client.post(
            f"/api/v1/incidents/{ids[0]}/acknowledge",
            headers=headers,
            json={"actor": "operator:sre1", "reason": "Triaging via REST"},
        )
        assert ack_resp.status_code == 200 and ack_resp.json()["status"] == "ACKNOWLEDGED"

        bad_close = client.post(
            f"/api/v1/incidents/{ids[1]}/close",
            headers=headers,
            json={"actor": "operator:sre1", "reason": "Skip resolve"},
        )
        assert bad_close.status_code == 409

        # Filters + limit/cursor pagination
        p1 = client.get("/api/v1/incidents/?limit=2&offset=0").json()
        p2 = client.get(f"/api/v1/incidents/?limit=2&cursor={p1['next_offset']}").json()
        assert p1["total"] == 3 and p1["count"] == 2 and p2["count"] == 1

        crit = client.get("/api/v1/incidents/?severity=CRITICAL&status=ACKNOWLEDGED").json()
        assert crit["total"] == 1 and crit["incidents"][0]["primary_service"] == "payment-service"

        tl = client.get(f"/api/v1/incidents/{ids[0]}/timeline").json()
        assert tl["total"] >= 3
        ev = client.get(f"/api/v1/incidents/{ids[0]}/evidence?evidence_type=metric_anomaly").json()
        assert ev["total"] == 1

        # Rollback check: forced error inside transaction leaves DB row count unchanged
        inc_svc: IncidentService = app.state.incident_service
        with pytest.raises(RuntimeError, match="forced_failure"), transaction_scope(inc_svc.session_factory) as sess:
            sess.add(
                IncidentRecord(
                    incident_number="INC-999999",
                    fingerprint="fp-rollback",
                    title="Should rollback",
                    status="OPEN",
                    severity="LOW",
                    confidence=0.5,
                    primary_service="rollback-svc",
                    affected_services=["rollback-svc"],
                    first_seen_at=t0,
                    last_seen_at=t0,
                    source_candidate_id="cand-rollback",
                )
            )
            sess.flush()
            raise RuntimeError("forced_failure")
        after_rb = client.get("/api/v1/incidents/").json()
        assert after_rb["total"] == 3


def test_consumer_handles_db_outage_retries_and_dlq(monkeypatch: pytest.MonkeyPatch) -> None:
    """Transient DB failure triggers bounded msg.nak retry; exhausted retries route to DLQ."""
    bad_settings = Settings(
        app_env="test",
        database_url="postgresql+psycopg://bad:bad@127.0.0.1:59999/nope",
        nats_enabled=False,
    )
    failing_svc = IncidentService(bad_settings)
    cand = _make_candidate(cid="cand-outage-1", ts=datetime(2026, 12, 13, 8, 30, 0, tzinfo=UTC))
    raw_bytes = cand.model_dump_json().encode("utf-8")

    actions: list[str] = []
    dlq_published: list[tuple[str, bytes]] = []

    class _FakeMsg:
        def __init__(self, delivered: int) -> None:
            self.data = raw_bytes
            self.metadata = SimpleNamespace(num_delivered=delivered)

        async def ack(self) -> None:
            actions.append("ack")

        async def nak(self, delay: int = 0) -> None:
            actions.append(f"nak:{delay}")

        async def term(self) -> None:
            actions.append("term")

    class _FakeSub:
        def __init__(self) -> None:
            self.calls = 0

        async def fetch(self, batch: int = 50, timeout: float = 0.5) -> list[_FakeMsg]:
            self.calls += 1
            if self.calls == 1:
                return [_FakeMsg(1)]
            return [_FakeMsg(3)]

        async def unsubscribe(self) -> None:
            return None

    class _FakeJS:
        async def publish(self, subj: str, data: bytes) -> None:
            dlq_published.append((subj, data))

    fake_mgr = SimpleNamespace(jetstream=_FakeJS(), is_connected=True)
    cons = IncidentCandidateConsumer(
        nats_manager=fake_mgr,  # type: ignore[arg-type]
        incident_service=failing_svc,
        max_deliver=3,
    )
    cons._sub = _FakeSub()
    cons._streams_ready = True

    def _fail_process(*_args: object, **_kwargs: object) -> None:
        raise DatabaseUnavailableError("Simulated Postgres outage")

    monkeypatch.setattr(failing_svc, "process_candidate", _fail_process)

    asyncio.run(cons.process_once())
    assert actions == ["nak:1"] and cons.stats.retries == 1

    asyncio.run(cons.process_once())
    assert actions == ["nak:1", "term"] and cons.stats.dlq_quarantined == 1
    assert dlq_published and dlq_published[0][0] == "incidents.errors"
