"""Phase 09 Agentic Investigation Evaluator (Synthetic vs Held-Out RCAEval vs Live Ollama)."""

from __future__ import annotations

import contextlib
import statistics
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from app.config.settings import Settings
from app.data.adapters.rcaeval import RCAEvalRE2Adapter
from app.detection.engine.detection_engine import DetectionEngine
from app.detection.schemas.candidate import CorrelatedIncidentCandidate
from app.detection.schemas.signal import DetectionSignal
from app.evaluation.ground_truth import assert_no_label_leakage, strip_ground_truth_from_envelope
from app.evaluation.schemas import (
    EvaluationCategory,
    EvidenceGroundingRecord,
    InvestigationBenchmarkRecord,
    MetricValue,
)
from app.evaluation.splitting import load_manifest_splits
from app.incidents.incident_service import IncidentService
from app.investigations.llm import MockInvestigationLLM, SharedOllamaClient
from app.investigations.schemas import InvestigationCreateRequest
from app.investigations.service import InvestigationService
from app.telemetry.enrichment.enricher import DeterministicEventEnricher

PROMPT_VERSION = "phase05_structured_prompts_v1"


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(q * (len(s) - 1)))], 3)


def _fetch_ollama_model_version(base_url: str, model_name: str) -> str:
    """Query local Ollama /api/tags to record exact model digest/tag; return 'unavailable' if stopped."""
    try:
        resp = httpx.get(f"{base_url.rstrip('/')}/api/tags", timeout=1.0)
        if resp.status_code != 200:
            return "unavailable"
        for item in resp.json().get("models", []):
            if str(item.get("name", "")).startswith(model_name):
                digest = str(item.get("digest", ""))[:12]
                details = item.get("details", {})
                q_lvl = details.get("quantization_level", "")
                return f"{item.get('name')} ({q_lvl}, digest={digest})"
        return f"{model_name} (tag_not_found)"
    except Exception:
        return "unavailable"


def _evaluate_cases(
    *,
    experiment_id: str,
    category: EvaluationCategory,
    dataset_name: str,
    split_name: str,
    model_name: str,
    model_version: str,
    cases: list[dict[str, Any]],
    use_live_ollama: bool,
    ollama_base_url: str = "http://127.0.0.1:11434",
) -> InvestigationBenchmarkRecord:
    """Execute investigations cleanly on supplied pre-created incidents without exposing ground truth."""
    durations_ms: list[float] = []
    top1_hits = 0
    top3_hits = 0
    mrr_sum = 0.0
    completed = 0
    critic_accepted = 0
    inconclusive = 0
    failed = 0
    retries_total = 0
    malformed_cases = 0
    total_in_tokens = 0
    total_out_tokens = 0
    saw_tokens = False
    ev_prec_list: list[float] = []
    ev_rec_list: list[float] = []
    ev_cov_list: list[float] = []
    valid_ev_id_hits = 0
    valid_ev_id_total = 0
    unsupported_count = 0
    contradiction_count = 0
    traceable_cases = 0

    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        db_url = f"sqlite+pysqlite:///{(Path(tmp) / 'p09_inv.db').as_posix()}"
        settings = Settings(
            app_env="eval",
            database_url=db_url,
            nats_enabled=False,
            ollama_base_url=ollama_base_url,
            ollama_model=model_name,
            ollama_timeout_s=45.0,
            investigation_max_retries=2,
        )
        inc_svc = IncidentService(settings)
        stack.callback(inc_svc.engine.dispose)
        inc_svc.initialize_schema_and_seed()
        llm: Any = (
            SharedOllamaClient(base_url=ollama_base_url, model_name=model_name)
            if use_live_ollama
            else MockInvestigationLLM()
        )
        inv_svc = InvestigationService(settings, incident_service=inc_svc, llm=llm)

        for case in cases:
            expected_service = str(case["expected_root_service"]).lower()
            cand: CorrelatedIncidentCandidate = case["candidate"]
            # Anti-leakage assertion on candidate & signals before creating incident/invoking LangGraph
            assert_no_label_leakage(cand.model_dump(mode="json"), context=f"{dataset_name}:{case['case_id']}")

            inc_id = inc_svc.process_candidate(cand, actor="p09-inv-eval").incident_id
            ev_resp = inc_svc.get_evidence(inc_id, limit=100)
            available_ev_ids = {ev.id for ev in ev_resp.evidence}

            inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
            t0 = time.perf_counter()
            detail = inv_svc.execute_investigation_sync(inv.id)
            durations_ms.append((time.perf_counter() - t0) * 1000.0)

            agent_runs = inv_svc.get_agent_executions(inv.id)
            retries_total += int(detail.retry_count)
            case_had_malformed = False
            for ar in agent_runs:
                if ar.input_tokens is not None:
                    total_in_tokens += int(ar.input_tokens)
                    saw_tokens = True
                if ar.output_tokens is not None:
                    total_out_tokens += int(ar.output_tokens)
                    saw_tokens = True
                if ar.error_details and "malformed" in ar.error_details.lower():
                    case_had_malformed = True
            if case_had_malformed:
                malformed_cases += 1

            status_u = str(detail.status).upper()
            if status_u != "FAILED":
                completed += 1
            else:
                failed += 1
            if status_u == "ACCEPTED":
                critic_accepted += 1
            elif status_u == "INCONCLUSIVE":
                inconclusive += 1

            report = detail.final_report or {}
            sel = report.get("selected_root_cause") or detail.selected_root_cause or {}
            cands = report.get("candidate_root_causes") or ([] if not sel else [sel])

            ranked_svcs: list[str] = []
            for h in cands:
                aff = str((h or {}).get("affected_service", "")).lower()
                desc = str((h or {}).get("root_cause_description", "")).lower()
                ranked_svcs.append(f"{aff} {desc}")

            if ranked_svcs and expected_service in ranked_svcs[0]:
                top1_hits += 1
            found_rank: int | None = None
            for idx, txt in enumerate(ranked_svcs[:3], start=1):
                if expected_service in txt:
                    found_rank = idx
                    break
            if found_rank is not None:
                top3_hits += 1
                mrr_sum += 1.0 / found_rank

            cited_ids = set(str(x) for x in (sel.get("supporting_evidence_ids") or []))
            if cited_ids:
                valid_hits = len(cited_ids & available_ev_ids)
                valid_ev_id_hits += valid_hits
                valid_ev_id_total += len(cited_ids)
                ev_prec_list.append(valid_hits / len(cited_ids))
                ev_rec_list.append(valid_hits / max(1, len(available_ev_ids)))
                ev_cov_list.append(1.0 if valid_hits > 0 else 0.0)
                if valid_hits == len(cited_ids):
                    traceable_cases += 1
            else:
                ev_prec_list.append(0.0)
                ev_rec_list.append(0.0)
                ev_cov_list.append(0.0)

            verdict = report.get("critic_verdict") or {}
            if verdict.get("unsupported_claims"):
                unsupported_count += 1
            if verdict.get("contradictions_found"):
                contradiction_count += 1

    n = max(1, len(cases))
    fault_resilience_note = _run_fault_resilience_probes() if category == "synthetic" else ""
    grounding = EvidenceGroundingRecord(
        experiment_id=experiment_id,
        category=category,
        case_count=len(cases),
        evidence_precision=round(statistics.mean(ev_prec_list), 4) if ev_prec_list else 0.0,
        evidence_recall=round(statistics.mean(ev_rec_list), 4) if ev_rec_list else 0.0,
        evidence_coverage=round(statistics.mean(ev_cov_list), 4) if ev_cov_list else 0.0,
        valid_evidence_id_rate=round(valid_ev_id_hits / max(1, valid_ev_id_total), 4),
        unsupported_claim_rate=round(unsupported_count / n, 4),
        contradiction_rate=round(contradiction_count / n, 4),
        evidence_traceability_rate=round(traceable_cases / n, 4),
    )

    top1: MetricValue = round(top1_hits / n, 4)
    top3: MetricValue = round(top3_hits / n, 4)
    mrr: MetricValue = round(mrr_sum / n, 4)

    return InvestigationBenchmarkRecord(
        experiment_id=experiment_id,
        category=category,
        dataset=dataset_name,
        split=split_name,
        model_name=model_name if use_live_ollama else f"mock-{model_name}",
        model_version=model_version,
        prompt_version=PROMPT_VERSION,
        cases_evaluated=len(cases),
        top1_accuracy=top1,
        top3_accuracy=top3,
        mrr=mrr,
        rc_precision=top1,
        rc_recall=round(top1_hits / n, 4),
        completion_rate=round(completed / n, 4),
        critic_acceptance_rate=round(critic_accepted / n, 4),
        inconclusive_rate=round(inconclusive / n, 4),
        failed_rate=round(failed / n, 4),
        retry_rate=round(retries_total / n, 4),
        malformed_json_rate=round(malformed_cases / n, 4),
        mean_duration_ms=round(statistics.mean(durations_ms), 3) if durations_ms else 0.0,
        p50_duration_ms=_pct(durations_ms, 0.50),
        p95_duration_ms=_pct(durations_ms, 0.95),
        total_input_tokens=total_in_tokens if saw_tokens else "NOT_APPLICABLE",
        total_output_tokens=total_out_tokens if saw_tokens else "NOT_APPLICABLE",
        ground_truth_leakage_detected=False,
        fault_resilience_notes=fault_resilience_note,
        evidence_grounding=grounding,
    )


def _run_fault_resilience_probes() -> str:
    """Verify Ollama-unavailable degraded failure & bounded retry/resume safely."""
    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            app_env="eval",
            database_url=f"sqlite+pysqlite:///{(Path(tmp) / 'inv_fault.db').as_posix()}",
            nats_enabled=False,
            ollama_base_url="http://127.0.0.1:19999",
            ollama_timeout_s=0.6,
            investigation_max_retries=1,
        )
        inc_svc = IncidentService(settings)
        try:
            inc_svc.initialize_schema_and_seed()
            inv_svc = InvestigationService(settings, incident_service=inc_svc)
            t0 = datetime(2026, 12, 13, 18, 20, 0, tzinfo=UTC)
            sig = DetectionSignal(
                signal_id="flt-inv-sig",
                event_id="flt-inv-evt",
                detector_id="rule_cpu_sustained",
                detector_type="rule",
                timestamp=t0,
                service_name="checkout-service",
                host="node-1",
                resource_id="checkout-service",
                anomaly_type="cpu_saturation",
                severity="HIGH",
                observed_value=95.0,
                expected_value=25.0,
                threshold=80.0,
                deviation=15.0,
                confidence=0.90,
                evidence_ids=["flt-inv-evt"],
                source_dataset="fault_probe",
                source_type="metric",
                explanation="CPU saturated",
            )
            cand = CorrelatedIncidentCandidate(
                candidate_id="flt-inv-cand",
                first_seen=t0,
                last_seen=t0,
                affected_services=["checkout-service"],
                affected_resources=["checkout-service"],
                detection_signals=[sig],
                related_event_ids=["flt-inv-evt"],
                correlation_reasons=["rule_cpu_sustained"],
                probable_symptoms=["cpu_saturation"],
                severity="HIGH",
                confidence=0.90,
            )
            inc_id = inc_svc.process_candidate(cand, actor="fault-probe").incident_id
            inv = inv_svc.start_investigation_record(InvestigationCreateRequest(incident_id=inc_id))
            res = inv_svc.execute_investigation_sync(inv.id)
            return f"ollama_unavailable_handled={res.status} (partial checkpoints persisted)"
        finally:
            inc_svc.engine.dispose()


def _build_synthetic_cases() -> list[dict[str, Any]]:
    t0 = datetime(2026, 12, 13, 18, 0, 0, tzinfo=UTC)
    specs = [
        ("SYN-INV-01", "postgres-db", "checkout-service", "db_connection_saturation", "rule_db_saturation"),
        ("SYN-INV-02", "payment-service", "checkout-service", "memory_pressure", "rule_memory_pressure"),
        ("SYN-INV-03", "checkout-service", "checkout-service", "cpu_saturation", "rule_cpu_sustained"),
    ]
    out: list[dict[str, Any]] = []
    for cid, root_svc, sym_svc, anom, det_id in specs:
        sigs = [
            DetectionSignal(
                signal_id=f"{cid}-s1",
                event_id=f"{cid}-e1",
                detector_id=det_id,
                detector_type="rule",
                timestamp=t0,
                service_name=root_svc,
                host=f"{root_svc}-0",
                resource_id=root_svc,
                anomaly_type=anom,
                severity="CRITICAL",
                observed_value=96.0,
                expected_value=30.0,
                threshold=80.0,
                deviation=16.0,
                confidence=0.93,
                evidence_ids=[f"{cid}-e1"],
                source_dataset="synthetic_investigation_eval",
                source_type="metric",
                explanation=f"{root_svc} experienced {anom}",
            )
        ]
        ev_ids = [f"{cid}-e1"]
        affected = [root_svc]
        if sym_svc != root_svc:
            affected = [sym_svc, root_svc]
            sigs.append(
                DetectionSignal(
                    signal_id=f"{cid}-s2",
                    event_id=f"{cid}-e2",
                    detector_id="rule_log_error_burst",
                    detector_type="log",
                    timestamp=t0 + timedelta(seconds=3),
                    service_name=sym_svc,
                    host=f"{sym_svc}-0",
                    resource_id=sym_svc,
                    anomaly_type="log_error_burst",
                    severity="HIGH",
                    observed_value=38.0,
                    expected_value=1.0,
                    threshold=10.0,
                    deviation=28.0,
                    confidence=0.89,
                    evidence_ids=[f"{cid}-e2"],
                    source_dataset="synthetic_investigation_eval",
                    source_type="log",
                    explanation=f"{sym_svc} elevated HTTP 5xx timeouts waiting on {root_svc}",
                )
            )
            ev_ids.append(f"{cid}-e2")
        cand = CorrelatedIncidentCandidate(
            candidate_id=f"{cid}-cand",
            first_seen=t0,
            last_seen=t0 + timedelta(seconds=5),
            affected_services=affected,
            affected_resources=affected,
            detection_signals=sigs,
            related_event_ids=ev_ids,
            correlation_reasons=[det_id],
            probable_symptoms=[anom],
            severity="CRITICAL",
            confidence=0.93,
        )
        out.append({"case_id": cid, "expected_root_service": root_svc, "candidate": cand})
    return out


def _build_rcaeval_cases(peripherals_dir: Path, data_dir: Path, max_cases: int = 3) -> list[dict[str, Any]]:
    manifest = data_dir / "benchmarks" / "rca" / "rcaeval_re2_multimodal_rca_v1.json"
    if not manifest.exists():
        return []
    splits = load_manifest_splits(manifest)
    re2 = RCAEvalRE2Adapter(peripherals_dir)
    inc_by_case = {inc.scenario_id: inc for inc in re2.get_ground_truth()}
    enricher = DeterministicEventEnricher(environment="phase09_re2_inv")
    built: list[dict[str, Any]] = []

    for cid in splits.test_ids:
        if len(built) >= max_cases:
            break
        inc = inc_by_case.get(cid)
        if inc is None or not inc.ground_truth_root_cause:
            continue
        eng = DetectionEngine(enable_ml=False)
        for rec in re2.iter_records("metrics", limit=600, case_id=cid):
            env = strip_ground_truth_from_envelope(
                enricher.enrich(rec, source_type="offline_eval", source="rcaeval_re2", correlation_id=cid)
            )
            eng.evaluate(env)
        cands = eng.list_candidates()
        if not cands:
            continue
        # Merge top detected signals into a single incident candidate without passing ground truth
        cand = cands[0]
        built.append(
            {
                "case_id": cid,
                "expected_root_service": inc.ground_truth_root_cause,
                "candidate": cand,
            }
        )
    return built


def evaluate_investigation_suite(
    peripherals_dir: Path,
    data_dir: Path,
    *,
    ollama_base_url: str = "http://127.0.0.1:11434",
    ollama_model: str = "llama3.2:3b",
    include_live_llm: bool = True,
) -> list[InvestigationBenchmarkRecord]:
    """Run separated investigation benchmarks: Mocked Synthetic, Held-Out RCAEval, and Live Ollama."""
    results: list[InvestigationBenchmarkRecord] = []
    syn_cases = _build_synthetic_cases()
    results.append(
        _evaluate_cases(
            experiment_id="EXP-P09-INV-SYNTH",
            category="synthetic",
            dataset_name="synthetic_multimodal_cascades",
            split_name="deterministic_3_cases",
            model_name=ollama_model,
            model_version="MockInvestigationLLM (deterministic)",
            cases=syn_cases,
            use_live_ollama=False,
        )
    )

    re2_cases = _build_rcaeval_cases(peripherals_dir, data_dir, max_cases=3)
    if re2_cases:
        results.append(
            _evaluate_cases(
                experiment_id="EXP-P09-INV-RE2",
                category="held_out_dataset",
                dataset_name="rcaeval_re2",
                split_name=f"test_exploratory_{len(re2_cases)}_cases",
                model_name=ollama_model,
                model_version="MockInvestigationLLM (deterministic)",
                cases=re2_cases,
                use_live_ollama=False,
            )
        )

    if include_live_llm and SharedOllamaClient(base_url=ollama_base_url, model_name=ollama_model).is_available():
        m_ver = _fetch_ollama_model_version(ollama_base_url, ollama_model)
        live_primary = _evaluate_cases(
            experiment_id="EXP-P09-INV-OLLAMA-LIVE",
            category="live_llm",
            dataset_name="synthetic_cascade_live_llm",
            split_name="live_2_cases",
            model_name=ollama_model,
            model_version=m_ver,
            cases=syn_cases[:2],
            use_live_ollama=True,
            ollama_base_url=ollama_base_url,
        )
        live_primary.fault_resilience_notes = (
            "Preserved 2-case live Ollama baseline; INSUFFICIENT_SAMPLE_EXPLORATORY (n=2 < 15) "
            "for a reliable model accuracy estimate."
        )
        results.append(live_primary)

        extra_cases = syn_cases[2:] + re2_cases[:2]
        if extra_cases:
            live_extra = _evaluate_cases(
                experiment_id="EXP-P09-INV-OLLAMA-LIVE-EXTRA",
                category="live_llm",
                dataset_name="synthetic_and_re2_live_llm",
                split_name=f"live_extra_{len(extra_cases)}_cases",
                model_name=ollama_model,
                model_version=m_ver,
                cases=extra_cases,
                use_live_ollama=True,
                ollama_base_url=ollama_base_url,
            )
            live_extra.fault_resilience_notes = (
                f"Additional independent live cases (n={len(extra_cases)} < 15, still "
                "INSUFFICIENT_SAMPLE_EXPLORATORY); recorded separately without prompt tuning."
            )
            results.append(live_extra)

    return results
