# SentinelOps — Autonomous SRE Incident Commander

> **Current Status:** Phase 09 — End-to-End Evaluation, Benchmarking & Performance Optimization Complete (All Phases 00–09 Complete).  
> Phases 00–09 (foundation, data engineering, FastAPI/OTLP ingestion & NATS JetStream, deterministic detection & correlation, PostgreSQL 16 incident management, LangGraph multi-agent investigation sharing local `Ollama` `llama3.2:3b`, policy-controlled remediation with server-side RBAC, independent multi-signal recovery verification, React + TypeScript + Vite Incident Command Center, and the reproducible multi-dataset evaluation & benchmarking framework) are implemented and verified.

## Overview

SentinelOps is an engineering platform for autonomous Site Reliability Engineering (SRE) incident investigation and controlled remediation. Its core reliability invariant separates deterministic safety from probabilistic AI reasoning:

```
DETERMINISTIC DETECTION → AGENTIC INVESTIGATION → CONTROLLED REMEDIATION → INDEPENDENT VERIFICATION
```

An LLM never receives unrestricted infrastructure access and never self-authorizes remediation actions.

## Problem Statement

Modern microservice systems emit high-volume logs, metrics, and distributed traces across dozens of services. On-call engineers spend critical time correlating noisy alerts across disconnected observability tools before isolating root causes or executing safe runbooks. SentinelOps aims to automate evidence gathering, multi-modal root-cause synthesis, and policy-checked remediation proposals while enforcing human approval gates and independent post-action verification.

## Key Capabilities (Target Architecture)

- **Multi-Modal Telemetry Ingestion:** Canonical schemas for logs, metrics, and OpenTelemetry traces transported via FastAPI and NATS JetStream with deduplication/idempotency.
- **Deterministic Detection & Correlation:** Rule-based, statistical, and ML anomaly detection that continues operating even when local LLM inference (`Ollama`) is unavailable.
- **Stateful Multi-Agent Investigation (LangGraph):** Six specialized agent roles (`Commander`, `Log Analyst`, `Metrics Analyst`, `Trace Analyst`, `RCA Agent`, `Remediation Planner`) sharing a single `Ollama` (`llama3.2:3b`) instance and typed state with checkpointing.
- **Policy & Remediation Gateway:** Allowlisted operations, parameter/target validation, dry-run execution, human-in-the-loop approval, rollback support, and immutable audit trails.
- **Independent Recovery Verification:** Deterministic health, error-rate, latency, and resource comparisons classifying outcomes into `RECOVERED`, `PARTIALLY_RECOVERED`, `RECOVERY_FAILED`, or `REQUIRES_HUMAN_INTERVENTION`.

## Architecture Overview

```mermaid
flowchart LR
    T[Telemetry & Datasets] --> I[Ingestion & Normalization]
    I --> N[NATS JetStream]
    N --> D[Deterministic Detection & Correlation]
    D --> IM[Incident Manager / PostgreSQL]
    IM --> LG[LangGraph Agent Investigation<br/>Single Ollama llama3.2:3b]
    LG --> PG[Policy & Remediation Gateway<br/>Allowlist + Human Approval]
    PG --> RV[Independent Recovery Verifier]
    RV --> UI[React + TS Command Center]
    IM --> UI
```

See [docs/architecture/system_architecture.md](docs/architecture/system_architecture.md) and [docs/architecture/architecture_decisions.md](docs/architecture/architecture_decisions.md) for component boundaries and architectural trade-offs.

## Technology Stack

- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0, Alembic, `uv`
- **Agentic AI (Phase 05+):** LangGraph, LangChain-Ollama, local Ollama (`llama3.2:3b`), structured Pydantic outputs
- **Data & Messaging:** PostgreSQL 16, NATS JetStream (Redis/Qdrant deferred until justified)
- **Observability:** OpenTelemetry SDK & Collector, Prometheus, Grafana Loki, Grafana Tempo, Grafana
- **Frontend:** React, TypeScript, Vite
- **Quality & Infra:** Pytest, Ruff, MyPy, Docker, Docker Compose profiles, GitHub Actions CI

## Local Setup (Phase 00)

### Prerequisites
- Python `3.12` and [`uv`](https://docs.astral.sh/uv/)
- Node.js `22+` (or current LTS) and `npm`
- Docker & Docker Compose (optional for Phase 00 health checks; uses profiles `core`, `messaging`, `observability`, `full`)
- Ollama with `llama3.2:3b` (for Phase 05+ agent phases)

### 1. Environment Configuration
```powershell
Copy-Item .env.example .env
```

### 2. Run Backend Locally
```powershell
cd backend
uv sync --python 3.12
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
Verify `GET http://127.0.0.1:8000/health` and Dataset Registry endpoints (`GET /api/v1/datasets`, `/api/v1/datasets/{id}/statistics`, `/api/v1/datasets/{id}/validation`, `/api/v1/datasets/{id}/preview`).

To regenerate bounded Phase 01 processed samples and benchmark manifests:
```powershell
cd backend
uv run python -m app.data.services.phase01_runner
```

### 3. Run Frontend + Backend Command Center Together
Start the FastAPI backend first (configure `DATABASE_URL` and server-side `REMEDIATION_AUTH_TOKENS` if testing remediation/recovery authentication):
```powershell
cd backend
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
In a second terminal, start the React + Vite Command Center UI (Vite dev/preview proxies `/api`, `/health`, and `/metrics` to `http://127.0.0.1:8000`):
```powershell
cd frontend
npm install
npm run dev
```
Open `http://127.0.0.1:5173`. Run frontend unit/integration tests and production build verification via:
```powershell
cd frontend
npm test
npm run build
npm run test:e2e   # runs headless Chrome Playwright smoke & RBAC suite against http://127.0.0.1:5173
```

### 4. Run Tests & Static Checks
```powershell
cd backend
uv run ruff check .
uv run mypy app
uv run pytest -v
```

### 5. Docker Compose Profiles (Resource-Aware)
Designed for a 16 GB RAM / 4 GB VRAM Windows laptop. Start only the profile you need:
```powershell
docker compose --profile core config -q
docker compose --profile core up -d
```

## Development Roadmap

- **Phase 00 (Done):** Repository structure, `uv` backend health API, React/TS/Vite scaffold, Compose profiles, CI, architecture & dataset manifest.
- **Phase 01 (Done):** Canonical Pydantic v2 schemas, streaming adapters across 8 dataset sources (`LogHub`, `AIOps 2020`, `RCAEval RE2`, `AIOpsArena`, `Google Cluster`, `OTel Demo`), data quality validation, leakage-free benchmark manifests, and `/api/v1/datasets` REST API.
- **Phase 02 (Done):** FastAPI + OTLP ingestion gateway, deterministic enrichment, NATS JetStream durable streams/consumers/DLQ, controlled historical replay CLI/API, and `checkout-service` / `payment-service` OTel simulation.
- **Phase 03 (Done):** Deterministic detection & correlation engine (`rule_cpu_saturation`..`rule_log_critical_pattern`, Rolling Z-Score, EWMA, Page-Hinkley, optional `IsolationForest`, trace/log analyzers, service-graph `CorrelationEngine`, `/api/v1/detection/*` REST API, and synthetic `SRE-001`..`SRE-010` scenarios).
- **Phase 04 (Done):** PostgreSQL 16 + Alembic incident persistence (`INC-XXXXXX`), candidate idempotency ledger & fingerprint merging, strict 7-state lifecycle (`OPEN`–`REOPENED`), append-only audit timelines, deduplicated provenance-backed evidence, persistent service registry (`/api/v1/incidents/*`, `/api/v1/services/*`), and durable `detection.candidates` NATS JetStream consumer.
- **Phase 05 (Done):** LangGraph multi-agent investigation & RCA (`context_loader`, `triage_agent`, parallel `metrics`/`logs`/`traces`, `rca_agent`, `critic_agent`) sharing local `Ollama` (`llama3.2:3b`), 10 read-only DB tools, PostgreSQL checkpoint persistence & resume, Prometheus/OTel observability, and `/api/v1/investigations/*` async API.
- **Phase 06 (Done):** Allowlisted remediation registry (`6` safe actions), deterministic policy engine (`pol_low_risk_auto`..`pol_critical_deny_default`), version-bound human approval workflow, locked/idempotent execution gateway (`SimulatedInfrastructureAdapter`), verified rollback management, append-only audit trail (`0003_phase06_remediation`), server-side token/HMAC RBAC separating `approver` and `executor` identities (never trusting client `X-Actor-Role`), and authenticated `/api/v1/remediations/*` REST API.
- **Phase 07 (Done):** Independent multi-signal recovery verification (`HealthCheckRunner`, `MetricRecoveryChecker`, `LogRecoveryChecker`, `TraceRecoveryChecker`, `SLORecoveryChecker`), baseline & window management, deterministic `RecoveryDecisionEngine` (`RECOVERED`, `PARTIALLY_RECOVERED`, `NOT_RECOVERED`, `INCONCLUSIVE`, `VERIFICATION_FAILED`, `TIMED_OUT`), Phase 04 lifecycle resolution & recurrence reopening, NATS reconnect/circuit-breaker hardening, server-side RBAC on `/api/v1/recovery/*`, Alembic `0004_phase07_recovery`, and `SRE-R01`..`SRE-R10` synthetic recovery evaluation.
- **Phase 08 (Done):** Full React 19 + TypeScript + Vite Incident Command Center (`Overview`, `Incidents`, `IncidentDetail`, `Investigations`, `Remediations`, `Recovery`, `Services`, `Telemetry`, `PlatformHealth`) backed by real FastAPI routers + new `/api/v1/auth/me`, `/api/v1/platform/health`, and `/api/v1/telemetry/*` read-only endpoints; server-side RBAC session resolution (in-memory tokens, zero client `X-Actor-Role`), separation of observed evidence from `HYPOTHESIS ONLY` AI outputs, and explicit missing-telemetry handling.
- **Phase 09 (Done):** Reproducible multi-suite evaluation framework (`backend/app/evaluation/`) and CLI (`python -m app.evaluation.cli`), evaluating all 8 `peripherals/` datasets, anti-leakage grouped splits, detection/correlation, mocked vs live `Ollama` (`llama3.2:3b`) investigation grounding, `18`-case remediation RBAC/safety matrix, `10`-scenario recovery accuracy, `12`-scenario full E2E pipeline flows (`E2E-01`..`E2E-12`), `8`-case controlled failure injection, throughput/latency/memory profiling, and percentile bootstrap statistical reporting (`metrics/phase_09_evaluation/`, `metrics/reports/`).

## Screenshots

Verified live headless Chrome screenshots (10 views across all 9 Command Center routes, plus Approver & Executor RBAC duty-separation captures) were recorded locally under `metrics/phase_08_dashboard/screenshots/` via `npm run test:e2e` (`frontend/e2e/verify_dashboard.mjs`).

## Evaluation

- **Phase 03 Deterministic Detection & Correlation:** Evaluated across normal baseline (`180` events, `0.0` FPR), synthetic incidents (`SRE-001`..`SRE-010`, `10/10` candidates grouped with `F1 = 0.9195`, `incident_recall = 1.0`, `candidate_precision = 1.0`), `checkout-service` -> `payment-service` live simulation (`110` events, `0` false alerts in normal phase, `1` correlated multi-service candidate in fault phase), bounded historical samples (`LogHub`, `RCAEval RE2`, `AIOps Challenge 2020`, `AIOpsArena`), and sustained 2,000-event load (`15,739.47 events/s`, `p50 = 0.0311 ms`). Reproduce locally via `cd backend && uv run python -m app.detection.evaluation.phase03_evaluator`.
- **Phase 04 Incident Management & PostgreSQL Persistence:** Benchmarked against live PostgreSQL 16 and NATS JetStream (`100` candidates: `40` created, `30` merged, `30` duplicate redeliveries suppressed at `61.63 candidates/s`, `p50 = 9.07 ms`; `100` REST requests at `111.24 req/s`, `0.0` errors, `p50 = 7.04 ms`; `50/50` valid lifecycle transitions & `10/10` invalid rejections; `100%` evidence provenance completeness). Reproduce locally via `cd backend && uv run python -m app.incidents.phase04_benchmark`.
- **Phase 05 Multi-Agent Investigation & RCA:** Verified PostgreSQL checkpoint resumption, Critic unsupported-claim rejection, empty-evidence `INCONCLUSIVE` gating, and live shared `Ollama` (`llama3.2:3b`) integration (`46/47` tests passing including live Postgres + Ollama; `596.20 ms` mocked synthetic Top-1=`1.0` cascade RCA vs `24.9s` mean live `llama3.2:3b` execution). Reproduce via `cd backend && uv run python -m app.investigations.phase05_benchmark`.
- **Phase 06 Autonomous Remediation & Governance (Simulated Infra Adapter):** Benchmarked against live PostgreSQL 16 (`21` valid plans created, `p50 = 14.41 ms`; `5` unsafe/invalid plans rejected; `21` policy evaluations at `61.9%` allow / `38.1%` rejection, `p50 = 18.12 ms`; `5` approval decisions, `4` verified executions at `100%` success with `4` duplicate/re-execution blocks; `2/2` verified rollbacks; `231` append-only audit events; `100` REST API calls at `89.78 req/s`, `0` errors, `p50 = 9.67 ms`; `51/52` Pytest checks passed including live Postgres/NATS/Ollama and Phase 06 RBAC/identity security patch checks). Reproduce via `cd backend && uv run python -m app.remediation.phase06_benchmark`.
- **Phase 07 Recovery Verification & Resilience Hardening (Simulated Infra & Live PostgreSQL 16 + NATS):** Evaluated across `SRE-R01`..`SRE-R10` (`1.0` decision accuracy, `0.0` false recovery rate, `1.0` partial-recovery detection, regression & incompatible-baseline detection verified, `p50 = 49.492 ms`, `p95 = 76.489 ms`); live NATS JetStream reconnect + duplicate suppression verified; `90` REST API calls at `90.2 req/s` (`0` errors, `p50 = 9.2698 ms`); PostgreSQL 16 transaction rollback & Alembic `0004` lifecycle verified; `56/57` Pytest checks passed (`78.38s` incl. live Postgres 16, NATS, Ollama `llama3.2:3b`, and all RBAC/resilience tests). Reproduce via `cd backend && uv run python -m app.recovery.phase07_benchmark`.
- **Phase 08 Incident Command Center & Platform Observability:** Production Vite build transformed `2,076` modules in `3.46s` (`796,704` B raw / `226.90 kB` measured gzip chunks); Vitest `4/4` test blocks passed (`699ms` exec); Playwright headless Chrome verified `9/9` routes and captured `10` screenshots (`0` page/console errors, `9/9` RBAC & duty-separation checks, live approval transition & `403` bypass rejection); bounded concurrent probing + configurable timeouts + 5s TTL caching improved `/api/v1/platform/health` and `/api/v1/telemetry/overview` unavailable `p50` latency from `2632.2 / 1917.4 ms` down to `450.1 / 416.2 ms` cold (`11.6 / 2.4 ms` cached) and `77.3 / 41.2 ms` cold (`9.1 / 2.0 ms` cached) against healthy HTTP stubs (`114.25 req/s` across 110 endpoint probes); full backend regression suite passed `58/59` Pytest checks (`79.69s` incl. live Postgres 16, NATS, Ollama `llama3.2:3b`), Ruff `0` (`215` files), MyPy `0` (`193` source files).
- **Phase 09 End-to-End Evaluation Suite:** Executed across 8 inventoried `peripherals/` datasets with strict category separation (`synthetic`, `historical_benchmark`, `held_out_dataset`, `live_llm`, `safety`, `end_to_end`, `failure_injection`, `performance`) against live Docker PostgreSQL 16 + NATS 2.10 + `Ollama` `llama3.2:3b`: verified `18/18` remediation governance/RBAC/concurrency safety checks (`1.0` unsafe/unauthorized rejection), `10/10` independent recovery verification accuracy (`0.0` false recovery rate), `12/12` end-to-end pipeline workflows (`E2E-01`..`E2E-12`), `8/8` controlled failure-injection fault cases, audited `RCAEval RE2` held-out fault-window correlation (`ARI=0.982`, `NMI=0.98`, `under_merging_rate=0.031`) and detection (`rolling_zscore` `F1=0.681`, `BGL` `offset=14500` `F1=0.9912`), up to `29,862.87` ev/s ingestion and `19,892.38` ev/s detection+correlation throughput (`324.20 MB` RSS), and exploratory live `llama3.2:3b` Critic safety gating (`0` accepted ungrounded/malformed outputs, `n < 15` marked `INSUFFICIENT_SAMPLE_EXPLORATORY`). Reproduce via `cd backend && uv run python -m app.evaluation.cli run --suite full --seed 42 --write-reports`. Full suite checks pass with `63/64` Pytest checks passing (`1` observability-profile skip), `4/4` Vitest UI checks, Vite build (`2,076` modules), Ruff `0` (`232` files), and MyPy strict `0` (`209` files).
