# SentinelOps System Architecture

## 1. Architectural Overview

SentinelOps is structured as a **modular monolith** backed by asynchronous event transport (`NATS JetStream`), relational state (`PostgreSQL`), and an OpenTelemetry observability stack (`OTel Collector`, `Prometheus`, `Loki`, `Tempo`, `Grafana`).

```mermaid
flowchart TB
    subgraph Sources["01. Telemetry & Data Sources"]
        DS[Historical Dataset Adapters<br/>Loghub, AIOps2020, RCAEval, AIOpsArena]
        OTEL_APP[OpenTelemetry Demo / Live Apps]
        SIM[Synthetic Fault Simulator]
    end

    subgraph Ingest["02. Ingestion & Event Processing"]
        API_IN[FastAPI Ingestion Endpoints]
        NORM[Canonical Schema & Normalization]
        NATS[(NATS JetStream<br/>Durable Streams & Dedup)]
    end

    subgraph Core["03-04. Detection & Incident Management"]
        DET[Deterministic Detection<br/>Rules + Statistical + ML]
        CORR[Event Correlation & Triggering]
        INC[Incident Manager & Service Registry]
        PGDB[(PostgreSQL 16)]
    end

    subgraph Agents["05. LangGraph Investigation (Shared Ollama llama3.2:3b)"]
        CMD[Incident Commander]
        LOGA[Log Analyst]
        META[Metrics Analyst]
        TRCA[Trace Analyst]
        RCA[RCA Synthesizer]
        PLAN[Remediation Planner]
    end

    subgraph Control["06-07. Remediation & Verification"]
        GW[Policy & Remediation Gateway<br/>Allowlist + Human Approval + Audit]
        RV[Independent Recovery Verifier<br/>Deterministic Metrics/Health Diff]
    end

    subgraph UI["08. Command Center & Observability"]
        FE[React + TypeScript + Vite UI]
        OBS[Grafana / Prometheus / Loki / Tempo]
    end

    DS --> API_IN
    OTEL_APP --> API_IN
    SIM --> API_IN
    API_IN --> NORM --> NATS
    NATS --> DET --> CORR --> INC
    INC <--> PGDB
    INC --> CMD
    CMD --> LOGA & META & TRCA
    LOGA & META & TRCA --> RCA --> PLAN
    PLAN --> GW --> RV
    RV --> INC
    INC --> FE
    OTEL_APP --> OBS
```

## 2. Logical Module Responsibilities

| Module | Directory | Responsibility |
| --- | --- | --- |
| Backend Control Plane | `backend/app/` | FastAPI application factory, settings, health/dataset API routes, DB boundary, middleware |
| Data Engineering Layer | `backend/app/data/` | Canonical Pydantic v2 schemas, streaming adapters, UTC normalization, quality validation, benchmark manifests (see [data_flow.md](data_flow.md)) |
| Ingestion & Event Processing | `backend/app/telemetry/` | FastAPI/OTLP gateway, deterministic enrichment, NATS JetStream publisher/consumer/DLQ, historical replay (see [telemetry_ingestion.md](telemetry_ingestion.md), [event_transport.md](event_transport.md), [telemetry_storage.md](telemetry_storage.md)) |
| Ingestion & Processing | `services/ingestion/`, `services/event_processor/` | Canonical telemetry validation, normalization, JetStream publish/consume, idempotency |
| Detection & Correlation | `backend/app/detection/`, `services/detection/` | YAML-configured rule engine, rolling Z-Score/EWMA/Page-Hinkley, optional `IsolationForest`, log/trace analyzers, dependency-aware `CorrelationEngine`, deterministic severity/confidence without Ollama dependency |
| Incident Management | `backend/app/incidents/`, `backend/alembic/`, `services/incident_manager/` | PostgreSQL 16 + Alembic persistence (`INC-XXXXXX`), fingerprint deduplication, strict 7-state lifecycle, append-only timeline, provenance-backed evidence, service dependency registry, and NATS `detection.candidates` durable consumer |
| Agent Orchestration | `backend/app/investigations/`, `agents/`, `workflows/`, `services/agent_orchestrator/` | LangGraph `StateGraph` (`triage`, parallel `metrics`/`logs`/`traces`, `rca`, `critic`), shared `Ollama` (`llama3.2:3b`) singleton, 10 read-only tools, PostgreSQL checkpointing (`0002_phase05_investigations`), and `/api/v1/investigations/*` async API |
| Policy & Remediation | `backend/app/remediation/`, `services/remediation/` | Allowlisted 6-action registry with strict Pydantic params, independent `DeterministicPolicyEngine`, version-bound human approval workflow, server-side token/HMAC RBAC separating `viewer`/`planner`/`approver`/`executor` identities, locked/idempotent execution gateway over `SimulatedInfrastructureAdapter`, verified pre-state rollback, append-only `remediation_audit_events` (`0003_phase06_remediation`), and `/api/v1/remediations/*` REST API |
| Recovery Verification | `backend/app/recovery/`, `services/recovery_verifier/` | Independent multi-signal recovery evaluation (`HealthCheckRunner`, `MetricRecoveryChecker`, `LogRecoveryChecker`, `TraceRecoveryChecker`, `SLORecoveryChecker`), baseline/window management, deterministic `RecoveryDecisionEngine`, Phase 04 lifecycle `RESOLVED` integration, NATS `recovery.events` publisher with reconnect/circuit-breaker hardening, server-side RBAC `/api/v1/recovery/*` API, and Alembic `0004_phase07_recovery` |
| Telemetry Simulator | `simulator/` | Reproducible fault scenarios and synthetic telemetry replay |
| Benchmark Evaluation | `backend/app/evaluation/`, `metrics/` | Modular leakage-free Phase 09 evaluation framework (`cli.py`, `Phase09EvaluationService`), dataset/split verification, detection/correlation/LangGraph RCA/remediation RBAC/recovery/E2E/failure-injection/performance suites, and bootstrap statistical reporting |
| Command Center & Observability API | `frontend/`, `backend/app/api/routes/observability.py` | React 19 + TypeScript + Vite dashboard (Overview, Incidents, Investigations, Remediations, Recovery, Topology, Telemetry, Platform Health) + read-only `/api/v1/auth/me`, `/api/v1/platform/health`, and `/api/v1/telemetry/*` probes |

## 3. Data Flow & Control Boundaries

1. **Telemetry Ingestion:** Logs, metrics, and traces enter via FastAPI HTTP endpoints or OTel collectors, are normalized into canonical Pydantic schemas, and are published to NATS JetStream with deterministic idempotency keys.
2. **Deterministic Detection:** Consumers evaluate rules, statistical baselines, and ML models independently of Ollama. Duplicate events map to existing open incidents via correlation keys.
3. **Checkpointable Agent Investigation:** When an incident opens, the LangGraph orchestrator runs specialized analysts using read-only typed tools over PostgreSQL and observability stores, sharing a single local `Ollama` (`llama3.2:3b`) runtime. All external logs/telemetry are treated as untrusted data, never instructions.
4. **Controlled Remediation:** Proposed plans pass through the Policy Gateway (allowlist check, target check, dry-run, human approval for sensitive actions) before execution.
5. **Independent Verification:** After remediation, the Recovery Verifier evaluates deterministic error-rate, latency, resource, and health probes over an observation window and emits one of `RECOVERED`, `PARTIALLY_RECOVERED`, `NOT_RECOVERED`, `INCONCLUSIVE`, `VERIFICATION_FAILED`, or `TIMED_OUT`.
6. **Command Center UI:** The React frontend queries authenticated backend APIs, resolves operator permissions strictly server-side via `/api/v1/auth/me` using in-memory credentials (never trusting or sending `X-Actor-Role`), visually separates observed evidence from `HYPOTHESIS ONLY` AI outputs, and keeps remediation execution distinct from independent recovery decisions. Backend observability health/telemetry routes (`observability.py`) probe optional dependencies (`Ollama`, `Prometheus`, `Loki`, `Tempo`, `OTel Collector`) concurrently through a semaphore-bounded prober with short connect/read timeouts, bounded transient retries, and short-TTL caching so unavailable optional stacks return honest partial responses without blocking ingestion or detection.

## 4. Storage Responsibilities

- **PostgreSQL 16:** Authoritative store for incidents, evidence records, service topology, remediation proposals, approvals, audit logs, and LangGraph checkpoints.
- **NATS JetStream:** Durable asynchronous event transport, consumer retries, backpressure, and message deduplication.
- **Prometheus / Loki / Tempo:** Dedicated telemetry backends for time-series metrics, structured logs, and distributed traces (enabled via Docker Compose `observability` profile).
- **Local Filesystem (`peripherals/`, `data/`):** Immutable raw historical datasets (`peripherals/`) separated from derived datasets (`data/raw/`, `data/processed/`, `data/benchmarks/`).
