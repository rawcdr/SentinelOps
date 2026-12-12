# SentinelOps — Autonomous SRE Incident Commander

> **Current Status:** Phase 02 — Telemetry Ingestion & Event Processing Complete.  
> Phase 00 (foundation), Phase 01 (data engineering & adapters), and Phase 02 (FastAPI ingestion gateway, OTLP support, NATS JetStream durable transport, simulated checkout/payment services, historical replay, and observability stack) are implemented. Anomaly detection, multi-agent RCA, remediation, and recovery verification remain planned for Phases 03–11.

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

### 3. Run Frontend Locally
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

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
- **Phase 03 (Next):** Deterministic detection & correlation engine (rule-based, statistical, ML).
- **Phase 03–04:** Deterministic detection/correlation engine & PostgreSQL incident lifecycle.
- **Phase 05–06:** Stateful LangGraph orchestration (shared `llama3.2:3b`) & evidence-backed RCA.
- **Phase 07–08:** Allowlisted policy remediation gateway & independent recovery verification.
- **Phase 09–11:** Command Center UI, end-to-end benchmark evaluation, security hardening.

## Screenshots

*Screenshots will be added in Phase 09 once the Incident Command Center dashboard is connected to live telemetry and incident workflows.*

## Evaluation

*Quantitative detection, RCA (Top-1/Top-3, MRR), and recovery benchmarks will be published here once Phases 03–10 are executed against the collected datasets (`RCAEval RE2`, `AIOps Challenge 2020`, `AIOpsArena`, `Loghub`, and `OpenTelemetry Demo`).*
