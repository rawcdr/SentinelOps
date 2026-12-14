# SentinelOps — Autonomous SRE Incident Commander

<p align="left">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/LangGraph-0.2.60-1C3C3C" alt="LangGraph" />
  <img src="https://img.shields.io/badge/Ollama-llama3.2%3A3b-000000" alt="Ollama llama3.2:3b" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/NATS-JetStream-27AAE1" alt="NATS JetStream" />
  <img src="https://img.shields.io/badge/React-19%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/Code%20Style-Ruff%20%2B%20MyPy%20Strict-000000" alt="Ruff and MyPy" />
</p>

An end-to-end **Autonomous Site Reliability Engineering (SRE)** platform for deterministic anomaly detection, multi-agent root-cause investigation, policy-governed remediation, and independent recovery verification.

---

## The Problem

Production microservice outages generate fragmented floods of logs, host/container KPIs, and distributed traces across dozens of services. On-call engineers waste critical MTTR manually correlating noisy alerts before isolating a root cause or running recovery playbooks. Conversely, connecting an LLM directly to production clusters is unsafe: small local models hallucinate evidence, emit broken structured payloads, or attempt unauthorized infrastructure changes.

## The Solution

SentinelOps enforces a strict deterministic boundary around probabilistic AI reasoning:

```text
DETERMINISTIC DETECTION → AGENTIC INVESTIGATION → CONTROLLED REMEDIATION → INDEPENDENT VERIFICATION
```

- **Detection stays LLM-free:** Rules, rolling statistics, cumulative counter-rate preprocessors, log sequence models, and dependency correlation run deterministically even when `Ollama` is offline.
- **Agents read evidence, never raw infrastructure:** Six LangGraph roles (`Triage`, `Metrics Analyst`, `Log Analyst`, `Trace Analyst`, `RCA Synthesis`, `Verification Critic`) inspect PostgreSQL evidence using typed read-only tools.
- **LLMs never self-authorize actions:** Every proposed fix must pass deterministic policy rules, version-bound human approval via server-side RBAC (`approver` ≠ `executor`), and independent metric/health/SLO verification before an incident resolves.

---

## Multi-Agent & System Architecture

![SentinelOps System and Multi-Agent Architecture](docs/assets/agent_architecture.jpg)

### Multi-Agent Investigation Pipeline (`backend/app/investigations/`)

| Node / Role | Module | Responsibility & Guardrails |
| --- | --- | --- |
| **Context Loader** | `graph.py` | Hydrates incident summary, affected services, dependencies, and evidence IDs from PostgreSQL |
| **Triage Agent** | `agents.py` | Classifies initial blast radius and selects which specialist agents have supporting signals |
| **Metrics / Log / Trace Analysts** | `agents.py`, `tools.py` | Execute in parallel; deterministically return `SKIPPED_NO_EVIDENCE` when a modality is empty |
| **RCA Synthesis Agent** | `agents.py`, `schemas.py` | Combines specialist findings into evidence-linked hypotheses with confidence & alternatives |
| **Verification Critic Agent** | `agents.py` | Independently validates cited evidence IDs and rejects ungrounded claims (`INVESTIGATE_MORE` loop or `INSUFFICIENT_EVIDENCE`) |

### Local LLM Stack (`Ollama` `llama3.2:3b`)

- **Shared Runtime:** All agent roles share a single local `Ollama` (`llama3.2:3b` `Q4_K_M`) instance guarded by an inference lock in `backend/app/investigations/llm.py` (`4 GB` VRAM friendly).
- **Reliability Upgrades Implemented:**
  - Native Ollama **JSON Schema constrained decoding** (`format=<pydantic schema>`) bound per cached `ChatOllama` schema client.
  - Strict Pydantic v2 field validation (`extra="forbid"`, non-empty evidence/cause guards).
  - Bounded validation-feedback retries (error details injected on retry instead of repeating failed prompts).
  - Configurable HTTP/client timeouts wired into `ChatOllama` (`OLLAMA_TIMEOUT_S`).

---

## Benchmark & Evaluation Metrics

All categories are evaluated independently using leakage-free grouped splits (`seed = 42`). Historical `peripherals/` benchmarks are never pooled into one synthetic score.

### 1. Live Multi-Agent Investigation Reliability (`Ollama llama3.2:3b` `Q4_K_M`)

| Evaluation Split | Variant | Malformed Case Rate | Schema Validation Success | Top-1 RCA Accuracy | Critic Acceptance | Unsupported Claims | Mean Latency |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `live_2_cases` (`n=2`) | Baseline (unconstrained JSON) | `100.0%` | `62.5%` | `0.0%` | `0.0%` | `0.0%` | `24.43s` |
| `live_2_cases` (`n=2`) | **Improved (JSON Schema + Feedback Retry)** | **`0.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0.0%`** | **`14.32s`** |
| `live_extra_3_cases` (`n=3`) | Baseline (unconstrained JSON) | `100.0%` | `35.7%` | `0.0%` | `33.3%` | `0.0%` | `20.39s` |
| `live_extra_3_cases` (`n=3`) | **Improved (JSON Schema + Feedback Retry)** | **`0.0%`** | **`100.0%`** | **`66.7%`** | **`100.0%`** | **`0.0%`** | **`14.66s`** |
| `CONC-07` concurrent (`n=2`) | **Shared Live Runtime (`3.59 GB` VRAM)** | **`0.0%`** | **`100.0%`** | `ACCEPTED` (`2/2`) | **`100.0%`** | **`0.0%`** | `31.70s` (`31.03s` / `32.36s`) |

### 2. Historical & Cross-Dataset Detection Generalization

| Dataset | Evaluation Unit | Baseline (`F1`) | Improved Detector | `Precision` | `Recall` | `F1` | `Bal. Acc` | `FPR` | `ROC-AUC` | Status & Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **LogHub HDFS** | `block_id` session (`n=1,898`, `64` pos) | `0.000` (line rule) | `SequenceAnomalyDetector` (`IsolationForest`) | `0.442` | `0.531` | **`0.482`** | `0.754` | `0.023` | `0.798` | Fit on `5,692` train blocks only |
| **LogHub BGL** | 5 deciles `0,2,4,6,8` (`n=5,000`, `1,005` pos) | `0.960` pooled (`0.420` macro) | `LogPattern` + Benign `FATAL` Suppression | `0.974` | `0.997` | **`0.985`** | `0.995` | `0.007` | `0.996` | Macro F1 `0.420 → 0.563`; `-67%` FPs |
| **LogHub OpenStack** | `vm_uuid` lifecycle (`n=756`, `8` pos records / `4` VMs) | `0.000` | `SequenceAnomalyDetector` (`Statistical` / `IF`) | `0.010` | `0.500` | `0.019` | `0.482` | `0.536` | `0.792` (`IF`) | `INSUFFICIENT_SAMPLE_EXPLORATORY` |
| **RCAEval RE2** (`18` cases) | Target metric (`n=12,993`) | `0.018` (static rule) | `RollingZScore` / **`NormalizedRobust`** | `0.597` / **`0.929`** | `0.962` / `0.570` | **`0.737`** / `0.706` | `0.654` / **`0.763`** | `0.653` / **`0.044`** | `0.873` / `0.815` | `NormalizedRobust`: 15× lower FPR |
| **AIOps Challenge 2020** | Aligned 5-min KPI (`14` test faults, `n=118`) | `0.000` (CST bug) | `RuleEngine` / `NormalizedRobust` (`CST→UTC`) | **`1.000`** (`Norm`) | `0.105` | `0.196` / `0.191` | `0.553` | **`0.000`** | `0.567` | Non-commercial research license only |
| **AIOpsArena** (`4` cases, `109` CSVs) | Fault service (`40` faults, `n=118`) | `0.000` (truncated CSV) | `ServiceAgg_NormalizedRobust_CounterRate` | `0.434` | **`0.977`** | **`0.601`** | `0.610` | `0.757` | **`0.968`** | Uses `CounterRateConverter` (`Δ/Δt`) |
| **Google Cluster Trace** | — | — | `NOT_APPLICABLE` | — | — | — | — | — | — | Local `.proto` schemas/docs only |

### 3. Platform Governance, Recovery & End-to-End Suites

| Verification Suite | Outcome | Key Measured Result |
| --- | --- | --- |
| Synthetic Anomaly & Correlation (`SRE-001`..`SRE-010`) | `10 / 10` grouped | `F1 = 0.9195`, `0.0` normal-op FPR, `15,739+ ev/s` |
| Remediation Governance & Server RBAC Security | `18 / 18` passed | `100%` unsafe & unauthorized action rejection (`approver` ≠ `executor`) |
| Independent Recovery Verification (`SRE-R01`..`SRE-R10`) | `10 / 10` passed | `100%` decision accuracy, `0.0` false recovery rate |
| End-to-End Workflows & Failure Injection | `12 / 12` & `8 / 8` | All fault injections & audit trails verified cleanly |
| Production Load, Concurrency & Fault Validation | `5,024 ev/s` (`0` drop), `7/7` CONC, `10/10` FINJ | `CONC-03`/`CONC-05` races fixed; `6/6` app test SLOs (`17.0 ms` API p95); `0` safety violations |
| Command Center Dashboard (`Vitest` + Playwright + Vite) | `4 / 4` tests, `9 / 9` routes | `0` console/RBAC errors, `226.9 kB` gzip bundle |
| Static & Backend Regression Quality Gates | `Ruff` + `MyPy` + `Pytest` | `242` formatted, `215` typed (`0` errors); `81` passed (live PG/NATS/Ollama), `1` OTel-profile skipped |

### 4. Production Readiness & Future Work

- **Current Status — Ready as V1 Reference & Staging Platform:** Ingestion sustains `5,024 ev/s` (`0` drops), deterministic detection hits `13,460+ ev/s` (`0.27 ms` p95/event), concurrency passes `7/7`, fault injection passes `10/10`, safety invariants hold at `0` violations across `6/6` application test SLOs, and `81/82` backend tests pass against live PostgreSQL 16, NATS JetStream, and Ollama (`1` observability-collector test skipped unless `--profile observability` is started).

**Completed Platform Upgrades:**
- **Enterprise Auth & Multi-Pod ID Allocation:** RFC 7519 `HS256`/`RS256` JWKS JWT verification (`app/remediation/auth.py`) and lock-free PostgreSQL `incident_number_seq` migration (`0005_incident_sequence`).
- **Guarded Infrastructure Adapters:** Allowlisted `KubernetesRemediationAdapter` & `DockerEngineRemediationAdapter` (`app/remediation/infra_adapters.py`) verified via mock transport tests alongside the safe default `SimulatedInfrastructureAdapter`.
- **Advisory Historical Incident RAG & Priority Queue:** TF-IDF + optional Qdrant HTTP retrieval tool (`search_similar_incidents`, `--profile rag`) plus severity-ordered (`CRITICAL` first) async investigation queuing.
- **Full-Stack CI:** GitHub Actions `.github/workflows/ci.yml` configured with `postgres:16-alpine`, `nats:2.10-alpine -js`, Alembic migrations, Ruff/MyPy, Pytest, Vitest, and Vite production build.

**Remaining Future Work (External Infra / Hardware Dependent):**
- **Live Cluster & OIDC Tenant Cutover:** Wire a live Okta/Keycloak JWKS tenant and validate `KubernetesRemediationAdapter` canary rollouts against a live staging Kubernetes cluster.
- **Multi-GPU LLM Inference Scaling:** Move from single-GPU (`RTX 3050 4GB`) serialized execution to multi-worker vLLM/Ollama routing for parallel low-latency triage.
- **Multi-Hour Staging Soak & Per-Service Calibration:** Run multi-hour Compose `--profile full` soak tests and calibrate thresholds per live staging service baseline.

---

## Codebase Map

```text
sentinelops/
├── backend/
│   ├── alembic/versions/         # Database migrations (incidents, investigations, remediation, recovery)
│   ├── app/
│   │   ├── api/routes/           # FastAPI REST routers (/health, /datasets, /ingest, /detection, /incidents, /investigations, /remediations, /recovery, /observability)
│   │   ├── data/                 # Streaming adapters (LogHub, RCAEval, AIOps2020, AIOpsArena, OTel Demo, Google Cluster) & canonical normalizers
│   │   ├── telemetry/            # FastAPI/OTLP ingestion gateway, enricher, NATS JetStream publishers/consumers & replay
│   │   ├── detection/            # Rules, Rolling Z-Score, EWMA, Page-Hinkley, NormalizedRobust, CounterRateConverter, SequenceAnomalyDetector, IsolationForest, CorrelationEngine
│   │   ├── incidents/            # Authoritative 7-state incident lifecycle, evidence intelligence & service registry
│   │   ├── investigations/       # LangGraph StateGraph orchestrator, 6 agent roles, 10 read-only tools & Ollama JSON Schema client
│   │   ├── remediation/          # Policy engine, allowlisted actions, server-side RBAC, human approvals, simulated execution & rollback
│   │   ├── recovery/             # Health/metric/log/trace/SLO checkers & deterministic recovery decision engine
│   │   └── evaluation/           # Reproducible multi-suite & historical dataset benchmark runners
│   └── tests/                    # Unit, security, RBAC, real-dataset & optional Postgres/NATS/Ollama integration tests
├── frontend/                     # React 19 + TypeScript + Vite Incident Command Center UI (9 views)
├── evaluation/                   # Top-level benchmark launcher, dataset compatibility matrix & evaluation manifests
├── simulator/                    # Instrumented checkout/payment microservices & synthetic SRE/recovery scenarios
├── infrastructure/               # Prometheus, Loki, Tempo, Grafana, OTel Collector & NATS JetStream configs
└── docs/                         # System architecture, data flow & milestone development plan
```

---

## How to Run Locally (Backend + Frontend)

### Prerequisites
- **Python 3.12+** & [`uv`](https://docs.astral.sh/uv/) (or use the included `backend/.venv`)
- **Node.js 22+** & `npm`
- **Optional (Full Stack):** Docker Desktop (`PostgreSQL 16`, `NATS JetStream`, `Prometheus/Loki/Tempo/Grafana`) + local `Ollama` (`ollama pull llama3.2:3b`)

### Option A — Instant Local UI & API Preview (Zero Docker Required)

Run the full FastAPI backend using local SQLite + dev RBAC tokens so you can inspect and interact with the entire dashboard immediately:

**Terminal 1 — Start Backend (`http://127.0.0.1:8000`):**
```powershell
Copy-Item .env.example .env -ErrorAction SilentlyContinue
cd backend
uv sync --python 3.12
$env:DATABASE_URL = "sqlite+pysqlite:///./sentinelops_dev.db"
$env:NATS_ENABLED = "false"
$env:REMEDIATION_AUTH_TOKENS = '{"dev-viewer-token":{"actor_id":"dev:viewer","role":"viewer"},"dev-approver-token":{"actor_id":"dev:approver","role":"approver"},"dev-executor-token":{"actor_id":"dev:executor","role":"executor"}}'
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — Start Frontend (`http://127.0.0.1:5173`):**
```powershell
cd frontend
npm install
npm run dev
```

Open **[http://127.0.0.1:5173](http://127.0.0.1:5173)**. The Vite dev server proxies `/api`, `/health`, and `/metrics` automatically to `127.0.0.1:8000`.  
To test Remediation/Recovery RBAC actions in the UI, paste any dev token in the top header role selector:
- `dev-viewer-token` (read-only viewer)
- `dev-approver-token` (can approve/reject plans)
- `dev-executor-token` (can execute approved plans & verify recovery)

### Option B — Full Production-Like Stack (PostgreSQL + NATS + Ollama + Observability)

```powershell
# 1. Start PostgreSQL 16 + NATS JetStream (+ optional observability stack)
docker compose --profile core --profile messaging up -d
# Optional metrics/logs/traces UI stack:
# docker compose --profile observability up -d

# 2. Apply Alembic database migrations
cd backend
uv run alembic upgrade head
uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# 3. Ensure Ollama is running with llama3.2:3b (optional for AI investigations)
ollama pull llama3.2:3b
ollama serve
```

### Verification & Benchmark Commands

```powershell
# Backend lint, strict type-check & test suite
cd backend
uv run ruff check .
uv run mypy app
uv run pytest -v

# Frontend unit tests & production build
cd frontend
npm test
npm run build

# Top-level reproducible evaluation launcher
python evaluation/run_evaluation.py --mode suites --list
python evaluation/run_evaluation.py --mode detection-generalization
cd backend ; uv run python -m app.evaluation.production_validation
```
