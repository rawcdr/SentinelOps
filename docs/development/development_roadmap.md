# SentinelOps Development Roadmap

| Phase | Name | Key Deliverables | Primary Dependencies | Acceptance Criteria |
| --- | --- | --- | --- | --- |
| **Phase 00** | Project Foundation (Done) | Repo structure, `uv` backend `/health`, React/TS/Vite scaffold, Compose profiles, CI, docs, dataset manifest, `metrics/` policy | Local Python 3.12, Node.js, Docker Compose | Health endpoint passes tests, frontend builds, Compose validates, Phase 00 metrics recorded |
| **Phase 01** | Data Foundation (Done) | Canonical Pydantic v2 schemas, 8 streaming adapters, UTC normalizers, `DataQualityTracker`, Parquet/JSONL writers, benchmark manifests, `/api/v1/datasets` API | Phase 00 + `peripherals/` | All 16 unit/integration tests pass; bounded sample outputs & Phase 01 metrics recorded without modifying `peripherals/` |
| **Phase 02** | Telemetry & Ingestion | FastAPI ingestion endpoints, OTel instrumentation, NATS JetStream publishers/consumers, dedup/idempotency | Phase 01 + `messaging` profile | Events persist idempotently; queue retries & DLQ verified |
| **Phase 03** | Detection & Correlation | Rule-based, statistical, and ML anomaly detectors; event correlation; offline Ollama resilience | Phase 02 | Detection runs with Ollama stopped; FPR/FNR/latency recorded |
| **Phase 04** | Incident Management | PostgreSQL schemas/Alembic migrations, incident lifecycle, severity, evidence links, service registry | Phase 03 + `core` DB | Duplicate alerts correlate to single incident; migrations pass |
| **Phase 05** | Agent Framework | LangGraph typed state, checkpointing, single shared `Ollama` (`llama3.2:3b`) client, typed tool boundaries | Phase 04 + Ollama | Workflows checkpoint/resume; invalid LLM JSON rejected |
| **Phase 06** | RCA Engine | 6-agent investigation flow producing evidence-cited root cause hypotheses | Phase 05 + `RCAEval RE2` | Top-1/Top-3/MRR and evidence coverage benchmarked |
| **Phase 07** | Remediation Gateway | Allowlisted action registry, target/permission validation, dry-run, human approval, rollback, audit log | Phase 06 | Disallowed actions blocked; approvals & audit trails verified |
| **Phase 08** | Recovery Verification | Independent deterministic probe comparing pre/post error rates, latency, CPU/mem, DB health | Phase 07 | Classifies `RECOVERED`, `PARTIALLY_RECOVERED`, `RECOVERY_FAILED`, `REQUIRES_HUMAN_INTERVENTION` |
| **Phase 09** | Command Center UI | Full React/TS dashboard: live telemetry, incident timeline, RCA evidence, approval workflow | Phase 08 | E2E approval + verification workflow usable via UI |
| **Phase 10** | Evaluation Suite | Automated benchmarks across `RCAEval RE2`, `AIOpsArena`, `AIOps2020`, `OpenTelemetry Demo` | Phase 09 | Reproducible reports stored under `metrics/phase_10_evaluation/` |
| **Phase 11** | Hardening | Auth boundaries, prompt-injection sanitization for untrusted logs, timeouts, circuit breakers, security tests | Phase 10 | Security test suite passes; consolidated resume metrics finalized |
