# Architecture Decision Records

## ADR-001: Modular Monolith Before Microservices
- **Decision:** Build SentinelOps initially as a modular monolith (`backend/app/` with cohesive domain modules `data/`, `telemetry/`, `detection/`, `incidents/`, `investigations/`, `remediation/`, `recovery/`, `evaluation/`) rather than independently deployed microservices.
- **Rationale:** On a 16 GB RAM Windows development machine, running a single FastAPI process avoids multi-container memory overhead, cross-service debugging friction, and premature network serialization while preserving clear package boundaries for future extraction if required.

## ADR-002: LangGraph Over CrewAI for Agent Orchestration
- **Decision:** Use **LangGraph** as the primary orchestration framework rather than CrewAI.
- **Rationale:** SRE incident investigation requires deterministic state transitions, explicit cycles/retries, typed shared state, durable checkpointing/resumption, and strict separation between LLM tool-call proposals and deterministic tool execution. LangGraph models workflows as explicit state graphs rather than free-form conversational crews.

## ADR-003: Single Shared Local Ollama Model (`llama3.2:3b`)
- **Decision:** All six logical agent roles share one local `Ollama` instance running `llama3.2:3b`.
- **Rationale:** Development hardware provides 4 GB GPU VRAM (RTX 3050 Laptop) and 16 GB system RAM. Running six separate model instances would exhaust VRAM and thrash memory. Role specialization is achieved via distinct prompts, typed output schemas, and scoped read-only tools.

## ADR-004: Separation of Deterministic Detection from LLM Reasoning
- **Decision:** Keep anomaly detection, alert correlation, policy enforcement, and recovery verification strictly deterministic and independent of LLM availability.
- **Rationale:** Detection must continue if `Ollama` is offline or overloaded. Likewise, an LLM must never validate its own remediation safety or verify recovery; deterministic checks guard both entry and exit of the agent loop.

## ADR-005: NATS JetStream for Event Transport
- **Decision:** Use NATS JetStream (`messaging` profile) for asynchronous telemetry and incident events instead of Kafka.
- **Rationale:** NATS JetStream provides durable streams, consumer acknowledgments, redelivery/backoff, and message deduplication within a single ~256 MB Alpine container—vastly lighter than a JVM/KRaft Kafka deployment on a 16 GB laptop.

## ADR-006: PostgreSQL as Primary System of Record
- **Decision:** Use PostgreSQL 16 (`core` profile) for incidents, evidence, service registry, audit logs, and workflow checkpoints; defer Redis and Qdrant until justified.
- **Rationale:** PostgreSQL provides ACID transactions, JSONB support for heterogeneous evidence payloads, and relational audit integrity without adding extra memory-resident stores initially.

## ADR-007: OpenTelemetry Standard & Profiled Observability Stack
- **Decision:** Standardize telemetry instrumentation on OpenTelemetry (`OTel Collector` -> `Prometheus`, `Loki`, `Tempo`, `Grafana`) grouped under Docker Compose profiles (`core`, `messaging`, `observability`, `full`).
- **Rationale:** OpenTelemetry decouples telemetry generation (including `OpenTelemetry Demo`) from backend storage, while Compose profiles prevent exhausting host RAM during focused component development.
