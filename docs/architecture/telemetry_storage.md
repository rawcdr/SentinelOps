# SentinelOps Telemetry Storage Responsibilities

| Backend | Ownership | Retention / Limits (Dev Laptop) | Explicit Non-Responsibilities |
| --- | --- | --- | --- |
| **NATS JetStream** | Durable event transport & short-term replay | File-backed (`512 MiB` telemetry, `128 MiB` DLQ) | Not a long-term analytical warehouse |
| **Prometheus** | Low-cardinality application, ingestion, and OTel metrics | `7d` TSDB retention, `512 MiB` RAM cap | Never store raw trace/user/request IDs as labels |
| **Grafana Loki** | Structured application & OTLP logs | Local filesystem TSDB, `512 MiB` RAM cap | Not a relational incident store |
| **Grafana Tempo** | Distributed spans & service-to-service traces | Local trace blocks + WAL, `512 MiB` RAM cap | Not a metric aggregator |
| **PostgreSQL 16** | Application metadata, service registry, future incidents & audit trails | `512 MiB` RAM cap (`core` profile) | Never dump raw high-volume telemetry streams |
| **Local Parquet / JSONL** | Phase 01 normalized historical dataset artifacts (`data/processed/`) | Bounded sample or on-demand exports | Never duplicate raw `peripherals/` blobs |
