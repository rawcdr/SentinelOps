# SentinelOps Telemetry Ingestion Architecture

## 1. Overview
SentinelOps routes live application telemetry, OTLP signals, and historical dataset replays through one canonical validation, normalization, enrichment, and NATS JetStream publishing pipeline.

## 2. Live Telemetry Flow

```mermaid
flowchart LR
    APP[checkout-service & payment-service<br/>FastAPI + OTel SDK] -->|OTLP HTTP/gRPC| OTEL[OTel Collector<br/>memory_limiter + resource + batch]
    APP -->|HTTP JSON| GW[FastAPI Ingestion Gateway<br/>Auth + Rate Limit + Payload Cap]
    OTEL -->|Metrics| PROM[(Prometheus :8889/9090)]
    OTEL -->|Logs| LOKI[(Grafana Loki :3100)]
    OTEL -->|Traces| TEMPO[(Grafana Tempo :3200)]
    GW --> NORM[Canonical Normalizers<br/>UTC + Raw Preservation]
    NORM --> ENR[Deterministic Enricher<br/>No LLM / No Fabricated IDs]
    ENR --> NATS[(NATS JetStream<br/>telemetry.logs/metrics/traces)]
```

## 3. Core Components
- **External Protocol DTOs (`backend/app/telemetry/schemas/`):** `LogIngestBatchRequest`, `MetricIngestBatchRequest`, `TraceIngestBatchRequest`, and OTLP/HTTP JSON parsers (`otlp_dto.py`) remain cleanly separated from canonical domain models (`backend/app/data/schemas/`).
- **Deterministic Enrichment (`backend/app/telemetry/enrichment/`):** Adds `ingested_at`, `source_type`, `schema_version`, `environment`, `correlation_id`, and `replay_run_id` while preserving raw timestamps, trace IDs, and messages.
- **Unified Pipeline (`backend/app/telemetry/ingestion/pipeline.py`):** Applies bounded deduplication (`BoundedIdempotencyStore`), routes malformed records to `telemetry.ingestion.errors`, and updates low-cardinality Prometheus counters/histograms.
