# SentinelOps Event Transport & Delivery Semantics (NATS JetStream)

## 1. Logical Subjects & Streams

| Stream | Storage | Subjects | Max Bytes | Dedup Window |
| --- | --- | --- | ---: | ---: |
| `SENTINELOPS_TELEMETRY` | File | `telemetry.logs`, `telemetry.metrics`, `telemetry.traces`, `telemetry.incidents` | 512 MiB | 120s (`Nats-Msg-Id`) |
| `SENTINELOPS_TELEMETRY_DLQ` | File | `telemetry.ingestion.errors` | 128 MiB | 120s |

## 2. Message Envelope (`TelemetryEnvelope`)
- `event_id`: Deterministic SHA-256 or `<trace_id>:<span_id>` idempotency key
- `event_type`: `log | metric | trace | incident | ingestion_error`
- `schema_version`: `1.0.0`
- `occurred_at` / `ingested_at`: UTC timestamps
- `source`, `correlation_id`, `replay_run_id`
- `payload`: Validated canonical JSON payload

## 3. NATS Event Delivery & Failure/Retry Flow

```mermaid
flowchart LR
    PUB[NatsEventPublisher<br/>Nats-Msg-Id + CircuitBreaker] --> JS[(NATS JetStream<br/>File Storage + 120s Dedup)]
    JS --> CONS[Durable Pull Consumer<br/>AckPolicy.EXPLICIT]
    CONS --> IDEM{BoundedIdempotencyStore<br/>Seen event_id?}
    IDEM -->|Yes| ACK_DUP[ack and skip duplicate]
    IDEM -->|No| HANDLER[Downstream Handler]
    HANDLER -->|Success| ACK[mark processed + ack]
    HANDLER -->|Error| RETRY{num_delivered < max_deliver?}
    RETRY -->|Yes| NAK[nak with exponential backoff]
    RETRY -->|No| DLQ[Publish to telemetry.ingestion.errors + term]
```

## 4. Delivery Guarantees & Failure Handling
- **At-Least-Once + Idempotent Consumers:** SentinelOps does **not** claim exactly-once delivery. JetStream deduplicates duplicate publishes within 120s via `Nats-Msg-Id`, and `DurableTelemetryConsumer` maintains a bounded LRU `BoundedIdempotencyStore` (`max_size=10,000`) to guard against redeliveries across consumer restarts.
- **Circuit Breaker & Backpressure:** `CircuitBreaker` trips after 5 consecutive transport failures (`10s` recovery window); bounded in-memory buffers raise `BackpressureError` (HTTP `503`) when full rather than growing unboundedly.
- **Ollama Independence:** Telemetry ingestion and JetStream transport never require or invoke Ollama.
