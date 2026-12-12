"""Simulated payment-service exposing health, charge endpoint, metrics, logs, and OTel traces."""

from datetime import UTC, datetime
import json
import os
import sys
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Response
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.propagate import extract
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field
from starlette.requests import Request


class ChargeRequest(BaseModel):
    """Payment authorization request."""

    order_id: str = Field(min_length=1, max_length=64)
    amount: float = Field(gt=0.0)
    simulate_error: bool = False


class ChargeResponse(BaseModel):
    """Payment authorization response."""

    status: str
    order_id: str
    trace_id: str | None = None
    span_id: str | None = None


def create_payment_app(
    *,
    span_exporter: SpanExporter | None = None,
    otlp_traces_url: str | None = None,
) -> FastAPI:
    """Create the simulated payment-service FastAPI app."""
    registry = CollectorRegistry()
    req_counter = Counter(
        "service_http_requests_total",
        "Total HTTP requests handled by payment-service",
        ["service", "endpoint", "status_code"],
        registry=registry,
    )
    err_counter = Counter(
        "service_http_errors_total",
        "Total HTTP errors in payment-service",
        ["service", "endpoint"],
        registry=registry,
    )
    req_latency = Histogram(
        "service_http_request_duration_seconds",
        "Request latency in seconds",
        ["service", "endpoint"],
        registry=registry,
    )

    provider = TracerProvider(resource=Resource.create({"service.name": "payment-service"}))
    chosen_exporter = span_exporter
    endpoint = otlp_traces_url or os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
    if chosen_exporter is None and endpoint:
        chosen_exporter = OTLPSpanExporter(endpoint=endpoint, timeout=3)
    if chosen_exporter is not None:
        provider.add_span_processor(BatchSpanProcessor(chosen_exporter, schedule_delay_millis=200))
    tracer = provider.get_tracer("sentinelops.simulator.payment")

    structured_logs: list[dict[str, Any]] = []
    app = FastAPI(title="payment-service", version="0.1.0")
    app.state.tracer_provider = provider
    app.state.structured_logs = structured_logs

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "payment-service"}

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(content=generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    @app.post("/payments/charge", response_model=ChargeResponse)
    async def charge(body: ChargeRequest, request: Request) -> ChargeResponse:
        t0 = time.perf_counter()
        parent_ctx = extract(dict(request.headers))
        with tracer.start_as_current_span("payment.charge", context=parent_ctx) as span:
            span.set_attribute("payment.order_id", body.order_id)
            span.set_attribute("payment.amount", body.amount)
            ctx = span.get_span_context()
            trace_hex = format(ctx.trace_id, "032x") if ctx.trace_id else None
            span_hex = format(ctx.span_id, "016x") if ctx.span_id else None

            if body.simulate_error:
                span.set_status(trace.Status(trace.StatusCode.ERROR, "simulated payment failure"))
                err_counter.labels(service="payment-service", endpoint="/payments/charge").inc()
                req_counter.labels(
                    service="payment-service", endpoint="/payments/charge", status_code="500"
                ).inc()
                req_latency.labels(service="payment-service", endpoint="/payments/charge").observe(
                    time.perf_counter() - t0
                )
                log_entry = {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "service": "payment-service",
                    "severity": "ERROR",
                    "message": f"Payment authorization failed for order {body.order_id}",
                    "trace_id": trace_hex,
                    "span_id": span_hex,
                }
                structured_logs.append(log_entry)
                print(json.dumps(log_entry), file=sys.stderr)
                raise HTTPException(status_code=500, detail="Simulated payment gateway failure")

            req_counter.labels(
                service="payment-service", endpoint="/payments/charge", status_code="200"
            ).inc()
            req_latency.labels(service="payment-service", endpoint="/payments/charge").observe(
                time.perf_counter() - t0
            )
            log_entry = {
                "timestamp": datetime.now(UTC).isoformat(),
                "service": "payment-service",
                "severity": "INFO",
                "message": f"Charged order {body.order_id} amount={body.amount}",
                "trace_id": trace_hex,
                "span_id": span_hex,
            }
            structured_logs.append(log_entry)
            return ChargeResponse(
                status="charged",
                order_id=body.order_id,
                trace_id=trace_hex,
                span_id=span_hex,
            )

    return app


app = create_payment_app()
