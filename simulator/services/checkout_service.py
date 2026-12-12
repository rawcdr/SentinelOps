"""Simulated checkout-service calling payment-service with W3C trace propagation."""

from datetime import UTC, datetime
import json
import os
import sys
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Response
import httpx
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.propagate import inject
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field


class CheckoutRequest(BaseModel):
    """Order checkout request."""

    order_id: str = Field(min_length=1, max_length=64)
    amount: float = Field(gt=0.0)
    simulate_payment_error: bool = False


class CheckoutResponse(BaseModel):
    """Order checkout result including trace linkage."""

    status: str
    order_id: str
    payment_status: str
    trace_id: str | None = None
    span_id: str | None = None


def create_checkout_app(
    *,
    payment_base_url: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    span_exporter: SpanExporter | None = None,
    otlp_traces_url: str | None = None,
) -> FastAPI:
    """Create the simulated checkout-service FastAPI app."""
    registry = CollectorRegistry()
    req_counter = Counter(
        "service_http_requests_total",
        "Total HTTP requests handled by checkout-service",
        ["service", "endpoint", "status_code"],
        registry=registry,
    )
    err_counter = Counter(
        "service_http_errors_total",
        "Total HTTP errors in checkout-service",
        ["service", "endpoint"],
        registry=registry,
    )
    req_latency = Histogram(
        "service_http_request_duration_seconds",
        "Request latency in seconds",
        ["service", "endpoint"],
        registry=registry,
    )

    provider = TracerProvider(resource=Resource.create({"service.name": "checkout-service"}))
    chosen_exporter = span_exporter
    endpoint = otlp_traces_url or os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
    if chosen_exporter is None and endpoint:
        chosen_exporter = OTLPSpanExporter(endpoint=endpoint, timeout=3)
    if chosen_exporter is not None:
        provider.add_span_processor(BatchSpanProcessor(chosen_exporter, schedule_delay_millis=200))
    tracer = provider.get_tracer("sentinelops.simulator.checkout")

    target_payment_url = payment_base_url or os.getenv("PAYMENT_SERVICE_URL") or "http://127.0.0.1:8002"
    structured_logs: list[dict[str, Any]] = []
    app = FastAPI(title="checkout-service", version="0.1.0")
    app.state.tracer_provider = provider
    app.state.structured_logs = structured_logs

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "checkout-service"}

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(content=generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    @app.post("/checkout", response_model=CheckoutResponse)
    async def checkout(body: CheckoutRequest) -> CheckoutResponse:
        t0 = time.perf_counter()
        with tracer.start_as_current_span("checkout.submit") as span:
            span.set_attribute("checkout.order_id", body.order_id)
            ctx = span.get_span_context()
            trace_hex = format(ctx.trace_id, "032x") if ctx.trace_id else None
            span_hex = format(ctx.span_id, "016x") if ctx.span_id else None

            headers: dict[str, str] = {}
            inject(headers)
            payload = {
                "order_id": body.order_id,
                "amount": body.amount,
                "simulate_error": body.simulate_payment_error,
            }

            if http_client is not None:
                resp = await http_client.post("/payments/charge", json=payload, headers=headers)
            else:
                async with httpx.AsyncClient(base_url=target_payment_url, timeout=3.0) as client:
                    resp = await client.post("/payments/charge", json=payload, headers=headers)

            if resp.status_code >= 400:
                span.set_status(trace.Status(trace.StatusCode.ERROR, f"payment HTTP {resp.status_code}"))
                err_counter.labels(service="checkout-service", endpoint="/checkout").inc()
                req_counter.labels(
                    service="checkout-service", endpoint="/checkout", status_code="502"
                ).inc()
                req_latency.labels(service="checkout-service", endpoint="/checkout").observe(
                    time.perf_counter() - t0
                )
                log_entry = {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "service": "checkout-service",
                    "severity": "ERROR",
                    "message": f"Checkout failed for {body.order_id}: payment status={resp.status_code}",
                    "trace_id": trace_hex,
                    "span_id": span_hex,
                }
                structured_logs.append(log_entry)
                print(json.dumps(log_entry), file=sys.stderr)
                raise HTTPException(status_code=502, detail="Downstream payment failure")

            req_counter.labels(
                service="checkout-service", endpoint="/checkout", status_code="200"
            ).inc()
            req_latency.labels(service="checkout-service", endpoint="/checkout").observe(
                time.perf_counter() - t0
            )
            log_entry = {
                "timestamp": datetime.now(UTC).isoformat(),
                "service": "checkout-service",
                "severity": "INFO",
                "message": f"Checkout completed for {body.order_id}",
                "trace_id": trace_hex,
                "span_id": span_hex,
            }
            structured_logs.append(log_entry)
            pay_data = resp.json()
            return CheckoutResponse(
                status="completed",
                order_id=body.order_id,
                payment_status=str(pay_data.get("status", "unknown")),
                trace_id=trace_hex,
                span_id=span_hex,
            )

    return app


app = create_checkout_app()
