"""OpenTelemetry SDK instrumentation setup and Collector config inspection."""

from pathlib import Path
from typing import Any

import yaml
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter


def configure_service_tracer(
    *,
    service_name: str,
    otlp_http_traces_url: str | None = None,
    exporter: SpanExporter | None = None,
) -> TracerProvider:
    """Initialize an OpenTelemetry TracerProvider with bounded batch span export."""
    resource = Resource.create({"service.name": service_name})
    provider = TracerProvider(resource=resource)
    chosen_exporter = exporter
    if chosen_exporter is None and otlp_http_traces_url:
        chosen_exporter = OTLPSpanExporter(endpoint=otlp_http_traces_url, timeout=3)
    if chosen_exporter is not None:
        provider.add_span_processor(
            BatchSpanProcessor(chosen_exporter, max_queue_size=1024, schedule_delay_millis=1000)
        )
    trace.set_tracer_provider(provider)
    return provider


def inspect_collector_config(config_path: Path) -> dict[str, Any]:
    """Validate basic structural sections of an OTel Collector YAML file."""
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    pipelines = ((data or {}).get("service") or {}).get("pipelines") or {}
    return {
        "receivers": list(((data or {}).get("receivers") or {}).keys()),
        "processors": list(((data or {}).get("processors") or {}).keys()),
        "exporters": list(((data or {}).get("exporters") or {}).keys()),
        "pipelines": list(pipelines.keys()),
        "extensions": list(((data or {}).get("extensions") or {}).keys()),
    }
