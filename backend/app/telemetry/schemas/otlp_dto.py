"""OTLP/HTTP JSON payload parsers translating external OTLP requests into internal DTOs."""

from typing import Any, Literal

from app.telemetry.schemas.ingestion_dto import LogIngestItem, MetricIngestItem, TraceIngestItem


def _extract_attr_map(attrs: list[dict[str, Any]] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not attrs:
        return out
    for item in attrs:
        key = str(item.get("key") or "").strip()
        val_obj = item.get("value")
        if not key or not isinstance(val_obj, dict):
            continue
        for vtype in ("stringValue", "intValue", "doubleValue", "boolValue"):
            if vtype in val_obj:
                out[key] = val_obj[vtype]
                break
    return out


def parse_otlp_logs_payload(payload: dict[str, Any]) -> list[LogIngestItem]:
    """Extract LogIngestItem records from an OTLP ExportLogsServiceRequest JSON body."""
    items: list[LogIngestItem] = []
    for rl in payload.get("resourceLogs", []) or []:
        res_attrs = _extract_attr_map((rl.get("resource") or {}).get("attributes"))
        service = str(res_attrs.get("service.name") or "").strip() or None
        for sl in rl.get("scopeLogs", []) or []:
            scope_name = (sl.get("scope") or {}).get("name")
            for lr in sl.get("logRecords", []) or []:
                ts_nano = lr.get("timeUnixNano") or lr.get("observedTimeUnixNano")
                body = lr.get("body") or {}
                msg = str(body.get("stringValue") if isinstance(body, dict) else body or "").strip()
                if not msg:
                    continue
                log_attrs = _extract_attr_map(lr.get("attributes"))
                items.append(
                    LogIngestItem(
                        timestamp=int(ts_nano) // 1000 if ts_nano else 0,
                        source_service=service,
                        severity=lr.get("severityText"),
                        component=str(scope_name) if scope_name else None,
                        message=msg,
                        trace_id=lr.get("traceId") or None,
                        span_id=lr.get("spanId") or None,
                        attributes={**res_attrs, **log_attrs},
                    )
                )
    return items


def parse_otlp_metrics_payload(payload: dict[str, Any]) -> list[MetricIngestItem]:
    """Extract MetricIngestItem records from an OTLP ExportMetricsServiceRequest JSON body."""
    items: list[MetricIngestItem] = []
    for rm in payload.get("resourceMetrics", []) or []:
        res_attrs = _extract_attr_map((rm.get("resource") or {}).get("attributes"))
        service = str(res_attrs.get("service.name") or "").strip() or None
        for sm in rm.get("scopeMetrics", []) or []:
            for metric in sm.get("metrics", []) or []:
                m_name = str(metric.get("name") or "").strip()
                m_unit = metric.get("unit")
                if not m_name:
                    continue
                specs: tuple[tuple[str, Literal["gauge", "counter"]], ...] = (
                    ("gauge", "gauge"),
                    ("sum", "counter"),
                )
                for kind_key, m_type in specs:
                    container = metric.get(kind_key)
                    if not isinstance(container, dict):
                        continue
                    for dp in container.get("dataPoints", []) or []:
                        val = dp.get("asDouble")
                        if val is None:
                            val = dp.get("asInt")
                        if val is None:
                            continue
                        ts_nano = dp.get("timeUnixNano") or dp.get("startTimeUnixNano")
                        dp_attrs = _extract_attr_map(dp.get("attributes"))
                        items.append(
                            MetricIngestItem(
                                timestamp=int(ts_nano) // 1000 if ts_nano else 0,
                                metric_name=m_name,
                                metric_value=float(val),
                                metric_type=m_type,
                                unit=str(m_unit) if m_unit else None,
                                service_name=service,
                                attributes={**res_attrs, **dp_attrs},
                            )
                        )
    return items


def parse_otlp_traces_payload(payload: dict[str, Any]) -> list[TraceIngestItem]:
    """Extract TraceIngestItem records from an OTLP ExportTraceServiceRequest JSON body."""
    items: list[TraceIngestItem] = []
    for rs in payload.get("resourceSpans", []) or []:
        res_attrs = _extract_attr_map((rs.get("resource") or {}).get("attributes"))
        service = str(res_attrs.get("service.name") or "").strip() or None
        for ss in rs.get("scopeSpans", []) or []:
            for span in ss.get("spans", []) or []:
                trace_id = str(span.get("traceId") or "").strip()
                span_id = str(span.get("spanId") or "").strip()
                start_ns = int(span.get("startTimeUnixNano") or 0)
                end_ns = int(span.get("endTimeUnixNano") or start_ns)
                if not trace_id or not span_id or start_ns <= 0:
                    continue
                dur_us = max(0.0, (end_ns - start_ns) / 1000.0)
                status_obj = span.get("status") or {}
                span_attrs = _extract_attr_map(span.get("attributes"))
                items.append(
                    TraceIngestItem(
                        trace_id=trace_id,
                        span_id=span_id,
                        parent_span_id=span.get("parentSpanId") or None,
                        timestamp=start_ns // 1000,
                        duration=dur_us,
                        duration_unit="us",
                        service_name=service,
                        operation_name=span.get("name"),
                        status=str(status_obj.get("code")) if "code" in status_obj else None,
                        attributes={**res_attrs, **span_attrs},
                    )
                )
    return items
