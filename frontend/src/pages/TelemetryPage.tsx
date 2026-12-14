import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { sentinelApi } from "../api/client";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

type Tab = "metrics" | "logs" | "traces";

export function TelemetryPage() {
  const [tab, setTab] = useState<Tab>("metrics");
  const [serviceFilter, setServiceFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  const metricsQuery = useQuery({
    queryKey: ["telemetry-metrics", serviceFilter],
    queryFn: ({ signal }) => sentinelApi.getTelemetryMetrics({ service_name: serviceFilter || undefined, limit: 50 }, signal),
    staleTime: 15_000,
  });

  const logsQuery = useQuery({
    queryKey: ["telemetry-logs", serviceFilter, severityFilter, searchQuery],
    queryFn: ({ signal }) =>
      sentinelApi.getTelemetryLogs(
        {
          service_name: serviceFilter || undefined,
          severity: severityFilter || undefined,
          search: searchQuery || undefined,
          limit: 50,
        },
        signal,
      ),
    staleTime: 15_000,
  });

  const tracesQuery = useQuery({
    queryKey: ["telemetry-traces", serviceFilter, searchQuery],
    queryFn: ({ signal }) =>
      sentinelApi.getTelemetryTraces(
        {
          service_name: serviceFilter || undefined,
          trace_id: searchQuery || undefined,
          limit: 50,
        },
        signal,
      ),
    staleTime: 15_000,
  });

  const chartSamples = (metricsQuery.data?.samples ?? [])
    .filter((s) => typeof s.value === "number")
    .slice(0, 20)
    .reverse()
    .map((s) => ({
      ts: s.timestamp.slice(11, 19),
      value: s.value,
      metric: s.metric_name,
    }));

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Telemetry &amp; Observability</h1>
          <p className="page-subtitle">Bounded metrics, logs, and distributed traces across Prometheus / Loki / Tempo &amp; PostgreSQL evidence</p>
        </div>
        <div className="toolbar">
          <StatusBadge value={`PROM: ${metricsQuery.data?.prometheus_status ?? "UNKNOWN"}`} />
          <StatusBadge value={`LOKI: ${logsQuery.data?.loki_status ?? "UNKNOWN"}`} />
          <StatusBadge value={`TEMPO: ${tracesQuery.data?.tempo_status ?? "UNKNOWN"}`} />
          <StaleDataBanner updatedAt={metricsQuery.dataUpdatedAt} isFetching={metricsQuery.isFetching} onRefresh={() => { void metricsQuery.refetch(); void logsQuery.refetch(); void tracesQuery.refetch(); }} />
        </div>
      </div>

      <div className="card toolbar" style={{ justifyContent: "space-between" }}>
        <div className="toolbar">
          <button type="button" className={`btn ${tab === "metrics" ? "btn-primary" : ""}`} onClick={() => setTab("metrics")}>
            Metrics
          </button>
          <button type="button" className={`btn ${tab === "logs" ? "btn-primary" : ""}`} onClick={() => setTab("logs")}>
            Logs
          </button>
          <button type="button" className={`btn ${tab === "traces" ? "btn-primary" : ""}`} onClick={() => setTab("traces")}>
            Traces
          </button>
        </div>
        <div className="toolbar">
          <input
            type="text"
            className="input"
            placeholder="Filter service_name..."
            aria-label="Filter Telemetry Service"
            value={serviceFilter}
            onChange={(e) => setServiceFilter(e.target.value)}
          />
          {tab === "logs" && (
            <select
              className="select"
              aria-label="Filter Log Severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="">All Severities</option>
              <option value="ERROR">ERROR</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="WARN">WARN</option>
              <option value="INFO">INFO</option>
            </select>
          )}
          <input
            type="search"
            className="input"
            placeholder={tab === "traces" ? "Filter trace_id..." : "Search messages..."}
            aria-label="Search Telemetry"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
      </div>

      <ErrorBanner error={metricsQuery.error || logsQuery.error || tracesQuery.error} />

      {tab === "metrics" && (
        <div className="stack">
          <div className="card stack">
            <div className="card-header">
              <h2 className="card-title">Metric Series</h2>
              <StatusBadge value={metricsQuery.data?.source_mode ?? "UNKNOWN"} />
            </div>
            {metricsQuery.isLoading ? (
              <LoadingState />
            ) : metricsQuery.data?.source_mode === "unavailable" && chartSamples.length === 0 ? (
              <div className="state-panel state-warn" data-testid="telemetry-missing-notice">
                Prometheus and stored metric telemetry are currently unavailable — missing telemetry is NOT replaced with
                zero.
              </div>
            ) : chartSamples.length === 0 ? (
              <EmptyState message="No numeric metric samples stored for the active filter." />
            ) : (
              <div style={{ width: "100%", height: 240 }}>
                <ResponsiveContainer>
                  <LineChart data={chartSamples}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
                    <XAxis dataKey="ts" stroke="#cfd1d6" fontSize={11} />
                    <YAxis stroke="#cfd1d6" fontSize={11} />
                    <Tooltip contentStyle={{ background: "#232428", border: "1px solid rgba(255,255,255,0.2)", borderRadius: 12 }} />
                    <Line type="monotone" dataKey="value" stroke="#ffa1bd" dot={false} strokeWidth={2.4} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div className="card stack">
            <h2 className="card-title">Live Backend Prometheus Counters (/metrics registry)</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Metric Name</th>
                    <th>Labels</th>
                    <th>Value</th>
                  </tr>
                </thead>
                <tbody>
                  {(metricsQuery.data?.backend_metrics ?? []).slice(0, 15).map((m, idx) => (
                    <tr key={`${m.metric_name}-${idx}`}>
                      <td className="mono small">{m.metric_name}</td>
                      <td className="mono small muted">{JSON.stringify(m.labels)}</td>
                      <td className="mono">{m.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === "logs" && (
        <div className="card stack">
          <div className="card-header">
            <h2 className="card-title">Log Explorer</h2>
            <StatusBadge value={logsQuery.data?.source_mode ?? "UNKNOWN"} />
          </div>
          {logsQuery.isLoading ? (
            <LoadingState />
          ) : (logsQuery.data?.logs ?? []).length === 0 ? (
            <div className="state-panel state-warn">
              No log records returned ({logsQuery.data?.source_mode ?? "unavailable"}). Absence of logs does not confirm
              system health.
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Service</th>
                    <th>Severity</th>
                    <th>Message</th>
                  </tr>
                </thead>
                <tbody>
                  {(logsQuery.data?.logs ?? []).map((log) => (
                    <tr key={log.id}>
                      <td className="mono small muted">{log.timestamp.slice(0, 19).replace("T", " ")}</td>
                      <td className="mono small">{log.service_name}</td>
                      <td>
                        <StatusBadge value={log.severity} />
                      </td>
                      <td className="small mono">{log.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "traces" && (
        <div className="card stack">
          <div className="card-header">
            <h2 className="card-title">Distributed Traces</h2>
            <StatusBadge value={tracesQuery.data?.source_mode ?? "UNKNOWN"} />
          </div>
          {tracesQuery.isLoading ? (
            <LoadingState />
          ) : (tracesQuery.data?.traces ?? []).length === 0 ? (
            <EmptyState message="No trace spans returned from Tempo or stored trace evidence." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Trace ID</th>
                    <th>Service / Operation</th>
                    <th>Duration (ms)</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(tracesQuery.data?.traces ?? []).map((tr, i) => (
                    <tr key={`${tr.trace_id}-${tr.span_id}-${i}`}>
                      <td className="mono small">{tr.trace_id.slice(0, 16)}</td>
                      <td className="mono small">
                        {tr.service_name} • {tr.operation_name}
                      </td>
                      <td className="mono">{tr.duration_ms ?? "N/A"}</td>
                      <td>
                        <StatusBadge value={tr.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
