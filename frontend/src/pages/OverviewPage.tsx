import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { sentinelApi } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

type TimeRange = "1h" | "24h" | "7d" | "all";

function computeStartTime(range: TimeRange): string | undefined {
  if (range === "all") {
    return undefined;
  }
  const hours = range === "1h" ? 1 : range === "24h" ? 24 : 24 * 7;
  return new Date(Date.now() - hours * 3600 * 1000).toISOString();
}

export function OverviewPage() {
  const { principal } = useAuth();
  const [range, setRange] = useState<TimeRange>("all");
  const startTime = useMemo(() => computeStartTime(range), [range]);

  const incidentsQuery = useQuery({
    queryKey: ["overview-incidents", range],
    queryFn: ({ signal }) => sentinelApi.listIncidents({ start_time: startTime, limit: 100 }, signal),
    staleTime: 15_000,
  });

  const statsQuery = useQuery({
    queryKey: ["incident-stats"],
    queryFn: ({ signal }) => sentinelApi.getIncidentStats(signal),
    staleTime: 15_000,
  });

  const signalsQuery = useQuery({
    queryKey: ["overview-signals"],
    queryFn: ({ signal }) => sentinelApi.getDetectionSignals({ limit: 8 }, signal),
    staleTime: 15_000,
  });

  const servicesQuery = useQuery({
    queryKey: ["overview-services"],
    queryFn: ({ signal }) => sentinelApi.listServices(signal),
    staleTime: 30_000,
  });

  const platformQuery = useQuery({
    queryKey: ["overview-platform"],
    queryFn: ({ signal }) => sentinelApi.getPlatformHealth(signal),
    staleTime: 20_000,
  });

  const telemetryQuery = useQuery({
    queryKey: ["overview-telemetry"],
    queryFn: ({ signal }) => sentinelApi.getTelemetryOverview(signal),
    staleTime: 20_000,
  });

  const remediationStatsQuery = useQuery({
    queryKey: ["overview-remediation-stats", principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.getRemediationStats(signal),
    enabled: Boolean(principal),
    staleTime: 20_000,
  });

  const recoveryStatsQuery = useQuery({
    queryKey: ["overview-recovery-stats", principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.getRecoveryStats(signal),
    enabled: Boolean(principal),
    staleTime: 20_000,
  });

  const incidents = incidentsQuery.data?.incidents ?? [];
  const activeCount = incidents.filter((i) => !["RESOLVED", "CLOSED"].includes(i.status)).length;
  const awaitingAck = incidents.filter((i) => i.status === "OPEN" || i.status === "REOPENED").length;
  const investigating = incidents.filter((i) => i.status === "INVESTIGATING").length;

  const severityChartData = useMemo(() => {
    const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const inc of incidents) {
      counts[inc.severity] = (counts[inc.severity] ?? 0) + 1;
    }
    return Object.entries(counts).map(([severity, count]) => ({ severity, count }));
  }, [incidents]);

  const trendChartData = useMemo(() => {
    const buckets = new Map<string, number>();
    for (const inc of incidents) {
      const label = inc.created_at.slice(0, 13).replace("T", " ") + ":00";
      buckets.set(label, (buckets.get(label) ?? 0) + 1);
    }
    return Array.from(buckets.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(-10)
      .map(([bucket, count]) => ({ bucket, count }));
  }, [incidents]);

  const refreshAll = () => {
    void incidentsQuery.refetch();
    void statsQuery.refetch();
    void signalsQuery.refetch();
    void platformQuery.refetch();
    void telemetryQuery.refetch();
  };

  return (
    <div className="stack" style={{ gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">Incident Command Center</h1>
          <p className="page-subtitle">Real-time operational overview across detection, incidents, AI RCA, remediation &amp; recovery</p>
        </div>

        <div className="toolbar">
          <select
            className="select"
            aria-label="Time Range Filter"
            value={range}
            onChange={(e) => setRange(e.target.value as TimeRange)}
          >
            <option value="1h">Last 1 Hour</option>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
            <option value="all">All Recorded Time</option>
          </select>
          <StaleDataBanner
            updatedAt={incidentsQuery.dataUpdatedAt}
            isFetching={incidentsQuery.isFetching}
            onRefresh={refreshAll}
          />
        </div>
      </div>

      <ErrorBanner error={incidentsQuery.error || statsQuery.error} />

      <section className="kpi-grid" aria-label="Operational KPIs">
        <div className="card">
          <div className="kpi-label">Active Incidents</div>
          <div className="kpi-value">{incidentsQuery.isLoading ? "—" : activeCount}</div>
          <div className="kpi-note">{incidents.length} matched in window</div>
        </div>
        <div className="card">
          <div className="kpi-label">Awaiting Ack</div>
          <div className="kpi-value">{incidentsQuery.isLoading ? "—" : awaitingAck}</div>
          <div className="kpi-note">OPEN or REOPENED</div>
        </div>
        <div className="card">
          <div className="kpi-label">Under Investigation</div>
          <div className="kpi-value">{incidentsQuery.isLoading ? "—" : investigating}</div>
          <div className="kpi-note">LangGraph triage/analysis</div>
        </div>
        <div className="card">
          <div className="kpi-label">Remediations Awaiting Approval</div>
          <div className="kpi-value">
            {!principal ? "Auth Req" : (remediationStatsQuery.data?.by_status?.AWAITING_APPROVAL ?? 0)}
          </div>
          <div className="kpi-note">
            {!principal
              ? "Sign in with Bearer token"
              : `${remediationStatsQuery.data?.executions_succeeded ?? 0} executed`}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Recovery Verified</div>
          <div className="kpi-value">
            {!principal ? "Auth Req" : (recoveryStatsQuery.data?.by_status?.RECOVERED ?? 0)}
          </div>
          <div className="kpi-note">
            {!principal
              ? "Sign in with Bearer token"
              : `${recoveryStatsQuery.data?.total_verifications ?? 0} total runs`}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">Registered Services</div>
          <div className="kpi-value">{servicesQuery.data?.total ?? "—"}</div>
          <div className="kpi-note">
            {telemetryQuery.data
              ? `${String((telemetryQuery.data.ingestion_stats as Record<string, unknown>).accepted_events ?? 0)} events ingested`
              : "Telemetry stats pending"}
          </div>
        </div>
      </section>

      <section className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Severity Distribution</h2>
            <span className="small muted">{incidents.length} incidents</span>
          </div>
          {incidentsQuery.isLoading ? (
            <LoadingState />
          ) : (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <BarChart data={severityChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="severity" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155" }} />
                  <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Incident Trend (UTC Buckets)</h2>
            <span className="small muted">Real incident timestamps</span>
          </div>
          {incidentsQuery.isLoading ? (
            <LoadingState />
          ) : trendChartData.length === 0 ? (
            <EmptyState message="No incidents recorded in the selected time range." />
          ) : (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <BarChart data={trendChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155" }} />
                  <Bar dataKey="count" fill="#818cf8" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </section>

      <section className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Recent Incidents</h2>
            <Link to="/incidents" className="small">
              View All →
            </Link>
          </div>
          {incidentsQuery.isLoading ? (
            <LoadingState />
          ) : incidents.length === 0 ? (
            <EmptyState message="No active or historical incidents found." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Incident</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Service</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.slice(0, 6).map((inc) => (
                    <tr key={inc.id}>
                      <td>
                        <Link to={`/incidents/${inc.id}`} className="mono">
                          {inc.incident_number}
                        </Link>
                        <div className="small muted">{inc.title}</div>
                      </td>
                      <td>
                        <StatusBadge value={inc.severity} />
                      </td>
                      <td>
                        <StatusBadge value={inc.status} />
                      </td>
                      <td className="mono">{inc.primary_service}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Platform &amp; Telemetry Activity</h2>
            <Link to="/platform" className="small">
              Health Matrix →
            </Link>
          </div>
          {platformQuery.isLoading ? (
            <LoadingState />
          ) : platformQuery.data ? (
            <div className="stack">
              <div className="small muted">{platformQuery.data.isolation_note}</div>
              <div className="grid-2" style={{ gap: "0.5rem" }}>
                {platformQuery.data.components.slice(0, 8).map((c) => (
                  <div
                    key={c.component}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "0.45rem 0.6rem",
                      background: "#070c17",
                      borderRadius: "0.4rem",
                      border: "1px solid #1e293b",
                    }}
                  >
                    <span className="small">{c.component}</span>
                    <StatusBadge value={c.status} />
                  </div>
                ))}
              </div>
              <div className="divider" />
              <div className="small">
                <strong>Recent Detection Signals:</strong> {signalsQuery.data?.total ?? 0} total in buffer
              </div>
            </div>
          ) : (
            <EmptyState message="Platform health snapshot unavailable." />
          )}
        </div>
      </section>
    </div>
  );
}
