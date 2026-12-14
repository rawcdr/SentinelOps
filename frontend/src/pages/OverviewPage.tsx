import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity, ArrowUpRight, Bot, Flame, ShieldCheck } from "lucide-react";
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

  const healthRatioPct = useMemo(() => {
    const comps = platformQuery.data?.components ?? [];
    if (comps.length === 0) {
      return null;
    }
    const ok = comps.filter((c) => c.status.toLowerCase() === "healthy").length;
    return Math.round((ok / comps.length) * 100);
  }, [platformQuery.data]);

  const matrixCells = useMemo(() => {
    const cells: Array<{ key: string; tone: "mint" | "pink" | "white" | "idle"; title: string }> = [];
    for (const comp of platformQuery.data?.components ?? []) {
      const st = comp.status.toLowerCase();
      cells.push({
        key: `comp-${comp.component}`,
        tone: st === "healthy" ? "mint" : st === "degraded" ? "white" : "pink",
        title: `${comp.component}: ${comp.status}`,
      });
    }
    for (const inc of incidents.slice(0, 21 - Math.min(cells.length, 14))) {
      cells.push({
        key: `inc-${inc.id}`,
        tone: ["RESOLVED", "CLOSED"].includes(inc.status)
          ? "mint"
          : ["INVESTIGATING", "MITIGATING", "ACKNOWLEDGED"].includes(inc.status)
            ? "white"
            : "pink",
        title: `${inc.incident_number}: ${inc.status}`,
      });
    }
    while (cells.length < 21) {
      cells.push({ key: `pad-${cells.length}`, tone: "idle", title: "Awaiting telemetry slot" });
    }
    return cells.slice(0, 21);
  }, [platformQuery.data, incidents]);

  const refreshAll = () => {
    void incidentsQuery.refetch();
    void statsQuery.refetch();
    void signalsQuery.refetch();
    void platformQuery.refetch();
    void telemetryQuery.refetch();
  };

  const acceptedEvents = telemetryQuery.data
    ? String((telemetryQuery.data.ingestion_stats as Record<string, unknown>).accepted_events ?? 0)
    : "—";

  return (
    <div className="stack" style={{ gap: "1rem" }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">Incident Command Center</h1>
          <p className="page-subtitle">
            Deterministic detection, LangGraph root-cause investigation, policy-gated remediation &amp; verified recovery
          </p>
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

      <section className="bento-overview-grid" aria-label="Operational Bento Grid">
        {/* Left Column: Crisp White Metric + Mint Telemetry + Rose Pink AI Showcase */}
        <div className="bento-col">
          <div className="card bento-card-white">
            <div className="card-header">
              <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                <Flame size={18} />
                <h2 className="card-title">Severity Distribution</h2>
              </div>
              <Link to="/incidents" className="bento-circle-btn" aria-label="Inspect Active Incidents">
                <ArrowUpRight size={16} />
              </Link>
            </div>
            <div style={{ display: "flex", alignItems: "baseline", gap: "0.55rem", marginBottom: "0.6rem" }}>
              <span className="kpi-value" style={{ marginTop: 0 }}>
                {incidentsQuery.isLoading ? "—" : activeCount}
              </span>
              <span className="small muted">active ({incidents.length} matched)</span>
            </div>
            {incidentsQuery.isLoading ? (
              <LoadingState />
            ) : (
              <div style={{ width: "100%", height: 155 }}>
                <ResponsiveContainer>
                  <BarChart data={severityChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(0,0,0,0.08)" vertical={false} />
                    <XAxis dataKey="severity" stroke="#595b62" fontSize={11} tickLine={false} axisLine={false} />
                    <YAxis stroke="#595b62" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                    <Tooltip
                      contentStyle={{ background: "#1e1f23", color: "#fff", borderRadius: 12, border: "none" }}
                    />
                    <Bar dataKey="count" fill="#ffa1bd" radius={[8, 8, 8, 8]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div className="card bento-card-mint">
            <div className="card-header" style={{ marginBottom: "0.45rem" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                <Activity size={18} />
                <h2 className="card-title">Registered Services</h2>
              </div>
              <Link to="/telemetry" className="bento-circle-btn light" aria-label="Inspect Telemetry Stream">
                <ArrowUpRight size={16} />
              </Link>
            </div>
            <div style={{ display: "flex", alignItems: "baseline", gap: "0.55rem" }}>
              <span className="kpi-value" style={{ marginTop: 0 }}>
                {servicesQuery.data?.total ?? "—"}
              </span>
              <span className="small muted">{acceptedEvents} telemetry events ingested</span>
            </div>
          </div>

          <div className="card bento-card-pink stack" style={{ justifyContent: "space-between", flex: 1 }}>
            <div>
              <span className="bento-pill-tag">LangGraph • llama3.2:3b</span>
              <h2 className="card-title" style={{ marginTop: "0.75rem", fontSize: "1.2rem" }}>
                Multi-Agent RCA Investigation
              </h2>
              <p className="small muted" style={{ marginTop: "0.35rem" }}>
                {investigating} investigation{investigating === 1 ? "" : "s"} actively inspecting logs, metrics &amp; traces
                behind Critic verification.
              </p>
            </div>
            <Link to="/investigations" className="bento-cta-white">
              <Bot size={16} />
              <span>Open Investigations</span>
            </Link>
          </div>
        </div>

        {/* Middle Column: Dark Slate Recent Incidents + Signature Square Matrix & Trend */}
        <div className="bento-col">
          <div className="card" style={{ flex: 1 }}>
            <div className="card-header">
              <h2 className="card-title">Recent Incidents</h2>
              <Link to="/incidents" className="btn" style={{ padding: "0.28rem 0.72rem", fontSize: "0.76rem" }}>
                View All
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
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.slice(0, 5).map((inc) => (
                      <tr key={inc.id}>
                        <td>
                          <Link to={`/incidents/${inc.id}`} className="mono">
                            {inc.incident_number}
                          </Link>
                          <div className="small muted">{inc.primary_service}</div>
                        </td>
                        <td>
                          <StatusBadge value={inc.severity} />
                        </td>
                        <td>
                          <StatusBadge value={inc.status} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-header" style={{ marginBottom: "0.55rem" }}>
              <div>
                <h2 className="card-title">System Integrity Grid</h2>
                <div className="small muted">
                  {healthRatioPct === null ? "Probing components..." : `${healthRatioPct}% components healthy`} •{" "}
                  {signalsQuery.data?.total ?? 0} buffered signals
                </div>
              </div>
              <span className="badge badge-info">Live</span>
            </div>
            <div className="bento-matrix-grid" aria-label="Component and Incident Status Matrix">
              {matrixCells.map((cell) => (
                <div key={cell.key} className={`bento-matrix-cell ${cell.tone}`} title={cell.title} />
              ))}
            </div>
          </div>
        </div>

        {/* Right Column: Executive Control Plane Bento Panel + UTC Trend */}
        <div className="bento-col">
          <div className="card stack" style={{ flex: 1, justifyContent: "space-between" }}>
            <div className="stack">
              <div className="card-header" style={{ marginBottom: 0 }}>
                <span className="bento-pill-tag">Autonomous Governance</span>
                <Link to="/platform" className="small">
                  Health Matrix →
                </Link>
              </div>

              <div className="bento-glass-panel">
                <div style={{ fontSize: "1.15rem", fontWeight: 700, marginBottom: "0.25rem" }}>
                  Detection → Investigation → Recovery
                </div>
                <p className="small muted">
                  {platformQuery.data?.isolation_note ?? "Ollama unavailability never blocks telemetry or detection."}
                </p>

                <div className="kpi-grid" style={{ gridTemplateColumns: "1fr 1fr", marginTop: "0.85rem", gap: "0.65rem" }}>
                  <div>
                    <div className="kpi-label">Active Incidents</div>
                    <div className="kpi-value" style={{ fontSize: "1.35rem" }}>
                      {incidentsQuery.isLoading ? "—" : activeCount}
                    </div>
                  </div>
                  <div>
                    <div className="kpi-label">Awaiting Ack</div>
                    <div className="kpi-value" style={{ fontSize: "1.35rem" }}>
                      {incidentsQuery.isLoading ? "—" : awaitingAck}
                    </div>
                  </div>
                  <div>
                    <div className="kpi-label">Under Investigation</div>
                    <div className="kpi-value" style={{ fontSize: "1.35rem" }}>
                      {incidentsQuery.isLoading ? "—" : investigating}
                    </div>
                  </div>
                  <div>
                    <div className="kpi-label">Remediations Awaiting Approval</div>
                    <div className="kpi-value" style={{ fontSize: "1.35rem" }}>
                      {!principal ? "Auth Req" : (remediationStatsQuery.data?.by_status?.AWAITING_APPROVAL ?? 0)}
                    </div>
                  </div>
                  <div>
                    <div className="kpi-label">Recovery Verified</div>
                    <div className="kpi-value" style={{ fontSize: "1.35rem" }}>
                      {!principal ? "Auth Req" : (recoveryStatsQuery.data?.by_status?.RECOVERED ?? 0)}
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <div className="card-header" style={{ marginBottom: "0.45rem" }}>
                  <h2 className="card-title">Incident Trend (UTC Buckets)</h2>
                  <span className="small muted">Real timestamps</span>
                </div>
                {incidentsQuery.isLoading ? (
                  <LoadingState />
                ) : trendChartData.length === 0 ? (
                  <EmptyState message="No incidents recorded in the selected time range." />
                ) : (
                  <div style={{ width: "100%", height: 140 }}>
                    <ResponsiveContainer>
                      <BarChart data={trendChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" vertical={false} />
                        <XAxis dataKey="bucket" stroke="#cfd1d6" fontSize={10} tickLine={false} axisLine={false} />
                        <YAxis stroke="#cfd1d6" fontSize={10} allowDecimals={false} tickLine={false} axisLine={false} />
                        <Tooltip
                          contentStyle={{ background: "#1e1f23", color: "#fff", borderRadius: 12, border: "none" }}
                        />
                        <Bar dataKey="count" fill="#6ab796" radius={[6, 6, 6, 6]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>
            </div>

            <Link to="/remediations" className="bento-cta-white">
              <ShieldCheck size={16} />
              <span>Review Remediations &amp; RBAC</span>
            </Link>
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">Platform &amp; Telemetry Activity</h2>
              <span className="small muted">Real-time probe status</span>
            </div>
            {platformQuery.isLoading ? (
              <LoadingState />
            ) : platformQuery.data ? (
              <div className="grid-2" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: "0.45rem" }}>
                {platformQuery.data.components.slice(0, 6).map((c) => (
                  <div
                    key={c.component}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      padding: "0.45rem 0.65rem",
                      background: "rgba(31, 32, 36, 0.72)",
                      borderRadius: "0.75rem",
                      border: "1px solid rgba(255,255,255,0.08)",
                    }}
                  >
                    <span className="small">{c.component}</span>
                    <StatusBadge value={c.status} />
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState message="Platform health snapshot unavailable." />
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
