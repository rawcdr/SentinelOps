import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

export function IncidentDetailPage() {
  const { incidentId = "" } = useParams();
  const { principal } = useAuth();

  const detailQuery = useQuery({
    queryKey: ["incident-detail", incidentId],
    queryFn: ({ signal }) => sentinelApi.getIncident(incidentId, signal),
    enabled: Boolean(incidentId),
  });

  const timelineQuery = useQuery({
    queryKey: ["incident-timeline", incidentId],
    queryFn: ({ signal }) => sentinelApi.getIncidentTimeline(incidentId, signal),
    enabled: Boolean(incidentId),
  });

  const evidenceQuery = useQuery({
    queryKey: ["incident-evidence", incidentId],
    queryFn: ({ signal }) => sentinelApi.getIncidentEvidence(incidentId, signal),
    enabled: Boolean(incidentId),
  });

  const signalsQuery = useQuery({
    queryKey: ["incident-signals", incidentId],
    queryFn: ({ signal }) => sentinelApi.getIncidentSignals(incidentId, signal),
    enabled: Boolean(incidentId),
  });

  const invQuery = useQuery({
    queryKey: ["incident-investigations", incidentId],
    queryFn: ({ signal }) => sentinelApi.listInvestigations({ incident_id: incidentId }, signal),
    enabled: Boolean(incidentId),
  });

  const depsQuery = useQuery({
    queryKey: ["incident-service-deps", detailQuery.data?.primary_service],
    queryFn: ({ signal }) => sentinelApi.getServiceDependencies(detailQuery.data!.primary_service, signal),
    enabled: Boolean(detailQuery.data?.primary_service),
  });

  const remQuery = useQuery({
    queryKey: ["incident-remediations", incidentId, principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.listRemediations({ incident_id: incidentId }, signal),
    enabled: Boolean(incidentId && principal),
  });

  const recQuery = useQuery({
    queryKey: ["incident-recovery", incidentId, principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.listVerifications({ incident_id: incidentId }, signal),
    enabled: Boolean(incidentId && principal),
  });

  if (detailQuery.isLoading) {
    return <LoadingState message="Loading incident details..." />;
  }
  if (detailQuery.error || !detailQuery.data) {
    return <ErrorBanner error={detailQuery.error || new Error("Incident not found")} />;
  }

  const inc = detailQuery.data;

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <Link to="/incidents" className="small">
            ← Back to Incidents
          </Link>
          <h1 className="page-title" style={{ marginTop: "0.35rem" }}>
            <span className="mono">{inc.incident_number}</span> — {inc.title}
          </h1>
          <p className="page-subtitle">{inc.description}</p>
        </div>
        <div className="toolbar">
          <StatusBadge value={inc.severity} />
          <StatusBadge value={inc.status} />
          <StaleDataBanner updatedAt={detailQuery.dataUpdatedAt} isFetching={detailQuery.isFetching} onRefresh={() => void detailQuery.refetch()} />
        </div>
      </div>

      <section className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Overview &amp; Service Topology Context</h2>
          <div className="small">
            <strong>Primary Service:</strong> <span className="mono">{inc.primary_service}</span>
          </div>
          <div className="small">
            <strong>Affected Services:</strong>{" "}
            <span className="mono">{inc.affected_services.join(", ") || inc.primary_service}</span>
          </div>
          <div className="small">
            <strong>Confidence:</strong> {(inc.confidence * 100).toFixed(0)}% •{" "}
            <strong>Occurrences:</strong> {inc.occurrence_count}
          </div>
          <div className="small muted">
            <strong>Correlated Candidates:</strong>{" "}
            <span className="mono">{inc.candidate_ids.join(", ") || "None"}</span>
          </div>
          <div className="divider" />
          <div className="small">
            <strong>Dependencies ({inc.primary_service}):</strong>{" "}
            {depsQuery.data ? (
              <>
                Upstream: <span className="mono">{depsQuery.data.upstream.map((u) => u.source_service_name).join(", ") || "none"}</span>{" "}
                • Downstream:{" "}
                <span className="mono">{depsQuery.data.downstream.map((d) => d.target_service_name).join(", ") || "none"}</span>
              </>
            ) : (
              <span className="muted">Not registered in Service Registry</span>
            )}
          </div>
        </div>

        <div className="card stack">
          <div className="card-header" style={{ marginBottom: 0 }}>
            <h2 className="card-title">AI-Generated Hypotheses (Unconfirmed Until Evidence-Verified)</h2>
            <StatusBadge value="HYPOTHESIS ONLY" />
          </div>
          {(invQuery.data?.investigations ?? []).length === 0 ? (
            <EmptyState message="No LangGraph AI investigation launched for this incident yet." />
          ) : (
            (invQuery.data?.investigations ?? []).map((inv) => {
              const rca = inv.selected_root_cause as Record<string, unknown> | null | undefined;
              const evidenceIds = Array.isArray(rca?.supporting_evidence_ids) ? rca.supporting_evidence_ids : [];
              return (
                <div key={inv.id} className="state-panel stack">
                  <div className="toolbar" style={{ justifyContent: "space-between" }}>
                    <Link to={`/investigations?id=${inv.id}`} className="mono small">
                      Investigation {inv.id.slice(0, 8)}
                    </Link>
                    <StatusBadge value={inv.status} />
                  </div>
                  <div className="small">
                    {rca?.root_cause_description
                      ? String(rca.root_cause_description)
                      : "Investigation in progress or no root-cause hypothesis accepted."}
                  </div>
                  <div className="small muted">
                    Model: {inv.model_used} • Heuristic Confidence:{" "}
                    {inv.confidence_score != null ? `${(inv.confidence_score * 100).toFixed(0)}%` : "N/A"} • Supporting
                    Evidence Refs: {evidenceIds.length}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>

      <section className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Observed Symptoms (Detection Signals)</h2>
          {(signalsQuery.data?.evidence ?? []).length === 0 ? (
            <EmptyState message="No detection signal evidence recorded." />
          ) : (
            (signalsQuery.data?.evidence ?? []).map((sig) => (
              <div key={sig.id} className="state-panel stack">
                <div className="toolbar" style={{ justifyContent: "space-between" }}>
                  <span className="mono small">{sig.service_name}</span>
                  <StatusBadge value={sig.evidence_type} />
                </div>
                <div className="small">{sig.summary}</div>
              </div>
            ))
          )}
        </div>

        <div className="card stack">
          <h2 className="card-title">Confirmed Supporting Evidence ({inc.evidence_count})</h2>
          {(evidenceQuery.data?.evidence ?? []).length === 0 ? (
            <EmptyState message="No confirmed evidence records linked." />
          ) : (
            (evidenceQuery.data?.evidence ?? []).slice(0, 8).map((ev) => (
              <div key={ev.id} className="state-panel stack">
                <div className="toolbar" style={{ justifyContent: "space-between" }}>
                  <span className="mono small">
                    {ev.service_name} • {ev.evidence_type}
                  </span>
                  <span className="small mono muted">{ev.source_event_id}</span>
                </div>
                <div className="small">{ev.summary}</div>
              </div>
            ))
          )}
        </div>
      </section>

      <section className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Remediation Execution &amp; Recovery Verification (Separate Stages)</h2>
          {!principal ? (
            <EmptyState message="Sign in with a Bearer token to inspect remediation plans and recovery verification records." />
          ) : (
            <>
              <div className="small">
                <strong>Remediations ({remQuery.data?.total ?? 0}):</strong>
              </div>
              {(remQuery.data?.plans ?? []).map((p) => (
                <div key={p.id} className="state-panel toolbar" style={{ justifyContent: "space-between" }}>
                  <span className="mono small">
                    {p.proposed_action} ({p.target_service})
                  </span>
                  <StatusBadge value={p.plan_status} />
                </div>
              ))}
              <div className="small" style={{ marginTop: "0.4rem" }}>
                <strong>Independent Recovery Verifications ({recQuery.data?.total ?? 0}):</strong>
              </div>
              {(recQuery.data?.verifications ?? []).map((v) => (
                <div key={v.id} className="state-panel toolbar" style={{ justifyContent: "space-between" }}>
                  <span className="small">{v.decision_reason}</span>
                  <StatusBadge value={v.status} />
                </div>
              ))}
            </>
          )}
        </div>

        <div className="card stack">
          <h2 className="card-title">Append-Only Incident Timeline ({inc.timeline_count})</h2>
          {(timelineQuery.data?.events ?? []).length === 0 ? (
            <EmptyState message="No timeline events recorded." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time (UTC)</th>
                    <th>Event</th>
                    <th>Actor</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {(timelineQuery.data?.events ?? []).map((ev) => (
                    <tr key={ev.id}>
                      <td className="mono small muted">{ev.timestamp.slice(11, 19)}</td>
                      <td>
                        <StatusBadge value={ev.event_type} />
                      </td>
                      <td className="mono small">{ev.actor}</td>
                      <td className="small">{ev.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
