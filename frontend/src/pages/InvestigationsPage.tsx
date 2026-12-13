import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

const WORKFLOW_STAGES = [
  { key: "context_loader", label: "Context Loading" },
  { key: "triage_agent", label: "Triage" },
  { key: "investigation_planner", label: "Planning" },
  { key: "metrics_agent", label: "Metrics / Logs / Traces" },
  { key: "findings_aggregator", label: "Aggregation" },
  { key: "rca_agent", label: "RCA" },
  { key: "critic_agent", label: "Critic" },
];

export function InvestigationsPage() {
  const [searchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string>(searchParams.get("id") ?? "");
  const [launchIncidentId, setLaunchIncidentId] = useState("");
  const [actionError, setActionError] = useState<unknown>(null);

  const listQuery = useQuery({
    queryKey: ["investigations-list"],
    queryFn: ({ signal }) => sentinelApi.listInvestigations({ limit: 40 }, signal),
    staleTime: 10_000,
    refetchInterval: (q) =>
      (q.state.data?.investigations ?? []).some((i) => i.status === "RUNNING" || i.status === "PENDING")
        ? 5_000
        : false,
  });

  const incidentsQuery = useQuery({
    queryKey: ["investigations-incidents-dropdown"],
    queryFn: ({ signal }) => sentinelApi.listIncidents({ limit: 50 }, signal),
    staleTime: 30_000,
  });

  useEffect(() => {
    if (!selectedId && (listQuery.data?.investigations ?? []).length > 0) {
      setSelectedId(listQuery.data!.investigations[0].id);
    }
  }, [listQuery.data, selectedId]);

  const detailQuery = useQuery({
    queryKey: ["investigation-detail", selectedId],
    queryFn: ({ signal }) => sentinelApi.getInvestigation(selectedId, signal),
    enabled: Boolean(selectedId),
  });

  const graphQuery = useQuery({
    queryKey: ["investigation-graph", selectedId],
    queryFn: ({ signal }) => sentinelApi.getInvestigationGraph(selectedId, signal),
    enabled: Boolean(selectedId),
  });

  const agentsQuery = useQuery({
    queryKey: ["investigation-agents", selectedId],
    queryFn: ({ signal }) => sentinelApi.getInvestigationAgents(selectedId, signal),
    enabled: Boolean(selectedId),
  });

  const startMutation = useMutation({
    mutationFn: () => sentinelApi.startInvestigation({ incident_id: launchIncidentId }),
    onSuccess: (created) => {
      setActionError(null);
      const id = (created as { id?: string }).id;
      if (id) {
        setSelectedId(id);
      }
      void queryClient.invalidateQueries({ queryKey: ["investigations-list"] });
    },
    onError: (err) => setActionError(err),
  });

  const resumeMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.resumeInvestigation(id),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ["investigation-detail", selectedId] });
    },
    onError: (err) => setActionError(err),
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.cancelInvestigation(id),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ["investigation-detail", selectedId] });
      void queryClient.invalidateQueries({ queryKey: ["investigations-list"] });
    },
    onError: (err) => setActionError(err),
  });

  const detail = detailQuery.data;
  const executedNodes = new Set(graphQuery.data?.nodes_executed ?? []);
  const report = (detail?.final_report ?? {}) as Record<string, unknown>;
  const snap = (detail?.state_snapshot ?? {}) as Record<string, unknown>;
  const triagePlan = (snap.investigation_plan ?? null) as Record<string, unknown> | null;
  const critic = ((report.critic_verdict ?? snap.critic_verdict) ?? null) as Record<string, unknown> | null;
  const selectedRca = ((report.selected_root_cause ?? detail?.selected_root_cause) ?? null) as Record<string, unknown> | null;

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Multi-Agent Investigations (LangGraph)</h1>
          <p className="page-subtitle">Checkpointable specialist triage, evidence aggregation, RCA &amp; Critic verification</p>
        </div>
        <div className="toolbar">
          <select
            className="select"
            aria-label="Select Incident to Investigate"
            value={launchIncidentId}
            onChange={(e) => setLaunchIncidentId(e.target.value)}
          >
            <option value="">Select Incident...</option>
            {(incidentsQuery.data?.incidents ?? []).map((i) => (
              <option key={i.id} value={i.id}>
                {i.incident_number} — {i.primary_service} ({i.status})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!launchIncidentId || startMutation.isPending}
            onClick={() => startMutation.mutate()}
          >
            {startMutation.isPending ? "Launching..." : "Start Investigation"}
          </button>
          <StaleDataBanner updatedAt={listQuery.dataUpdatedAt} isFetching={listQuery.isFetching} onRefresh={() => void listQuery.refetch()} />
        </div>
      </div>

      <ErrorBanner error={listQuery.error || detailQuery.error || actionError} />

      <div className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Investigation Runs</h2>
          {listQuery.isLoading ? (
            <LoadingState />
          ) : (listQuery.data?.investigations ?? []).length === 0 ? (
            <EmptyState message="No AI investigations launched yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID / Thread</th>
                    <th>Status</th>
                    <th>Decision</th>
                    <th>Model</th>
                  </tr>
                </thead>
                <tbody>
                  {(listQuery.data?.investigations ?? []).map((inv) => (
                    <tr
                      key={inv.id}
                      onClick={() => setSelectedId(inv.id)}
                      style={{
                        cursor: "pointer",
                        background: selectedId === inv.id ? "rgba(56,189,248,0.1)" : undefined,
                      }}
                    >
                      <td className="mono small">{inv.id.slice(0, 8)}</td>
                      <td>
                        <StatusBadge value={inv.status} />
                      </td>
                      <td className="small">{inv.decision ?? "IN_PROGRESS"}</td>
                      <td className="mono small">{inv.model_used}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card stack">
          {!detail ? (
            <EmptyState message="Select an investigation run to inspect its LangGraph workflow & findings." />
          ) : (
            <>
              <div className="card-header" style={{ marginBottom: 0 }}>
                <div>
                  <h2 className="card-title">Workflow Execution ({detail.id.slice(0, 8)})</h2>
                  <div className="small muted">
                    Checkpoints: {graphQuery.data?.checkpoints_persisted ?? 0} • Retries: {detail.retry_count}
                  </div>
                </div>
                <div className="toolbar">
                  <StatusBadge value={detail.status} />
                  {(detail.status === "FAILED" || detail.status === "CANCELLED" || detail.status === "INCONCLUSIVE") && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={resumeMutation.isPending}
                      onClick={() => resumeMutation.mutate(detail.id)}
                    >
                      Resume
                    </button>
                  )}
                  {(detail.status === "RUNNING" || detail.status === "PENDING") && (
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={cancelMutation.isPending}
                      onClick={() => cancelMutation.mutate(detail.id)}
                    >
                      Cancel
                    </button>
                  )}
                </div>
              </div>

              <div className="workflow-strip" aria-label="LangGraph Workflow Stages">
                {WORKFLOW_STAGES.map((st, idx) => {
                  const done = executedNodes.has(st.key) || (st.key === "metrics_agent" && (executedNodes.has("log_agent") || executedNodes.has("trace_agent")));
                  return (
                    <span key={st.key} style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem" }}>
                      <span className={`workflow-node ${done ? "done" : detail.status === "RUNNING" ? "active" : ""}`}>
                        {st.label}
                      </span>
                      {idx < WORKFLOW_STAGES.length - 1 && <span className="muted">→</span>}
                    </span>
                  );
                })}
                <span className="muted">→</span>
                <StatusBadge value={detail.decision ?? detail.status} />
              </div>

              {detail.error_details && (
                <div className="state-panel state-error small">
                  <strong>Execution Fault Recorded:</strong> {detail.error_details}
                </div>
              )}

              <div className="divider" />
              <div className="small">
                <strong>Selected Root-Cause Hypothesis:</strong>{" "}
                {selectedRca ? (
                  <div className="state-panel stack" style={{ marginTop: "0.4rem" }}>
                    <div>{String(selectedRca.root_cause_description ?? "No root cause description")}</div>
                    <div className="muted">
                      Service: <span className="mono">{String(selectedRca.affected_service ?? "unknown")}</span> • Confidence:{" "}
                      {selectedRca.confidence_score != null ? `${(Number(selectedRca.confidence_score) * 100).toFixed(0)}%` : "N/A"} • Supporting Evidence:{" "}
                      <span className="mono">
                        {Array.isArray(selectedRca.supporting_evidence_ids)
                          ? selectedRca.supporting_evidence_ids.join(", ") || "none"
                          : "none"}
                      </span>
                    </div>
                  </div>
                ) : (
                  <span className="muted">None accepted — check Critic verdict or missing evidence.</span>
                )}
              </div>

              {critic && (
                <div className="state-panel stack">
                  <div className="toolbar" style={{ justifyContent: "space-between" }}>
                    <strong className="small">Critic Verification Outcome</strong>
                    <StatusBadge value={String(critic.decision ?? "UNKNOWN")} />
                  </div>
                  <div className="small">{String(critic.rationale ?? "")}</div>
                </div>
              )}

              {triagePlan && (
                <div className="state-panel stack">
                  <strong className="small">Triage Plan Summary</strong>
                  <div className="small muted">{String(triagePlan.incident_summary ?? "")}</div>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {detail && (
        <div className="card stack">
          <h2 className="card-title">Agent Execution Audit History</h2>
          {(agentsQuery.data ?? []).length === 0 ? (
            <EmptyState message="No specialist agent executions recorded yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Status</th>
                    <th>Duration (ms)</th>
                    <th>Model</th>
                    <th>Tokens (In / Out)</th>
                    <th>Evidence Refs</th>
                  </tr>
                </thead>
                <tbody>
                  {(agentsQuery.data ?? []).map((ag) => (
                    <tr key={ag.id}>
                      <td className="mono">{ag.agent_name}</td>
                      <td>
                        <StatusBadge value={ag.status} />
                      </td>
                      <td className="mono">{ag.duration_ms.toFixed(1)}</td>
                      <td className="mono small">{ag.model_used}</td>
                      <td className="mono small">
                        {ag.input_tokens ?? "—"} / {ag.output_tokens ?? "—"}
                      </td>
                      <td className="mono small">{ag.evidence_ids.length}</td>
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
