import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

export function RemediationsPage() {
  const { principal, hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState("");
  const [proposalInvId, setProposalInvId] = useState("");
  const [reasonText, setReasonText] = useState("Verified against deterministic policy and evidence");
  const [actionError, setActionError] = useState<unknown>(null);

  const listQuery = useQuery({
    queryKey: ["remediations-list", principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.listRemediations({ limit: 40 }, signal),
    enabled: Boolean(principal),
    staleTime: 10_000,
  });

  const invQuery = useQuery({
    queryKey: ["remediations-accepted-invs"],
    queryFn: ({ signal }) => sentinelApi.listInvestigations({ status: "ACCEPTED", limit: 25 }, signal),
    enabled: Boolean(principal),
    staleTime: 30_000,
  });

  useEffect(() => {
    if (!selectedId && (listQuery.data?.plans ?? []).length > 0) {
      setSelectedId(listQuery.data!.plans[0].id);
    }
  }, [listQuery.data, selectedId]);

  const detailQuery = useQuery({
    queryKey: ["remediation-detail", selectedId, principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.getRemediation(selectedId, signal),
    enabled: Boolean(selectedId && principal),
  });

  const auditQuery = useQuery({
    queryKey: ["remediation-audit", selectedId, principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.getRemediationAudit(selectedId, signal),
    enabled: Boolean(selectedId && principal),
  });

  const runMutation = (fn: () => Promise<unknown>) =>
    fn()
      .then(() => {
        setActionError(null);
        void queryClient.invalidateQueries({ queryKey: ["remediations-list"] });
        void queryClient.invalidateQueries({ queryKey: ["remediation-detail", selectedId] });
        void queryClient.invalidateQueries({ queryKey: ["remediation-audit", selectedId] });
      })
      .catch((err) => setActionError(err));

  const proposeMutation = useMutation({
    mutationFn: () => sentinelApi.proposeFromInvestigation(proposalInvId),
    onSuccess: (created) => {
      setActionError(null);
      const id = (created as { id?: string }).id;
      if (id) {
        setSelectedId(id);
      }
      void queryClient.invalidateQueries({ queryKey: ["remediations-list"] });
    },
    onError: (err) => setActionError(err),
  });

  if (!principal) {
    return (
      <div className="stack">
        <h1 className="page-title">Remediation Governance</h1>
        <div className="state-panel state-warn" role="alert">
          <strong>Authentication Required:</strong> Remediation plans, approvals, executions, and audit trails are
          protected by server-side RBAC. Verify your Bearer Token in the top header bar.
        </div>
      </div>
    );
  }

  const canPlan = hasPermission("remediation:plan");
  const canEvaluate = hasPermission("remediation:evaluate");
  const canRequest = hasPermission("remediation:request_approval");
  const canApprove = hasPermission("remediation:approve");
  const canReject = hasPermission("remediation:reject");
  const canExecute = hasPermission("remediation:execute");
  const canRollback = hasPermission("remediation:rollback");
  const canCancel = hasPermission("remediation:cancel");

  const detail = detailQuery.data;
  const policyVerdict = (detail?.last_policy_decision ?? null) as Record<string, unknown> | null;

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Remediation Governance &amp; Approval</h1>
          <p className="page-subtitle">
            Authenticated as <span className="mono">{principal.actor_id}</span> (server role:{" "}
            <StatusBadge value={principal.role} />). Approver &amp; Executor separation strictly enforced server-side.
          </p>
        </div>

        <div className="toolbar">
          <select
            className="select"
            aria-label="Investigation to Propose From"
            value={proposalInvId}
            onChange={(e) => setProposalInvId(e.target.value)}
            disabled={!canPlan}
          >
            <option value="">Propose from Accepted Investigation...</option>
            {(invQuery.data?.investigations ?? []).map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.id.slice(0, 8)} (Incident {inv.incident_id.slice(0, 8)})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canPlan || !proposalInvId || proposeMutation.isPending}
            onClick={() => proposeMutation.mutate()}
          >
            Propose Plan
          </button>
          <StaleDataBanner updatedAt={listQuery.dataUpdatedAt} isFetching={listQuery.isFetching} onRefresh={() => void listQuery.refetch()} />
        </div>
      </div>

      {!canApprove && !canExecute && (
        <div className="state-panel small muted" data-testid="rbac-permission-notice">
          Your server-verified role (<strong>{principal.role}</strong>) has read-only or planning scope; approval and
          execution actions are blocked by server RBAC.
        </div>
      )}

      <ErrorBanner error={listQuery.error || detailQuery.error || actionError} />

      <div className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Remediation Plans ({listQuery.data?.total ?? 0})</h2>
          {listQuery.isLoading ? (
            <LoadingState />
          ) : (listQuery.data?.plans ?? []).length === 0 ? (
            <EmptyState message="No remediation plans proposed yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Risk</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(listQuery.data?.plans ?? []).map((p) => (
                    <tr
                      key={p.id}
                      onClick={() => setSelectedId(p.id)}
                      style={{
                        cursor: "pointer",
                        background: selectedId === p.id ? "rgba(56,189,248,0.1)" : undefined,
                      }}
                    >
                      <td className="mono small">
                        {p.proposed_action} (v{p.plan_version})
                      </td>
                      <td className="mono small">{p.target_service}</td>
                      <td>
                        <StatusBadge value={p.risk_level} />
                      </td>
                      <td>
                        <StatusBadge value={p.plan_status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card stack">
          {!detail ? (
            <EmptyState message="Select a remediation plan to inspect policy verdict, approvals, execution & rollback." />
          ) : (
            <>
              <div className="card-header" style={{ marginBottom: 0 }}>
                <div>
                  <h2 className="card-title">
                    <span className="mono">{detail.proposed_action}</span> →{" "}
                    <span className="mono">{detail.target_service}</span>
                  </h2>
                  <div className="small muted">
                    Plan v{detail.plan_version} • Hash <span className="mono">{detail.plan_hash}</span>
                  </div>
                </div>
                <StatusBadge value={detail.plan_status} />
              </div>

              <div className="small">{detail.rationale}</div>
              <div className="small muted">
                <strong>Impact:</strong> {detail.estimated_impact} • <strong>Preconditions:</strong>{" "}
                {detail.preconditions.join(", ") || "None"} • <strong>Rollback:</strong>{" "}
                {String(detail.rollback_strategy?.rollback_capable ?? false)}
              </div>

              {policyVerdict && (
                <div className="state-panel stack">
                  <div className="toolbar" style={{ justifyContent: "space-between" }}>
                    <strong className="small">Deterministic Policy Decision ({String(policyVerdict.policy_id)})</strong>
                    <StatusBadge value={policyVerdict.allowed ? "ALLOWED" : "POLICY_REJECTED"} />
                  </div>
                  <div className="small">{String(policyVerdict.rationale ?? "")}</div>
                </div>
              )}

              <div className="stack">
                <input
                  type="text"
                  className="input"
                  aria-label="Governance Reason"
                  value={reasonText}
                  onChange={(e) => setReasonText(e.target.value)}
                />
                <div className="toolbar">
                  <button
                    type="button"
                    className="btn"
                    disabled={!canEvaluate}
                    onClick={() => void runMutation(() => sentinelApi.evaluateRemediation(detail.id))}
                  >
                    Evaluate Policy
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={!canRequest}
                    onClick={() => void runMutation(() => sentinelApi.requestApproval(detail.id))}
                  >
                    Request Approval
                  </button>
                  <button
                    type="button"
                    className="btn btn-ok"
                    disabled={!canApprove}
                    title={canApprove ? "Approve plan" : "Requires server role: approver"}
                    onClick={() => void runMutation(() => sentinelApi.approveRemediation(detail.id, reasonText))}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={!canReject}
                    title={canReject ? "Reject plan" : "Requires server role: approver"}
                    onClick={() => void runMutation(() => sentinelApi.rejectRemediation(detail.id, reasonText))}
                  >
                    Reject
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!canExecute}
                    title={canExecute ? "Execute approved plan" : "Requires server role: executor"}
                    onClick={() => void runMutation(() => sentinelApi.executeRemediation(detail.id))}
                  >
                    Execute
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={!canRollback}
                    title={canRollback ? "Execute rollback" : "Requires server role: executor"}
                    onClick={() => void runMutation(() => sentinelApi.rollbackRemediation(detail.id, reasonText))}
                  >
                    Rollback
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={!canCancel}
                    onClick={() => void runMutation(() => sentinelApi.cancelRemediation(detail.id, reasonText))}
                  >
                    Cancel
                  </button>
                </div>
              </div>

              <div className="divider" />
              <div className="small">
                <strong>Approvals ({detail.approvals.length}):</strong>{" "}
                {detail.approvals.map((a) => `${a.decision} by ${a.reviewed_by ?? a.requested_by} (v${a.plan_version})`).join(" | ") ||
                  "None"}
              </div>
              <div className="small">
                <strong>Executions ({detail.executions.length}):</strong>{" "}
                {detail.executions
                  .map((ex) => `${ex.status} via ${ex.adapter_name} by ${ex.executed_by} (verified=${ex.verified_outcome})`)
                  .join(" | ") || "None"}
              </div>
              <div className="small">
                <strong>Rollbacks ({detail.rollbacks.length}):</strong>{" "}
                {detail.rollbacks.map((r) => `${r.status} by ${r.triggered_by} (verified=${r.verified})`).join(" | ") || "None"}
              </div>
            </>
          )}
        </div>
      </div>

      {detail && (
        <div className="card stack">
          <h2 className="card-title">Append-Only Remediation Audit Trail</h2>
          {(auditQuery.data ?? []).length === 0 ? (
            <EmptyState message="No audit events yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time (UTC)</th>
                    <th>Event</th>
                    <th>Actor</th>
                    <th>Transition</th>
                    <th>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {(auditQuery.data ?? []).map((ev) => (
                    <tr key={ev.id}>
                      <td className="mono small muted">{ev.timestamp.slice(11, 19)}</td>
                      <td className="mono small">{ev.event_type}</td>
                      <td className="mono small">{ev.actor}</td>
                      <td className="small">
                        {ev.previous_state ?? "—"} → {ev.new_state ?? "—"}
                      </td>
                      <td className="small">{ev.reason}</td>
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
