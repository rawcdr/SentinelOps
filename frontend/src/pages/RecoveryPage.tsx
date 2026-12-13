import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

export function RecoveryPage() {
  const { principal, hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState("");
  const [actionError, setActionError] = useState<unknown>(null);

  const listQuery = useQuery({
    queryKey: ["recovery-verifications", principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.listVerifications({ limit: 40 }, signal),
    enabled: Boolean(principal),
    staleTime: 10_000,
  });

  const sloQuery = useQuery({
    queryKey: ["recovery-slos", principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.getRecoverySlos(signal),
    enabled: Boolean(principal),
    staleTime: 60_000,
  });

  useEffect(() => {
    if (!selectedId && (listQuery.data?.verifications ?? []).length > 0) {
      setSelectedId(listQuery.data!.verifications[0].id);
    }
  }, [listQuery.data, selectedId]);

  const detailQuery = useQuery({
    queryKey: ["recovery-detail", selectedId, principal?.actor_id],
    queryFn: ({ signal }) => sentinelApi.getVerification(selectedId, signal),
    enabled: Boolean(selectedId && principal),
  });

  const retryMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.retryVerification(id, "Operator requested fresh recovery check"),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ["recovery-verifications"] });
      void queryClient.invalidateQueries({ queryKey: ["recovery-detail", selectedId] });
    },
    onError: (err) => setActionError(err),
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.cancelVerification(id, "Cancelled from Recovery Console"),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ["recovery-verifications"] });
      void queryClient.invalidateQueries({ queryKey: ["recovery-detail", selectedId] });
    },
    onError: (err) => setActionError(err),
  });

  if (!principal) {
    return (
      <div className="stack">
        <h1 className="page-title">Independent Recovery Verification</h1>
        <div className="state-panel state-warn" role="alert">
          <strong>Authentication Required:</strong> Recovery verifications, multi-signal observations, and SLO checks
          require server-side Bearer authentication.
        </div>
      </div>
    );
  }

  const canVerify = hasPermission("recovery:verify");
  const canCancel = hasPermission("recovery:cancel");
  const detail = detailQuery.data;

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Independent Recovery Verification</h1>
          <p className="page-subtitle">
            Deterministic Health, Metrics, Logs, Traces &amp; SLO checks. Remediation execution success NEVER implies
            recovery.
          </p>
        </div>
        <StaleDataBanner updatedAt={listQuery.dataUpdatedAt} isFetching={listQuery.isFetching} onRefresh={() => void listQuery.refetch()} />
      </div>

      {sloQuery.data && (
        <div className="card">
          <div className="card-header" style={{ marginBottom: "0.4rem" }}>
            <h2 className="card-title">Configured SLO Targets ({sloQuery.data.policy_id})</h2>
            <span className="small muted">Min Samples: {sloQuery.data.min_samples}</span>
          </div>
          <div className="toolbar small">
            <span>Availability ≥ {(sloQuery.data.availability_target * 100).toFixed(1)}%</span>
            <span>•</span>
            <span>P95 Latency ≤ {sloQuery.data.p95_latency_ms} ms</span>
            <span>•</span>
            <span>HTTP 5xx ≤ {(sloQuery.data.error_rate_target * 100).toFixed(1)}%</span>
            <span>•</span>
            <span>CPU ≤ {sloQuery.data.cpu_utilization_max}%</span>
            <span>•</span>
            <span>Memory ≤ {sloQuery.data.memory_utilization_max}%</span>
          </div>
        </div>
      )}

      <ErrorBanner error={listQuery.error || detailQuery.error || actionError} />

      <div className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Verification Runs ({listQuery.data?.total ?? 0})</h2>
          {listQuery.isLoading ? (
            <LoadingState />
          ) : (listQuery.data?.verifications ?? []).length === 0 ? (
            <EmptyState message="No independent recovery verifications executed yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Verification</th>
                    <th>Services</th>
                    <th>Decision Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(listQuery.data?.verifications ?? []).map((v) => (
                    <tr
                      key={v.id}
                      onClick={() => setSelectedId(v.id)}
                      style={{
                        cursor: "pointer",
                        background: selectedId === v.id ? "rgba(56,189,248,0.1)" : undefined,
                      }}
                    >
                      <td className="mono small">
                        {v.id.slice(0, 8)}
                        <div className="muted">Exec: {v.execution_id ? v.execution_id.slice(0, 8) : "None"}</div>
                      </td>
                      <td className="mono small">{v.affected_services.join(", ")}</td>
                      <td>
                        <StatusBadge value={v.status} />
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
            <EmptyState message="Select a recovery verification to inspect observations and append-only decision history." />
          ) : (
            <>
              <div className="card-header" style={{ marginBottom: 0 }}>
                <div>
                  <h2 className="card-title">Verification {detail.id.slice(0, 8)}</h2>
                  <div className="small muted">
                    Execution Linked: <span className="mono">{detail.execution_id ?? "None"}</span> • Baseline:{" "}
                    <span className="mono">{detail.baseline_id ? detail.baseline_id.slice(0, 8) : "None"}</span>
                  </div>
                </div>
                <StatusBadge value={detail.status} />
              </div>

              <div className="state-panel small">
                <strong>Deterministic Reason:</strong> {detail.decision_reason}
              </div>

              <div className="toolbar">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!canVerify || retryMutation.isPending || detail.status === "CANCELLED"}
                  onClick={() => retryMutation.mutate(detail.id)}
                >
                  Re-Evaluate Recovery
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={!canCancel || cancelMutation.isPending || detail.status === "RECOVERED" || detail.status === "CANCELLED"}
                  onClick={() => cancelMutation.mutate(detail.id)}
                >
                  Cancel Verification
                </button>
              </div>

              <div className="divider" />
              <div className="small">
                <strong>Append-Only Decision History ({detail.decisions.length}):</strong>
              </div>
              {detail.decisions.map((d) => (
                <div key={d.id} className="state-panel stack">
                  <div className="toolbar" style={{ justifyContent: "space-between" }}>
                    <StatusBadge value={d.status} />
                    <span className="mono small muted">{d.evaluated_at.slice(0, 19).replace("T", " ")}</span>
                  </div>
                  <div className="small">{d.decision_reason}</div>
                </div>
              ))}
            </>
          )}
        </div>
      </div>

      {detail && (
        <div className="card stack">
          <h2 className="card-title">Multi-Signal Post-Remediation Observations ({detail.observations.length})</h2>
          {detail.observations.length === 0 ? (
            <EmptyState message="No observations recorded (telemetry unavailable or window timed out cleanly)." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Service</th>
                    <th>Check / Metric</th>
                    <th>Observed vs Threshold</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.observations.map((o) => (
                    <tr key={o.id}>
                      <td className="mono small">{o.source_type}</td>
                      <td className="mono small">{o.service_name}</td>
                      <td className="mono small">{o.metric_name}</td>
                      <td className="mono small">
                        {o.observed_value ?? "N/A"} / {o.threshold ?? "N/A"}
                      </td>
                      <td>
                        <StatusBadge value={o.status} />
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
