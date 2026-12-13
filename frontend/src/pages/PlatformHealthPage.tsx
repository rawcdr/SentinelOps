import { useQuery } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

export function PlatformHealthPage() {
  const healthQuery = useQuery({
    queryKey: ["platform-health-full"],
    queryFn: ({ signal }) => sentinelApi.getPlatformHealth(signal),
    staleTime: 15_000,
  });

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Platform Health &amp; Failure Isolation</h1>
          <p className="page-subtitle">Real-time dependency probes across Core, Messaging, AI Runtime, Observability &amp; SRE Subsystems</p>
        </div>
        <StaleDataBanner updatedAt={healthQuery.dataUpdatedAt} isFetching={healthQuery.isFetching} onRefresh={() => void healthQuery.refetch()} />
      </div>

      <ErrorBanner error={healthQuery.error} />

      {healthQuery.isLoading ? (
        <LoadingState message="Probing platform subsystems..." />
      ) : !healthQuery.data ? (
        <EmptyState message="Platform health snapshot unavailable." />
      ) : (
        <>
          <div className="state-panel small" data-testid="isolation-invariant-banner">
            <strong>Failure Isolation Invariant:</strong> {healthQuery.data.isolation_note}
          </div>

          <section className="grid-3">
            {(healthQuery.data.components ?? []).map((comp) => (
              <div key={comp.component} className="card stack">
                <div className="toolbar" style={{ justifyContent: "space-between" }}>
                  <span className="card-title">{comp.component}</span>
                  <StatusBadge value={comp.status} />
                </div>
                <div className="small muted">Category: {comp.category}</div>
                <div className="small">{comp.detail}</div>
              </div>
            ))}
          </section>
        </>
      )}
    </div>
  );
}
