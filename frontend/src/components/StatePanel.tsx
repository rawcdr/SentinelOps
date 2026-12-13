import { ApiError } from "../api/client";

export function LoadingState({ message = "Loading live data..." }: { message?: string }) {
  return <div className="state-panel muted">{message}</div>;
}

export function EmptyState({ message }: { message: string }) {
  return <div className="state-panel muted">{message}</div>;
}

export function StaleDataBanner({
  updatedAt,
  isFetching,
  onRefresh,
}: {
  updatedAt?: number;
  isFetching?: boolean;
  onRefresh?: () => void;
}) {
  const ageSec = updatedAt ? Math.max(0, Math.round((Date.now() - updatedAt) / 1000)) : null;
  const stale = ageSec !== null && ageSec > 60;
  return (
    <div className="toolbar small muted" data-testid="freshness-indicator">
      <span>
        {updatedAt ? `Last synced ${ageSec}s ago` : "Not yet synced"}
        {stale ? " (stale)" : ""}
      </span>
      {stale && <span className="badge badge-warn">STALE DATA</span>}
      {onRefresh && (
        <button type="button" className="btn" onClick={onRefresh} disabled={isFetching}>
          {isFetching ? "Refreshing..." : "Refresh"}
        </button>
      )}
    </div>
  );
}

export function ErrorBanner({ error }: { error: unknown }) {
  if (!error) {
    return null;
  }
  if (error instanceof ApiError) {
    if (error.isUnauthenticated) {
      return (
        <div className="state-panel state-warn" role="alert">
          <strong>Authentication Required (HTTP 401):</strong> {error.detail}. Connect a valid Bearer credential in the
          header bar above.
        </div>
      );
    }
    if (error.isForbidden) {
      return (
        <div className="state-panel state-warn" role="alert">
          <strong>Permission Denied by Backend RBAC (HTTP 403):</strong> {error.detail}
        </div>
      );
    }
    return (
      <div className="state-panel state-error" role="alert">
        <strong>Backend Error ({error.status || "Network"}):</strong> {error.detail}
      </div>
    );
  }
  return (
    <div className="state-panel state-error" role="alert">
      <strong>Unexpected Error:</strong> {error instanceof Error ? error.message : String(error)}
    </div>
  );
}
