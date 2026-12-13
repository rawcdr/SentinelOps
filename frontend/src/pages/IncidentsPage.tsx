import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

const SEVERITY_ORDER: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

export function IncidentsPage() {
  const { principal } = useAuth();
  const queryClient = useQueryClient();

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [serviceFilter, setServiceFilter] = useState("");
  const [sortBy, setSortBy] = useState<"newest" | "oldest" | "severity">("newest");
  const [offset, setOffset] = useState(0);
  const [actionError, setActionError] = useState<unknown>(null);
  const limit = 20;

  const query = useQuery({
    queryKey: ["incidents", statusFilter, severityFilter, serviceFilter, offset],
    queryFn: ({ signal }) =>
      sentinelApi.listIncidents(
        {
          status: statusFilter || undefined,
          severity: severityFilter || undefined,
          service: serviceFilter || undefined,
          limit,
          offset,
        },
        signal,
      ),
    staleTime: 10_000,
  });

  const servicesQuery = useQuery({
    queryKey: ["services-filter"],
    queryFn: ({ signal }) => sentinelApi.listServices(signal),
    staleTime: 60_000,
  });

  const transitionMutation = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "acknowledge" | "investigate" | "resolve" | "reopen" }) =>
      sentinelApi.transitionIncident(id, action, {
        actor: principal?.actor_id ?? "command-center-operator",
        reason: `Lifecycle action '${action}' triggered from Incidents view`,
      }),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
    },
    onError: (err) => setActionError(err),
  });

  const visibleIncidents = useMemo(() => {
    const raw = query.data?.incidents ?? [];
    const term = search.trim().toLowerCase();
    const filtered = term
      ? raw.filter(
          (i) =>
            i.incident_number.toLowerCase().includes(term) ||
            i.title.toLowerCase().includes(term) ||
            i.description.toLowerCase().includes(term) ||
            i.primary_service.toLowerCase().includes(term),
        )
      : raw;

    return [...filtered].sort((a, b) => {
      if (sortBy === "severity") {
        return (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
      }
      if (sortBy === "oldest") {
        return a.created_at.localeCompare(b.created_at);
      }
      return b.created_at.localeCompare(a.created_at);
    });
  }, [query.data, search, sortBy]);

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Incident Management</h1>
          <p className="page-subtitle">Filter, triage, inspect, and transition authoritative incidents</p>
        </div>
        <StaleDataBanner updatedAt={query.dataUpdatedAt} isFetching={query.isFetching} onRefresh={() => void query.refetch()} />
      </div>

      <div className="card">
        <div className="toolbar">
          <input
            type="search"
            className="input"
            placeholder="Search ID, title, or service..."
            aria-label="Search incidents"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ minWidth: 220 }}
          />
          <select
            className="select"
            aria-label="Filter by Status"
            value={statusFilter}
            onChange={(e) => {
              setOffset(0);
              setStatusFilter(e.target.value);
            }}
          >
            <option value="">All Statuses</option>
            {["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "MITIGATING", "RESOLVED", "CLOSED", "REOPENED"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            className="select"
            aria-label="Filter by Severity"
            value={severityFilter}
            onChange={(e) => {
              setOffset(0);
              setSeverityFilter(e.target.value);
            }}
          >
            <option value="">All Severities</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            className="select"
            aria-label="Filter by Service"
            value={serviceFilter}
            onChange={(e) => {
              setOffset(0);
              setServiceFilter(e.target.value);
            }}
          >
            <option value="">All Services</option>
            {(servicesQuery.data?.services ?? []).map((svc) => (
              <option key={svc.id} value={svc.service_name}>
                {svc.service_name}
              </option>
            ))}
          </select>
          <select
            className="select"
            aria-label="Sort Incidents"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as "newest" | "oldest" | "severity")}
          >
            <option value="newest">Sort: Newest</option>
            <option value="oldest">Sort: Oldest</option>
            <option value="severity">Sort: Severity</option>
          </select>
        </div>
      </div>

      <ErrorBanner error={query.error || actionError} />

      <div className="card">
        {query.isLoading ? (
          <LoadingState message="Loading incidents..." />
        ) : visibleIncidents.length === 0 ? (
          <EmptyState message="No incidents matched the current filters." />
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID / Title</th>
                    <th>Severity</th>
                    <th>Confidence</th>
                    <th>Service</th>
                    <th>Status</th>
                    <th>Updated (UTC)</th>
                    <th>Lifecycle Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleIncidents.map((inc) => (
                    <tr key={inc.id}>
                      <td>
                        <Link to={`/incidents/${inc.id}`} className="mono">
                          {inc.incident_number}
                        </Link>
                        <div className="small">{inc.title}</div>
                        <div className="small muted">{inc.description}</div>
                      </td>
                      <td>
                        <StatusBadge value={inc.severity} />
                      </td>
                      <td className="mono">{inc.confidence != null ? `${(inc.confidence * 100).toFixed(0)}%` : "N/A"}</td>
                      <td className="mono">{inc.primary_service}</td>
                      <td>
                        <StatusBadge value={inc.status} />
                      </td>
                      <td className="small mono muted">{inc.updated_at.slice(0, 19).replace("T", " ")}</td>
                      <td>
                        <div className="toolbar">
                          {(inc.status === "OPEN" || inc.status === "REOPENED") && (
                            <button
                              type="button"
                              className="btn btn-primary"
                              disabled={transitionMutation.isPending}
                              onClick={() => transitionMutation.mutate({ id: inc.id, action: "acknowledge" })}
                            >
                              Acknowledge
                            </button>
                          )}
                          {(inc.status === "OPEN" || inc.status === "ACKNOWLEDGED" || inc.status === "REOPENED") && (
                            <button
                              type="button"
                              className="btn"
                              disabled={transitionMutation.isPending}
                              onClick={() => transitionMutation.mutate({ id: inc.id, action: "investigate" })}
                            >
                              Investigate
                            </button>
                          )}
                          {(inc.status === "RESOLVED" || inc.status === "CLOSED") && (
                            <button
                              type="button"
                              className="btn btn-danger"
                              disabled={transitionMutation.isPending}
                              onClick={() => transitionMutation.mutate({ id: inc.id, action: "reopen" })}
                            >
                              Reopen
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="divider" />
            <div className="toolbar" style={{ justifyContent: "space-between" }}>
              <span className="small muted">
                Showing {visibleIncidents.length} of {query.data?.total ?? 0} total
              </span>
              <div className="toolbar">
                <button
                  type="button"
                  className="btn"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={query.data?.next_offset === null || query.data?.next_offset === undefined}
                  onClick={() => setOffset(offset + limit)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
