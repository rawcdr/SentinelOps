import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { sentinelApi } from "../api/client";
import { EmptyState, ErrorBanner, LoadingState, StaleDataBanner } from "../components/StatePanel";
import { StatusBadge } from "../components/StatusBadge";

export function ServicesPage() {
  const [selectedService, setSelectedService] = useState("");

  const servicesQuery = useQuery({
    queryKey: ["services-registry"],
    queryFn: ({ signal }) => sentinelApi.listServices(signal),
    staleTime: 30_000,
  });

  const incidentsQuery = useQuery({
    queryKey: ["services-active-incidents"],
    queryFn: ({ signal }) => sentinelApi.listIncidents({ limit: 100 }, signal),
    staleTime: 20_000,
  });

  const signalsQuery = useQuery({
    queryKey: ["services-recent-signals", selectedService],
    queryFn: ({ signal }) => sentinelApi.getDetectionSignals({ service_name: selectedService || undefined, limit: 15 }, signal),
    staleTime: 15_000,
  });

  const services = servicesQuery.data?.services ?? [];

  useEffect(() => {
    if (!selectedService && services.length > 0) {
      setSelectedService(services[0].service_name);
    }
  }, [services, selectedService]);

  const depsQuery = useQuery({
    queryKey: ["service-dependencies", selectedService],
    queryFn: ({ signal }) => sentinelApi.getServiceDependencies(selectedService, signal),
    enabled: Boolean(selectedService),
    staleTime: 30_000,
  });

  const activeByService = new Map<string, number>();
  for (const inc of incidentsQuery.data?.incidents ?? []) {
    if (!["RESOLVED", "CLOSED"].includes(inc.status)) {
      activeByService.set(inc.primary_service, (activeByService.get(inc.primary_service) ?? 0) + 1);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Services &amp; Dependency Topology</h1>
          <p className="page-subtitle">Authoritative service registry ownership, criticality &amp; dependency graph</p>
        </div>
        <StaleDataBanner updatedAt={servicesQuery.dataUpdatedAt} isFetching={servicesQuery.isFetching} onRefresh={() => void servicesQuery.refetch()} />
      </div>

      <ErrorBanner error={servicesQuery.error || depsQuery.error} />

      <div className="grid-2">
        <div className="card stack">
          <h2 className="card-title">Registered Services ({services.length})</h2>
          {servicesQuery.isLoading ? (
            <LoadingState />
          ) : services.length === 0 ? (
            <EmptyState message="No services registered in the PostgreSQL service registry." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Service</th>
                    <th>Team</th>
                    <th>Criticality</th>
                    <th>Active Incidents</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((svc) => {
                    const active = activeByService.get(svc.service_name) ?? 0;
                    return (
                      <tr
                        key={svc.id}
                        onClick={() => setSelectedService(svc.service_name)}
                        style={{
                          cursor: "pointer",
                          background: selectedService === svc.service_name ? "rgba(56,189,248,0.1)" : undefined,
                        }}
                      >
                        <td className="mono">{svc.service_name}</td>
                        <td className="small muted">{svc.team}</td>
                        <td>
                          <StatusBadge value={svc.criticality} />
                        </td>
                        <td>
                          <StatusBadge value={active > 0 ? `${active} ACTIVE` : "OK"} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card stack">
          <h2 className="card-title">Dependency Graph ({selectedService || "Select Service"})</h2>
          {!selectedService ? (
            <EmptyState message="Select a service row to render its upstream and downstream topology." />
          ) : depsQuery.isLoading ? (
            <LoadingState />
          ) : depsQuery.data ? (
            <>
              <svg viewBox="0 0 600 220" width="100%" style={{ background: "#232428", borderRadius: "0.95rem", border: "1px solid rgba(255,255,255,0.12)" }} aria-label="Service Dependency Topology Graph">
                {/* Upstream nodes on left */}
                {depsQuery.data.upstream.map((u, idx) => {
                  const y = 45 + idx * 55;
                  return (
                    <g key={u.id}>
                      <line x1="165" y1={y + 16} x2="235" y2="110" stroke="#6ab796" strokeWidth="1.8" />
                      <rect x="18" y={y} width="147" height="32" rx="10" fill="#444549" stroke="rgba(255,255,255,0.2)" />
                      <text x="91" y={y + 20} textAnchor="middle" fill="#ffffff" fontSize="11">
                        {u.source_service_name}
                      </text>
                    </g>
                  );
                })}
                {/* Center selected service */}
                <rect x="235" y="90" width="135" height="40" rx="12" fill="#ffffff" stroke="#ffa1bd" strokeWidth="2.5" />
                <text x="302" y="114" textAnchor="middle" fill="#1e1f23" fontSize="12" fontWeight="bold">
                  {depsQuery.data.service.service_name}
                </text>
                {/* Downstream nodes on right */}
                {depsQuery.data.downstream.map((d, idx) => {
                  const y = 45 + idx * 55;
                  return (
                    <g key={d.id}>
                      <line x1="370" y1="110" x2="435" y2={y + 16} stroke="#ffa1bd" strokeWidth="1.8" />
                      <rect x="435" y={y} width="147" height="32" rx="10" fill="#444549" stroke="rgba(255,255,255,0.2)" />
                      <text x="508" y={y + 20} textAnchor="middle" fill="#ffffff" fontSize="11">
                        {d.target_service_name}
                      </text>
                    </g>
                  );
                })}
              </svg>
              <div className="small muted">
                Owner: <span className="mono">{depsQuery.data.service.owner}</span> • Upstream:{" "}
                {depsQuery.data.upstream.length} • Downstream: {depsQuery.data.downstream.length}
              </div>
            </>
          ) : (
            <EmptyState message="No dependency data available." />
          )}
        </div>
      </div>

      <div className="card stack">
        <h2 className="card-title">Recent Anomaly Signals ({selectedService || "All"})</h2>
        {(signalsQuery.data?.signals ?? []).length === 0 ? (
          <EmptyState message="No anomaly signals recorded in detector buffer for this service." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Detector</th>
                  <th>Anomaly Type</th>
                  <th>Observed / Threshold</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {(signalsQuery.data?.signals ?? []).map((s) => (
                  <tr key={s.signal_id}>
                    <td className="mono small muted">{s.timestamp.slice(11, 19)}</td>
                    <td className="mono small">{s.detector_id}</td>
                    <td className="mono small">{s.anomaly_type}</td>
                    <td className="mono small">
                      {s.observed_value ?? "N/A"} / {s.threshold ?? "N/A"}
                    </td>
                    <td>
                      <StatusBadge value={s.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
