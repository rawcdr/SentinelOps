import type {
  AgentExecutionSchema,
  AuditEventSchema,
  DetectionSignal,
  DetectionStatistics,
  HealthResponse,
  IncidentDetail,
  IncidentStatistics,
  PaginatedEvidenceResponse,
  PaginatedIncidentsResponse,
  PaginatedInvestigationsResponse,
  PaginatedPlansResponse,
  PaginatedTimelineResponse,
  PaginatedVerificationsResponse,
  PlatformHealthResponse,
  PrincipalInfo,
  RecoveryDecisionSchema,
  RecoveryObservationSchema,
  RecoveryStatistics,
  RecoveryVerificationDetail,
  RemediationPlanDetail,
  RemediationStatistics,
  ServiceDependenciesResponse,
  ServiceHealthReport,
  ServiceSchema,
  SLOPolicyConfig,
  TelemetryLogEntry,
  TelemetryMetricSample,
  TelemetryTraceEntry,
  InvestigationDetail,
  InvestigationGraphResponse,
} from "../types/api";

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }

  get isUnauthenticated(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }
}

export interface AuthCredentials {
  bearerToken: string;
  apiKey: string;
}

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "";

let _credProvider: () => AuthCredentials = () => ({ bearerToken: "", apiKey: "" });

export function setApiCredentialProvider(provider: () => AuthCredentials): void {
  _credProvider = provider;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") {
      qs.set(k, String(v));
    }
  }
  const s = qs.toString();
  return s ? `?${s}` : "";
}

async function requestJson<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PATCH";
    body?: unknown;
    signal?: AbortSignal;
    bearerOverride?: string;
  } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const maxAttempts = method === "GET" ? 2 : 1;
  let attempt = 0;

  while (attempt < maxAttempts) {
    attempt += 1;
    const creds = _credProvider();
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    const bearer = options.bearerOverride ?? creds.bearerToken;
    if (bearer) {
      headers.Authorization = `Bearer ${bearer}`;
    }
    if (creds.apiKey) {
      headers["X-API-Key"] = creds.apiKey;
    }
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    try {
      const resp = await fetch(`${API_BASE}${path}`, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: options.signal,
      });

      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const parsed = (await resp.json()) as { detail?: unknown };
          if (typeof parsed.detail === "string") {
            detail = parsed.detail;
          } else if (parsed.detail && typeof parsed.detail === "object") {
            detail = JSON.stringify(parsed.detail);
          }
        } catch {
          // ignore non-JSON error body
        }
        if (method === "GET" && resp.status >= 502 && attempt < maxAttempts) {
          await new Promise((r) => setTimeout(r, 200));
          continue;
        }
        throw new ApiError(resp.status, detail);
      }

      return (await resp.json()) as T;
    } catch (err) {
      if (err instanceof ApiError) {
        throw err;
      }
      if (err instanceof DOMException && err.name === "AbortError") {
        throw err;
      }
      if (attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, 200));
        continue;
      }
      throw new ApiError(0, err instanceof Error ? err.message : "Network error reaching backend");
    }
  }

  throw new ApiError(0, "Request failed after retry");
}

export const sentinelApi = {
  // Core & Auth Introspection
  getHealth: (signal?: AbortSignal) => requestJson<HealthResponse>("/health", { signal }),
  getPrincipal: (bearerToken: string, signal?: AbortSignal) =>
    requestJson<PrincipalInfo>("/api/v1/auth/me", { signal, bearerOverride: bearerToken }),

  // Platform Health & Observability
  getPlatformHealth: (signal?: AbortSignal) =>
    requestJson<PlatformHealthResponse>("/api/v1/platform/health", { signal }),
  getTelemetryOverview: (signal?: AbortSignal) =>
    requestJson<{
      checked_at: string;
      sources: Record<string, string>;
      ingestion_stats: Record<string, unknown>;
      backend_metrics: { metric_name: string; labels: Record<string, string>; value: number; type: string }[];
    }>("/api/v1/telemetry/overview", { signal }),
  getTelemetryMetrics: (
    params: { service_name?: string; metric_name?: string; limit?: number } = {},
    signal?: AbortSignal,
  ) =>
    requestJson<{
      prometheus_status: string;
      source_mode: string;
      count: number;
      samples: TelemetryMetricSample[];
      backend_metrics: { metric_name: string; labels: Record<string, string>; value: number; type: string }[];
    }>(`/api/v1/telemetry/metrics${buildQuery(params)}`, { signal }),
  getTelemetryLogs: (
    params: { service_name?: string; severity?: string; search?: string; limit?: number } = {},
    signal?: AbortSignal,
  ) =>
    requestJson<{ loki_status: string; source_mode: string; count: number; logs: TelemetryLogEntry[] }>(
      `/api/v1/telemetry/logs${buildQuery(params)}`,
      { signal },
    ),
  getTelemetryTraces: (
    params: { service_name?: string; trace_id?: string; limit?: number } = {},
    signal?: AbortSignal,
  ) =>
    requestJson<{ tempo_status: string; source_mode: string; count: number; traces: TelemetryTraceEntry[] }>(
      `/api/v1/telemetry/traces${buildQuery(params)}`,
      { signal },
    ),

  // Detection & Signals
  getDetectionStats: (signal?: AbortSignal) =>
    requestJson<DetectionStatistics>("/api/v1/detection/statistics", { signal }),
  getDetectionSignals: (
    params: { service_name?: string; severity?: string; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ) =>
    requestJson<{ total: number; count: number; signals: DetectionSignal[] }>(
      `/api/v1/detection/signals${buildQuery(params)}`,
      { signal },
    ),

  // Incidents (Phase 04)
  getIncidentStats: (signal?: AbortSignal) =>
    requestJson<IncidentStatistics>("/api/v1/incidents/statistics", { signal }),
  listIncidents: (
    params: {
      status?: string;
      severity?: string;
      service?: string;
      start_time?: string;
      end_time?: string;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ) => requestJson<PaginatedIncidentsResponse>(`/api/v1/incidents/${buildQuery(params)}`, { signal }),
  getIncident: (id: string, signal?: AbortSignal) =>
    requestJson<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`, { signal }),
  getIncidentTimeline: (id: string, signal?: AbortSignal) =>
    requestJson<PaginatedTimelineResponse>(`/api/v1/incidents/${encodeURIComponent(id)}/timeline`, { signal }),
  getIncidentEvidence: (id: string, signal?: AbortSignal) =>
    requestJson<PaginatedEvidenceResponse>(`/api/v1/incidents/${encodeURIComponent(id)}/evidence`, { signal }),
  getIncidentSignals: (id: string, signal?: AbortSignal) =>
    requestJson<PaginatedEvidenceResponse>(`/api/v1/incidents/${encodeURIComponent(id)}/signals`, { signal }),
  transitionIncident: (
    id: string,
    action: "acknowledge" | "investigate" | "resolve" | "close" | "reopen",
    body: { actor: string; reason: string },
  ) =>
    requestJson(`/api/v1/incidents/${encodeURIComponent(id)}/${action}`, {
      method: "POST",
      body,
    }),

  // Services & Topology (Phase 04)
  listServices: (signal?: AbortSignal) =>
    requestJson<{ total: number; count: number; services: ServiceSchema[] }>("/api/v1/services/", { signal }),
  getServiceDependencies: (id: string, signal?: AbortSignal) =>
    requestJson<ServiceDependenciesResponse>(`/api/v1/services/${encodeURIComponent(id)}/dependencies`, { signal }),

  // Investigations (Phase 05)
  listInvestigations: (
    params: { incident_id?: string; status?: string; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ) => requestJson<PaginatedInvestigationsResponse>(`/api/v1/investigations/${buildQuery(params)}`, { signal }),
  getInvestigation: (id: string, signal?: AbortSignal) =>
    requestJson<InvestigationDetail>(`/api/v1/investigations/${encodeURIComponent(id)}`, { signal }),
  getInvestigationGraph: (id: string, signal?: AbortSignal) =>
    requestJson<InvestigationGraphResponse>(`/api/v1/investigations/${encodeURIComponent(id)}/graph`, { signal }),
  getInvestigationAgents: (id: string, signal?: AbortSignal) =>
    requestJson<AgentExecutionSchema[]>(`/api/v1/investigations/${encodeURIComponent(id)}/agents`, { signal }),
  startInvestigation: (body: { incident_id: string; focus_notes?: string }) =>
    requestJson("/api/v1/investigations/", { method: "POST", body }),
  resumeInvestigation: (id: string, reason = "Resumed from Command Center") =>
    requestJson(`/api/v1/investigations/${encodeURIComponent(id)}/resume`, { method: "POST", body: { reason } }),
  cancelInvestigation: (id: string) =>
    requestJson(`/api/v1/investigations/${encodeURIComponent(id)}/cancel`, { method: "POST" }),

  // Remediations (Phase 06 RBAC)
  getRemediationStats: (signal?: AbortSignal) =>
    requestJson<RemediationStatistics>("/api/v1/remediations/statistics", { signal }),
  listRemediations: (
    params: { incident_id?: string; status?: string; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ) => requestJson<PaginatedPlansResponse>(`/api/v1/remediations/${buildQuery(params)}`, { signal }),
  getRemediation: (id: string, signal?: AbortSignal) =>
    requestJson<RemediationPlanDetail>(`/api/v1/remediations/${encodeURIComponent(id)}`, { signal }),
  getRemediationAudit: (id: string, signal?: AbortSignal) =>
    requestJson<AuditEventSchema[]>(`/api/v1/remediations/${encodeURIComponent(id)}/audit`, { signal }),
  proposeFromInvestigation: (investigation_id: string) =>
    requestJson("/api/v1/remediations/from-investigation", { method: "POST", body: { investigation_id } }),
  evaluateRemediation: (id: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/evaluate`, { method: "POST" }),
  requestApproval: (id: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/request-approval`, { method: "POST", body: {} }),
  approveRemediation: (id: string, reason: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/approve`, { method: "POST", body: { reason } }),
  rejectRemediation: (id: string, reason: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/reject`, { method: "POST", body: { reason } }),
  executeRemediation: (id: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/execute`, { method: "POST", body: {} }),
  cancelRemediation: (id: string, reason: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/cancel`, { method: "POST", body: { reason } }),
  rollbackRemediation: (id: string, reason: string) =>
    requestJson(`/api/v1/remediations/${encodeURIComponent(id)}/rollback`, { method: "POST", body: { reason } }),

  // Recovery Verification (Phase 07 RBAC)
  getRecoveryStats: (signal?: AbortSignal) =>
    requestJson<RecoveryStatistics>("/api/v1/recovery/statistics", { signal }),
  getRecoverySlos: (signal?: AbortSignal) =>
    requestJson<SLOPolicyConfig>("/api/v1/recovery/slos", { signal }),
  listVerifications: (
    params: { incident_id?: string; status?: string; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ) => requestJson<PaginatedVerificationsResponse>(`/api/v1/recovery/${buildQuery(params)}`, { signal }),
  getVerification: (id: string, signal?: AbortSignal) =>
    requestJson<RecoveryVerificationDetail>(`/api/v1/recovery/${encodeURIComponent(id)}`, { signal }),
  getVerificationObservations: (id: string, signal?: AbortSignal) =>
    requestJson<RecoveryObservationSchema[]>(`/api/v1/recovery/${encodeURIComponent(id)}/observations`, { signal }),
  getVerificationDecisions: (id: string, signal?: AbortSignal) =>
    requestJson<RecoveryDecisionSchema[]>(`/api/v1/recovery/${encodeURIComponent(id)}/decision`, { signal }),
  getServiceHealth: (serviceName: string, signal?: AbortSignal) =>
    requestJson<ServiceHealthReport>(`/api/v1/recovery/services/${encodeURIComponent(serviceName)}/health`, {
      signal,
    }),
  triggerRecoveryVerification: (body: {
    incident_id: string;
    remediation_id?: string | null;
    execution_id?: string | null;
  }) => requestJson<RecoveryVerificationDetail>("/api/v1/recovery/", { method: "POST", body }),
  retryVerification: (id: string, reason: string) =>
    requestJson<RecoveryVerificationDetail>(`/api/v1/recovery/${encodeURIComponent(id)}/retry`, {
      method: "POST",
      body: { reason },
    }),
  cancelVerification: (id: string, reason: string) =>
    requestJson(`/api/v1/recovery/${encodeURIComponent(id)}/cancel`, {
      method: "POST",
      body: { reason },
    }),
};
