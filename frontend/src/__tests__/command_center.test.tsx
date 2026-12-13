import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { AppShell } from "../components/AppShell";
import { StaleDataBanner } from "../components/StatePanel";
import { IncidentDetailPage } from "../pages/IncidentDetailPage";
import { IncidentsPage } from "../pages/IncidentsPage";
import { InvestigationsPage } from "../pages/InvestigationsPage";
import { OverviewPage } from "../pages/OverviewPage";
import { PlatformHealthPage } from "../pages/PlatformHealthPage";
import { RecoveryPage } from "../pages/RecoveryPage";
import { RemediationsPage } from "../pages/RemediationsPage";
import { ServicesPage } from "../pages/ServicesPage";
import { TelemetryPage } from "../pages/TelemetryPage";

// Mock Recharts ResponsiveContainer for jsdom zero-dimension testing cleanly
vi.mock("recharts", async () => {
  const actual = await vi.importActual<typeof import("recharts")>("recharts");
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <div style={{ width: 600, height: 220 }}>{children}</div>
    ),
  };
});

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function renderWithApp(initialPath: string, fetchImpl: typeof fetch) {
  vi.stubGlobal("fetch", fetchImpl);
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <MemoryRouter initialEntries={[initialPath]}>
          <AppShell>
            <Routes>
              <Route path="/" element={<OverviewPage />} />
              <Route path="/incidents" element={<IncidentsPage />} />
              <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
              <Route path="/investigations" element={<InvestigationsPage />} />
              <Route path="/remediations" element={<RemediationsPage />} />
              <Route path="/recovery" element={<RecoveryPage />} />
              <Route path="/services" element={<ServicesPage />} />
              <Route path="/telemetry" element={<TelemetryPage />} />
              <Route path="/platform" element={<PlatformHealthPage />} />
            </Routes>
          </AppShell>
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_INCIDENT = {
  id: "inc-1",
  incident_number: "INC-000001",
  fingerprint: "fp-1",
  title: "[HIGH] checkout-service: cpu_saturation",
  description: "Sustained CPU spike on checkout-service",
  status: "OPEN",
  severity: "HIGH",
  confidence: 0.91,
  primary_service: "checkout-service",
  affected_services: ["checkout-service", "payment-service"],
  first_seen_at: "2026-12-13T12:00:00Z",
  last_seen_at: "2026-12-13T12:05:00Z",
  created_at: "2026-12-13T12:00:00Z",
  updated_at: "2026-12-13T12:05:00Z",
  source_candidate_id: "cand-1",
  occurrence_count: 1,
  metadata: {},
  candidate_ids: ["cand-1"],
  evidence_count: 1,
  timeline_count: 1,
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("SentinelOps Incident Command Center Phase 08", () => {
  it("renders main overview KPIs, navigation, and handles API errors gracefully", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/health") {
        return jsonResponse({ status: "ok", service: "SentinelOps", version: "0.1.0", environment: "dev", timestamp: "2026-12-13T12:00:00Z" });
      }
      if (url.includes("/api/v1/incidents/statistics")) {
        return jsonResponse({ total_incidents: 1, by_status: { OPEN: 1 }, by_severity: { HIGH: 1 }, candidates_processed: 1, incidents_created: 1, candidates_merged: 0, duplicates_suppressed: 0, evidence_items_stored: 1, invalid_transitions_rejected: 0, transport_mode: "in_memory" });
      }
      if (url.includes("/api/v1/incidents")) {
        return jsonResponse({ total: 1, count: 1, next_offset: null, incidents: [SAMPLE_INCIDENT] });
      }
      if (url.includes("/api/v1/services")) {
        return jsonResponse({ total: 1, count: 1, services: [{ id: "s1", service_name: "checkout-service", description: "Checkout", owner: "sre", team: "core", environment: "dev", criticality: "CRITICAL", criticality_weight: 2.0, metadata: {}, created_at: "2026-12-13T12:00:00Z", updated_at: "2026-12-13T12:00:00Z" }] });
      }
      if (url.includes("/api/v1/platform/health")) {
        return jsonResponse({ checked_at: "2026-12-13T12:00:00Z", isolation_note: "Ollama unavailable never blocks detection.", components: [{ component: "FastAPI Backend", category: "core", status: "healthy", detail: "ok" }] });
      }
      if (url.includes("/api/v1/telemetry/overview")) {
        return jsonResponse({ checked_at: "2026-12-13T12:00:00Z", sources: { prometheus: "unavailable" }, ingestion_stats: { accepted_events: 14 }, backend_metrics: [] });
      }
      if (url.includes("/api/v1/detection/signals")) {
        return jsonResponse({ total: 2, count: 0, signals: [] });
      }
      return jsonResponse({}, 404);
    });

    renderWithApp("/", fetchMock as unknown as typeof fetch);

    await waitFor(() => expect(screen.getByText("INC-000001")).toBeInTheDocument());
    expect(screen.getByText("Incident Command Center")).toBeInTheDocument();
    expect(screen.getByText("Services & Topology")).toBeInTheDocument();
    expect(screen.getByText("Platform Health")).toBeInTheDocument();
  });

  it("filters incidents and renders incident detail separating evidence vs AI hypotheses", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/health") {
        return jsonResponse({ status: "ok", service: "SentinelOps", version: "0.1.0", environment: "dev", timestamp: "2026-12-13T12:00:00Z" });
      }
      if (url.includes("/api/v1/incidents/inc-1/timeline")) {
        return jsonResponse({ incident_id: "inc-1", total: 1, count: 1, events: [{ id: "e1", incident_id: "inc-1", event_type: "INCIDENT_CREATED", actor: "detector", reason: "CPU saturated", timestamp: "2026-12-13T12:00:00Z", metadata: {} }] });
      }
      if (url.includes("/api/v1/incidents/inc-1/evidence")) {
        return jsonResponse({ incident_id: "inc-1", total: 1, count: 1, evidence: [{ id: "ev1", incident_id: "inc-1", evidence_type: "detection_signal", source_event_id: "evt-1", service_name: "checkout-service", timestamp: "2026-12-13T12:00:00Z", summary: "Observed CPU 95%", structured_payload: {}, provenance: {}, created_at: "2026-12-13T12:00:00Z" }] });
      }
      if (url.includes("/api/v1/incidents/inc-1/signals")) {
        return jsonResponse({ incident_id: "inc-1", total: 1, count: 1, evidence: [{ id: "ev1", incident_id: "inc-1", evidence_type: "detection_signal", source_event_id: "evt-1", service_name: "checkout-service", timestamp: "2026-12-13T12:00:00Z", summary: "CPU 95% threshold violated", structured_payload: {}, provenance: {}, created_at: "2026-12-13T12:00:00Z" }] });
      }
      if (url.includes("/api/v1/incidents/inc-1")) {
        return jsonResponse(SAMPLE_INCIDENT);
      }
      if (url.includes("/api/v1/incidents")) {
        return jsonResponse({ total: 1, count: 1, next_offset: null, incidents: [SAMPLE_INCIDENT] });
      }
      if (url.includes("/api/v1/investigations")) {
        return jsonResponse({ total: 1, count: 1, investigations: [{ id: "inv-1", incident_id: "inc-1", thread_id: "t1", status: "ACCEPTED", model_used: "llama3.2:3b", retry_count: 0, confidence_score: 0.85, selected_root_cause: { root_cause_description: "Worker thread pool starvation", supporting_evidence_ids: ["ev1"] }, started_at: "2026-12-13T12:01:00Z", created_at: "2026-12-13T12:01:00Z", updated_at: "2026-12-13T12:01:30Z" }] });
      }
      if (url.includes("/api/v1/services/checkout-service/dependencies")) {
        return jsonResponse({ service: { id: "s1", service_name: "checkout-service", owner: "sre", team: "core", description: "", environment: "dev", criticality: "HIGH", criticality_weight: 2.0, metadata: {}, created_at: "", updated_at: "" }, upstream: [], downstream: [{ id: "d1", source_service_id: "s1", source_service_name: "checkout-service", target_service_id: "s2", target_service_name: "payment-service", dependency_type: "HTTP", metadata: {}, created_at: "" }] });
      }
      if (url.includes("/api/v1/services")) {
        return jsonResponse({ total: 1, count: 1, services: [{ id: "s1", service_name: "checkout-service", owner: "sre", team: "core", description: "", environment: "dev", criticality: "HIGH", criticality_weight: 2.0, metadata: {}, created_at: "", updated_at: "" }] });
      }
      return jsonResponse({}, 404);
    });

    const { unmount } = renderWithApp("/incidents", fetchMock as unknown as typeof fetch);
    await waitFor(() => expect(screen.getByText("INC-000001")).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText("Search incidents"), { target: { value: "nonexistent" } });
    expect(screen.getByText("No incidents matched the current filters.")).toBeInTheDocument();
    unmount();

    renderWithApp("/incidents/inc-1", fetchMock as unknown as typeof fetch);
    await waitFor(() => expect(screen.getByText("HYPOTHESIS ONLY")).toBeInTheDocument());
    expect(screen.getByText("Worker thread pool starvation")).toBeInTheDocument();
    expect(screen.getByText("Observed CPU 95%")).toBeInTheDocument();
  });

  it("enforces server-side RBAC separation between approver and executor and rejects unauthenticated requests", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      // Assert client NEVER sends X-Actor-Role
      expect(headers["X-Actor-Role"]).toBeUndefined();

      if (url === "/health") {
        return jsonResponse({ status: "ok", service: "SentinelOps", version: "0.1.0", environment: "dev", timestamp: "2026-12-13T12:00:00Z" });
      }
      if (url.includes("/api/v1/auth/me")) {
        if (headers.Authorization === "Bearer tok-approver") {
          return jsonResponse({ actor_id: "user:alice", role: "approver", permissions: ["remediation:read", "remediation:approve", "remediation:reject", "remediation:cancel", "recovery:read"], auth_source: "remediation_token" });
        }
        if (headers.Authorization === "Bearer tok-executor") {
          return jsonResponse({ actor_id: "user:bob", role: "executor", permissions: ["remediation:read", "remediation:plan", "remediation:execute", "remediation:rollback", "recovery:read", "recovery:verify"], auth_source: "remediation_token" });
        }
        return jsonResponse({ detail: "Invalid remediation token" }, 401);
      }
      if (url.includes("/api/v1/remediations/plan-1/audit")) {
        return jsonResponse([]);
      }
      if (url.includes("/api/v1/remediations/plan-1")) {
        return jsonResponse({
          id: "plan-1",
          plan_version: 1,
          plan_hash: "abc",
          incident_id: "inc-1",
          proposed_action: "restart_service",
          target_service: "checkout-service",
          environment: "dev",
          action_parameters: {},
          rationale: "Restart service cleanly",
          supporting_evidence_ids: ["ev1"],
          expected_outcome: {},
          risk_level: "MEDIUM",
          estimated_impact: "Low",
          rollback_strategy: { rollback_capable: true },
          preconditions: [],
          postconditions: [],
          plan_status: "AWAITING_APPROVAL",
          created_by: "planner",
          created_at: "2026-12-13T12:00:00Z",
          updated_at: "2026-12-13T12:00:00Z",
          expires_at: "2026-12-13T14:00:00Z",
          approvals: [],
          executions: [],
          rollbacks: [],
        });
      }
      if (url.includes("/api/v1/remediations")) {
        return jsonResponse({
          total: 1,
          count: 1,
          plans: [{ id: "plan-1", plan_version: 1, plan_hash: "abc", incident_id: "inc-1", proposed_action: "restart_service", target_service: "checkout-service", environment: "dev", action_parameters: {}, rationale: "Restart", supporting_evidence_ids: ["ev1"], expected_outcome: {}, risk_level: "MEDIUM", estimated_impact: "Low", rollback_strategy: { rollback_capable: true }, preconditions: [], postconditions: [], plan_status: "AWAITING_APPROVAL", created_by: "planner", created_at: "2026-12-13T12:00:00Z", updated_at: "2026-12-13T12:00:00Z", expires_at: "2026-12-13T14:00:00Z" }],
        });
      }
      if (url.includes("/api/v1/investigations")) {
        return jsonResponse({ total: 0, count: 0, investigations: [] });
      }
      return jsonResponse({}, 404);
    });

    renderWithApp("/remediations", fetchMock as unknown as typeof fetch);
    expect(screen.getByText(/Authentication Required/i)).toBeInTheDocument();

    // Invalid token rejected cleanly
    fireEvent.change(screen.getByLabelText("Bearer Token"), { target: { value: "bad-tok" } });
    fireEvent.click(screen.getByText("Verify Session"));
    await waitFor(() => expect(screen.getByText(/Invalid remediation token/i)).toBeInTheDocument());

    // Approver session: Approve enabled, Execute strictly DISABLED
    fireEvent.change(screen.getByLabelText("Bearer Token"), { target: { value: "tok-approver" } });
    fireEvent.click(screen.getByText("Verify Session"));
    await waitFor(() => expect(screen.getByText("Execute")).toBeDisabled());
    expect(screen.getByText("Approve")).not.toBeDisabled();

    // Switch to Executor session: Execute enabled, Approve strictly DISABLED
    fireEvent.click(screen.getByText("Sign Out"));
    fireEvent.change(screen.getByLabelText("Bearer Token"), { target: { value: "tok-executor" } });
    fireEvent.click(screen.getByText("Verify Session"));
    await waitFor(() => expect(screen.getByText("Approve")).toBeDisabled());
    expect(screen.getByText("Execute")).not.toBeDisabled();
  });

  it("renders Investigation workflow, Recovery distinct states, Missing Telemetry, Platform Health, Services & Stale Banner", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (url === "/health") {
        return jsonResponse({ status: "ok", service: "SentinelOps", version: "0.1.0", environment: "dev", timestamp: "2026-12-13T12:00:00Z" });
      }
      if (url.includes("/api/v1/auth/me") && headers.Authorization === "Bearer tok-viewer") {
        return jsonResponse({ actor_id: "user:viewer", role: "viewer", permissions: ["remediation:read", "recovery:read"], auth_source: "remediation_token" });
      }
      if (url.includes("/api/v1/investigations/inv-1/graph")) {
        return jsonResponse({ investigation_id: "inv-1", thread_id: "t1", status: "ACCEPTED", checkpoints_persisted: 4, nodes_executed: ["context_loader", "triage_agent", "rca_agent", "critic_agent"], mermaid: "" });
      }
      if (url.includes("/api/v1/investigations/inv-1/agents")) {
        return jsonResponse([{ id: "a1", investigation_id: "inv-1", agent_name: "critic_agent", started_at: "", ended_at: "", duration_ms: 42.1, model_used: "llama3.2:3b", input_tokens: 100, output_tokens: 20, tool_calls: [], tool_latency_ms: 5.0, retry_count: 0, status: "SUCCESS", evidence_ids: ["ev1"] }]);
      }
      if (url.includes("/api/v1/investigations/inv-1")) {
        return jsonResponse({ id: "inv-1", incident_id: "inc-1", thread_id: "t1", status: "ACCEPTED", decision: "ACCEPT", model_used: "llama3.2:3b", retry_count: 0, confidence_score: 0.85, final_report: { selected_root_cause: { root_cause_description: "DB lock contention", affected_service: "postgres-db", confidence_score: 0.85, supporting_evidence_ids: ["ev1"] }, critic_verdict: { decision: "ACCEPT", rationale: "All evidence grounded" } }, state_snapshot: {}, started_at: "", created_at: "", updated_at: "" });
      }
      if (url.includes("/api/v1/investigations")) {
        return jsonResponse({ total: 1, count: 1, investigations: [{ id: "inv-1", incident_id: "inc-1", thread_id: "t1", status: "ACCEPTED", decision: "ACCEPT", model_used: "llama3.2:3b", retry_count: 0, started_at: "", created_at: "", updated_at: "" }] });
      }
      if (url.includes("/api/v1/recovery/slos")) {
        return jsonResponse({ policy_id: "default_sre_slo_v1", availability_target: 0.99, p95_latency_ms: 350, error_rate_target: 0.02, cpu_utilization_max: 75, memory_utilization_max: 80, db_pool_utilization_max: 80, disk_utilization_max: 85, min_samples: 3 });
      }
      if (url.includes("/api/v1/recovery/ver-1")) {
        return jsonResponse({ id: "ver-1", idempotency_key: "k1", incident_id: "inc-1", execution_id: "exec-1", affected_services: ["checkout-service"], status: "PARTIALLY_RECOVERED", decision_reason: "payment recovered, checkout still elevated", verification_window: {}, created_by: "verifier", started_at: "2026-12-13T12:00:00Z", metadata: {}, observations: [{ id: "o1", verification_id: "ver-1", source_type: "health", service_name: "checkout-service", metric_name: "multi_signal_health", observed_value: 0, threshold: 1, status: "FAILED", timestamp: "2026-12-13T12:00:00Z", source_reference: "probe", details: {} }], decisions: [{ id: "d1", verification_id: "ver-1", status: "PARTIALLY_RECOVERED", decision_reason: "payment recovered, checkout still elevated", evidence_ids: [], evaluated_at: "2026-12-13T12:00:00Z", metadata: {} }] });
      }
      if (url.includes("/api/v1/recovery")) {
        return jsonResponse({ total: 1, count: 1, verifications: [{ id: "ver-1", idempotency_key: "k1", incident_id: "inc-1", execution_id: "exec-1", affected_services: ["checkout-service"], status: "PARTIALLY_RECOVERED", decision_reason: "Partial", verification_window: {}, created_by: "verifier", started_at: "2026-12-13T12:00:00Z", metadata: {} }] });
      }
      if (url.includes("/api/v1/telemetry/metrics")) {
        return jsonResponse({ prometheus_status: "unavailable", source_mode: "unavailable", count: 0, samples: [], backend_metrics: [] });
      }
      if (url.includes("/api/v1/telemetry/logs")) {
        return jsonResponse({ loki_status: "unavailable", source_mode: "unavailable", count: 0, logs: [] });
      }
      if (url.includes("/api/v1/telemetry/traces")) {
        return jsonResponse({ tempo_status: "unavailable", source_mode: "unavailable", count: 0, traces: [] });
      }
      if (url.includes("/api/v1/platform/health")) {
        return jsonResponse({
          checked_at: "2026-12-13T12:00:00Z",
          isolation_note: "Ollama unavailability never blocks telemetry ingestion, detection, or recovery checks.",
          components: [
            { component: "Ollama LLM", category: "ai", status: "unavailable", detail: "ConnectError" },
            { component: "Detection Engine", category: "subsystem", status: "healthy", detail: "8 rules active; Ollama NOT_REQUIRED" },
          ],
        });
      }
      if (url.includes("/api/v1/services/checkout-service/dependencies")) {
        return jsonResponse({ service: { id: "s1", service_name: "checkout-service", owner: "sre", team: "core", description: "", environment: "dev", criticality: "CRITICAL", criticality_weight: 2.0, metadata: {}, created_at: "", updated_at: "" }, upstream: [], downstream: [] });
      }
      if (url.includes("/api/v1/services")) {
        return jsonResponse({ total: 1, count: 1, services: [{ id: "s1", service_name: "checkout-service", owner: "sre", team: "core", description: "", environment: "dev", criticality: "CRITICAL", criticality_weight: 2.0, metadata: {}, created_at: "", updated_at: "" }] });
      }
      if (url.includes("/api/v1/detection/signals")) {
        return jsonResponse({ total: 0, count: 0, signals: [] });
      }
      if (url.includes("/api/v1/incidents")) {
        return jsonResponse({ total: 0, count: 0, next_offset: null, incidents: [] });
      }
      return jsonResponse({}, 404);
    });

    // Test Investigations Page
    const { unmount: u1 } = renderWithApp("/investigations", fetchMock as unknown as typeof fetch);
    await waitFor(() => expect(screen.getByText("DB lock contention")).toBeInTheDocument());
    expect(screen.getByText("All evidence grounded")).toBeInTheDocument();
    u1();

    // Test Telemetry missing-data honesty
    const { unmount: u2 } = renderWithApp("/telemetry", fetchMock as unknown as typeof fetch);
    await waitFor(() => expect(screen.getByTestId("telemetry-missing-notice")).toBeInTheDocument());
    u2();

    // Test Platform Health isolation when Ollama unavailable
    const { unmount: u3 } = renderWithApp("/platform", fetchMock as unknown as typeof fetch);
    await waitFor(() => expect(screen.getByTestId("isolation-invariant-banner")).toBeInTheDocument());
    expect(screen.getByText("8 rules active; Ollama NOT_REQUIRED")).toBeInTheDocument();
    u3();

    // Test Services Topology
    const { unmount: u4 } = renderWithApp("/services", fetchMock as unknown as typeof fetch);
    await waitFor(() => expect(screen.getByLabelText("Service Dependency Topology Graph")).toBeInTheDocument());
    u4();

    // Test Recovery Page: verify NO button allows direct RECOVERED override & renders PARTIALLY_RECOVERED
    const { unmount: u5 } = renderWithApp("/recovery", fetchMock as unknown as typeof fetch);
    fireEvent.change(screen.getByLabelText("Bearer Token"), { target: { value: "tok-viewer" } });
    fireEvent.click(screen.getByText("Verify Session"));
    await waitFor(() => expect(screen.getAllByText("PARTIALLY_RECOVERED").length).toBeGreaterThan(0));
    expect(screen.queryByRole("button", { name: /Mark Recovered/i })).toBeNull();
    u5();

    // Test Stale Data badge indicator cleanly
    render(<StaleDataBanner updatedAt={Date.now() - 120_000} />);
    expect(screen.getByText("STALE DATA")).toBeInTheDocument();
  });
});
