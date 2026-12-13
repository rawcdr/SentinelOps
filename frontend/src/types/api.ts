export type IncidentStatus =
  | "OPEN"
  | "ACKNOWLEDGED"
  | "INVESTIGATING"
  | "MITIGATING"
  | "RESOLVED"
  | "CLOSED"
  | "REOPENED";

export type SeverityLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type RemediationRole = "viewer" | "planner" | "approver" | "executor";

export type PlanStatus =
  | "DRAFT"
  | "POLICY_REJECTED"
  | "AWAITING_APPROVAL"
  | "APPROVED"
  | "EXECUTING"
  | "EXECUTED"
  | "FAILED"
  | "ROLLED_BACK"
  | "EXPIRED"
  | "CANCELLED";

export type RecoveryStatus =
  | "PENDING"
  | "VERIFYING"
  | "RECOVERED"
  | "PARTIALLY_RECOVERED"
  | "NOT_RECOVERED"
  | "INCONCLUSIVE"
  | "VERIFICATION_FAILED"
  | "TIMED_OUT"
  | "CANCELLED";

export interface PrincipalInfo {
  actor_id: string;
  role: RemediationRole;
  permissions: string[];
  auth_source: string;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
}

export interface IncidentSummary {
  id: string;
  incident_number: string;
  fingerprint: string;
  title: string;
  description: string;
  status: IncidentStatus;
  severity: SeverityLevel;
  confidence: number;
  primary_service: string;
  affected_services: string[];
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  closed_at?: string | null;
  source_candidate_id: string;
  occurrence_count: number;
  metadata: Record<string, unknown>;
}

export interface IncidentDetail extends IncidentSummary {
  candidate_ids: string[];
  evidence_count: number;
  timeline_count: number;
}

export interface PaginatedIncidentsResponse {
  total: number;
  count: number;
  next_offset: number | null;
  incidents: IncidentSummary[];
}

export interface IncidentEventSchema {
  id: string;
  incident_id: string;
  event_type: string;
  previous_value?: string | null;
  new_value?: string | null;
  actor: string;
  reason: string;
  timestamp: string;
  metadata: Record<string, unknown>;
}

export interface PaginatedTimelineResponse {
  incident_id: string;
  total: number;
  count: number;
  events: IncidentEventSchema[];
}

export interface EvidenceSchema {
  id: string;
  incident_id: string;
  evidence_type: string;
  source_event_id: string;
  source_signal_id?: string | null;
  service_name: string;
  timestamp: string;
  summary: string;
  structured_payload: Record<string, unknown>;
  provenance: Record<string, unknown>;
  created_at: string;
}

export interface PaginatedEvidenceResponse {
  incident_id: string;
  total: number;
  count: number;
  evidence: EvidenceSchema[];
}

export interface IncidentStatistics {
  total_incidents: number;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  candidates_processed: number;
  incidents_created: number;
  candidates_merged: number;
  duplicates_suppressed: number;
  evidence_items_stored: number;
  invalid_transitions_rejected: number;
  transport_mode: string;
}

export interface ServiceSchema {
  id: string;
  service_name: string;
  description: string;
  owner: string;
  team: string;
  environment: string;
  criticality: string;
  criticality_weight: number;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface ServiceDependencySchema {
  id: string;
  source_service_id: string;
  source_service_name: string;
  target_service_id: string;
  target_service_name: string;
  dependency_type: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ServiceDependenciesResponse {
  service: ServiceSchema;
  upstream: ServiceDependencySchema[];
  downstream: ServiceDependencySchema[];
}

export interface DetectionSignal {
  signal_id: string;
  event_id: string;
  detector_id: string;
  detector_type: string;
  timestamp: string;
  service_name: string;
  anomaly_type: string;
  severity: SeverityLevel;
  observed_value?: number | null;
  expected_value?: number | null;
  threshold?: number | null;
  confidence: number;
  explanation: string;
}

export interface DetectionStatistics {
  events_processed: number;
  signals_emitted: number;
  candidates_published: number;
  duplicate_candidates_suppressed: number;
  detector_failures: number;
  active_candidates: number;
  transport_mode: string;
}

export interface InvestigationSummary {
  id: string;
  incident_id: string;
  thread_id: string;
  status: string;
  decision?: string | null;
  model_used: string;
  retry_count: number;
  confidence_score?: number | null;
  selected_root_cause?: Record<string, unknown> | null;
  error_details?: string | null;
  started_at: string;
  completed_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface InvestigationDetail extends InvestigationSummary {
  final_report?: Record<string, unknown> | null;
  state_snapshot: Record<string, unknown>;
}

export interface PaginatedInvestigationsResponse {
  total: number;
  count: number;
  investigations: InvestigationSummary[];
}

export interface InvestigationGraphResponse {
  investigation_id: string;
  thread_id: string;
  status: string;
  checkpoints_persisted: number;
  nodes_executed: string[];
  mermaid: string;
}

export interface AgentExecutionSchema {
  id: string;
  investigation_id: string;
  agent_name: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  model_used: string;
  input_tokens?: number | null;
  output_tokens?: number | null;
  tool_calls: Record<string, unknown>[];
  tool_latency_ms: number;
  retry_count: number;
  status: string;
  error_details?: string | null;
  evidence_ids: string[];
}

export interface RemediationApprovalSchema {
  id: string;
  remediation_id: string;
  plan_version: number;
  plan_hash: string;
  requested_by: string;
  reviewed_by?: string | null;
  decision: string;
  decision_reason?: string | null;
  requested_at: string;
  decided_at?: string | null;
  expires_at: string;
  metadata: Record<string, unknown>;
}

export interface ExecutionResultSchema {
  id: string;
  remediation_id: string;
  approval_id?: string | null;
  idempotency_key: string;
  action_id: string;
  target_service: string;
  adapter_name: string;
  status: string;
  pre_state: Record<string, unknown>;
  post_state: Record<string, unknown>;
  output: Record<string, unknown>;
  verified_outcome: boolean;
  error_details?: string | null;
  executed_by: string;
  started_at: string;
  completed_at?: string | null;
  duration_ms: number;
}

export interface RollbackResultSchema {
  id: string;
  remediation_id: string;
  execution_id: string;
  status: string;
  restored_state: Record<string, unknown>;
  verified: boolean;
  error_details?: string | null;
  triggered_by: string;
  reason: string;
  started_at: string;
  completed_at?: string | null;
  duration_ms: number;
}

export interface RemediationPlanSchema {
  id: string;
  plan_version: number;
  plan_hash: string;
  incident_id: string;
  investigation_id?: string | null;
  proposed_action: string;
  target_service: string;
  environment: string;
  action_parameters: Record<string, unknown>;
  rationale: string;
  supporting_evidence_ids: string[];
  expected_outcome: Record<string, unknown>;
  risk_level: string;
  estimated_impact: string;
  rollback_strategy: Record<string, unknown>;
  preconditions: string[];
  postconditions: string[];
  plan_status: PlanStatus | string;
  last_policy_decision?: Record<string, unknown> | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  expires_at: string;
}

export interface RemediationPlanDetail extends RemediationPlanSchema {
  approvals: RemediationApprovalSchema[];
  executions: ExecutionResultSchema[];
  rollbacks: RollbackResultSchema[];
}

export interface PaginatedPlansResponse {
  total: number;
  count: number;
  plans: RemediationPlanSchema[];
}

export interface AuditEventSchema {
  id: string;
  remediation_id: string;
  incident_id?: string | null;
  event_type: string;
  actor: string;
  previous_state?: string | null;
  new_state?: string | null;
  reason: string;
  metadata: Record<string, unknown>;
  timestamp: string;
}

export interface RemediationStatistics {
  total_plans: number;
  by_status: Record<string, number>;
  plans_created: number;
  policy_allowed: number;
  policy_rejected: number;
  approvals_granted: number;
  approvals_rejected: number;
  executions_succeeded: number;
  executions_failed: number;
  executions_blocked: number;
  rollbacks_succeeded: number;
  rollbacks_failed: number;
}

export interface RecoveryObservationSchema {
  id: string;
  verification_id: string;
  source_type: string;
  service_name: string;
  metric_name: string;
  observed_value?: number | null;
  expected_value?: number | null;
  threshold?: number | null;
  passed?: boolean | null;
  status: string;
  timestamp: string;
  source_reference: string;
  details: Record<string, unknown>;
}

export interface RecoveryDecisionSchema {
  id: string;
  verification_id: string;
  status: RecoveryStatus | string;
  decision_reason: string;
  evidence_ids: string[];
  evaluated_at: string;
  metadata: Record<string, unknown>;
}

export interface RecoveryVerificationSchema {
  id: string;
  idempotency_key: string;
  incident_id: string;
  remediation_id?: string | null;
  execution_id?: string | null;
  baseline_id?: string | null;
  affected_services: string[];
  status: RecoveryStatus | string;
  decision_reason: string;
  verification_window: Record<string, unknown>;
  created_by: string;
  started_at: string;
  completed_at?: string | null;
  metadata: Record<string, unknown>;
}

export interface RecoveryVerificationDetail extends RecoveryVerificationSchema {
  observations: RecoveryObservationSchema[];
  decisions: RecoveryDecisionSchema[];
}

export interface PaginatedVerificationsResponse {
  total: number;
  count: number;
  verifications: RecoveryVerificationSchema[];
}

export interface RecoveryStatistics {
  total_verifications: number;
  by_status: Record<string, number>;
  recovered_count: number;
  partially_recovered_count: number;
  not_recovered_count: number;
  inconclusive_count: number;
  failed_or_timed_out_count: number;
  incidents_auto_resolved: number;
  regressions_detected: number;
}

export interface SLOPolicyConfig {
  policy_id: string;
  availability_target: number;
  p95_latency_ms: number;
  error_rate_target: number;
  cpu_utilization_max: number;
  memory_utilization_max: number;
  db_pool_utilization_max: number;
  disk_utilization_max: number;
  min_samples: number;
}

export interface ServiceHealthReport {
  service_name: string;
  database_reachable: boolean;
  downstream_dependencies: string[];
  upstream_dependents: string[];
  latest_observations: RecoveryObservationSchema[];
  inferred_health_status: string;
}

export interface PlatformComponentHealth {
  component: string;
  category: string;
  status: "healthy" | "degraded" | "unavailable" | "unknown" | "not_configured";
  detail: string;
}

export interface PlatformHealthResponse {
  checked_at: string;
  isolation_note: string;
  components: PlatformComponentHealth[];
  ingestion_health: {
    status: string;
    transport_mode: string;
    nats_connected: boolean;
    nats_circuit_breaker_state: string;
    buffer_size: number;
    active_replays: number;
  };
  detection_health: {
    status: string;
    transport_mode: string;
    ollama_dependency: string;
    enabled_rules: number;
    ml_models_loaded: number;
  };
  incident_health: {
    status: string;
    database_reachable: boolean;
  };
  recovery_health: {
    status: string;
    database_reachable: boolean;
    ollama_dependency: string;
  };
}

export interface TelemetryMetricSample {
  id: string;
  timestamp: string;
  service_name: string;
  metric_name: string;
  value: number | null;
  unit: string;
  source: string;
}

export interface TelemetryLogEntry {
  id: string;
  timestamp: string;
  service_name: string;
  severity: string;
  message: string;
  source: string;
}

export interface TelemetryTraceEntry {
  trace_id: string;
  span_id: string;
  parent_span_id?: string | null;
  service_name: string;
  operation_name: string;
  duration_ms?: number | null;
  status: string;
  timestamp: string;
  source: string;
}
