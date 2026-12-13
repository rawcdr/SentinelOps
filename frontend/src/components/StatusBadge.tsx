interface StatusBadgeProps {
  value: string;
}

const OK_VALUES = new Set([
  "OK",
  "HEALTHY",
  "RESOLVED",
  "CLOSED",
  "RECOVERED",
  "ACCEPTED",
  "APPROVED",
  "EXECUTED",
  "COMPLETED",
  "ROLLED_BACK",
  "AVAILABLE",
  "VALID",
  "SUCCESS",
]);

const ERR_VALUES = new Set([
  "CRITICAL",
  "HIGH",
  "NOT_RECOVERED",
  "RECOVERY_FAILED",
  "VERIFICATION_FAILED",
  "POLICY_REJECTED",
  "REJECTED",
  "FAILED",
  "UNAVAILABLE",
  "ERROR",
  "FATAL",
  "TIMED_OUT",
  "REVOKED",
]);

const WARN_VALUES = new Set([
  "MEDIUM",
  "OPEN",
  "REOPENED",
  "PARTIALLY_RECOVERED",
  "DEGRADED",
  "AWAITING_APPROVAL",
  "PENDING",
  "MITIGATING",
  "EXPIRED",
  "STALE",
  "INSUFFICIENT",
]);

const INFO_VALUES = new Set([
  "ACKNOWLEDGED",
  "INVESTIGATING",
  "INVESTIGATING_MORE",
  "RUNNING",
  "VERIFYING",
  "EXECUTING",
  "INCONCLUSIVE",
  "DRAFT",
]);

export function StatusBadge({ value }: StatusBadgeProps) {
  const norm = value.trim().toUpperCase();
  let variant = "badge-neutral";
  if (OK_VALUES.has(norm)) {
    variant = "badge-ok";
  } else if (ERR_VALUES.has(norm)) {
    variant = "badge-err";
  } else if (WARN_VALUES.has(norm)) {
    variant = "badge-warn";
  } else if (INFO_VALUES.has(norm)) {
    variant = "badge-info";
  }
  return <span className={`badge ${variant}`}>{value}</span>;
}
