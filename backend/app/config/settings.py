"""Typed configuration loaded from environment variables and .env files."""

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_repo_root() -> Path:
    """Resolve the SentinelOps repository root relative to this module."""
    return Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Central runtime configuration for the SentinelOps backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="SentinelOps", description="Service display name.")
    app_version: str = Field(default="0.1.0", description="Application semantic version.")
    app_env: str = Field(default="development", description="Runtime environment name.")
    log_level: str = Field(default="INFO", description="Structured log verbosity level.")

    api_host: str = Field(default="127.0.0.1", description="Bind host for API server.")
    api_port: int = Field(default=8000, ge=1, le=65535, description="Bind port for API server.")
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"],
        description="Allowed browser origins for CORS.",
    )

    database_url: str = Field(
        default="postgresql+psycopg://sentinelops:sentinelops@localhost:5432/sentinelops",
        description="SQLAlchemy PostgreSQL connection URI.",
    )
    nats_url: str = Field(
        default="nats://localhost:4222",
        description="NATS JetStream connection URI.",
    )
    ollama_base_url: str = Field(
        default="http://localhost:11434",
        description="Local Ollama server base URL.",
    )
    ollama_model: str = Field(
        default="llama3.2:3b",
        description="Default local LLM model tag shared across investigation agents.",
    )
    otel_exporter_otlp_endpoint: str = Field(
        default="http://localhost:4317",
        description="OpenTelemetry OTLP gRPC collector endpoint.",
    )

    # Phase 02: Ingestion, NATS JetStream, Replay & Rate Limiting
    ingestion_api_key: str | None = Field(
        default=None,
        description="API key required on protected ingestion and replay routes (from env).",
    )
    require_ingestion_auth: bool = Field(
        default=True,
        description="Enforce API key authentication on protected ingestion/replay endpoints.",
    )
    ingestion_max_batch_size: int = Field(default=1000, ge=1, le=5000)
    ingestion_max_payload_bytes: int = Field(default=2_097_152, ge=1024, le=10_485_760)
    ingestion_rate_limit_rpm: int = Field(default=600, ge=1, le=100_000)
    nats_enabled: bool = Field(
        default=True,
        description="Attempt NATS JetStream publishing when True; use bounded fallback only when False.",
    )
    nats_stream_name: str = Field(default="SENTINELOPS_TELEMETRY")
    nats_dlq_stream_name: str = Field(default="SENTINELOPS_TELEMETRY_DLQ")
    nats_connect_timeout_s: float = Field(default=3.0, gt=0.1, le=30.0)
    nats_max_deliver: int = Field(default=3, ge=1, le=20)
    idempotency_cache_size: int = Field(default=10_000, ge=100, le=500_000)
    in_memory_buffer_limit: int = Field(default=5_000, ge=100, le=100_000)
    replay_max_rate_rps: float = Field(default=500.0, gt=0.0, le=10_000.0)

    # Phase 04: Incident Management, Evidence & Service Registry
    incident_merge_window_seconds: float = Field(
        default=1800.0,
        ge=10.0,
        le=86400.0,
        description="Maximum time horizon to merge matching non-closed incident fingerprints.",
    )
    incident_reopen_on_recurrence: bool = Field(
        default=True,
        description="Reopen RESOLVED incidents automatically when an identical fingerprint recurs cleanly.",
    )
    incident_auto_seed_services: bool = Field(
        default=True,
        description="Seed initial service registry topology from Phase 03 graph config if empty.",
    )
    nats_incidents_dlq_stream_name: str = Field(default="SENTINELOPS_INCIDENTS_DLQ")

    # Phase 05: Multi-Agent Investigation & RCA (LangGraph + Shared Ollama + Advisory RAG)
    ollama_timeout_s: float = Field(default=30.0, gt=0.5, le=300.0)
    ollama_num_predict: int = Field(default=640, ge=128, le=4096)
    investigation_max_retries: int = Field(default=2, ge=0, le=5)
    investigation_max_critic_loops: int = Field(default=1, ge=0, le=3)
    investigation_max_tool_results: int = Field(default=50, ge=5, le=200)
    investigation_max_concurrent_workers: int = Field(default=1, ge=1, le=8)
    rag_enabled: bool = Field(default=True, description="Enable advisory resolved-incident RAG lookup tool.")
    qdrant_url: str | None = Field(
        default=None,
        description="Optional Qdrant HTTP URL (e.g. http://127.0.0.1:6333); uses local TF-IDF store when unset.",
    )
    qdrant_collection: str = Field(default="sentinelops_incidents")

    # Phase 06: Remediation Governance Authentication, Enterprise JWT/OIDC RBAC & Adapters
    remediation_auth_tokens: dict[str, dict[str, str]] = Field(
        default_factory=dict,
        description=(
            "Server-side mapping of remediation bearer tokens to trusted actor_id and role "
            "(viewer, planner, approver, executor). Never derived from client-supplied headers."
        ),
    )
    remediation_token_secret: str | None = Field(
        default=None,
        description="Optional server-side HMAC-SHA256 secret for verifying signed local-dev bearer tokens.",
    )
    jwt_hs256_secret: str | None = Field(
        default=None,
        description="Optional HS256 JWT signing secret for standard RFC 7519 Bearer authentication.",
    )
    oidc_issuer: str | None = Field(default=None, description="Expected OIDC 'iss' claim when verifying JWTs.")
    oidc_audience: str | None = Field(default=None, description="Expected OIDC 'aud' claim when verifying JWTs.")
    oidc_jwks_url: str | None = Field(
        default=None,
        description="Optional OIDC JWKS endpoint for verifying RS256 asymmetric JWT signatures.",
    )
    oidc_static_jwks: dict[str, Any] | None = Field(
        default=None,
        description="Optional static JWKS dictionary {'keys': [...]} for pinned offline RS256 verification.",
    )
    jwt_role_claim: str = Field(default="role", description="Trusted JWT claim holding remediation role or role list.")
    remediation_adapter_mode: Literal["simulated", "kubernetes", "docker"] = Field(
        default="simulated",
        description="Execution backend for remediation plans ('simulated' safe default).",
    )
    remediation_allowed_namespaces: list[str] = Field(
        default_factory=lambda: ["default", "sentinelops-staging"],
        description="Allowlisted Kubernetes namespaces permitted for KubernetesRemediationAdapter.",
    )
    remediation_allowed_services: list[str] = Field(
        default_factory=list,
        description="Explicit target-service allowlist for external adapters.",
    )
    kubernetes_api_url: str | None = Field(default=None, description="Kubernetes API server base URL.")
    kubernetes_bearer_token: str | None = Field(default=None, description="Kubernetes ServiceAccount token.")
    docker_api_url: str | None = Field(
        default=None, description="Docker Engine HTTP API URL (e.g. http://127.0.0.1:2375)."
    )

    # Phase 07: Independent Recovery Verification & Resilience Hardening
    recovery_default_min_samples: int = Field(default=3, ge=1, le=100)
    recovery_default_sustained_seconds: float = Field(default=60.0, ge=1.0, le=3600.0)
    recovery_default_max_duration_seconds: float = Field(default=300.0, ge=5.0, le=7200.0)
    recovery_default_poll_interval_seconds: float = Field(default=10.0, ge=0.1, le=300.0)
    recovery_baseline_ttl_seconds: float = Field(default=7200.0, ge=60.0, le=86400.0)
    recovery_slo_availability_target: float = Field(default=0.99, ge=0.5, le=1.0)
    recovery_slo_p95_latency_ms: float = Field(default=350.0, gt=1.0, le=60000.0)
    recovery_slo_error_rate_target: float = Field(default=0.02, ge=0.0, le=1.0)
    nats_recovery_stream_name: str = Field(default="SENTINELOPS_RECOVERY")

    # Phase 08: Platform Observability & Dashboard Query Endpoints (optional local observability stack)
    prometheus_base_url: str = Field(default="http://127.0.0.1:9090")
    loki_base_url: str = Field(default="http://127.0.0.1:3100")
    tempo_base_url: str = Field(default="http://127.0.0.1:3200")
    otel_health_url: str = Field(default="http://127.0.0.1:13133")
    observability_probe_connect_timeout_s: float = Field(default=0.15, gt=0.01, le=10.0)
    observability_probe_read_timeout_s: float = Field(default=0.35, gt=0.05, le=15.0)
    observability_probe_retries: int = Field(default=1, ge=0, le=3)
    observability_cache_ttl_s: float = Field(default=5.0, ge=0.0, le=60.0)

    repo_root: Path = Field(default_factory=_default_repo_root)
    peripherals_dir: Path | None = Field(default=None)
    metrics_dir: Path | None = Field(default=None)
    data_dir: Path | None = Field(default=None)

    @property
    def resolved_peripherals_dir(self) -> Path:
        """Return the resolved path to collected peripheral datasets."""
        return self.peripherals_dir or (self.repo_root / "peripherals")

    @property
    def resolved_metrics_dir(self) -> Path:
        """Return the resolved path to phase experiment metrics."""
        return self.metrics_dir or (self.repo_root / "metrics")

    @property
    def resolved_data_dir(self) -> Path:
        """Return the resolved path to data/ directory."""
        return self.data_dir or (self.repo_root / "data")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
