"""Typed configuration loaded from environment variables and .env files."""

from functools import lru_cache
from pathlib import Path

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
