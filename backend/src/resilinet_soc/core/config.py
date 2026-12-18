"""Environment-based configuration with strict safety and mathematical invariants."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _make_settings_config(prefix: str) -> SettingsConfigDict:
    return SettingsConfigDict(
        env_prefix=prefix,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )


class AppSettings(BaseSettings):
    """Application metadata, runtime mode, and HTTP server configuration."""

    model_config = _make_settings_config("APP_")

    name: str = "RESILINET-SOC"
    version: str = "0.1.0"
    environment: Literal["development", "testing", "staging", "production"] = "development"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    api_prefix: str = "/api/v1"
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    @field_validator("api_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("api_prefix must start with '/'")
        return value.rstrip("/")

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for origin in value:
            stripped = origin.strip().rstrip("/")
            if not stripped:
                raise ValueError("CORS origin entries cannot be blank")
            if "*" in stripped:
                raise ValueError(
                    "Wildcard CORS origins ('*') are forbidden when credentials are enabled."
                )
            cleaned.append(stripped)
        return cleaned


class LoggingSettings(BaseSettings):
    """Structured logging configuration."""

    model_config = _make_settings_config("LOG_")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    format: Literal["console", "json"] = "console"
    include_correlation_id: bool = True


class DatabaseSettings(BaseSettings):
    """Relational persistence configuration (SQLite local dev / PostgreSQL ready)."""

    model_config = _make_settings_config("DB_")

    url: str = "sqlite+aiosqlite:///./data/resilinet_soc.db"
    echo: bool = False
    pool_size: int = Field(default=5, ge=1, le=100)
    max_overflow: int = Field(default=10, ge=0, le=100)

    @property
    def is_sqlite(self) -> bool:
        return self.url.startswith("sqlite")


class CacheSettings(BaseSettings):
    """Caching and realtime pub/sub configuration."""

    model_config = _make_settings_config("CACHE_")

    backend: Literal["memory", "redis"] = "memory"
    default_ttl_seconds: int = Field(default=300, ge=1)
    redis_url: SecretStr = SecretStr("redis://localhost:6379/0")


class KafkaSettings(BaseSettings):
    """Apache Kafka event streaming configuration."""

    model_config = _make_settings_config("KAFKA_")

    enabled: bool = False
    bootstrap_servers: str = "localhost:9092"
    security_events_topic: str = "resilinet.security.events"
    dead_letter_topic: str = "resilinet.security.events.dlq"
    consumer_group: str = "resilinet-soc-triage"
    auto_offset_reset: Literal["earliest", "latest"] = "earliest"
    max_retries: int = Field(default=3, ge=0, le=20)
    retry_backoff_seconds: float = Field(default=0.1, ge=0.0, le=60.0)


class OllamaSettings(BaseSettings):
    """Local Ollama LLM inference configuration (privacy-preserving)."""

    model_config = _make_settings_config("OLLAMA_")

    enabled: bool = False
    base_url: str = "http://localhost:11434"
    request_timeout_seconds: float = Field(default=60.0, gt=0.0)
    triage_model: str = "mistral:7b"
    enrichment_model: str = "qwen2.5:14b"
    narrative_model: str = "gemma3:27b"
    embedding_model: str = "nomic-embed-text"


class ChromaSettings(BaseSettings):
    """ChromaDB vector store configuration for RAG."""

    model_config = _make_settings_config("CHROMA_")

    enabled: bool = False
    mode: Literal["persistent", "http"] = "persistent"
    persist_directory: str = "./data/chromadb"
    host: str = "localhost"
    port: int = Field(default=8001, ge=1, le=65535)
    collection_name: str = "resilinet_cyber_knowledge"
    distance_space: Literal["cosine"] = "cosine"
    top_k: int = Field(default=5, ge=1, le=50)


class Neo4jSettings(BaseSettings):
    """Neo4j graph database and BFS/DFS traversal bounds."""

    model_config = _make_settings_config("NEO4J_")

    enabled: bool = False
    uri: str = "bolt://localhost:7687"
    username: str = "neo4j"
    password: SecretStr = SecretStr("change-me-local-only")
    database: str = "neo4j"
    max_bfs_depth: int = Field(default=4, ge=1, le=12)
    max_dfs_depth: int = Field(default=6, ge=1, le=12)
    max_path_results: int = Field(default=25, ge=1, le=200)
    default_time_window_hours: int = Field(default=24, ge=1, le=720)


class AgentSettings(BaseSettings):
    """Cognitive SOC multi-agent accountability and narrative thresholds.

    Correlation window and candidate caps are configurable engineering
    baselines rather than statistically calibrated security thresholds.
    """

    model_config = _make_settings_config("AGENT_")

    min_hypotheses: int = Field(default=2, ge=1, le=5)
    max_hypotheses: int = Field(default=3, ge=1, le=10)
    hypothesis_min_support: float = Field(default=0.40, ge=0.0, le=1.0)
    max_hallucination_rate: float = Field(default=0.05, ge=0.0, le=1.0)
    max_regeneration_attempts: int = Field(default=2, ge=0, le=5)
    executive_summary_max_words: int = Field(default=200, ge=50, le=1000)
    technical_report_max_words: int = Field(default=500, ge=100, le=3000)
    # Configurable engineering baselines (not calibrated security thresholds)
    correlation_window_minutes: int = Field(default=60, ge=1, le=10080)
    max_correlated_events: int = Field(default=25, ge=1, le=500)

    @model_validator(mode="after")
    def validate_hypothesis_bounds(self) -> "AgentSettings":
        if self.min_hypotheses > self.max_hypotheses:
            raise ValueError("min_hypotheses cannot exceed max_hypotheses")
        return self


class RiskSettings(BaseSettings):
    """Mathematical blast-radius scoring weights and risk-tier cutoffs."""

    model_config = _make_settings_config("RISK_")

    weight_asset_importance: float = Field(default=0.30, ge=0.0, le=1.0)
    weight_network_dependency: float = Field(default=0.25, ge=0.0, le=1.0)
    weight_service_criticality: float = Field(default=0.25, ge=0.0, le=1.0)
    weight_operational_impact: float = Field(default=0.20, ge=0.0, le=1.0)

    low_threshold: float = Field(default=30.0, gt=0.0, lt=100.0)
    medium_threshold: float = Field(default=60.0, gt=0.0, lt=100.0)
    high_threshold: float = Field(default=80.0, gt=0.0, lt=100.0)

    @model_validator(mode="after")
    def validate_weights_and_thresholds(self) -> "RiskSettings":
        weight_sum = (
            self.weight_asset_importance
            + self.weight_network_dependency
            + self.weight_service_criticality
            + self.weight_operational_impact
        )
        if abs(weight_sum - 1.0) > 1e-6:
            raise ValueError(
                f"Blast-radius risk weights must sum to 1.0 (got {weight_sum:.6f})"
            )
        if not (self.low_threshold < self.medium_threshold < self.high_threshold):
            raise ValueError(
                "Risk thresholds must strictly satisfy "
                "low_threshold < medium_threshold < high_threshold"
            )
        return self


class SafetySettings(BaseSettings):
    """Non-negotiable cybersecurity and containment safety invariants."""

    model_config = _make_settings_config("SAFETY_")

    containment_mode: Literal["disabled", "simulation", "production"] = "simulation"
    auto_contain_max_risk: Literal["low", "medium"] = "low"
    require_human_approval_above_low: bool = True
    allow_production_execution: bool = False
    allow_arbitrary_llm_commands: bool = False

    @model_validator(mode="after")
    def enforce_safety_invariants(self) -> "SafetySettings":
        if self.allow_arbitrary_llm_commands:
            raise ValueError(
                "Safety invariant violated: LLM-generated arbitrary command execution "
                "is strictly forbidden."
            )
        if self.containment_mode != "disabled" and not self.require_human_approval_above_low:
            raise ValueError(
                "Safety invariant violated: high-impact containment actions require "
                "human approval."
            )
        if self.containment_mode == "production" and not self.allow_production_execution:
            raise ValueError(
                "Safety invariant violated: production containment mode requires explicit "
                "allow_production_execution=True authorization."
            )
        return self


_WEAK_SECRET_PLACEHOLDERS = frozenset(
    {
        "",
        "secret",
        "change-me",
        "change-me-local-only",
        "dev-secret",
        "replace-me",
    }
)


class AuthSettings(BaseSettings):
    """Server-side HttpOnly cookie session & CSRF security configuration."""

    model_config = _make_settings_config("AUTH_")

    enabled: bool = False
    session_secret: SecretStr = SecretStr("")
    cookie_name: str = Field(default="resilinet_session", min_length=3, max_length=64)
    csrf_cookie_name: str = Field(default="resilinet_csrf", min_length=3, max_length=64)
    csrf_header_name: str = Field(default="X-CSRF-Token", min_length=3, max_length=64)
    cookie_path: str = "/"
    cookie_domain: str | None = None
    cookie_secure: bool | None = None
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    session_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    max_session_lifetime_seconds: int = Field(default=28800, ge=300, le=604800)
    sliding_refresh_interval_seconds: int = Field(default=60, ge=0, le=3600)
    ws_revalidation_interval_seconds: float = Field(default=2.0, gt=0.0, le=60.0)
    scrypt_n: int = Field(default=16384, ge=1024, le=1048576)
    login_max_failed_attempts: int = Field(default=5, ge=1, le=50)
    login_ip_max_failed_attempts: int = Field(default=20, ge=2, le=500)
    login_attempt_window_seconds: int = Field(default=300, ge=10, le=86400)
    login_base_cooldown_seconds: int = Field(default=30, ge=1, le=3600)
    login_max_cooldown_seconds: int = Field(default=300, ge=1, le=86400)
    login_tracker_max_entries: int = Field(default=10000, ge=100, le=1000000)

    @field_validator("scrypt_n")
    @classmethod
    def validate_scrypt_power_of_two(cls, value: int) -> int:
        if value & (value - 1) != 0:
            raise ValueError("scrypt_n must be a power of 2")
        return value

    @model_validator(mode="after")
    def validate_auth_security_invariants(self) -> "AuthSettings":
        if self.session_ttl_seconds > self.max_session_lifetime_seconds:
            raise ValueError(
                "session_ttl_seconds cannot exceed max_session_lifetime_seconds"
            )
        if self.login_base_cooldown_seconds > self.login_max_cooldown_seconds:
            raise ValueError(
                "login_base_cooldown_seconds cannot exceed login_max_cooldown_seconds"
            )
        if self.login_max_failed_attempts > self.login_ip_max_failed_attempts:
            raise ValueError(
                "login_max_failed_attempts cannot exceed login_ip_max_failed_attempts"
            )
        if self.cookie_samesite == "none" and self.cookie_secure is False:
            raise ValueError(
                "Safety invariant violated: SameSite=None cookies require Secure=True."
            )
        if self.enabled:
            secret = self.session_secret.get_secret_value().strip()
            if secret.lower() in _WEAK_SECRET_PLACEHOLDERS or len(secret) < 32:
                raise ValueError(
                    "Safety invariant violated: AUTH_ENABLED=true requires a strong "
                    "AUTH_SESSION_SECRET of at least 32 characters."
                )
        return self

    def effective_cookie_secure(self, environment: str, *, request_scheme: str = "http") -> bool:
        """Resolve Secure cookie flag strictly enforcing HTTPS security in non-dev deploys."""
        if environment in {"staging", "production"}:
            return True
        if self.cookie_secure is not None:
            return self.cookie_secure
        return request_scheme.lower() == "https"


class Settings(BaseSettings):
    """Root application settings composed of domain-scoped sections."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app: AppSettings = Field(default_factory=AppSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    cache: CacheSettings = Field(default_factory=CacheSettings)
    kafka: KafkaSettings = Field(default_factory=KafkaSettings)
    ollama: OllamaSettings = Field(default_factory=OllamaSettings)
    chroma: ChromaSettings = Field(default_factory=ChromaSettings)
    neo4j: Neo4jSettings = Field(default_factory=Neo4jSettings)
    agent: AgentSettings = Field(default_factory=AgentSettings)
    risk: RiskSettings = Field(default_factory=RiskSettings)
    safety: SafetySettings = Field(default_factory=SafetySettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)

    @model_validator(mode="after")
    def validate_cross_section_security(self) -> "Settings":
        if (
            self.auth.enabled
            and self.app.environment in {"staging", "production"}
            and self.auth.cookie_secure is False
        ):
            raise ValueError(
                "Safety invariant violated: AUTH_COOKIE_SECURE cannot be False "
                "in staging or production environments."
            )
        if (
            self.app.environment in {"staging", "production"}
            and self.auth.scrypt_n < 16384
        ):
            raise ValueError(
                "Safety invariant violated: AUTH_SCRYPT_N must be >= 16384 "
                "in staging or production environments."
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance loaded from environment variables."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear the cached Settings instance (primarily for test isolation)."""
    get_settings.cache_clear()
