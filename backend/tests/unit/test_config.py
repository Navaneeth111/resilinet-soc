"""Unit tests for environment configuration and safety invariants."""

import pytest
from pydantic import ValidationError

from resilinet_soc.core.config import (
    AgentSettings,
    AppSettings,
    AuthSettings,
    DatabaseSettings,
    Neo4jSettings,
    RiskSettings,
    SafetySettings,
    Settings,
)


@pytest.mark.unit
def test_default_settings_are_safe_and_consistent() -> None:
    settings = Settings()
    assert settings.safety.containment_mode == "simulation"
    assert settings.safety.allow_arbitrary_llm_commands is False
    assert settings.safety.allow_production_execution is False
    assert settings.safety.require_human_approval_above_low is True
    assert settings.chroma.distance_space == "cosine"
    assert settings.database.is_sqlite is True


@pytest.mark.unit
def test_risk_weights_must_sum_to_one() -> None:
    with pytest.raises(ValidationError, match=r"sum to 1\.0"):
        RiskSettings(
            weight_asset_importance=0.50,
            weight_network_dependency=0.50,
            weight_service_criticality=0.25,
            weight_operational_impact=0.20,
        )


@pytest.mark.unit
def test_risk_thresholds_must_be_strictly_ordered() -> None:
    with pytest.raises(ValidationError, match="strictly satisfy"):
        RiskSettings(low_threshold=60.0, medium_threshold=40.0, high_threshold=80.0)


@pytest.mark.unit
def test_arbitrary_llm_commands_are_strictly_rejected() -> None:
    with pytest.raises(ValidationError, match="arbitrary command execution"):
        SafetySettings(allow_arbitrary_llm_commands=True)


@pytest.mark.unit
def test_production_containment_requires_explicit_authorization() -> None:
    with pytest.raises(ValidationError, match="allow_production_execution=True"):
        SafetySettings(containment_mode="production", allow_production_execution=False)

    authorized = SafetySettings(
        containment_mode="production",
        allow_production_execution=True,
    )
    assert authorized.containment_mode == "production"


@pytest.mark.unit
def test_high_risk_approval_cannot_be_disabled() -> None:
    with pytest.raises(ValidationError, match="require human approval"):
        SafetySettings(
            containment_mode="simulation",
            require_human_approval_above_low=False,
        )


@pytest.mark.unit
def test_agent_hypothesis_bounds_validation() -> None:
    with pytest.raises(ValidationError, match="min_hypotheses cannot exceed"):
        AgentSettings(min_hypotheses=4, max_hypotheses=2)


@pytest.mark.unit
def test_agent_correlation_baseline_bounds_validation() -> None:
    defaults = AgentSettings(_env_file=None)
    assert defaults.correlation_window_minutes == 60
    assert defaults.max_correlated_events == 25

    for invalid_window in (0, 10081):
        with pytest.raises(ValidationError):
            AgentSettings(correlation_window_minutes=invalid_window)

    for invalid_cap in (0, 501):
        with pytest.raises(ValidationError):
            AgentSettings(max_correlated_events=invalid_cap)


@pytest.mark.unit
def test_secret_fields_are_masked_in_repr() -> None:
    neo4j = Neo4jSettings(password="super-secret-password")
    assert "super-secret-password" not in repr(neo4j)
    assert "super-secret-password" not in str(neo4j)
    assert DatabaseSettings(url="postgresql+asyncpg://u:p@host/db").is_sqlite is False


@pytest.mark.unit
def test_cors_forbids_wildcards_and_auth_settings_enforce_security_invariants() -> None:
    with pytest.raises(ValidationError, match="Wildcard CORS origins"):
        AppSettings(cors_origins=["*"])

    with pytest.raises(ValidationError, match="Wildcard CORS origins"):
        AppSettings(cors_origins=["https://*.resilinet.local"])

    # Auth disabled by default preserves fail-closed startup & baseline scrypt N=16384
    default_auth = AuthSettings(_env_file=None)
    assert default_auth.enabled is False
    assert default_auth.scrypt_n == 16384

    # Enabling auth rejects weak or short secrets
    with pytest.raises(ValidationError, match="at least 32 characters"):
        AuthSettings(enabled=True, session_secret="change-me")

    with pytest.raises(ValidationError, match="SameSite=None cookies require Secure=True"):
        AuthSettings(enabled=False, cookie_samesite="none", cookie_secure=False)

    with pytest.raises(ValidationError, match="cannot exceed max_session_lifetime_seconds"):
        AuthSettings(session_ttl_seconds=3600, max_session_lifetime_seconds=1800)

    with pytest.raises(ValidationError, match="login_base_cooldown_seconds cannot exceed"):
        AuthSettings(login_base_cooldown_seconds=120, login_max_cooldown_seconds=60)

    with pytest.raises(ValidationError, match="login_max_failed_attempts cannot exceed"):
        AuthSettings(login_max_failed_attempts=25, login_ip_max_failed_attempts=10)

    strong_secret = "resilinet-strong-test-session-secret-0123456789"
    with pytest.raises(ValidationError, match="cannot be False in staging or production"):
        Settings(
            app=AppSettings(environment="production"),
            auth=AuthSettings(
                enabled=True,
                session_secret=strong_secret,
                cookie_secure=False,
            ),
        )

    for env_name in ("staging", "production"):
        with pytest.raises(ValidationError, match="AUTH_SCRYPT_N must be >= 16384"):
            Settings(
                app=AppSettings(environment=env_name),
                auth=AuthSettings(
                    enabled=True,
                    session_secret=strong_secret,
                    scrypt_n=1024,
                ),
            )

    prod_settings = Settings(
        app=AppSettings(environment="production"),
        auth=AuthSettings(enabled=True, session_secret=strong_secret),
    )
    assert prod_settings.auth.effective_cookie_secure("production", request_scheme="http") is True
    assert prod_settings.auth.scrypt_n == 16384
    assert "resilinet-strong-test-session-secret" not in repr(prod_settings.auth)
