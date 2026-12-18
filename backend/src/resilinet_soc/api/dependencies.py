"""FastAPI dependency injection providers and fail-closed security gates."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from fastapi import Request, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.requests import HTTPConnection

from resilinet_soc.audit.repository import (
    _SCOPE_HIERARCHY,
    AccessScope,
    AuditAppendInput,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.core.config import Settings, get_settings
from resilinet_soc.core.exceptions import (
    AuthenticationRequiredError,
    SafetyPolicyViolationError,
)
from resilinet_soc.core.logging import get_correlation_id
from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.infrastructure import AsyncEngine
from resilinet_soc.infrastructure.database.models import IncidentORM


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Verified caller identity and entitlements attached via server auth provider or test DI."""

    principal_id: str
    access_scope: AccessScope
    authorized_incident_ids: frozenset[str] | None = None
    auth_mechanism: str = "server_auth_provider"


@runtime_checkable
class AuthProviderProtocol(Protocol):
    """Server-side authentication verification interface (fail-closed when absent)."""

    async def authenticate(self, request: HTTPConnection) -> AuthenticatedPrincipal | None: ...


def get_app_settings(request: Request) -> Settings:
    """Return application settings from app state or cached env settings."""
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()


def get_db_engine(request: Request) -> AsyncEngine:
    """Return the active SQLAlchemy AsyncEngine initialized during app lifespan."""
    engine: AsyncEngine = request.app.state.db_engine
    return engine


def get_session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
    """Return the async session factory initialized during app lifespan."""
    factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    return factory


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Provide a request-scoped AsyncSession with automatic commit/rollback."""
    factory = get_session_factory(request)
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


def get_audit_repository(request: Request) -> SqlAlchemyAuditRepository:
    """Return shared append-only audit repository instance."""
    repo = getattr(request.app.state, "audit_repository", None)
    if isinstance(repo, SqlAlchemyAuditRepository):
        return repo
    return SqlAlchemyAuditRepository()


async def authenticate_connection(
    connection: HTTPConnection,
) -> tuple[AuthenticatedPrincipal | None, str | None]:
    """Authenticate an HTTP Request or WebSocket handshake fail-closed via auth_provider."""
    provider: object = getattr(connection.app.state, "auth_provider", None)
    if not isinstance(provider, AuthProviderProtocol):
        return None, "no_verified_auth_provider"
    auth_provider: AuthProviderProtocol = provider
    principal = await auth_provider.authenticate(connection)
    if principal is None:
        return None, "invalid_or_missing_credentials"
    return principal, None


async def get_current_principal(request: Request) -> AuthenticatedPrincipal:
    """Resolve authenticated principal fail-closed; forged client headers are never trusted."""
    principal, failure_reason = await authenticate_connection(request)
    if principal is None:
        reason = failure_reason or "invalid_or_missing_credentials"
        message = (
            "Authentication required: no verified server-side authentication provider "
            "is configured."
            if reason == "no_verified_auth_provider"
            else "Authentication required: credentials are missing, expired, revoked, or invalid."
        )
        raise AuthenticationRequiredError(message, details={"reason": reason})
    return principal


async def authorize_incident_access(
    *,
    request: Request,
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    audit_repo: SqlAlchemyAuditRepository,
    principal: AuthenticatedPrincipal,
    incident: IncidentORM,
    entity_type: str,
    entity_id: str,
) -> None:
    """Enforce _SCOPE_HIERARCHY and per-incident IDOR checks, committing 403 audit failures."""
    incident_id = incident.incident_id
    incident_scope = incident.access_scope
    allowed_scopes = _SCOPE_HIERARCHY[principal.access_scope]
    scope_allowed = incident_scope in allowed_scopes
    id_allowed = (
        principal.authorized_incident_ids is None
        or incident_id in principal.authorized_incident_ids
    )
    if scope_allowed and id_allowed:
        return

    reason_code = "SCOPE_DENIED" if not scope_allowed else "IDOR_DENIED"
    reason_msg = (
        f"Scope '{principal.access_scope}' cannot access '{incident_scope}' incident."
        if not scope_allowed
        else (
            f"Principal '{principal.principal_id}' is not authorized for incident "
            f"'{incident_id}'."
        )
    )
    # Release any implicit read transaction cleanly before atomic failure-audit commit.
    await session.rollback()
    await audit_repo.append_atomic(
        session_factory,
        AuditAppendInput(
            event_type=AuditEventType.AUTHORIZATION_FAILED,
            actor=principal.principal_id,
            incident_id=incident_id,
            entity_type=entity_type,
            entity_id=entity_id,
            correlation_id=get_correlation_id(),
            summary=f"Authorization failed for {entity_type} '{entity_id}': {reason_msg}",
            details={
                "principal_id": principal.principal_id,
                "caller_scope": principal.access_scope,
                "required_scope": incident_scope,
                "reason_code": reason_code,
                "path": str(request.url.path),
            },
            access_scope="restricted_audit",
        ),
    )
    raise SafetyPolicyViolationError(
        "Forbidden: caller lacks required scope or incident entitlement.",
        code="AUTHORIZATION_FAILED",
        status_code=status.HTTP_403_FORBIDDEN,
        details={"incident_id": incident_id, "reason_code": reason_code},
    )
