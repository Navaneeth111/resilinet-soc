"""Server-side AuthProviderProtocol implementation backed by HttpOnly session cookies."""

from collections.abc import Callable
from datetime import datetime
from typing import cast

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.requests import HTTPConnection

from resilinet_soc.api.dependencies import AuthenticatedPrincipal, AuthProviderProtocol
from resilinet_soc.audit.repository import SqlAlchemyAuditRepository
from resilinet_soc.auth.repository import SessionRecord, SqlAlchemyAuthRepository
from resilinet_soc.auth.service import AuthService
from resilinet_soc.core.config import Settings

_SCOPE_SESSION_CACHE_KEY = "_resilinet_auth_session"
_SCOPE_REASON_CACHE_KEY = "_resilinet_auth_failure_reason"


class DatabaseSessionAuthProvider(AuthProviderProtocol):
    """Fail-closed AuthProviderProtocol reading only signed/hashed HttpOnly session cookies.

    Never reads client identity headers (X-User-Id, X-Role, etc.) or WebSocket query strings.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        service: AuthService | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._settings = settings
        self._service = service or AuthService(
            settings,
            auth_repository=SqlAlchemyAuthRepository(),
            audit_repository=audit_repository,
            clock=clock,
        )

    @property
    def service(self) -> AuthService:
        return self._service

    async def authenticate_with_reason(
        self,
        request: HTTPConnection,
        *,
        force_refresh: bool = False,
    ) -> tuple[AuthenticatedPrincipal | None, SessionRecord | None, str | None]:
        """Resolve verified principal and active DB session record or fail closed."""
        if not force_refresh and _SCOPE_SESSION_CACHE_KEY in request.scope:
            cached = cast(SessionRecord | None, request.scope.get(_SCOPE_SESSION_CACHE_KEY))
            if cached is not None:
                return (
                    AuthenticatedPrincipal(
                        principal_id=cached.user_id,
                        access_scope=cached.access_scope,
                        authorized_incident_ids=cached.authorized_incident_ids,
                        auth_mechanism=cached.auth_mechanism,
                    ),
                    cached,
                    None,
                )
            cached_reason = cast(str | None, request.scope.get(_SCOPE_REASON_CACHE_KEY))
            return None, None, cached_reason

        raw_token = request.cookies.get(self._settings.auth.cookie_name)
        if not raw_token:
            return None, None, "missing_session_cookie"

        session_factory = getattr(request.app.state, "session_factory", None)
        if session_factory is None:
            return None, None, "session_store_unavailable"

        typed_factory = cast(async_sessionmaker[AsyncSession], session_factory)
        record, failure_reason = await self._service.authenticate_raw_token(
            typed_factory, raw_token
        )
        request.scope[_SCOPE_SESSION_CACHE_KEY] = record
        request.scope[_SCOPE_REASON_CACHE_KEY] = failure_reason
        if record is None:
            return None, None, failure_reason

        principal = AuthenticatedPrincipal(
            principal_id=record.user_id,
            access_scope=record.access_scope,
            authorized_incident_ids=record.authorized_incident_ids,
            auth_mechanism=record.auth_mechanism,
        )
        return principal, record, None

    async def authenticate(self, request: HTTPConnection) -> AuthenticatedPrincipal | None:
        """Verify request/WebSocket HttpOnly cookie and return principal or None."""
        principal, _record, _reason = await self.authenticate_with_reason(request)
        return principal
