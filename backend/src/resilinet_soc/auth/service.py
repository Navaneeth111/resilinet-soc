"""Application service for user verification, session lifecycle, and audit logging."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.repository import (
    AccessScope,
    AuditAppendInput,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.auth.passwords import (
    generate_session_secrets,
    hash_password,
    hmac_digest,
    verify_dummy_password,
    verify_password,
)
from resilinet_soc.auth.repository import (
    SessionRecord,
    SqlAlchemyAuthRepository,
    UserAccount,
)
from resilinet_soc.core.config import Settings
from resilinet_soc.core.exceptions import (
    ResourceNotFoundError,
    SafetyPolicyViolationError,
)
from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.infrastructure.database.session import transaction_scope


@dataclass(frozen=True, slots=True)
class LoginOutcome:
    """Result of successful authentication containing session metadata and cookie secrets."""

    session: SessionRecord
    raw_session_token: str
    raw_csrf_token: str


class AuthService:
    """Server-side authentication & session lifecycle service with hash-chained audit logging."""

    def __init__(
        self,
        settings: Settings,
        *,
        auth_repository: SqlAlchemyAuthRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._settings = settings
        self._auth_repo = auth_repository or SqlAlchemyAuthRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()
        self._clock = clock or (lambda: datetime.now(UTC))

    async def create_user(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        username: str,
        password: str,
        access_scope: AccessScope,
        display_name: str | None = None,
        authorized_incident_ids: list[str] | tuple[str, ...] | frozenset[str] | None = None,
        user_id: str | None = None,
        is_active: bool = True,
    ) -> UserAccount:
        """Create a persisted user account storing only a salted scrypt digest."""
        password_hash = hash_password(password, n=self._settings.auth.scrypt_n)
        async with transaction_scope(session_factory) as session:
            return await self._auth_repo.create_user(
                session,
                user_id=user_id,
                username=username,
                display_name=display_name or username,
                password_hash=password_hash,
                access_scope=access_scope,
                authorized_incident_ids=authorized_incident_ids,
                is_active=is_active,
            )

    async def login(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        username: str,
        password: str,
        correlation_id: str | None = None,
    ) -> LoginOutcome | None:
        """Verify credentials against persistent scrypt hashes and issue a DB session."""
        secret = self._settings.auth.session_secret.get_secret_value()
        now = self._clock()

        async with (
            self._audit_repo.serialized_transaction(),
            transaction_scope(session_factory) as session,
        ):
            creds = await self._auth_repo.get_user_credentials(session, username)
            if creds is None:
                verify_dummy_password(password, n=self._settings.auth.scrypt_n)
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.AUTH_LOGIN_FAILED,
                        actor=username.strip()[:128] or "anonymous",
                        entity_type="auth_session",
                        entity_id="unauthenticated",
                        correlation_id=correlation_id,
                        summary="Authentication failed: invalid credentials.",
                        details={"username": username.strip(), "reason": "invalid_credentials"},
                        access_scope="restricted_audit",
                    ),
                )
                return None

            user, stored_hash = creds
            if not verify_password(password, stored_hash):
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.AUTH_LOGIN_FAILED,
                        actor=user.user_id,
                        entity_type="auth_session",
                        entity_id="unauthenticated",
                        correlation_id=correlation_id,
                        summary=f"Authentication failed for user '{user.username}'.",
                        details={"username": user.username, "reason": "invalid_credentials"},
                        access_scope="restricted_audit",
                    ),
                )
                return None

            if not user.is_active:
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.AUTH_LOGIN_FAILED,
                        actor=user.user_id,
                        entity_type="auth_session",
                        entity_id="unauthenticated",
                        correlation_id=correlation_id,
                        summary=f"Authentication rejected for inactive user '{user.username}'.",
                        details={"username": user.username, "reason": "user_inactive"},
                        access_scope="restricted_audit",
                    ),
                )
                return None

            session_id, raw_session_token, token_hash, raw_csrf_token, csrf_token_hash = (
                generate_session_secrets(secret)
            )
            record = await self._auth_repo.create_session(
                session,
                session_id=session_id,
                user=user,
                token_hash=token_hash,
                csrf_token_hash=csrf_token_hash,
                idle_ttl_seconds=self._settings.auth.session_ttl_seconds,
                max_lifetime_seconds=self._settings.auth.max_session_lifetime_seconds,
                now=now,
            )
            await self._audit_repo.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.AUTH_LOGIN_SUCCEEDED,
                    actor=user.user_id,
                    entity_type="auth_session",
                    entity_id=session_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"User '{user.username}' signed in with scope '{user.access_scope}' "
                        f"(session='{session_id}')."
                    ),
                    details={
                        "user_id": user.user_id,
                        "username": user.username,
                        "access_scope": user.access_scope,
                        "session_id": session_id,
                        "auth_mechanism": record.auth_mechanism,
                    },
                    access_scope="restricted_audit",
                ),
            )
            return LoginOutcome(
                session=record,
                raw_session_token=raw_session_token,
                raw_csrf_token=raw_csrf_token,
            )

    async def authenticate_raw_token(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        raw_token: str,
    ) -> tuple[SessionRecord | None, str | None]:
        """Validate cookie session token against DB revocation, expiry, and user status."""
        cleaned = raw_token.strip()
        if not cleaned:
            return None, "missing_credentials"

        secret = self._settings.auth.session_secret.get_secret_value()
        token_hash = hmac_digest(secret, cleaned)
        now = self._clock()

        async with session_factory() as session:
            try:
                record, failure_reason, sliding_updated = (
                    await self._auth_repo.validate_session_by_token_hash(
                        session,
                        token_hash=token_hash,
                        idle_ttl_seconds=self._settings.auth.session_ttl_seconds,
                        sliding_refresh_interval_seconds=(
                            self._settings.auth.sliding_refresh_interval_seconds
                        ),
                        now=now,
                    )
                )
                if sliding_updated:
                    await session.commit()
                else:
                    await session.rollback()
                return record, failure_reason
            except Exception:
                await session.rollback()
                raise

    async def revoke_session(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        session_id: str,
        actor: str,
        caller_user_id: str | None = None,
        caller_scope: AccessScope | None = None,
        reason: str = "explicit_revocation",
        correlation_id: str | None = None,
    ) -> str:
        """Revoke a session atomically, enforcing owner-or-admin checks when scoped."""
        now = self._clock()
        unauthorized_owner: str | None = None
        async with (
            self._audit_repo.serialized_transaction(),
            session_factory() as session,
        ):
            row = await self._auth_repo.get_session_by_id(session, session_id)
            if row is None:
                await session.rollback()
                raise ResourceNotFoundError(
                    f"Session '{session_id}' not found.",
                    details={"session_id": session_id},
                )

            if (
                caller_user_id is not None
                and row.user_id != caller_user_id
                and caller_scope != "admin"
            ):
                unauthorized_owner = row.user_id
                await session.rollback()
            else:
                updated = await self._auth_repo.revoke_session_by_id(
                    session,
                    session_id=session_id,
                    reason=reason,
                    revoked_at=now,
                )
                assert updated is not None
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.AUTH_SESSION_REVOKED,
                        actor=actor,
                        entity_type="auth_session",
                        entity_id=session_id,
                        correlation_id=correlation_id,
                        summary=f"Revoked session '{session_id}' ({updated.revocation_reason}).",
                        details={
                            "session_id": session_id,
                            "target_user_id": updated.user_id,
                            "reason": updated.revocation_reason,
                        },
                        access_scope="restricted_audit",
                    ),
                )
                await session.commit()
                return updated.revocation_reason or reason

        await self._audit_repo.append_atomic(
            session_factory,
            AuditAppendInput(
                event_type=AuditEventType.AUTHORIZATION_FAILED,
                actor=actor,
                entity_type="auth_session",
                entity_id=session_id,
                correlation_id=correlation_id,
                summary=(
                    f"Principal '{actor}' attempted unauthorized revocation of session "
                    f"'{session_id}' belonging to '{unauthorized_owner}'."
                ),
                details={
                    "session_id": session_id,
                    "target_user_id": unauthorized_owner,
                    "caller_scope": caller_scope,
                    "reason_code": "SESSION_REVOKE_DENIED",
                },
                access_scope="restricted_audit",
            ),
        )
        raise SafetyPolicyViolationError(
            "Forbidden: caller cannot revoke another user's session.",
            code="AUTHORIZATION_FAILED",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"session_id": session_id, "reason_code": "SESSION_REVOKE_DENIED"},
        )
