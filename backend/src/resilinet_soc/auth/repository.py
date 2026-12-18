"""Async SQLAlchemy repository for server-side users and revocable sessions."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import uuid4

from sqlalchemy import CursorResult, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import _SCOPE_HIERARCHY, AccessScope
from resilinet_soc.infrastructure.database.models import AuthSessionORM, AuthUserORM


@dataclass(frozen=True, slots=True)
class UserAccount:
    """Non-secret user account projection returned by AuthRepository."""

    user_id: str
    username: str
    display_name: str
    access_scope: AccessScope
    authorized_incident_ids: frozenset[str] | None
    is_active: bool
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """Server-side active session projection (never contains raw cookie token)."""

    session_id: str
    user_id: str
    username: str
    display_name: str
    access_scope: AccessScope
    authorized_incident_ids: frozenset[str] | None
    auth_mechanism: str
    token_hash: str
    csrf_token_hash: str
    issued_at: datetime
    last_seen_at: datetime
    idle_expires_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    revocation_reason: str | None = None


def _coerce_scope(raw_scope: str) -> AccessScope | None:
    if raw_scope == "soc_analyst":
        return "soc_analyst"
    if raw_scope == "restricted_audit":
        return "restricted_audit"
    if raw_scope == "admin":
        return "admin"
    return None


def _user_to_domain(row: AuthUserORM) -> UserAccount | None:
    scope = _coerce_scope(row.access_scope)
    if scope is None:
        return None
    authorized_ids = (
        frozenset(row.authorized_incident_ids_json)
        if row.authorized_incident_ids_json is not None
        else None
    )
    return UserAccount(
        user_id=row.user_id,
        username=row.username,
        display_name=row.display_name,
        access_scope=scope,
        authorized_incident_ids=authorized_ids,
        is_active=row.is_active,
        created_at=normalize_utc_timestamp(row.created_at),
        updated_at=normalize_utc_timestamp(row.updated_at),
    )


def _session_to_domain(session_row: AuthSessionORM, user_row: AuthUserORM) -> SessionRecord | None:
    scope = _coerce_scope(user_row.access_scope)
    if scope is None:
        return None
    authorized_ids = (
        frozenset(user_row.authorized_incident_ids_json)
        if user_row.authorized_incident_ids_json is not None
        else None
    )
    return SessionRecord(
        session_id=session_row.session_id,
        user_id=user_row.user_id,
        username=user_row.username,
        display_name=user_row.display_name,
        access_scope=scope,
        authorized_incident_ids=authorized_ids,
        auth_mechanism=session_row.auth_mechanism,
        token_hash=session_row.token_hash,
        csrf_token_hash=session_row.csrf_token_hash,
        issued_at=normalize_utc_timestamp(session_row.issued_at),
        last_seen_at=normalize_utc_timestamp(session_row.last_seen_at),
        idle_expires_at=normalize_utc_timestamp(session_row.idle_expires_at),
        expires_at=normalize_utc_timestamp(session_row.expires_at),
        revoked_at=(
            normalize_utc_timestamp(session_row.revoked_at)
            if session_row.revoked_at is not None
            else None
        ),
        revocation_reason=session_row.revocation_reason,
    )


class SqlAlchemyAuthRepository:
    """Async persistence operations for SOC users and server-side HttpOnly sessions."""

    async def create_user(
        self,
        session: AsyncSession,
        *,
        username: str,
        display_name: str,
        password_hash: str,
        access_scope: AccessScope,
        authorized_incident_ids: list[str] | tuple[str, ...] | frozenset[str] | None = None,
        user_id: str | None = None,
        is_active: bool = True,
    ) -> UserAccount:
        if access_scope not in _SCOPE_HIERARCHY:
            raise ValueError(f"Unsupported access_scope: {access_scope}")
        now = datetime.now(UTC)
        resolved_id = user_id or f"usr-{uuid4().hex[:20]}"
        auth_ids_list = (
            sorted(authorized_incident_ids) if authorized_incident_ids is not None else None
        )
        row = AuthUserORM(
            user_id=resolved_id,
            username=username.strip(),
            display_name=display_name.strip() or username.strip(),
            password_hash=password_hash,
            access_scope=access_scope,
            authorized_incident_ids_json=auth_ids_list,
            is_active=is_active,
            created_at=now,
            updated_at=now,
        )
        session.add(row)
        await session.flush()
        account = _user_to_domain(row)
        assert account is not None
        return account

    async def get_user_credentials(
        self, session: AsyncSession, username: str
    ) -> tuple[UserAccount, str] | None:
        normalized = username.strip()
        row = await session.scalar(select(AuthUserORM).where(AuthUserORM.username == normalized))
        if row is None:
            return None
        account = _user_to_domain(row)
        if account is None:
            return None
        return account, row.password_hash

    async def create_session(
        self,
        session: AsyncSession,
        *,
        session_id: str,
        user: UserAccount,
        token_hash: str,
        csrf_token_hash: str,
        idle_ttl_seconds: int,
        max_lifetime_seconds: int,
        auth_mechanism: str = "cookie_session",
        now: datetime | None = None,
    ) -> SessionRecord:
        current = normalize_utc_timestamp(now or datetime.now(UTC))
        expires_at = current + timedelta(seconds=max_lifetime_seconds)
        idle_expires_at = min(current + timedelta(seconds=idle_ttl_seconds), expires_at)
        row = AuthSessionORM(
            session_id=session_id,
            user_id=user.user_id,
            token_hash=token_hash,
            csrf_token_hash=csrf_token_hash,
            access_scope=user.access_scope,
            auth_mechanism=auth_mechanism,
            issued_at=current,
            last_seen_at=current,
            idle_expires_at=idle_expires_at,
            expires_at=expires_at,
            revoked_at=None,
            revocation_reason=None,
        )
        session.add(row)
        await session.flush()
        return SessionRecord(
            session_id=session_id,
            user_id=user.user_id,
            username=user.username,
            display_name=user.display_name,
            access_scope=user.access_scope,
            authorized_incident_ids=user.authorized_incident_ids,
            auth_mechanism=auth_mechanism,
            token_hash=token_hash,
            csrf_token_hash=csrf_token_hash,
            issued_at=current,
            last_seen_at=current,
            idle_expires_at=idle_expires_at,
            expires_at=expires_at,
            revoked_at=None,
            revocation_reason=None,
        )

    async def validate_session_by_token_hash(
        self,
        session: AsyncSession,
        *,
        token_hash: str,
        idle_ttl_seconds: int,
        sliding_refresh_interval_seconds: int,
        now: datetime | None = None,
    ) -> tuple[SessionRecord | None, str | None, bool]:
        """Validate session against revocation, idle/hard TTL, and active user status.

        Returns (session_record, failure_reason, sliding_updated).
        """
        current = normalize_utc_timestamp(now or datetime.now(UTC))
        stmt = (
            select(AuthSessionORM, AuthUserORM)
            .join(AuthUserORM, AuthUserORM.user_id == AuthSessionORM.user_id)
            .where(AuthSessionORM.token_hash == token_hash)
        )
        row_pair = (await session.execute(stmt)).first()
        if row_pair is None:
            return None, "session_not_found", False
        sess_row, user_row = row_pair[0], row_pair[1]

        if sess_row.revoked_at is not None:
            return None, "session_revoked", False
        if not user_row.is_active:
            return None, "user_inactive", False

        expires_at = normalize_utc_timestamp(sess_row.expires_at)
        idle_expires_at = normalize_utc_timestamp(sess_row.idle_expires_at)
        last_seen_at = normalize_utc_timestamp(sess_row.last_seen_at)

        if current >= expires_at:
            return None, "session_expired", False
        if current >= idle_expires_at:
            return None, "session_idle_expired", False

        sliding_updated = False
        if (current - last_seen_at).total_seconds() >= sliding_refresh_interval_seconds:
            sess_row.last_seen_at = current
            sess_row.idle_expires_at = min(
                current + timedelta(seconds=idle_ttl_seconds),
                expires_at,
            )
            await session.flush()
            sliding_updated = True

        domain_session = _session_to_domain(sess_row, user_row)
        if domain_session is None:
            return None, "invalid_access_scope", sliding_updated
        return domain_session, None, sliding_updated

    async def get_session_by_id(
        self, session: AsyncSession, session_id: str
    ) -> AuthSessionORM | None:
        return await session.get(AuthSessionORM, session_id)

    async def revoke_session_by_id(
        self,
        session: AsyncSession,
        *,
        session_id: str,
        reason: str,
        revoked_at: datetime | None = None,
    ) -> AuthSessionORM | None:
        row = await session.get(AuthSessionORM, session_id)
        if row is None:
            return None
        if row.revoked_at is None:
            row.revoked_at = normalize_utc_timestamp(revoked_at or datetime.now(UTC))
            row.revocation_reason = reason
            await session.flush()
        return row

    async def revoke_all_user_sessions(
        self,
        session: AsyncSession,
        *,
        user_id: str,
        reason: str,
        revoked_at: datetime | None = None,
    ) -> int:
        ts = normalize_utc_timestamp(revoked_at or datetime.now(UTC))
        result = cast(
            CursorResult[object],
            await session.execute(
                update(AuthSessionORM)
                .where(
                    AuthSessionORM.user_id == user_id,
                    AuthSessionORM.revoked_at.is_(None),
                )
                .values(revoked_at=ts, revocation_reason=reason)
            ),
        )
        await session.flush()
        return int(result.rowcount or 0)
