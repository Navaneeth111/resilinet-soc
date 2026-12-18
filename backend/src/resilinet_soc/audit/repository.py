"""Append-only audit repository with concurrency-safe sequencing and verification."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, cast
from uuid import uuid4

from sqlalchemy import CursorResult, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.hash_chain import (
    GENESIS_HASH,
    compute_audit_record_hash,
    normalize_utc_timestamp,
)
from resilinet_soc.core.exceptions import SafetyPolicyViolationError
from resilinet_soc.domain.audit import AuditRecord
from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.infrastructure.database.models import AuditChainHeadORM, AuditRecordORM

AccessScope = Literal["restricted_audit", "soc_analyst", "admin"]

_SCOPE_HIERARCHY: dict[AccessScope, set[AccessScope]] = {
    "soc_analyst": {"soc_analyst"},
    "restricted_audit": {"soc_analyst", "restricted_audit"},
    "admin": {"soc_analyst", "restricted_audit", "admin"},
}


@dataclass(frozen=True, slots=True)
class AuditAppendInput:
    """Write-only input DTO preventing callers from forging sequence or hashes."""

    event_type: AuditEventType
    actor: str
    entity_type: str
    entity_id: str
    summary: str
    incident_id: str | None = None
    correlation_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    access_scope: AccessScope = "restricted_audit"
    occurred_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuditChainVerificationResult:
    """Result of validating hash-chain continuity across persisted audit records."""

    valid: bool
    checked_count: int
    broken_sequence_no: int | None = None
    reason: str | None = None


class AuditRepositoryProtocol(Protocol):
    """Append-only persistence contract (exposes zero update or delete operations)."""

    async def append_in_session(
        self,
        session: AsyncSession,
        entry: AuditAppendInput,
    ) -> AuditRecord: ...

    async def get_by_id(
        self,
        session: AsyncSession,
        audit_id: str,
        *,
        caller_scope: AccessScope = "admin",
    ) -> AuditRecord | None: ...

    async def list_records(
        self,
        session: AsyncSession,
        *,
        caller_scope: AccessScope = "restricted_audit",
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditRecord]: ...

    async def verify_chain(self, session: AsyncSession) -> AuditChainVerificationResult: ...


def _orm_to_domain(row: AuditRecordORM) -> AuditRecord:
    return AuditRecord(
        audit_id=row.audit_id,
        sequence_no=row.sequence_no,
        event_type=AuditEventType(row.event_type),
        actor=row.actor,
        incident_id=row.incident_id,
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        correlation_id=row.correlation_id,
        summary=row.summary,
        details=dict(row.details_json),
        evidence_refs=tuple(row.evidence_refs_json),
        previous_record_hash=row.previous_record_hash,
        record_hash=row.record_hash,
        access_scope=cast(AccessScope, row.access_scope),
        occurred_at=normalize_utc_timestamp(row.occurred_at),
    )


class SqlAlchemyAuditRepository:
    """Insert-only SQLAlchemy repository enforcing linear hash-chained audit logs."""

    def __init__(self, lock: asyncio.Lock | None = None) -> None:
        self._lock = lock or asyncio.Lock()

    @asynccontextmanager
    async def serialized_transaction(self) -> AsyncIterator[None]:
        """Serialize audit-chain mutations across commit boundaries."""
        async with self._lock:
            yield

    async def _ensure_chain_head(self, session: AsyncSession) -> AuditChainHeadORM:
        dialect = session.bind.dialect.name if session.bind is not None else "sqlite"
        stmt = select(AuditChainHeadORM).where(AuditChainHeadORM.id == "default")
        if dialect != "sqlite":
            stmt = stmt.with_for_update()

        head = await session.scalar(stmt)
        if head is not None:
            return head

        head = AuditChainHeadORM(
            id="default",
            last_sequence_no=0,
            last_record_hash=GENESIS_HASH,
            updated_at=datetime.now(UTC),
        )
        session.add(head)
        try:
            await session.flush()
            return head
        except IntegrityError:
            await session.rollback()
            existing = await session.scalar(stmt)
            if existing is None:
                raise
            return existing

    async def append_in_session(
        self,
        session: AsyncSession,
        entry: AuditAppendInput,
    ) -> AuditRecord:
        """Append an audit record inside an open transaction using CAS head locking."""
        head = await self._ensure_chain_head(session)
        prev_seq = head.last_sequence_no
        prev_hash = head.last_record_hash
        next_seq = prev_seq + 1
        occurred_at = normalize_utc_timestamp(entry.occurred_at or datetime.now(UTC))
        audit_id = f"aud-{uuid4().hex}"

        record_hash = compute_audit_record_hash(
            audit_id=audit_id,
            sequence_no=next_seq,
            event_type=entry.event_type.value,
            actor=entry.actor,
            incident_id=entry.incident_id,
            entity_type=entry.entity_type,
            entity_id=entry.entity_id,
            correlation_id=entry.correlation_id,
            summary=entry.summary,
            details=entry.details,
            evidence_refs=entry.evidence_refs,
            access_scope=entry.access_scope,
            occurred_at=occurred_at,
            previous_record_hash=prev_hash,
        )

        cas_stmt = (
            update(AuditChainHeadORM)
            .where(
                AuditChainHeadORM.id == "default",
                AuditChainHeadORM.last_sequence_no == prev_seq,
                AuditChainHeadORM.last_record_hash == prev_hash,
            )
            .values(
                last_sequence_no=next_seq,
                last_record_hash=record_hash,
                updated_at=datetime.now(UTC),
            )
        )
        cas_result = cast(CursorResult[Any], await session.execute(cas_stmt))
        if (cas_result.rowcount or 0) != 1:
            raise IntegrityError(
                "Concurrent audit head modification detected",
                params=None,
                orig=RuntimeError("CAS_MISMATCH"),
            )

        orm_row = AuditRecordORM(
            audit_id=audit_id,
            sequence_no=next_seq,
            event_type=entry.event_type.value,
            actor=entry.actor,
            incident_id=entry.incident_id,
            entity_type=entry.entity_type,
            entity_id=entry.entity_id,
            correlation_id=entry.correlation_id,
            summary=entry.summary,
            details_json=dict(entry.details),
            evidence_refs_json=list(entry.evidence_refs),
            previous_record_hash=prev_hash,
            record_hash=record_hash,
            access_scope=entry.access_scope,
            occurred_at=occurred_at,
        )
        session.add(orm_row)
        await session.flush()
        return _orm_to_domain(orm_row)

    async def append_atomic(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        entry: AuditAppendInput,
        *,
        max_attempts: int = 5,
    ) -> AuditRecord:
        """Append an audit record in its own atomic transaction with concurrency retries."""
        for attempt in range(max_attempts):
            async with self._lock, session_factory() as session:
                try:
                    record = await self.append_in_session(session, entry)
                    await session.commit()
                    return record
                except (IntegrityError, OperationalError):
                    await session.rollback()
                    if attempt == max_attempts - 1:
                        raise
            await asyncio.sleep(0.01 * (attempt + 1))
        raise RuntimeError("Unreachable audit retry termination")  # pragma: no cover

    async def get_by_id(
        self,
        session: AsyncSession,
        audit_id: str,
        *,
        caller_scope: AccessScope = "admin",
    ) -> AuditRecord | None:
        """Read a single audit record enforcing caller access scope."""
        row = await session.get(AuditRecordORM, audit_id)
        if row is None:
            return None
        allowed = _SCOPE_HIERARCHY[caller_scope]
        if row.access_scope not in allowed:
            raise SafetyPolicyViolationError(
                f"Caller scope '{caller_scope}' is not authorized to read '{row.access_scope}' "
                "audit records."
            )
        return _orm_to_domain(row)

    async def list_records(
        self,
        session: AsyncSession,
        *,
        caller_scope: AccessScope = "restricted_audit",
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditRecord]:
        """List audit records in sequence order filtered by authorized access scope."""
        allowed = sorted(_SCOPE_HIERARCHY[caller_scope])
        stmt = (
            select(AuditRecordORM)
            .where(AuditRecordORM.access_scope.in_(allowed))
            .order_by(AuditRecordORM.sequence_no.asc())
            .offset(offset)
            .limit(limit)
        )
        rows = (await session.scalars(stmt)).all()
        return [_orm_to_domain(row) for row in rows]

    async def verify_chain(self, session: AsyncSession) -> AuditChainVerificationResult:
        """Verify contiguous sequences, previous-hash links, and SHA-256 digests."""
        stmt = select(AuditRecordORM).order_by(AuditRecordORM.sequence_no.asc())
        rows = (await session.scalars(stmt)).all()

        expected_seq = 1
        expected_prev_hash = GENESIS_HASH

        for row in rows:
            if row.sequence_no != expected_seq:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    broken_sequence_no=row.sequence_no,
                    reason=(
                        f"Sequence gap or deletion detected: expected {expected_seq}, "
                        f"got {row.sequence_no}."
                    ),
                )
            if row.previous_record_hash != expected_prev_hash:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    broken_sequence_no=row.sequence_no,
                    reason=f"Previous hash mismatch at sequence {row.sequence_no}.",
                )
            recomputed = compute_audit_record_hash(
                audit_id=row.audit_id,
                sequence_no=row.sequence_no,
                event_type=row.event_type,
                actor=row.actor,
                incident_id=row.incident_id,
                entity_type=row.entity_type,
                entity_id=row.entity_id,
                correlation_id=row.correlation_id,
                summary=row.summary,
                details=row.details_json,
                evidence_refs=row.evidence_refs_json,
                access_scope=row.access_scope,
                occurred_at=row.occurred_at,
                previous_record_hash=row.previous_record_hash,
            )
            if row.record_hash != recomputed:
                return AuditChainVerificationResult(
                    valid=False,
                    checked_count=expected_seq - 1,
                    broken_sequence_no=row.sequence_no,
                    reason=f"Record digest mismatch at sequence {row.sequence_no}.",
                )

            expected_prev_hash = row.record_hash
            expected_seq += 1

        head = await session.scalar(
            select(AuditChainHeadORM).where(AuditChainHeadORM.id == "default")
        )
        if rows and head is not None and (
            head.last_sequence_no != expected_seq - 1
            or head.last_record_hash != expected_prev_hash
        ):
            return AuditChainVerificationResult(
                valid=False,
                checked_count=len(rows),
                broken_sequence_no=expected_seq - 1,
                reason="Audit chain head does not match the latest persisted record.",
            )

        return AuditChainVerificationResult(valid=True, checked_count=len(rows))
