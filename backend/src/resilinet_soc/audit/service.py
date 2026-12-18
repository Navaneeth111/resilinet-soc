"""High-level append-only audit service coordinating atomic appends and verification."""

import asyncio

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.repository import (
    AccessScope,
    AuditAppendInput,
    AuditChainVerificationResult,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.domain.audit import AuditRecord


class AuditService:
    """Application service for append-only SOC audit logging and verification."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._repository = repository or SqlAlchemyAuditRepository(lock=asyncio.Lock())

    @property
    def repository(self) -> SqlAlchemyAuditRepository:
        """Expose underlying repository for in-transaction appends."""
        return self._repository

    async def record(self, entry: AuditAppendInput) -> AuditRecord:
        """Persist a new audit entry atomically with concurrency-safe hash chaining."""
        return await self._repository.append_atomic(self._session_factory, entry)

    async def verify_integrity(self) -> AuditChainVerificationResult:
        """Verify complete audit hash-chain integrity across stored records."""
        async with self._session_factory() as session:
            return await self._repository.verify_chain(session)

    async def list_records(
        self,
        *,
        caller_scope: AccessScope = "restricted_audit",
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditRecord]:
        """List audit records authorized for the caller's access scope."""
        async with self._session_factory() as session:
            return await self._repository.list_records(
                session, caller_scope=caller_scope, limit=limit, offset=offset
            )
