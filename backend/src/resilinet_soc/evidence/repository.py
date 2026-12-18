"""Persistent immutable Evidence Map repository and claim-link management."""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.domain.enums import (
    CitationTier,
    DataOrigin,
    EvidenceSourceType,
)
from resilinet_soc.domain.evidence import Claim, EvidenceClaimLink, EvidenceItem
from resilinet_soc.infrastructure.database.models import (
    EvidenceClaimLinkORM,
    EvidenceClaimORM,
    EvidenceItemORM,
)

EvidenceRole = Literal["observed_fact", "inferred_correlation", "contextual_knowledge"]


@dataclass(frozen=True, slots=True)
class StoredEvidenceRecord:
    """Domain EvidenceItem paired with relational provenance metadata."""

    item: EvidenceItem
    raw_payload_id: str | None = None
    evidence_role: EvidenceRole = "observed_fact"
    metadata: dict[str, Any] = field(default_factory=dict)


class EvidenceMapRepositoryProtocol(Protocol):
    """Insert-and-query persistence contract for the centralized Evidence Map."""

    async def register_evidence(
        self,
        session: AsyncSession,
        item: EvidenceItem,
        *,
        raw_payload_id: str | None = None,
        evidence_role: EvidenceRole = "observed_fact",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[StoredEvidenceRecord, bool]: ...

    async def get_by_id(
        self,
        session: AsyncSession,
        evidence_id: str,
    ) -> StoredEvidenceRecord | None: ...

    async def resolve_reference(
        self,
        session: AsyncSession,
        reference: str,
    ) -> StoredEvidenceRecord | None: ...

    async def list_by_event(
        self,
        session: AsyncSession,
        event_id: str,
    ) -> list[StoredEvidenceRecord]: ...

    async def list_by_incident(
        self,
        session: AsyncSession,
        incident_id: str,
    ) -> list[StoredEvidenceRecord]: ...


def _to_stored_record(
    row: EvidenceItemORM,
    claim_ids: tuple[str, ...] = (),
) -> StoredEvidenceRecord:
    item = EvidenceItem(
        evidence_id=row.evidence_id,
        source_type=EvidenceSourceType(row.source_type),
        source_ref=row.source_ref,
        event_id=row.event_id,
        incident_id=row.incident_id,
        content=row.content,
        content_sha256=row.content_sha256,
        confidence=row.confidence,
        reliability=row.reliability,
        provenance=row.provenance,
        data_origin=DataOrigin(row.data_origin),
        associated_claim_ids=claim_ids,
        created_at=normalize_utc_timestamp(row.created_at),
    )
    return StoredEvidenceRecord(
        item=item,
        raw_payload_id=row.raw_payload_id,
        evidence_role=row.evidence_role,  # type: ignore[arg-type]
        metadata=dict(row.metadata_json),
    )


class SqlAlchemyEvidenceMapRepository:
    """Append-only SQLAlchemy repository preserving immutable Evidence Map records."""

    async def _load_claim_ids(self, session: AsyncSession, evidence_id: str) -> tuple[str, ...]:
        stmt = (
            select(EvidenceClaimLinkORM.claim_id)
            .where(EvidenceClaimLinkORM.evidence_id == evidence_id)
            .order_by(EvidenceClaimLinkORM.linked_at.asc())
        )
        rows = (await session.scalars(stmt)).all()
        return tuple(dict.fromkeys(rows))

    async def register_evidence(
        self,
        session: AsyncSession,
        item: EvidenceItem,
        *,
        raw_payload_id: str | None = None,
        evidence_role: EvidenceRole = "observed_fact",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[StoredEvidenceRecord, bool]:
        """Idempotently persist an immutable EvidenceItem without mutating prior rows."""
        existing = await session.get(EvidenceItemORM, item.evidence_id)
        if existing is not None:
            claim_ids = await self._load_claim_ids(session, existing.evidence_id)
            return _to_stored_record(existing, claim_ids), False

        orm_row = EvidenceItemORM(
            evidence_id=item.evidence_id,
            source_type=item.source_type.value,
            source_ref=item.source_ref,
            event_id=item.event_id,
            raw_payload_id=raw_payload_id,
            incident_id=item.incident_id,
            content=item.content,
            content_sha256=item.content_sha256,
            confidence=item.confidence,
            reliability=item.reliability,
            provenance=item.provenance,
            data_origin=item.data_origin.value,
            evidence_role=evidence_role,
            metadata_json=dict(metadata or {}),
            created_at=normalize_utc_timestamp(item.created_at),
        )
        session.add(orm_row)
        await session.flush()
        return _to_stored_record(orm_row, ()), True

    async def get_by_id(
        self,
        session: AsyncSession,
        evidence_id: str,
    ) -> StoredEvidenceRecord | None:
        """Retrieve an EvidenceItem and its associated claim IDs by primary key."""
        row = await session.get(EvidenceItemORM, evidence_id)
        if row is None:
            return None
        claim_ids = await self._load_claim_ids(session, row.evidence_id)
        return _to_stored_record(row, claim_ids)

    async def resolve_reference(
        self,
        session: AsyncSession,
        reference: str,
    ) -> StoredEvidenceRecord | None:
        """Resolve an evidence_id or source_ref (with optional citation brackets)."""
        cleaned = reference.strip()
        if cleaned.startswith("[") and cleaned.endswith("]"):
            cleaned = cleaned[1:-1].strip()
        if not cleaned:
            return None

        by_id = await self.get_by_id(session, cleaned)
        if by_id is not None:
            return by_id

        stmt = (
            select(EvidenceItemORM)
            .where(EvidenceItemORM.source_ref == cleaned)
            .order_by(EvidenceItemORM.created_at.asc())
        )
        by_ref = await session.scalar(stmt)
        if by_ref is None:
            return None
        claim_ids = await self._load_claim_ids(session, by_ref.evidence_id)
        return _to_stored_record(by_ref, claim_ids)

    async def list_by_event(
        self,
        session: AsyncSession,
        event_id: str,
    ) -> list[StoredEvidenceRecord]:
        """List all evidence items associated with a security event."""
        stmt = (
            select(EvidenceItemORM)
            .where(EvidenceItemORM.event_id == event_id)
            .order_by(EvidenceItemORM.created_at.asc())
        )
        rows = (await session.scalars(stmt)).all()
        results: list[StoredEvidenceRecord] = []
        for row in rows:
            claim_ids = await self._load_claim_ids(session, row.evidence_id)
            results.append(_to_stored_record(row, claim_ids))
        return results

    async def list_by_incident(
        self,
        session: AsyncSession,
        incident_id: str,
    ) -> list[StoredEvidenceRecord]:
        """List all evidence items associated with a security incident."""
        stmt = (
            select(EvidenceItemORM)
            .where(EvidenceItemORM.incident_id == incident_id)
            .order_by(EvidenceItemORM.created_at.asc())
        )
        rows = (await session.scalars(stmt)).all()
        results: list[StoredEvidenceRecord] = []
        for row in rows:
            claim_ids = await self._load_claim_ids(session, row.evidence_id)
            results.append(_to_stored_record(row, claim_ids))
        return results

    async def persist_claim_and_links(
        self,
        session: AsyncSession,
        claim: Claim,
        *,
        incident_id: str | None = None,
        event_id: str | None = None,
        citation_tier: CitationTier | None = None,
        validation_reason: str | None = None,
    ) -> list[EvidenceClaimLink]:
        """Persist a validated Claim and idempotent EvidenceClaimLink associations."""
        existing_claim = await session.get(EvidenceClaimORM, claim.claim_id)
        if existing_claim is None:
            claim_row = EvidenceClaimORM(
                claim_id=claim.claim_id,
                incident_id=incident_id,
                event_id=event_id,
                statement=claim.statement,
                verification_status=claim.status.value,
                citation_tier=citation_tier.value if citation_tier is not None else None,
                validation_reason=validation_reason,
                created_at=datetime.now(UTC),
            )
            session.add(claim_row)
            await session.flush()

        persisted_links: list[EvidenceClaimLink] = []
        for citation in claim.citations:
            existing_link = await session.scalar(
                select(EvidenceClaimLinkORM).where(
                    EvidenceClaimLinkORM.evidence_id == citation.evidence_id,
                    EvidenceClaimLinkORM.claim_id == claim.claim_id,
                    EvidenceClaimLinkORM.citation_tag == citation.citation_tag,
                )
            )
            if existing_link is not None:
                persisted_links.append(
                    EvidenceClaimLink(
                        link_id=existing_link.link_id,
                        evidence_id=existing_link.evidence_id,
                        claim_id=existing_link.claim_id,
                        citation_tag=existing_link.citation_tag,
                        tier=CitationTier(existing_link.tier),
                        linked_at=normalize_utc_timestamp(existing_link.linked_at),
                    )
                )
                continue

            now = datetime.now(UTC)
            link_id = f"lnk-{uuid4().hex}"
            link_row = EvidenceClaimLinkORM(
                link_id=link_id,
                evidence_id=citation.evidence_id,
                claim_id=claim.claim_id,
                citation_tag=citation.citation_tag,
                tier=citation.tier.value,
                linked_at=now,
            )
            session.add(link_row)
            await session.flush()
            persisted_links.append(
                EvidenceClaimLink(
                    link_id=link_id,
                    evidence_id=citation.evidence_id,
                    claim_id=claim.claim_id,
                    citation_tag=citation.citation_tag,
                    tier=citation.tier,
                    linked_at=now,
                )
            )
        return persisted_links
