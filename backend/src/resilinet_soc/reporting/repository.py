"""Persistent versioned bilingual report repository with validation & concurrency guards."""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import AccessScope, AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.core.exceptions import EvidenceIntegrityError, ResourceNotFoundError
from resilinet_soc.core.logging import _redact_mapping
from resilinet_soc.domain.api import (
    IncidentReportDetailResponse,
    IncidentReportListResponse,
    RedactedEvidenceMetadataResponse,
    ReportSummaryResponse,
)
from resilinet_soc.domain.enums import (
    AuditEventType,
    ClaimVerificationStatus,
    ReportAudience,
    ReportLanguage,
)
from resilinet_soc.domain.incident import IncidentReport
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.infrastructure.database.models import (
    EvidenceItemORM,
    IncidentORM,
    IncidentReportORM,
)
from resilinet_soc.reporting.parity import CitationParityResult, verify_bilingual_parity

_EXTRA_STRIPPED_EVIDENCE_KEYS = frozenset(
    {
        "raw_payload",
        "raw_text",
        "raw_event",
        "credentials",
        "private_key",
        "cookie",
        "cookies",
        "headers",
        "auth_header",
    }
)


def sanitize_evidence_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Redact credentials, secrets, and unrestricted raw payloads from Evidence metadata."""
    redacted = _redact_mapping(metadata)

    def _scrub(value: Any) -> Any:
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for k, v in value.items():
                if str(k).lower() in _EXTRA_STRIPPED_EVIDENCE_KEYS:
                    cleaned[str(k)] = "[REDACTED_RAW_DATA]"
                else:
                    cleaned[str(k)] = _scrub(v)
            return cleaned
        if isinstance(value, list):
            return [_scrub(item) for item in value]
        return value

    result = _scrub(redacted)
    return dict(result) if isinstance(result, dict) else {}


@dataclass(frozen=True, slots=True)
class PersistedBilingualReportsOutcome:
    """Persisted EN + ML bilingual report pair along with version & idempotency status."""

    english_report: IncidentReportDetailResponse
    malayalam_report: IncidentReportDetailResponse
    created: bool


def _orm_to_summary(row: IncidentReportORM) -> ReportSummaryResponse:
    return ReportSummaryResponse(
        report_id=row.report_id,
        incident_id=row.incident_id,
        workflow_run_id=row.workflow_run_id,
        language=ReportLanguage(row.language),
        audience=ReportAudience(row.audience),
        version=row.version,
        source_english_report_id=row.source_english_report_id,
        title=row.title,
        validation_status=row.validation_status,
        validation_metrics=dict(row.validation_metrics_json),
        parity_verified=row.parity_verified,
        word_count=row.word_count,
        created_at=normalize_utc_timestamp(row.created_at),
    )


def _orm_to_detail(row: IncidentReportORM) -> IncidentReportDetailResponse:
    return IncidentReportDetailResponse(
        report_id=row.report_id,
        incident_id=row.incident_id,
        workflow_run_id=row.workflow_run_id,
        language=ReportLanguage(row.language),
        audience=ReportAudience(row.audience),
        version=row.version,
        source_english_report_id=row.source_english_report_id,
        title=row.title,
        validation_status=row.validation_status,
        validation_metrics=dict(row.validation_metrics_json),
        parity_verified=row.parity_verified,
        word_count=row.word_count,
        created_at=normalize_utc_timestamp(row.created_at),
        executive_summary=row.executive_summary,
        technical_report=row.technical_report,
        full_narrative=row.full_narrative,
        timeline=list(row.timeline_json),
        recommendations=list(row.recommendations_json),
        claims=list(row.claims_json),
        evidence_refs=list(row.evidence_refs_json),
        citation_tags=list(row.citation_tags_json),
        preserved_identifiers=list(row.preserved_identifiers_json),
        regeneration_attempts=row.regeneration_attempts,
    )


class SqlAlchemyIncidentReportRepository:
    """Async repository storing immutable versioned bilingual SOC incident reports."""

    def __init__(
        self,
        *,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
    ) -> None:
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()

    @staticmethod
    async def _validate_report_before_persistence(
        session: AsyncSession,
        *,
        english_report: IncidentReport,
        malayalam_report: IncidentReport,
        parity: CitationParityResult | None,
    ) -> tuple[CitationParityResult, list[dict[str, Any]]]:
        if english_report.language != ReportLanguage.EN:
            raise EvidenceIntegrityError(
                "Source report must have language 'en'.",
                code="INVALID_SOURCE_REPORT_LANGUAGE",
            )
        if malayalam_report.language != ReportLanguage.ML:
            raise EvidenceIntegrityError(
                "Translated report must have language 'ml'.",
                code="INVALID_TRANSLATION_LANGUAGE",
            )
        if malayalam_report.incident_id != english_report.incident_id:
            raise EvidenceIntegrityError(
                "English and Malayalam reports must belong to the same incident_id.",
                code="REPORT_INCIDENT_MISMATCH",
            )
        if malayalam_report.source_english_report_id != english_report.report_id:
            raise EvidenceIntegrityError(
                "Malayalam report source_english_report_id must reference the English report_id.",
                code="BILINGUAL_LINEAGE_MISMATCH",
            )

        for label, rep in (("en", english_report), ("ml", malayalam_report)):
            if rep.validation.requires_regeneration:
                raise EvidenceIntegrityError(
                    f"Refusing to persist unvalidated '{label}' report failing validation.",
                    code="UNVALIDATED_REPORT_REJECTED",
                )
            if rep.unsupported_claim_count > 0 or rep.validation.unsupported_claims > 0:
                raise EvidenceIntegrityError(
                    f"Refusing to persist '{label}' report containing unsupported claims.",
                    code="UNSUPPORTED_CLAIMS_IN_REPORT",
                )
            if any(c.status == ClaimVerificationStatus.UNSUPPORTED for c in rep.claims):
                raise EvidenceIntegrityError(
                    f"Refusing to persist '{label}' report with unverified claim status.",
                    code="UNSUPPORTED_CLAIMS_IN_REPORT",
                )
            if not rep.claims or not rep.cited_evidence_ids:
                raise EvidenceIntegrityError(
                    f"Refusing to persist '{label}' report without verified claims and citations.",
                    code="MISSING_REPORT_EVIDENCE",
                )

        # Verify every cited EvidenceItem exists in DB & assemble role-preserving ref lineage
        all_ev_ids = list(
            dict.fromkeys(
                [*english_report.cited_evidence_ids, *malayalam_report.cited_evidence_ids]
            )
        )
        lineage_refs: list[dict[str, Any]] = []
        for ev_id in all_ev_ids:
            ev_row = await session.get(EvidenceItemORM, ev_id)
            if ev_row is None:
                raise EvidenceIntegrityError(
                    f"Report cites unknown EvidenceItem '{ev_id}'; persistence blocked.",
                    code="MISSING_EVIDENCE_REFERENCE",
                )
            lineage_refs.append(
                {
                    "evidence_id": ev_row.evidence_id,
                    "source_type": ev_row.source_type,
                    "source_ref": ev_row.source_ref,
                    "epistemic_role": ev_row.evidence_role,
                    "is_event_proof": ev_row.evidence_role == "observed_fact",
                }
            )

        checked_parity = parity or verify_bilingual_parity(
            english_report,
            malayalam_report,
            expected_identifiers=(english_report.incident_id,),
        )
        if not checked_parity.valid:
            raise EvidenceIntegrityError(
                "Refusing to persist Malayalam translation that failed citation parity: "
                + "; ".join(checked_parity.reasons),
                code="BILINGUAL_PARITY_VIOLATION",
            )
        return checked_parity, lineage_refs

    @staticmethod
    async def _next_version(
        session: AsyncSession, *, incident_id: str, language: str
    ) -> int:
        max_ver = await session.scalar(
            select(func.max(IncidentReportORM.version)).where(
                IncidentReportORM.incident_id == incident_id,
                IncidentReportORM.language == language,
            )
        )
        return int(max_ver or 0) + 1

    async def persist_validated_bilingual_pair_in_session(
        self,
        session: AsyncSession,
        *,
        english_report: IncidentReport,
        malayalam_report: IncidentReport,
        workflow_run_id: str | None = None,
        parity: CitationParityResult | None = None,
    ) -> PersistedBilingualReportsOutcome:
        """Validate lineage & parity strictly, then insert next immutable EN+ML version."""
        inc_row = await session.get(IncidentORM, english_report.incident_id)
        if inc_row is None:
            raise ResourceNotFoundError(
                f"Persistent incident '{english_report.incident_id}' must exist before "
                "persisting incident reports."
            )

        if workflow_run_id is not None:
            existing_en = await session.scalar(
                select(IncidentReportORM).where(
                    IncidentReportORM.incident_id == english_report.incident_id,
                    IncidentReportORM.workflow_run_id == workflow_run_id,
                    IncidentReportORM.language == ReportLanguage.EN.value,
                )
            )
            existing_ml = await session.scalar(
                select(IncidentReportORM).where(
                    IncidentReportORM.incident_id == english_report.incident_id,
                    IncidentReportORM.workflow_run_id == workflow_run_id,
                    IncidentReportORM.language == ReportLanguage.ML.value,
                )
            )
            if existing_en is not None and existing_ml is not None:
                return PersistedBilingualReportsOutcome(
                    english_report=_orm_to_detail(existing_en),
                    malayalam_report=_orm_to_detail(existing_ml),
                    created=False,
                )

        checked_parity, lineage_refs = await self._validate_report_before_persistence(
            session,
            english_report=english_report,
            malayalam_report=malayalam_report,
            parity=parity,
        )

        en_ver = await self._next_version(
            session,
            incident_id=english_report.incident_id,
            language=ReportLanguage.EN.value,
        )
        ml_ver = await self._next_version(
            session,
            incident_id=malayalam_report.incident_id,
            language=ReportLanguage.ML.value,
        )

        # Ensure report_id uniqueness across repeated versions without altering EN->ML FK link
        en_id = english_report.report_id
        if await session.get(IncidentReportORM, en_id) is not None:
            en_id = f"{english_report.report_id}-v{en_ver}"
        ml_id = malayalam_report.report_id
        if await session.get(IncidentReportORM, ml_id) is not None or ml_id == en_id:
            ml_id = f"{malayalam_report.report_id}-v{ml_ver}"

        now = datetime.now(UTC)
        en_row = IncidentReportORM(
            report_id=en_id,
            incident_id=english_report.incident_id,
            workflow_run_id=workflow_run_id,
            language=ReportLanguage.EN.value,
            audience=english_report.audience.value,
            version=en_ver,
            source_english_report_id=None,
            title=english_report.title,
            executive_summary=english_report.executive_summary or english_report.narrative,
            technical_report=english_report.technical_narrative or english_report.narrative,
            full_narrative=english_report.narrative,
            word_count=english_report.word_count,
            timeline_json=[t.model_dump(mode="json") for t in english_report.timeline],
            recommendations_json=list(english_report.recommendations),
            claims_json=[c.model_dump(mode="json") for c in english_report.claims],
            evidence_refs_json=lineage_refs,
            citation_tags_json=list(english_report.citation_tags),
            preserved_identifiers_json=list(english_report.preserved_identifiers),
            validation_status="validated",
            validation_metrics_json=english_report.validation.model_dump(mode="json"),
            parity_verified=True,
            parity_details_json={},
            regeneration_attempts=english_report.regeneration_attempts,
            created_at=normalize_utc_timestamp(english_report.generated_at or now),
        )
        session.add(en_row)
        await session.flush()

        ml_row = IncidentReportORM(
            report_id=ml_id,
            incident_id=malayalam_report.incident_id,
            workflow_run_id=workflow_run_id,
            language=ReportLanguage.ML.value,
            audience=malayalam_report.audience.value,
            version=ml_ver,
            source_english_report_id=en_row.report_id,
            title=malayalam_report.title,
            executive_summary=malayalam_report.executive_summary or malayalam_report.narrative,
            technical_report=malayalam_report.technical_narrative or malayalam_report.narrative,
            full_narrative=malayalam_report.narrative,
            word_count=malayalam_report.word_count,
            timeline_json=[t.model_dump(mode="json") for t in malayalam_report.timeline],
            recommendations_json=list(malayalam_report.recommendations),
            claims_json=[c.model_dump(mode="json") for c in malayalam_report.claims],
            evidence_refs_json=lineage_refs,
            citation_tags_json=list(malayalam_report.citation_tags),
            preserved_identifiers_json=list(malayalam_report.preserved_identifiers),
            validation_status="validated",
            validation_metrics_json=malayalam_report.validation.model_dump(mode="json"),
            parity_verified=checked_parity.valid,
            parity_details_json={
                "english_citation_tags": list(checked_parity.english_citation_tags),
                "malayalam_citation_tags": list(checked_parity.malayalam_citation_tags),
            },
            regeneration_attempts=malayalam_report.regeneration_attempts,
            created_at=normalize_utc_timestamp(malayalam_report.generated_at or now),
        )
        session.add(ml_row)
        await session.flush()

        return PersistedBilingualReportsOutcome(
            english_report=_orm_to_detail(en_row),
            malayalam_report=_orm_to_detail(ml_row),
            created=True,
        )

    async def persist_validated_bilingual_pair_atomic(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        english_report: IncidentReport,
        malayalam_report: IncidentReport,
        workflow_run_id: str | None = None,
        parity: CitationParityResult | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        correlation_id: str | None = None,
        access_scope: AccessScope = "soc_analyst",
        max_attempts: int = 5,
    ) -> PersistedBilingualReportsOutcome:
        """Persist versioned EN+ML reports atomically with retry safety under concurrency."""
        audit_repo = audit_repository or SqlAlchemyAuditRepository()
        for attempt in range(max_attempts):
            async with audit_repo.serialized_transaction(), session_factory() as session:
                try:
                    outcome = await self.persist_validated_bilingual_pair_in_session(
                        session,
                        english_report=english_report,
                        malayalam_report=malayalam_report,
                        workflow_run_id=workflow_run_id,
                        parity=parity,
                    )
                    if outcome.created:
                        await audit_repo.append_in_session(
                            session,
                            AuditAppendInput(
                                event_type=AuditEventType.REPORT_PERSISTED,
                                actor="incident_report_repository",
                                incident_id=outcome.english_report.incident_id,
                                entity_type="bilingual_incident_report",
                                entity_id=outcome.english_report.report_id,
                                correlation_id=correlation_id,
                                summary=(
                                    f"Persisted EN v{outcome.english_report.version} "
                                    f"({outcome.english_report.report_id}) and ML "
                                    f"v{outcome.malayalam_report.version} "
                                    f"({outcome.malayalam_report.report_id})."
                                ),
                                details={
                                    "english_report_id": outcome.english_report.report_id,
                                    "malayalam_report_id": outcome.malayalam_report.report_id,
                                    "english_version": outcome.english_report.version,
                                    "malayalam_version": outcome.malayalam_report.version,
                                    "workflow_run_id": workflow_run_id,
                                },
                                evidence_refs=tuple(english_report.cited_evidence_ids),
                                access_scope=access_scope,
                            ),
                        )
                    await session.commit()
                    return outcome
                except (IntegrityError, OperationalError):
                    await session.rollback()
                    if attempt == max_attempts - 1:
                        raise
            await asyncio.sleep(0.01 * (attempt + 1))
        raise RuntimeError("Unreachable report version retry loop termination.")  # pragma: no cover

    async def get_by_id(
        self, session: AsyncSession, report_id: str
    ) -> IncidentReportDetailResponse | None:
        row = await session.get(IncidentReportORM, report_id)
        return _orm_to_detail(row) if row is not None else None

    async def list_for_incident(
        self,
        session: AsyncSession,
        incident_id: str,
        *,
        language: ReportLanguage | None = None,
    ) -> IncidentReportListResponse:
        filters: list[Any] = [IncidentReportORM.incident_id == incident_id]
        if language is not None:
            filters.append(IncidentReportORM.language == language.value)
        rows = (
            await session.scalars(
                select(IncidentReportORM)
                .where(*filters)
                .order_by(
                    IncidentReportORM.version.desc(),
                    IncidentReportORM.language.asc(),
                    IncidentReportORM.report_id.asc(),
                )
            )
        ).all()
        summaries = [_orm_to_summary(r) for r in rows]

        lang_pairs = (
            await session.execute(
                select(IncidentReportORM.language, func.max(IncidentReportORM.version))
                .where(IncidentReportORM.incident_id == incident_id)
                .group_by(IncidentReportORM.language)
            )
        ).all()
        latest_by_lang = {str(lang): int(max_v) for lang, max_v in lang_pairs}
        available = [
            ReportLanguage(lang)
            for lang in sorted(latest_by_lang.keys())
        ]
        return IncidentReportListResponse(
            incident_id=incident_id,
            available_languages=available,
            latest_versions_by_language=latest_by_lang,
            reports=summaries,
        )

    async def get_sanitized_evidence(
        self, session: AsyncSession, report_id: str
    ) -> tuple[str, list[RedactedEvidenceMetadataResponse]]:
        """Retrieve sanitized evidence metadata referenced by a persisted report."""
        row = await session.get(IncidentReportORM, report_id)
        if row is None:
            raise ResourceNotFoundError(
                f"Report '{report_id}' not found.", details={"report_id": report_id}
            )
        ref_ids = [
            str(ref["evidence_id"]) for ref in row.evidence_refs_json if "evidence_id" in ref
        ]
        items: list[RedactedEvidenceMetadataResponse] = []
        for ev_id in dict.fromkeys(ref_ids):
            stored = await self._evidence_repo.get_by_id(session, ev_id)
            if stored is None:
                continue
            items.append(
                RedactedEvidenceMetadataResponse(
                    evidence_id=stored.item.evidence_id,
                    source_type=stored.item.source_type,
                    source_ref=stored.item.source_ref,
                    epistemic_role=stored.evidence_role,
                    event_id=stored.item.event_id,
                    incident_id=stored.item.incident_id,
                    content=stored.item.content,
                    confidence=stored.item.confidence,
                    reliability=stored.item.reliability,
                    provenance=stored.item.provenance,
                    data_origin=stored.item.data_origin,
                    associated_claim_ids=list(stored.item.associated_claim_ids),
                    metadata=sanitize_evidence_metadata(stored.metadata),
                    created_at=stored.item.created_at,
                )
            )
        return row.incident_id, items
