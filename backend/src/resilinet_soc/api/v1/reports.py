"""Secured REST API endpoints for persistent bilingual reports & sanitized evidence."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.api.dependencies import (
    AuthenticatedPrincipal,
    authorize_incident_access,
    get_audit_repository,
    get_current_principal,
    get_db_session,
    get_session_factory,
)
from resilinet_soc.audit.repository import (
    AccessScope,
    AuditAppendInput,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.core.logging import get_correlation_id
from resilinet_soc.domain.api import (
    ApiResponse,
    IncidentReportDetailResponse,
    ReportEvidenceListResponse,
    ResponseMeta,
)
from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.infrastructure.database.models import IncidentORM
from resilinet_soc.reporting.repository import SqlAlchemyIncidentReportRepository

router = APIRouter(prefix="/reports", tags=["Reports"])

_REPORT_REPO = SqlAlchemyIncidentReportRepository()


async def _load_authorized_report_parent(
    *,
    request: Request,
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    audit_repo: SqlAlchemyAuditRepository,
    principal: AuthenticatedPrincipal,
    report_id: str,
    entity_type: str,
) -> tuple[IncidentReportDetailResponse, str, AccessScope]:
    report = await _REPORT_REPO.get_by_id(session, report_id)
    if report is None:
        raise ResourceNotFoundError(
            f"Report '{report_id}' not found.",
            details={"report_id": report_id},
        )
    parent = await session.get(IncidentORM, report.incident_id)
    if parent is None:
        raise ResourceNotFoundError(
            f"Parent incident '{report.incident_id}' for report '{report_id}' not found.",
            details={"report_id": report_id, "incident_id": report.incident_id},
        )
    await authorize_incident_access(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        incident=parent,
        entity_type=entity_type,
        entity_id=report_id,
    )
    return report, parent.incident_id, _audit_scope_for_incident(parent)


def _audit_scope_for_incident(parent: IncidentORM) -> AccessScope:
    if parent.access_scope == "admin":
        return "admin"
    if parent.access_scope == "soc_analyst":
        return "soc_analyst"
    return "restricted_audit"


@router.get(
    "/{report_id}",
    response_model=ApiResponse[IncidentReportDetailResponse],
    summary="Retrieve full bilingual report detail",
    description=(
        "Returns a persisted versioned EN or ML incident report after authentication, "
        "scope verification, and per-incident authorization checks. Records a committed "
        "REPORT_ACCESSED audit entry."
    ),
)
async def get_report_detail(
    report_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[IncidentReportDetailResponse]:
    """Fetch persisted bilingual report detail and record committed audit access."""
    report, parent_incident_id, parent_scope = await _load_authorized_report_parent(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        report_id=report_id,
        entity_type="incident_report",
    )
    corr_id = get_correlation_id()
    await session.rollback()
    await audit_repo.append_atomic(
        session_factory,
        AuditAppendInput(
            event_type=AuditEventType.REPORT_ACCESSED,
            actor=principal.principal_id,
            incident_id=parent_incident_id,
            entity_type="incident_report",
            entity_id=report_id,
            correlation_id=corr_id,
            summary=(
                f"Principal '{principal.principal_id}' accessed {report.language.value} "
                f"report '{report_id}' (v{report.version})."
            ),
            details={
                "report_id": report_id,
                "incident_id": parent_incident_id,
                "language": report.language.value,
                "version": report.version,
                "caller_scope": principal.access_scope,
            },
            access_scope=parent_scope,
        ),
    )
    return ApiResponse(
        data=report,
        meta=ResponseMeta(correlation_id=corr_id),
    )


@router.get(
    "/{report_id}/evidence",
    response_model=ApiResponse[ReportEvidenceListResponse],
    summary="Retrieve sanitized evidence metadata backing a report",
    description=(
        "Returns provenance, confidence, claim linkage, and redacted metadata for evidence "
        "cited by a persisted report. Secrets and raw unredacted payloads are never exposed."
    ),
)
async def get_report_evidence(
    report_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[ReportEvidenceListResponse]:
    """Fetch redacted Evidence Map metadata referenced by the report."""
    report, parent_incident_id, parent_scope = await _load_authorized_report_parent(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        report_id=report_id,
        entity_type="incident_report_evidence",
    )
    incident_id, items = await _REPORT_REPO.get_sanitized_evidence(session, report_id)
    corr_id = get_correlation_id()
    await session.rollback()
    await audit_repo.append_atomic(
        session_factory,
        AuditAppendInput(
            event_type=AuditEventType.REPORT_ACCESSED,
            actor=principal.principal_id,
            incident_id=parent_incident_id,
            entity_type="incident_report_evidence",
            entity_id=report_id,
            correlation_id=corr_id,
            summary=(
                f"Principal '{principal.principal_id}' accessed sanitized evidence metadata "
                f"for report '{report_id}' ({len(items)} items)."
            ),
            details={
                "report_id": report_id,
                "incident_id": parent_incident_id,
                "subresource": "evidence",
                "evidence_count": len(items),
                "language": report.language.value,
                "caller_scope": principal.access_scope,
            },
            access_scope=parent_scope,
        ),
    )
    return ApiResponse(
        data=ReportEvidenceListResponse(
            report_id=report_id,
            incident_id=incident_id,
            evidence_items=items,
        ),
        meta=ResponseMeta(correlation_id=corr_id),
    )
