"""Secured read-only REST API endpoints for persistent SOC incidents, reports, and approvals."""

import math
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from resilinet_soc.api.dependencies import (
    AuthenticatedPrincipal,
    authorize_incident_access,
    get_audit_repository,
    get_current_principal,
    get_db_session,
    get_session_factory,
)
from resilinet_soc.audit.repository import SqlAlchemyAuditRepository
from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.core.logging import get_correlation_id
from resilinet_soc.domain.api import (
    ApiResponse,
    IncidentApprovalListResponse,
    IncidentDetailResponse,
    IncidentReportListResponse,
    IncidentSummaryResponse,
    PaginatedResponse,
    PaginationMeta,
    ResponseMeta,
)
from resilinet_soc.domain.enums import ReportLanguage, SeverityLevel
from resilinet_soc.incidents.repository import (
    IncidentSortField,
    SortOrder,
    SqlAlchemyIncidentRepository,
)
from resilinet_soc.infrastructure.database.models import IncidentORM
from resilinet_soc.reporting.repository import SqlAlchemyIncidentReportRepository

router = APIRouter(prefix="/incidents", tags=["Incidents"])

_INCIDENT_REPO = SqlAlchemyIncidentRepository()
_REPORT_REPO = SqlAlchemyIncidentReportRepository()

IncidentStatusFilter = Literal["open", "investigating", "contained", "resolved", "closed"]


async def _load_authorized_incident(
    *,
    request: Request,
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    audit_repo: SqlAlchemyAuditRepository,
    principal: AuthenticatedPrincipal,
    incident_id: str,
    entity_type: str,
) -> IncidentORM:
    incident = await session.get(IncidentORM, incident_id)
    if incident is None:
        raise ResourceNotFoundError(
            f"Incident '{incident_id}' not found.",
            details={"incident_id": incident_id},
        )
    await authorize_incident_access(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        incident=incident,
        entity_type=entity_type,
        entity_id=incident_id,
    )
    return incident


@router.get(
    "",
    response_model=PaginatedResponse[IncidentSummaryResponse],
    summary="List persisted security incidents",
    description=(
        "Returns paginated security incidents filtered by caller authorization scope, "
        "optional severity/status/date window, and stable sorting."
    ),
)
async def list_incidents(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 20,
    severity: Annotated[SeverityLevel | None, Query()] = None,
    status: Annotated[IncidentStatusFilter | None, Query()] = None,
    from_date: Annotated[datetime | None, Query(alias="from")] = None,
    to_date: Annotated[datetime | None, Query(alias="to")] = None,
    sort_by: Annotated[IncidentSortField, Query()] = "last_seen_at",
    sort_order: Annotated[SortOrder, Query()] = "desc",
) -> PaginatedResponse[IncidentSummaryResponse]:
    """List incidents within caller scope with validated filtering and pagination."""
    items, total = await _INCIDENT_REPO.list_incidents(
        session,
        caller_scope=principal.access_scope,
        authorized_incident_ids=principal.authorized_incident_ids,
        severity=severity,
        status=status,
        from_date=from_date,
        to_date=to_date,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    return PaginatedResponse(
        data=items,
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total,
            total_pages=total_pages,
        ),
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )


@router.get(
    "/{incident_id}",
    response_model=ApiResponse[IncidentDetailResponse],
    summary="Retrieve full persisted incident detail",
    description=(
        "Returns persistent incident metadata, grouped Evidence Map references "
        "(observed_fact, inferred_correlation, contextual_knowledge), affected assets, "
        "and workflow history transitions."
    ),
)
async def get_incident_detail(
    incident_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[IncidentDetailResponse]:
    """Retrieve persistent incident detail after scope & IDOR verification."""
    await _load_authorized_incident(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        incident_id=incident_id,
        entity_type="incident",
    )
    detail = await _INCIDENT_REPO.get_detail(session, incident_id)
    assert detail is not None
    return ApiResponse(
        data=detail,
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )


@router.get(
    "/{incident_id}/reports",
    response_model=ApiResponse[IncidentReportListResponse],
    summary="List versioned bilingual reports for an incident",
    description=(
        "Returns historical and latest versioned EN/ML reports linked to the incident "
        "after authentication and authorization verification."
    ),
)
async def list_incident_reports(
    incident_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
    language: Annotated[ReportLanguage | None, Query()] = None,
) -> ApiResponse[IncidentReportListResponse]:
    """List persisted versioned bilingual reports belonging to the incident."""
    await _load_authorized_incident(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        incident_id=incident_id,
        entity_type="incident_reports",
    )
    listing = await _REPORT_REPO.list_for_incident(
        session, incident_id, language=language
    )
    return ApiResponse(
        data=listing,
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )


@router.get(
    "/{incident_id}/approvals",
    response_model=ApiResponse[IncidentApprovalListResponse],
    summary="List read-only containment approval records for an incident",
    description=(
        "Returns read-only containment requests and deterministic/human approval states "
        "for an incident. Does not mutate approval or containment state."
    ),
)
async def list_incident_approvals(
    incident_id: str,
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    audit_repo: Annotated[SqlAlchemyAuditRepository, Depends(get_audit_repository)],
) -> ApiResponse[IncidentApprovalListResponse]:
    """List containment approval records linked to the incident (read-only)."""
    await _load_authorized_incident(
        request=request,
        session=session,
        session_factory=session_factory,
        audit_repo=audit_repo,
        principal=principal,
        incident_id=incident_id,
        entity_type="incident_approvals",
    )
    approvals = await _INCIDENT_REPO.list_approvals_for_incident(session, incident_id)
    return ApiResponse(
        data=IncidentApprovalListResponse(
            incident_id=incident_id,
            approvals=approvals,
        ),
        meta=ResponseMeta(correlation_id=get_correlation_id()),
    )
