"""Async SQLAlchemy repository for persistent incidents, event links, evidence refs, and history."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import _SCOPE_HIERARCHY, AccessScope
from resilinet_soc.core.exceptions import ResourceNotFoundError, ValidationError
from resilinet_soc.domain.api import (
    EvidenceRefSummary,
    GroupedEvidenceRefs,
    IncidentApprovalSummaryResponse,
    IncidentDetailResponse,
    IncidentSummaryResponse,
    WorkflowHistoryEntry,
)
from resilinet_soc.domain.enums import (
    ApprovalDecision,
    ContainmentActionType,
    ContainmentStatus,
    DataOrigin,
    EvidenceSourceType,
    RiskTier,
    SeverityLevel,
)
from resilinet_soc.domain.incident import Incident
from resilinet_soc.infrastructure.database.models import (
    ContainmentActionRequestORM,
    ContainmentApprovalDecisionORM,
    EvidenceItemORM,
    IncidentEventLinkORM,
    IncidentEvidenceRefORM,
    IncidentORM,
    IncidentReportORM,
    IncidentWorkflowHistoryORM,
    SecurityEventORM,
)

IncidentSortField = Literal[
    "first_seen_at",
    "last_seen_at",
    "created_at",
    "updated_at",
    "severity",
]
SortOrder = Literal["asc", "desc"]


@dataclass(frozen=True, slots=True)
class IncidentPersistenceOutcome:
    """Result of idempotently creating or updating a persistent incident."""

    incident: IncidentDetailResponse
    created: bool
    updated: bool


def _stable_link_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:20]}"


class SqlAlchemyIncidentRepository:
    """Async repository managing persistent incidents and normalized references."""

    async def _fetch_counts(
        self, session: AsyncSession, incident_id: str
    ) -> tuple[int, int, int]:
        ev_count = int(
            await session.scalar(
                select(func.count(IncidentEventLinkORM.id)).where(
                    IncidentEventLinkORM.incident_id == incident_id
                )
            )
            or 0
        )
        ref_count = int(
            await session.scalar(
                select(func.count(IncidentEvidenceRefORM.id)).where(
                    IncidentEvidenceRefORM.incident_id == incident_id
                )
            )
            or 0
        )
        rep_count = int(
            await session.scalar(
                select(func.count(IncidentReportORM.report_id)).where(
                    IncidentReportORM.incident_id == incident_id
                )
            )
            or 0
        )
        return ev_count, ref_count, rep_count

    async def get_orm(self, session: AsyncSession, incident_id: str) -> IncidentORM | None:
        return await session.get(IncidentORM, incident_id)

    async def get_detail(
        self, session: AsyncSession, incident_id: str
    ) -> IncidentDetailResponse | None:
        """Load full persistent incident details with grouped evidence refs and history."""
        row = await session.get(IncidentORM, incident_id)
        if row is None:
            return None

        event_ids = list(
            (
                await session.scalars(
                    select(IncidentEventLinkORM.event_id)
                    .where(IncidentEventLinkORM.incident_id == incident_id)
                    .order_by(
                        IncidentEventLinkORM.linked_at.asc(),
                        IncidentEventLinkORM.event_id.asc(),
                    )
                )
            ).all()
        )

        ref_rows = (
            await session.execute(
                select(IncidentEvidenceRefORM, EvidenceItemORM.source_ref)
                .join(
                    EvidenceItemORM,
                    EvidenceItemORM.evidence_id == IncidentEvidenceRefORM.evidence_id,
                )
                .where(IncidentEvidenceRefORM.incident_id == incident_id)
                .order_by(
                    IncidentEvidenceRefORM.linked_at.asc(),
                    IncidentEvidenceRefORM.evidence_id.asc(),
                )
            )
        ).all()

        observed: list[EvidenceRefSummary] = []
        inferred: list[EvidenceRefSummary] = []
        contextual: list[EvidenceRefSummary] = []
        for ref_orm, src_ref in ref_rows:
            summary = EvidenceRefSummary(
                evidence_id=ref_orm.evidence_id,
                source_type=EvidenceSourceType(ref_orm.source_type),
                source_ref=src_ref,
                epistemic_role=ref_orm.epistemic_role,
                workflow_run_id=ref_orm.workflow_run_id,
            )
            if ref_orm.epistemic_role == "observed_fact":
                observed.append(summary)
            elif ref_orm.epistemic_role == "contextual_knowledge":
                contextual.append(summary)
            else:
                inferred.append(summary)

        history_rows = (
            await session.scalars(
                select(IncidentWorkflowHistoryORM)
                .where(IncidentWorkflowHistoryORM.incident_id == incident_id)
                .order_by(
                    IncidentWorkflowHistoryORM.recorded_at.asc(),
                    IncidentWorkflowHistoryORM.history_id.asc(),
                )
            )
        ).all()
        history = [
            WorkflowHistoryEntry(
                history_id=h.history_id,
                workflow_run_id=h.workflow_run_id,
                severity=SeverityLevel(h.severity),
                status=h.status,
                workflow_status=h.workflow_status,
                recorded_at=normalize_utc_timestamp(h.recorded_at),
            )
            for h in history_rows
        ]
        rep_count = int(
            await session.scalar(
                select(func.count(IncidentReportORM.report_id)).where(
                    IncidentReportORM.incident_id == incident_id
                )
            )
            or 0
        )

        return IncidentDetailResponse(
            incident_id=row.incident_id,
            correlation_id=row.correlation_id,
            title=row.title,
            status=row.status,
            severity=SeverityLevel(row.severity),
            data_origin=DataOrigin(row.data_origin),
            access_scope=row.access_scope,
            first_seen_at=normalize_utc_timestamp(row.first_seen_at),
            last_seen_at=normalize_utc_timestamp(row.last_seen_at),
            latest_workflow_run_id=row.latest_workflow_run_id,
            latest_workflow_status=row.latest_workflow_status,
            version=row.version,
            event_count=len(event_ids),
            evidence_count=len(ref_rows),
            report_count=rep_count,
            created_at=normalize_utc_timestamp(row.created_at),
            updated_at=normalize_utc_timestamp(row.updated_at),
            affected_asset_ids=list(row.affected_asset_ids_json),
            event_ids=event_ids,
            evidence_refs_by_role=GroupedEvidenceRefs(
                observed_fact=observed,
                inferred_correlation=inferred,
                contextual_knowledge=contextual,
            ),
            workflow_history=history,
        )

    async def upsert_incident_in_session(
        self,
        session: AsyncSession,
        *,
        incident: Incident,
        workflow_run_id: str,
        workflow_status: str,
        access_scope: AccessScope = "soc_analyst",
        warnings: tuple[str, ...] | list[str] = (),
        first_seen_at: datetime | None = None,
        last_seen_at: datetime | None = None,
    ) -> IncidentPersistenceOutcome:
        """Idempotently create or update an incident without duplicating events or evidence."""
        now = datetime.now(UTC)
        in_first = normalize_utc_timestamp(first_seen_at or incident.created_at)
        in_last = normalize_utc_timestamp(last_seen_at or max(in_first, incident.updated_at))
        if in_last < in_first:
            in_last = in_first

        existing = await session.get(IncidentORM, incident.incident_id)
        if existing is not None:
            # Check idempotent replay of the exact same workflow_run_id
            prior_run = await session.scalar(
                select(IncidentWorkflowHistoryORM).where(
                    IncidentWorkflowHistoryORM.incident_id == incident.incident_id,
                    IncidentWorkflowHistoryORM.workflow_run_id == workflow_run_id,
                    IncidentWorkflowHistoryORM.workflow_status == workflow_status,
                    IncidentWorkflowHistoryORM.status == incident.status,
                    IncidentWorkflowHistoryORM.severity == incident.severity.value,
                )
            )
            links_added = await self._sync_links(
                session,
                incident_id=incident.incident_id,
                event_ids=incident.event_ids,
                evidence_ids=incident.evidence_ids,
                workflow_run_id=workflow_run_id,
                now=now,
            )
            if prior_run is not None and not links_added:
                detail = await self.get_detail(session, incident.incident_id)
                assert detail is not None
                return IncidentPersistenceOutcome(incident=detail, created=False, updated=False)

            existing.first_seen_at = min(
                normalize_utc_timestamp(existing.first_seen_at), in_first
            )
            existing.last_seen_at = max(normalize_utc_timestamp(existing.last_seen_at), in_last)
            existing.status = incident.status
            existing.severity = incident.severity.value
            existing.title = incident.title
            existing.latest_workflow_run_id = workflow_run_id
            existing.latest_workflow_status = workflow_status
            existing.affected_asset_ids_json = list(
                dict.fromkeys([*existing.affected_asset_ids_json, *incident.affected_asset_ids])
            )
            existing.version += 1
            existing.updated_at = now
            session.add(
                IncidentWorkflowHistoryORM(
                    history_id=_stable_link_id("hist"),
                    incident_id=incident.incident_id,
                    workflow_run_id=workflow_run_id,
                    severity=incident.severity.value,
                    status=incident.status,
                    workflow_status=workflow_status,
                    warnings_json=list(warnings),
                    recorded_at=now,
                )
            )
            await session.flush()
            detail = await self.get_detail(session, incident.incident_id)
            assert detail is not None
            return IncidentPersistenceOutcome(incident=detail, created=False, updated=True)

        corr_id = (
            getattr(incident, "correlation_id", None) or incident.incident_id
        )
        orm_row = IncidentORM(
            incident_id=incident.incident_id,
            correlation_id=str(corr_id),
            title=incident.title,
            status=incident.status,
            severity=incident.severity.value,
            data_origin=incident.data_origin.value,
            access_scope=access_scope,
            first_seen_at=in_first,
            last_seen_at=in_last,
            latest_workflow_run_id=workflow_run_id,
            latest_workflow_status=workflow_status,
            affected_asset_ids_json=list(dict.fromkeys(incident.affected_asset_ids)),
            version=1,
            created_at=now,
            updated_at=now,
        )
        session.add(orm_row)
        await session.flush()

        await self._sync_links(
            session,
            incident_id=incident.incident_id,
            event_ids=incident.event_ids,
            evidence_ids=incident.evidence_ids,
            workflow_run_id=workflow_run_id,
            now=now,
        )
        session.add(
            IncidentWorkflowHistoryORM(
                history_id=_stable_link_id("hist"),
                incident_id=incident.incident_id,
                workflow_run_id=workflow_run_id,
                severity=incident.severity.value,
                status=incident.status,
                workflow_status=workflow_status,
                warnings_json=list(warnings),
                recorded_at=now,
            )
        )
        await session.flush()
        detail = await self.get_detail(session, incident.incident_id)
        assert detail is not None
        return IncidentPersistenceOutcome(incident=detail, created=True, updated=False)

    async def _sync_links(
        self,
        session: AsyncSession,
        *,
        incident_id: str,
        event_ids: list[str],
        evidence_ids: list[str],
        workflow_run_id: str,
        now: datetime,
    ) -> bool:
        changed = False
        for eid in dict.fromkeys(event_ids):
            ev_exists = await session.get(SecurityEventORM, eid)
            if ev_exists is None:
                raise ResourceNotFoundError(
                    f"Cannot link unknown security event '{eid}' to incident '{incident_id}'."
                )
            existing_link = await session.scalar(
                select(IncidentEventLinkORM).where(
                    IncidentEventLinkORM.incident_id == incident_id,
                    IncidentEventLinkORM.event_id == eid,
                )
            )
            if existing_link is None:
                session.add(
                    IncidentEventLinkORM(
                        id=_stable_link_id("incevt"),
                        incident_id=incident_id,
                        event_id=eid,
                        linked_at=now,
                    )
                )
                changed = True

        for ev_id in dict.fromkeys(evidence_ids):
            ev_item_row = await session.get(EvidenceItemORM, ev_id)
            if ev_item_row is None:
                raise ResourceNotFoundError(
                    f"Cannot link unknown evidence '{ev_id}' to incident '{incident_id}'."
                )
            existing_ref = await session.scalar(
                select(IncidentEvidenceRefORM).where(
                    IncidentEvidenceRefORM.incident_id == incident_id,
                    IncidentEvidenceRefORM.evidence_id == ev_id,
                )
            )
            if existing_ref is None:
                session.add(
                    IncidentEvidenceRefORM(
                        id=_stable_link_id("incevr"),
                        incident_id=incident_id,
                        evidence_id=ev_id,
                        epistemic_role=ev_item_row.evidence_role,
                        source_type=ev_item_row.source_type,
                        workflow_run_id=workflow_run_id,
                        linked_at=now,
                    )
                )
                changed = True

        if changed:
            await session.flush()
        return changed

    async def list_incidents(
        self,
        session: AsyncSession,
        *,
        caller_scope: AccessScope,
        authorized_incident_ids: frozenset[str] | None = None,
        severity: SeverityLevel | None = None,
        status: str | None = None,
        from_date: datetime | None = None,
        to_date: datetime | None = None,
        sort_by: IncidentSortField = "last_seen_at",
        sort_order: SortOrder = "desc",
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[IncidentSummaryResponse], int]:
        """List incidents filtered by authorization scope, severity, status, and date range."""
        if from_date is not None and to_date is not None and from_date > to_date:
            raise ValidationError("'from' timestamp cannot be greater than 'to' timestamp.")

        allowed_scopes = sorted(_SCOPE_HIERARCHY[caller_scope])
        filters: list[Any] = [IncidentORM.access_scope.in_(allowed_scopes)]
        if authorized_incident_ids is not None:
            if not authorized_incident_ids:
                return [], 0
            filters.append(IncidentORM.incident_id.in_(sorted(authorized_incident_ids)))
        if severity is not None:
            filters.append(IncidentORM.severity == severity.value)
        if status is not None:
            filters.append(IncidentORM.status == status)
        if from_date is not None:
            filters.append(IncidentORM.last_seen_at >= normalize_utc_timestamp(from_date))
        if to_date is not None:
            filters.append(IncidentORM.first_seen_at <= normalize_utc_timestamp(to_date))

        total = int(
            await session.scalar(select(func.count(IncidentORM.incident_id)).where(*filters)) or 0
        )

        severity_rank = case(
            (IncidentORM.severity == SeverityLevel.INFO.value, 0),
            (IncidentORM.severity == SeverityLevel.LOW.value, 1),
            (IncidentORM.severity == SeverityLevel.MEDIUM.value, 2),
            (IncidentORM.severity == SeverityLevel.HIGH.value, 3),
            (IncidentORM.severity == SeverityLevel.CRITICAL.value, 4),
            else_=0,
        )
        sort_column_map: dict[IncidentSortField, Any] = {
            "first_seen_at": IncidentORM.first_seen_at,
            "last_seen_at": IncidentORM.last_seen_at,
            "created_at": IncidentORM.created_at,
            "updated_at": IncidentORM.updated_at,
            "severity": severity_rank,
        }
        col = sort_column_map[sort_by]
        primary_order = col.asc() if sort_order == "asc" else col.desc()
        offset = (page - 1) * page_size

        rows = (
            await session.scalars(
                select(IncidentORM)
                .where(*filters)
                .order_by(primary_order, IncidentORM.incident_id.asc())
                .offset(offset)
                .limit(page_size)
            )
        ).all()

        items: list[IncidentSummaryResponse] = []
        for row in rows:
            ev_count, ref_count, rep_count = await self._fetch_counts(session, row.incident_id)
            items.append(
                IncidentSummaryResponse(
                    incident_id=row.incident_id,
                    correlation_id=row.correlation_id,
                    title=row.title,
                    status=row.status,
                    severity=SeverityLevel(row.severity),
                    data_origin=DataOrigin(row.data_origin),
                    access_scope=row.access_scope,
                    first_seen_at=normalize_utc_timestamp(row.first_seen_at),
                    last_seen_at=normalize_utc_timestamp(row.last_seen_at),
                    latest_workflow_run_id=row.latest_workflow_run_id,
                    latest_workflow_status=row.latest_workflow_status,
                    version=row.version,
                    event_count=ev_count,
                    evidence_count=ref_count,
                    report_count=rep_count,
                    created_at=normalize_utc_timestamp(row.created_at),
                    updated_at=normalize_utc_timestamp(row.updated_at),
                )
            )
        return items, total

    async def list_approvals_for_incident(
        self, session: AsyncSession, incident_id: str
    ) -> list[IncidentApprovalSummaryResponse]:
        """Return read-only approval requests and their decisions for an incident."""
        stmt = (
            select(ContainmentActionRequestORM, ContainmentApprovalDecisionORM)
            .outerjoin(
                ContainmentApprovalDecisionORM,
                ContainmentApprovalDecisionORM.action_id == ContainmentActionRequestORM.action_id,
            )
            .where(ContainmentActionRequestORM.incident_id == incident_id)
            .order_by(
                ContainmentActionRequestORM.requested_at.desc(),
                ContainmentActionRequestORM.action_id.asc(),
            )
        )
        rows = (await session.execute(stmt)).all()
        approvals: list[IncidentApprovalSummaryResponse] = []
        for req_row, dec_row in rows:
            approvals.append(
                IncidentApprovalSummaryResponse(
                    action_id=req_row.action_id,
                    incident_id=req_row.incident_id,
                    action_type=ContainmentActionType(req_row.action_type),
                    target_asset_id=req_row.target_asset_id,
                    risk_assessment_id=req_row.risk_assessment_id,
                    policy_decision_id=req_row.policy_decision_id,
                    risk_score=req_row.risk_score,
                    risk_tier=RiskTier(req_row.risk_tier),
                    requires_human_approval=req_row.requires_human_approval,
                    status=ContainmentStatus(req_row.status),
                    approval_state=ApprovalDecision(req_row.approval_state),
                    approver_id=dec_row.approver_id if dec_row is not None else None,
                    approval_id=dec_row.approval_id if dec_row is not None else None,
                    decision_rationale=dec_row.rationale if dec_row is not None else None,
                    decided_at=(
                        normalize_utc_timestamp(dec_row.decided_at)
                        if dec_row is not None
                        else None
                    ),
                    expires_at=(
                        normalize_utc_timestamp(req_row.expires_at)
                        if req_row.expires_at is not None
                        else None
                    ),
                    requested_by=req_row.requested_by,
                    requested_at=normalize_utc_timestamp(req_row.requested_at),
                )
            )
        return approvals
