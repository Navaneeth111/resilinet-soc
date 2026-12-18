"""Agent 2: Correlation Agent grouping related events and building Incident timeline.

Explicit Correlation-ID and Source-IP Ownership Policy
------------------------------------------------------
1. Exact ``correlation_id`` matching and heuristic ``source_ip`` matching execute as
   separate candidate queries, both restricted to the triggering event's
   ``data_origin``, a symmetric ``occurred_at`` window centered on the triggering
   event (``AgentSettings.correlation_window_minutes``), and recent-first quota
   selection (``AgentSettings.max_correlated_events``).
2. Unowned events (no rows in ``incident_events``) and events already linked to
   ``state.incident_id`` are eligible for correlation, preserving multi-event
   grouping and same-incident workflow re-run idempotency.
3. Upstream cross-incident event sharing would only be safe under an explicit,
   authenticated sharing contract that isolates event references from incident-scoped
   evidence and risk scores. Because current event and workflow contracts carry no
   cross-incident sharing entitlement, ``CorrelationAgent`` applies the conservative
   ownership policy: events already linked in ``incident_events`` to any foreign
   ``incident_id != state.incident_id`` are excluded from both exact ``correlation_id``
   and heuristic ``source_ip`` attachment.
4. Only the triggering event itself (``state.event``) is unconditionally retained.
5. Event-level evidence import is restricted to immutable observation/enrichment types
   owned by ``incident_id in (None, state.incident_id)`` so foreign-incident graph,
   risk, correlation, policy, approval, containment, and verification records never
   contaminate a distinct incident.
"""

import hashlib
import json
from datetime import datetime, timedelta
from typing import NamedTuple

from sqlalchemy import ColumnElement, select

from resilinet_soc.agents.state import AgentExecutionContext, AgentWorkflowState
from resilinet_soc.audit.hash_chain import normalize_utc_timestamp
from resilinet_soc.audit.repository import AuditAppendInput
from resilinet_soc.domain.enums import (
    AgentRole,
    AuditEventType,
    DataOrigin,
    EvidenceSourceType,
    SeverityLevel,
)
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import Incident, TimelineEntry
from resilinet_soc.evidence.repository import StoredEvidenceRecord
from resilinet_soc.infrastructure.database.models import IncidentEventLinkORM, SecurityEventORM

_CORRELATION_IMPORTABLE_SOURCE_TYPES: frozenset[EvidenceSourceType] = frozenset(
    {
        EvidenceSourceType.NETWORK_FLOW,
        EvidenceSourceType.TRIAGE,
        EvidenceSourceType.MITRE,
        EvidenceSourceType.SIGMA,
        EvidenceSourceType.CVE,
        EvidenceSourceType.RAG_KNOWLEDGE,
    }
)


class _CorrelatedEventView(NamedTuple):
    """Normalized projection used to merge persisted rows and triggering event uniformly."""

    event_id: str
    occurred_at: datetime
    data_origin: str
    alert_type: str
    source_ip: str
    dest_ip: str | None


def _stable_correlation_ev_id(incident_id: str) -> str:
    digest = hashlib.sha256(f"correlation:{incident_id}".encode()).hexdigest()[:16]
    return f"ev-cor-{digest}"


def _is_importable_event_evidence(rec: StoredEvidenceRecord, *, incident_id: str) -> bool:
    """Permit only unowned or current-incident event observation/enrichment evidence."""
    return (
        rec.item.incident_id in (None, incident_id)
        and rec.item.source_type in _CORRELATION_IMPORTABLE_SOURCE_TYPES
    )


def _foreign_ownership_exists(incident_id: str) -> ColumnElement[bool]:
    """Predicate matching events already linked to a different persisted incident."""
    return (
        select(IncidentEventLinkORM.id)
        .where(
            IncidentEventLinkORM.event_id == SecurityEventORM.event_id,
            IncidentEventLinkORM.incident_id != incident_id,
        )
        .exists()
    )


async def _query_bounded_candidates(
    ctx: AgentExecutionContext,
    *,
    match_predicate: ColumnElement[bool],
    origin_value: str,
    window_start: datetime,
    window_end: datetime,
    trigger_event_id: str,
    incident_id: str,
    limit: int,
) -> list[SecurityEventORM]:
    """Query recent-first candidate events within origin, time window, and ownership bounds."""
    if limit <= 0:
        return []
    stmt = (
        select(SecurityEventORM)
        .where(
            SecurityEventORM.event_id != trigger_event_id,
            SecurityEventORM.data_origin == origin_value,
            SecurityEventORM.occurred_at >= window_start,
            SecurityEventORM.occurred_at <= window_end,
            ~_foreign_ownership_exists(incident_id),
            match_predicate,
        )
        .order_by(SecurityEventORM.occurred_at.desc(), SecurityEventORM.event_id.asc())
        .limit(limit)
    )
    return list((await ctx.session.scalars(stmt)).all())


def _view_from_orm(row: SecurityEventORM) -> _CorrelatedEventView:
    return _CorrelatedEventView(
        event_id=row.event_id,
        occurred_at=normalize_utc_timestamp(row.occurred_at),
        data_origin=row.data_origin,
        alert_type=row.alert_type,
        source_ip=row.source_ip,
        dest_ip=row.dest_ip,
    )


class CorrelationAgent:
    """Correlates ingested security events into an Incident without mutating evidence."""

    role = AgentRole.CORRELATION

    async def run(
        self,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        event = state.event
        src_ip = str(event.source.ip)
        origin_value = DataOrigin(event.data_origin).value
        anchor_ts = normalize_utc_timestamp(event.occurred_at)
        window = timedelta(minutes=ctx.settings.agent.correlation_window_minutes)
        window_start = anchor_ts - window
        window_end = anchor_ts + window
        candidate_budget = max(0, ctx.settings.agent.max_correlated_events - 1)

        trigger_row = await ctx.session.scalar(
            select(SecurityEventORM).where(SecurityEventORM.event_id == event.event_id)
        )
        exact_rows = await _query_bounded_candidates(
            ctx,
            match_predicate=(SecurityEventORM.correlation_id == event.correlation_id),
            origin_value=origin_value,
            window_start=window_start,
            window_end=window_end,
            trigger_event_id=event.event_id,
            incident_id=state.incident_id,
            limit=candidate_budget,
        )
        ip_budget = candidate_budget - len(exact_rows)
        ip_rows = await _query_bounded_candidates(
            ctx,
            match_predicate=(
                (SecurityEventORM.correlation_id != event.correlation_id)
                & (SecurityEventORM.source_ip == src_ip)
            ),
            origin_value=origin_value,
            window_start=window_start,
            window_end=window_end,
            trigger_event_id=event.event_id,
            incident_id=state.incident_id,
            limit=ip_budget,
        )

        trigger_view = (
            _view_from_orm(trigger_row)
            if trigger_row is not None
            else _CorrelatedEventView(
                event_id=event.event_id,
                occurred_at=anchor_ts,
                data_origin=origin_value,
                alert_type=event.alert_type,
                source_ip=src_ip,
                dest_ip=str(event.destination.ip) if event.destination is not None else None,
            )
        )
        deduped_views: dict[str, _CorrelatedEventView] = {trigger_view.event_id: trigger_view}
        for row in [*exact_rows, *ip_rows]:
            deduped_views.setdefault(row.event_id, _view_from_orm(row))
        ordered_views = sorted(
            deduped_views.values(),
            key=lambda view: (view.occurred_at, view.event_id),
        )

        related_event_ids: list[str] = []
        affected_assets: list[str] = []
        if event.source.asset_id:
            affected_assets.append(event.source.asset_id)
        if event.destination is not None and event.destination.asset_id:
            affected_assets.append(event.destination.asset_id)

        timeline: list[TimelineEntry] = []
        for view in ordered_views:
            related_event_ids.append(view.event_id)
            ev_records = await ctx.evidence_repository.list_by_event(ctx.session, view.event_id)
            for rec in ev_records:
                if _is_importable_event_evidence(rec, incident_id=state.incident_id):
                    state.append_evidence(rec.item.evidence_id, role=rec.evidence_role)
            timeline.append(
                TimelineEntry(
                    timestamp=view.occurred_at,
                    actor=f"telemetry:{view.data_origin}",
                    description=(
                        f"{view.alert_type} from {view.source_ip} to "
                        f"{view.dest_ip or 'unknown'} [network_flow:{view.event_id}]"
                    ),
                    evidence_refs=[f"network_flow:{view.event_id}"],
                )
            )

        triage = state.triage_result
        sev = triage.severity if triage is not None else SeverityLevel(event.severity)
        cor_ev_id = _stable_correlation_ev_id(state.incident_id)
        summary = (
            f"Correlated {len(related_event_ids)} event(s) for incident '{state.incident_id}' "
            f"(source_ip={src_ip}, alert='{event.alert_type}')."
        )
        cor_item = EvidenceItem(
            evidence_id=cor_ev_id,
            source_type=EvidenceSourceType.CORRELATION,
            source_ref=f"correlation:{state.incident_id}",
            event_id=event.event_id,
            incident_id=state.incident_id,
            content=summary,
            content_sha256=hashlib.sha256(
                json.dumps(
                    {
                        "incident_id": state.incident_id,
                        "event_ids": related_event_ids,
                        "affected_assets": affected_assets,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest(),
            confidence=triage.confidence if triage is not None else 0.75,
            reliability=1.0,
            provenance="agent:correlation",
            data_origin=DataOrigin(event.data_origin),
        )
        stored_cor, created = await ctx.evidence_repository.register_evidence(
            ctx.session,
            cor_item,
            evidence_role="inferred_correlation",
            metadata={
                "correlated_event_ids": related_event_ids,
                "affected_asset_ids": affected_assets,
                "source_evidence_ids": list(state.observed_fact_evidence_ids),
            },
        )
        state.append_evidence(stored_cor.item.evidence_id, role="inferred_correlation")

        timeline.append(
            TimelineEntry(
                timestamp=stored_cor.item.created_at,
                actor="agent:correlation",
                description=f"{summary} [{stored_cor.item.source_ref}]",
                evidence_refs=[stored_cor.item.evidence_id, stored_cor.item.source_ref],
            )
        )

        incident = Incident(
            incident_id=state.incident_id,
            title=f"{event.alert_type} ({event.source.ip})",
            severity=sev,
            status="investigating",
            data_origin=DataOrigin(event.data_origin),
            event_ids=related_event_ids,
            affected_asset_ids=list(dict.fromkeys(affected_assets)),
            timeline=sorted(timeline, key=lambda t: t.timestamp),
            evidence_ids=list(state.evidence_ids),
        )

        if created:
            await ctx.audit_repository.append_in_session(
                ctx.session,
                AuditAppendInput(
                    event_type=AuditEventType.AGENT_EXECUTED,
                    actor="correlation_agent",
                    incident_id=state.incident_id,
                    entity_type="incident",
                    entity_id=state.incident_id,
                    correlation_id=state.correlation_id,
                    summary=summary,
                    details={"correlated_event_ids": related_event_ids},
                    evidence_refs=(stored_cor.item.evidence_id, *state.observed_fact_evidence_ids),
                ),
            )

        return state.model_copy(
            update={
                "incident": incident,
                "executed_agents": [*state.executed_agents, self.role],
            }
        )
