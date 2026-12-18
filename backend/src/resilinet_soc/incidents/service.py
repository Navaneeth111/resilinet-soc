"""Application service persisting incidents, audit trail, and best-effort WebSocket events."""

from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.repository import (
    AccessScope,
    AuditAppendInput,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.core.logging import get_logger
from resilinet_soc.domain.enums import AuditEventType, WebSocketChannel, WebSocketEventType
from resilinet_soc.domain.incident import Incident
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.incidents.repository import (
    IncidentPersistenceOutcome,
    SqlAlchemyIncidentRepository,
)

logger = get_logger(__name__)


class IncidentPersistenceService:
    """Coordinates idempotent incident persistence, audit logging, and WS alerts."""

    def __init__(
        self,
        *,
        repository: SqlAlchemyIncidentRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        event_bus: InMemoryEventBus | None = None,
    ) -> None:
        self._repo = repository or SqlAlchemyIncidentRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()
        self._event_bus = event_bus

    async def persist_incident(
        self,
        session: AsyncSession,
        *,
        incident: Incident,
        correlation_id: str,
        workflow_run_id: str,
        workflow_status: str,
        access_scope: AccessScope = "soc_analyst",
        warnings: tuple[str, ...] | list[str] = (),
        first_seen_at: datetime | None = None,
        last_seen_at: datetime | None = None,
        actor: str = "incident_persistence_service",
    ) -> IncidentPersistenceOutcome:
        """Persist or update incident atomically inside transaction with audit logging."""
        # Pass correlation_id without mutating caller Pydantic model unnecessarily
        outcome = await self._upsert_with_correlation(
            session,
            incident=incident,
            correlation_id=correlation_id,
            workflow_run_id=workflow_run_id,
            workflow_status=workflow_status,
            access_scope=access_scope,
            warnings=warnings,
            first_seen_at=first_seen_at,
            last_seen_at=last_seen_at,
        )

        if outcome.created or outcome.updated:
            audit_type = (
                AuditEventType.INCIDENT_CREATED
                if outcome.created
                else AuditEventType.INCIDENT_UPDATED
            )
            await self._audit_repo.append_in_session(
                session,
                AuditAppendInput(
                    event_type=audit_type,
                    actor=actor,
                    incident_id=outcome.incident.incident_id,
                    entity_type="incident",
                    entity_id=outcome.incident.incident_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"{'Created' if outcome.created else 'Updated'} persistent incident "
                        f"'{outcome.incident.incident_id}' (version={outcome.incident.version}, "
                        f"severity={outcome.incident.severity.value}, "
                        f"status={outcome.incident.status})."
                    ),
                    details={
                        "incident_id": outcome.incident.incident_id,
                        "version": outcome.incident.version,
                        "status": outcome.incident.status,
                        "severity": outcome.incident.severity.value,
                        "workflow_run_id": workflow_run_id,
                        "workflow_status": workflow_status,
                        "event_count": outcome.incident.event_count,
                        "evidence_count": outcome.incident.evidence_count,
                    },
                    evidence_refs=tuple(incident.evidence_ids),
                    access_scope=access_scope,
                ),
            )
        return outcome

    async def _upsert_with_correlation(
        self,
        session: AsyncSession,
        *,
        incident: Incident,
        correlation_id: str,
        workflow_run_id: str,
        workflow_status: str,
        access_scope: AccessScope,
        warnings: tuple[str, ...] | list[str],
        first_seen_at: datetime | None,
        last_seen_at: datetime | None,
    ) -> IncidentPersistenceOutcome:
        # Store correlation_id on ORM cleanly if Incident domain model didn't carry it
        outcome = await self._repo.upsert_incident_in_session(
            session,
            incident=incident,
            workflow_run_id=workflow_run_id,
            workflow_status=workflow_status,
            access_scope=access_scope,
            warnings=warnings,
            first_seen_at=first_seen_at,
            last_seen_at=last_seen_at,
        )
        orm_row = await self._repo.get_orm(session, incident.incident_id)
        if orm_row is not None and orm_row.correlation_id != correlation_id:
            orm_row.correlation_id = correlation_id
            await session.flush()
            refreshed = await self._repo.get_detail(session, incident.incident_id)
            if refreshed is not None:
                outcome = IncidentPersistenceOutcome(
                    incident=refreshed,
                    created=outcome.created,
                    updated=outcome.updated,
                )
        return outcome

    async def notify_incident_persisted(
        self,
        outcome: IncidentPersistenceOutcome,
        *,
        correlation_id: str | None = None,
    ) -> None:
        """Best-effort post-commit WebSocket notification (failures never fail DB writes)."""
        if self._event_bus is None or not (outcome.created or outcome.updated):
            return
        ws_type = (
            WebSocketEventType.INCIDENT_CREATED
            if outcome.created
            else WebSocketEventType.INCIDENT_UPDATED
        )
        raw_scope = outcome.incident.access_scope
        resolved_scope: AccessScope
        if raw_scope == "soc_analyst":
            resolved_scope = "soc_analyst"
        elif raw_scope == "admin":
            resolved_scope = "admin"
        else:
            resolved_scope = "restricted_audit"
        try:
            await self._event_bus.publish(
                event_type=ws_type,
                channel=WebSocketChannel.INCIDENT_UPDATES,
                incident_id=outcome.incident.incident_id,
                correlation_id=correlation_id or outcome.incident.correlation_id,
                access_scope=resolved_scope,
                payload={
                    "incident_id": outcome.incident.incident_id,
                    "title": outcome.incident.title,
                    "severity": outcome.incident.severity.value,
                    "status": outcome.incident.status,
                    "version": outcome.incident.version,
                    "latest_workflow_run_id": outcome.incident.latest_workflow_run_id,
                    "latest_workflow_status": outcome.incident.latest_workflow_status,
                },
            )
        except Exception as exc:
            logger.warning(
                "websocket_incident_notification_failed",
                incident_id=outcome.incident.incident_id,
                error=type(exc).__name__,
            )
