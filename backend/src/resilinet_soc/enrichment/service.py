"""Modular threat-intelligence enrichment coordinator registering EvidenceItems."""

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.domain.enums import AuditEventType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import CveContextRef, MitreTechniqueRef, SigmaMatchRef
from resilinet_soc.domain.ocsf import SecurityFindingEvent
from resilinet_soc.enrichment.mitre_mapper import MitreAttackMapper
from resilinet_soc.enrichment.port_cve_resolver import PortCveResolver
from resilinet_soc.enrichment.sigma_matcher import SigmaRuleMatcher
from resilinet_soc.evidence.repository import (
    EvidenceRole,
    SqlAlchemyEvidenceMapRepository,
)


@dataclass(frozen=True, slots=True)
class EventEnrichmentOutcome:
    """Combined optional outputs from modular MITRE, Sigma, and Port-CVE enrichers."""

    event_id: str
    mitre_techniques: tuple[MitreTechniqueRef, ...]
    sigma_matches: tuple[SigmaMatchRef, ...]
    cve_context: tuple[CveContextRef, ...]
    registered_evidence_ids: tuple[str, ...]


class ModularEnrichmentService:
    """Coordinates optional MITRE, Sigma, and Port->CVE enrichers independently."""

    def __init__(
        self,
        *,
        mitre_mapper: MitreAttackMapper | None = None,
        sigma_matcher: SigmaRuleMatcher | None = None,
        port_cve_resolver: PortCveResolver | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
        enable_mitre: bool = True,
        enable_sigma: bool = True,
        enable_cve: bool = True,
    ) -> None:
        self._mitre = mitre_mapper if enable_mitre else None
        if enable_mitre and self._mitre is None:
            self._mitre = MitreAttackMapper()

        self._sigma = sigma_matcher if enable_sigma else None
        if enable_sigma and self._sigma is None:
            self._sigma = SigmaRuleMatcher()

        self._cve = port_cve_resolver if enable_cve else None
        if enable_cve and self._cve is None:
            self._cve = PortCveResolver()

        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()

    async def enrich_event(
        self,
        session: AsyncSession,
        event: SecurityFindingEvent,
        *,
        incident_id: str | None = None,
        record_audit: bool = True,
    ) -> EventEnrichmentOutcome:
        """Run enabled enrichment modules and register separate EvidenceItems."""
        mitre_refs: list[MitreTechniqueRef] = []
        sigma_refs: list[SigmaMatchRef] = []
        cve_refs: list[CveContextRef] = []
        to_persist: list[tuple[EvidenceItem, EvidenceRole, dict[str, object]]] = []

        if self._mitre is not None:
            for tech_ref, ev_item, meta in self._mitre.map_event(event):
                mitre_refs.append(tech_ref)
                item_with_inc = (
                    ev_item.model_copy(update={"incident_id": incident_id})
                    if incident_id is not None
                    else ev_item
                )
                to_persist.append((item_with_inc, "inferred_correlation", meta))

        if self._sigma is not None:
            for sig_ref, ev_item, meta in self._sigma.match_event(event):
                sigma_refs.append(sig_ref)
                item_with_inc = (
                    ev_item.model_copy(update={"incident_id": incident_id})
                    if incident_id is not None
                    else ev_item
                )
                to_persist.append((item_with_inc, "inferred_correlation", meta))

        if self._cve is not None:
            for cve_ref, ev_item, meta in self._cve.resolve_event(event):
                cve_refs.append(cve_ref)
                item_with_inc = (
                    ev_item.model_copy(update={"incident_id": incident_id})
                    if incident_id is not None
                    else ev_item
                )
                to_persist.append((item_with_inc, "contextual_knowledge", meta))

        registered_ids: list[str] = []
        for ev_item, role, meta in to_persist:
            stored, created = await self._evidence_repo.register_evidence(
                session,
                ev_item,
                evidence_role=role,
                metadata=meta,
            )
            registered_ids.append(stored.item.evidence_id)
            if created and record_audit:
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.EVIDENCE_CREATED,
                        actor="modular_enrichment_service",
                        incident_id=incident_id,
                        entity_type="evidence_item",
                        entity_id=stored.item.evidence_id,
                        correlation_id=event.correlation_id,
                        summary=(
                            f"Registered {stored.item.source_type.value} enrichment evidence "
                            f"({role}) for event '{event.event_id}'."
                        ),
                        details={
                            "event_id": event.event_id,
                            "source_ref": stored.item.source_ref,
                            "evidence_role": role,
                            "provenance": stored.item.provenance,
                        },
                        evidence_refs=(stored.item.evidence_id,),
                    ),
                )

        return EventEnrichmentOutcome(
            event_id=event.event_id,
            mitre_techniques=tuple(mitre_refs),
            sigma_matches=tuple(sigma_refs),
            cve_context=tuple(cve_refs),
            registered_evidence_ids=tuple(registered_ids),
        )
