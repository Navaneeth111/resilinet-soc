"""Blast-radius risk assessment service integrating Evidence Map and audit trail."""

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.core.config import RiskSettings
from resilinet_soc.domain.enums import AuditEventType, DataOrigin, EvidenceSourceType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.risk import BlastRadiusAssessment, BlastRadiusInput
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.graph.models import (
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    GraphNodeUnion,
)
from resilinet_soc.graph.service import GraphAttackPathOutcome, GraphDependencyOutcome
from resilinet_soc.risk.calculator import BlastRadiusCalculator
from resilinet_soc.risk.mapper import GraphToBlastRadiusMapper


@dataclass(frozen=True, slots=True)
class RiskAssessmentOutcome:
    """Result of deterministic blast-radius scoring and Evidence Map registration."""

    assessment: BlastRadiusAssessment
    evidence_id: str
    created: bool
    impacted_services: tuple[str, ...] = ()


class BlastRadiusService:
    """Coordinates graph-to-risk mapping, deterministic scoring, Evidence Map, and audit."""

    def __init__(
        self,
        *,
        settings: RiskSettings | None = None,
        calculator: BlastRadiusCalculator | None = None,
        mapper: GraphToBlastRadiusMapper | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._calculator = calculator or BlastRadiusCalculator(settings)
        self._mapper = mapper or GraphToBlastRadiusMapper()
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()

    @property
    def calculator(self) -> BlastRadiusCalculator:
        return self._calculator

    @property
    def mapper(self) -> GraphToBlastRadiusMapper:
        return self._mapper

    async def assess_from_input(
        self,
        session: AsyncSession,
        blast_input: BlastRadiusInput,
        *,
        event_id: str | None = None,
        source_graph_evidence_ids: tuple[str, ...] = (),
        missing_data_warnings: tuple[str, ...] = (),
        impacted_services: tuple[str, ...] = (),
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        record_audit: bool = True,
    ) -> RiskAssessmentOutcome:
        """Calculate blast-radius risk and idempotently register Evidence + Audit."""
        assessment = self._calculator.calculate(
            blast_input,
            source_graph_evidence_ids=source_graph_evidence_ids,
            missing_data_warnings=missing_data_warnings,
        )
        evidence_id = f"ev-risk-{assessment.assessment_id}"
        source_ref = f"risk_score:{assessment.assessment_id}"

        ev_item = EvidenceItem(
            evidence_id=evidence_id,
            source_type=EvidenceSourceType.RISK_SCORE,
            source_ref=source_ref,
            event_id=event_id,
            incident_id=assessment.incident_id,
            content=assessment.justification,
            confidence=blast_input.severity_confidence_multiplier,
            reliability=1.0,
            provenance=f"risk:blast_radius:{assessment.formula_version}",
            data_origin=data_origin,
        )
        stored, created = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role="inferred_correlation",
            metadata={
                "assessment_id": assessment.assessment_id,
                "formula_version": assessment.formula_version,
                "is_baseline_formula": assessment.is_baseline_formula,
                "score": assessment.score,
                "risk_tier": assessment.risk_tier.value,
                "breakdown": assessment.breakdown.model_dump(mode="json"),
                "target_asset_id": blast_input.target_asset_id,
                "affected_asset_ids": [a.asset_id for a in blast_input.affected_assets],
                "impacted_services": list(impacted_services),
                "source_graph_evidence_ids": list(source_graph_evidence_ids),
                "missing_data_warnings": list(missing_data_warnings),
            },
        )
        if created and record_audit:
            await self._audit_repo.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.RISK_CALCULATED,
                    actor="blast_radius_service",
                    incident_id=assessment.incident_id,
                    entity_type="risk_assessment",
                    entity_id=assessment.assessment_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"Calculated blast-radius score {assessment.score:.2f} "
                        f"({assessment.risk_tier.value}) for incident '{assessment.incident_id}'."
                    ),
                    details={
                        "assessment_id": assessment.assessment_id,
                        "formula_version": assessment.formula_version,
                        "score": assessment.score,
                        "risk_tier": assessment.risk_tier.value,
                        "source_graph_evidence_ids": list(source_graph_evidence_ids),
                    },
                    evidence_refs=(stored.item.evidence_id, *source_graph_evidence_ids),
                ),
            )

        return RiskAssessmentOutcome(
            assessment=assessment,
            evidence_id=stored.item.evidence_id,
            created=created,
            impacted_services=impacted_services,
        )

    async def assess_from_graph(
        self,
        session: AsyncSession,
        *,
        incident_id: str,
        target_asset_id: str,
        reachability: DependencyReachabilityResult | None = None,
        attack_paths: AttackPathDiscoveryResult | None = None,
        start_node: GraphNodeUnion | None = None,
        extra_nodes: dict[str, GraphNodeUnion] | None = None,
        total_graph_assets: int | None = None,
        operational_impact_factor: float | None = None,
        severity_confidence_multiplier: float = 1.0,
        graph_evidence_ids: tuple[str, ...] = (),
        event_id: str | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        record_audit: bool = True,
    ) -> RiskAssessmentOutcome:
        """Map graph outputs to BlastRadiusInput, compute score, and register evidence."""
        mapped = self._mapper.map(
            incident_id=incident_id,
            target_asset_id=target_asset_id,
            reachability=reachability,
            attack_paths=attack_paths,
            start_node=start_node,
            extra_nodes=extra_nodes,
            total_graph_assets=total_graph_assets,
            operational_impact_factor=operational_impact_factor,
            severity_confidence_multiplier=severity_confidence_multiplier,
            graph_evidence_ids=graph_evidence_ids,
        )
        return await self.assess_from_input(
            session,
            mapped.blast_input,
            event_id=event_id,
            source_graph_evidence_ids=mapped.source_graph_evidence_ids,
            missing_data_warnings=mapped.missing_data_warnings,
            impacted_services=mapped.impacted_services,
            data_origin=data_origin,
            correlation_id=correlation_id,
            record_audit=record_audit,
        )

    async def assess_from_graph_outcomes(
        self,
        session: AsyncSession,
        *,
        incident_id: str,
        target_asset_id: str,
        dependency_outcome: GraphDependencyOutcome | None = None,
        attack_path_outcome: GraphAttackPathOutcome | None = None,
        start_node: GraphNodeUnion | None = None,
        extra_nodes: dict[str, GraphNodeUnion] | None = None,
        total_graph_assets: int | None = None,
        operational_impact_factor: float | None = None,
        severity_confidence_multiplier: float = 1.0,
        event_id: str | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        record_audit: bool = True,
    ) -> RiskAssessmentOutcome:
        """Convenience wrapper preserving Evidence IDs from GraphService outcomes."""
        ev_ids: list[str] = []
        if dependency_outcome is not None:
            ev_ids.append(dependency_outcome.evidence_id)
        if attack_path_outcome is not None:
            ev_ids.append(attack_path_outcome.summary_evidence_id)
            ev_ids.extend(attack_path_outcome.path_evidence_ids)

        return await self.assess_from_graph(
            session,
            incident_id=incident_id,
            target_asset_id=target_asset_id,
            reachability=dependency_outcome.result if dependency_outcome else None,
            attack_paths=attack_path_outcome.result if attack_path_outcome else None,
            start_node=start_node,
            extra_nodes=extra_nodes,
            total_graph_assets=total_graph_assets,
            operational_impact_factor=operational_impact_factor,
            severity_confidence_multiplier=severity_confidence_multiplier,
            graph_evidence_ids=tuple(dict.fromkeys(ev_ids)),
            event_id=event_id,
            data_origin=data_origin,
            correlation_id=correlation_id,
            record_audit=record_audit,
        )
