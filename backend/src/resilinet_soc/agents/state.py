"""Typed, Pydantic-validated shared LangGraph workflow state and evidence lineage."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import Field
from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.repository import SqlAlchemyAuditRepository
from resilinet_soc.core.config import Settings
from resilinet_soc.domain.containment import (
    AdvisoryActionRecommendation,
    ContainmentPolicyDecision,
)
from resilinet_soc.domain.enums import (
    AgentRole,
    LangGraphRouteDecision,
)
from resilinet_soc.domain.incident import (
    EnrichmentResult,
    Incident,
    IncidentReport,
    TriageResult,
)
from resilinet_soc.domain.ocsf import DomainModel, SecurityFindingEvent
from resilinet_soc.domain.risk import BlastRadiusAssessment
from resilinet_soc.events import InMemoryEventBus
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.graph.models import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
)
from resilinet_soc.graph.service import GraphAttackPathOutcome, GraphDependencyOutcome
from resilinet_soc.llm import LlmClientProtocol


class AgentWorkflowState(DomainModel):
    """Shared validated state propagated through conditional LangGraph SOC nodes."""

    workflow_run_id: str = Field(..., min_length=3, max_length=128)
    correlation_id: str = Field(..., min_length=3, max_length=128)
    incident_id: str = Field(..., min_length=3, max_length=128)
    event: SecurityFindingEvent

    # Evidence lineage preserving immutability and Cognitive SOC role separation
    evidence_ids: list[str] = Field(default_factory=list)
    observed_fact_evidence_ids: list[str] = Field(default_factory=list)
    inferred_correlation_evidence_ids: list[str] = Field(default_factory=list)
    contextual_knowledge_evidence_ids: list[str] = Field(default_factory=list)
    graph_evidence_ids: list[str] = Field(default_factory=list)

    # Routing and audit trace
    executed_agents: list[AgentRole] = Field(default_factory=list)
    route_history: list[LangGraphRouteDecision] = Field(default_factory=list)
    triage_requires_correlation: bool = False
    requires_graph_investigation: bool = False
    force_skip_graph_investigation: bool = False

    # Stage domain payloads
    triage_result: TriageResult | None = None
    incident: Incident | None = None
    enrichment_result: EnrichmentResult | None = None
    dependency_reachability: DependencyReachabilityResult | None = None
    attack_paths_result: AttackPathDiscoveryResult | None = None
    risk_assessment: BlastRadiusAssessment | None = None
    advisory_recommendation: AdvisoryActionRecommendation | None = None
    policy_decision: ContainmentPolicyDecision | None = None

    # Outputs and lifecycle status
    english_report: IncidentReport | None = None
    malayalam_report: IncidentReport | None = None
    benign_summary: str | None = None
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    status: Literal["running", "completed_benign", "completed", "failed"] = "running"

    def append_evidence(self, evidence_id: str, *, role: str) -> None:
        """Append evidence ID deduplicated across master and epistemic role lists."""
        if evidence_id not in self.evidence_ids:
            self.evidence_ids.append(evidence_id)
        if role == "observed_fact" and evidence_id not in self.observed_fact_evidence_ids:
            self.observed_fact_evidence_ids.append(evidence_id)
        elif (
            role == "inferred_correlation"
            and evidence_id not in self.inferred_correlation_evidence_ids
        ):
            self.inferred_correlation_evidence_ids.append(evidence_id)
        elif (
            role == "contextual_knowledge"
            and evidence_id not in self.contextual_knowledge_evidence_ids
        ):
            self.contextual_knowledge_evidence_ids.append(evidence_id)

    def append_graph_evidence(self, evidence_id: str) -> None:
        self.append_evidence(evidence_id, role="inferred_correlation")
        if evidence_id not in self.graph_evidence_ids:
            self.graph_evidence_ids.append(evidence_id)


@dataclass
class AgentExecutionContext:
    """Dependency container shared across workflow nodes during one execution."""

    session: AsyncSession
    settings: Settings
    llm_client: LlmClientProtocol
    evidence_repository: SqlAlchemyEvidenceMapRepository
    audit_repository: SqlAlchemyAuditRepository
    event_bus: InMemoryEventBus | None = None
    dependency_outcome: GraphDependencyOutcome | None = None
    attack_path_outcome: GraphAttackPathOutcome | None = None
    metadata: dict[str, Any] | None = None


def extract_asset_node_ids(reachability: DependencyReachabilityResult | None) -> list[str]:
    """Return sorted, deduplicated AssetNode IDs from BFS dependency reachability."""
    if reachability is None:
        return []
    return list(
        dict.fromkeys(
            hop.node.node_id
            for hop in sorted(
                (h for h in reachability.reachable_nodes if isinstance(h.node, AssetNode)),
                key=lambda h: (h.hop_distance, h.node.node_id),
            )
        )
    )


def sync_incident_from_state(
    state: AgentWorkflowState,
    *,
    extra_asset_ids: Iterable[str] = (),
) -> Incident:
    """Return Incident synced with workflow events, evidence, and AssetNode IDs."""
    if state.incident is None:
        raise ValueError("Cannot sync incident before state.incident is constructed.")
    traversal_assets = extract_asset_node_ids(state.dependency_reachability)
    return state.incident.model_copy(
        update={
            "affected_asset_ids": list(
                dict.fromkeys(
                    [
                        *state.incident.affected_asset_ids,
                        *traversal_assets,
                        *extra_asset_ids,
                    ]
                )
            ),
            "evidence_ids": list(
                dict.fromkeys([*state.incident.evidence_ids, *state.evidence_ids])
            ),
            "event_ids": list(
                dict.fromkeys([*state.incident.event_ids, state.event.event_id])
            ),
        }
    )
