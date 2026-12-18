"""Agent 4: Investigation Agent performing bounded graph traversal and advisory planning."""

from datetime import UTC, datetime

from resilinet_soc.agents.state import (
    AgentExecutionContext,
    AgentWorkflowState,
    extract_asset_node_ids,
)
from resilinet_soc.audit.repository import AuditAppendInput
from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.domain.containment import AdvisoryActionRecommendation
from resilinet_soc.domain.enums import AgentRole, AuditEventType, DataOrigin
from resilinet_soc.domain.incident import TimelineEntry
from resilinet_soc.graph import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    GraphNodeUnion,
    GraphRelationshipType,
    InMemoryNetworkGraphRepository,
    IPAddressNode,
    NetworkGraphRepositoryProtocol,
    NetworkGraphService,
)
from resilinet_soc.llm import InvestigationAdvisoryLlmOutput


class InvestigationAgent:
    """Investigates dependency blast radius and attack paths via Milestone 4A GraphService."""

    role = AgentRole.INVESTIGATION

    def __init__(
        self,
        *,
        graph_repository: NetworkGraphRepositoryProtocol | None = None,
        graph_service: NetworkGraphService | None = None,
    ) -> None:
        self._graph_repo = graph_repository or InMemoryNetworkGraphRepository()
        self._graph_service = graph_service

    @property
    def graph_repository(self) -> NetworkGraphRepositoryProtocol:
        return self._graph_repo

    async def _resolve_owner_asset(self, node_id: str) -> str:
        node = await self._graph_repo.get_node(node_id)
        if isinstance(node, IPAddressNode):
            has_ip_edges = await self._graph_repo.list_edges(
                target_node_id=node_id,
                relationship_type=GraphRelationshipType.HAS_IP,
            )
            if has_ip_edges:
                return has_ip_edges[0].source_node_id
        return node_id

    async def _resolve_start_node_id(self, state: AgentWorkflowState) -> str:
        event = state.event
        candidates: list[str] = []
        if event.destination is not None:
            if event.destination.asset_id:
                candidates.append(event.destination.asset_id)
            if event.destination.hostname:
                candidates.append(event.destination.hostname)
            candidates.append(str(event.destination.ip))
        if event.source.asset_id:
            candidates.append(event.source.asset_id)
        if event.source.hostname:
            candidates.append(event.source.hostname)
        candidates.append(str(event.source.ip))

        for cid in candidates:
            existing = await self._graph_repo.get_node(cid)
            if existing is not None:
                return await self._resolve_owner_asset(cid)

        # Secondary check across known edges/in-memory nodes for hostname or IP metadata matches
        edges = await self._graph_repo.list_edges()
        candidate_set = set(candidates)
        checked_ids: set[str] = set()
        for edge in edges:
            for nid in (edge.source_node_id, edge.target_node_id):
                if nid in checked_ids:
                    continue
                checked_ids.add(nid)
                node = await self._graph_repo.get_node(nid)
                if isinstance(node, AssetNode) and node.hostname in candidate_set:
                    return node.node_id
                if isinstance(node, IPAddressNode) and str(node.ip) in candidate_set:
                    return await self._resolve_owner_asset(node.node_id)

        return candidates[0]

    async def _collect_discovered_asset_ids(
        self,
        *,
        start_node_id: str,
        dep_result: DependencyReachabilityResult,
        path_result: AttackPathDiscoveryResult,
    ) -> list[str]:
        """Collect canonical AssetNode IDs discovered in start, BFS, and DFS results."""
        ordered_ids: list[str] = []
        seen: set[str] = set()
        nodes_by_id: dict[str, GraphNodeUnion] = {
            hop.node.node_id: hop.node for hop in dep_result.reachable_nodes
        }

        start_node = await self._graph_repo.get_node(start_node_id)
        if start_node is not None:
            nodes_by_id[start_node_id] = start_node
            if isinstance(start_node, AssetNode):
                seen.add(start_node.node_id)
                ordered_ids.append(start_node.node_id)

        for nid in extract_asset_node_ids(dep_result):
            if nid not in seen:
                seen.add(nid)
                ordered_ids.append(nid)

        dfs_asset_ids: list[str] = []
        for discovered_path in path_result.paths:
            for nid in discovered_path.path.node_ids:
                if nid in seen or nid in dfs_asset_ids:
                    continue
                node = nodes_by_id.get(nid)
                if node is None:
                    node = await self._graph_repo.get_node(nid)
                    if node is not None:
                        nodes_by_id[nid] = node
                if isinstance(node, AssetNode):
                    dfs_asset_ids.append(node.node_id)
        for nid in sorted(dfs_asset_ids):
            if nid not in seen:
                seen.add(nid)
                ordered_ids.append(nid)

        return ordered_ids

    async def run(
        self,
        state: AgentWorkflowState,
        ctx: AgentExecutionContext,
    ) -> AgentWorkflowState:
        graph_svc = self._graph_service or NetworkGraphService(
            graph_repository=self._graph_repo,
            settings=ctx.settings.neo4j,
            evidence_repository=ctx.evidence_repository,
            audit_repository=ctx.audit_repository,
        )
        start_node_id = await self._resolve_start_node_id(state)
        warnings = list(state.warnings)
        graph_found = False

        try:
            dep_out = await graph_svc.explore_dependencies(
                ctx.session,
                start_node_id,
                event_id=state.event.event_id,
                incident_id=state.incident_id,
                data_origin=DataOrigin(state.event.data_origin),
                correlation_id=state.correlation_id,
            )
            path_out = await graph_svc.discover_attack_paths(
                ctx.session,
                start_node_id,
                event_id=state.event.event_id,
                incident_id=state.incident_id,
                data_origin=DataOrigin(state.event.data_origin),
                correlation_id=state.correlation_id,
            )
            ctx.dependency_outcome = dep_out
            ctx.attack_path_outcome = path_out

            dep_result = dep_out.result
            path_result = path_out.result
            graph_found = True
            state.append_graph_evidence(dep_out.evidence_id)
            state.append_graph_evidence(path_out.summary_evidence_id)
            for peid in path_out.path_evidence_ids:
                state.append_graph_evidence(peid)
            fallback_refs = [dep_out.evidence_id, path_out.summary_evidence_id]
        except ResourceNotFoundError:
            ctx.dependency_outcome = None
            ctx.attack_path_outcome = None
            dep_result = DependencyReachabilityResult(
                start_node_id=start_node_id,
                max_depth_applied=ctx.settings.neo4j.max_bfs_depth,
            )
            path_result = AttackPathDiscoveryResult(
                start_node_id=start_node_id,
                max_depth_applied=ctx.settings.neo4j.max_dfs_depth,
                max_paths_applied=ctx.settings.neo4j.max_path_results,
            )
            warnings.append(
                f"Graph entity '{start_node_id}' is not registered in topology store; "
                "using conservative missing-graph risk baseline."
            )
            fallback_refs = list(state.observed_fact_evidence_ids or state.evidence_ids)

        # Build strictly advisory-only recommendation (never authorized or executed here)
        llm_res = await ctx.llm_client.generate_structured(
            role=self.role,
            prompt=(
                f"Propose one advisory-only containment recommendation for incident "
                f"'{state.incident_id}' targeting '{start_node_id}'. "
                f"Reachable nodes={len(dep_result.reachable_nodes)}, "
                f"Attack paths={len(path_result.paths)}. Cite existing evidence refs."
            ),
            system_prompt=(
                "You are InvestigationAgent in RESILINET-SOC. You may only propose an allowlisted "
                "advisory recommendation (advisory_only=true). Never authorize execution."
            ),
            response_model=InvestigationAdvisoryLlmOutput,
            context={
                "incident_id": state.incident_id,
                "target_asset_id": start_node_id,
                "evidence_refs": list(state.evidence_ids),
            },
        )
        adv_draft = llm_res.parsed
        verified_adv_refs: list[str] = []
        for ref in adv_draft.evidence_refs:
            resolved = await ctx.evidence_repository.resolve_reference(ctx.session, ref)
            if resolved is not None:
                verified_adv_refs.append(resolved.item.evidence_id)
        if not verified_adv_refs and fallback_refs:
            verified_adv_refs.append(fallback_refs[0])

        advisory = AdvisoryActionRecommendation(
            recommendation_id=f"rec-{state.workflow_run_id}",
            incident_id=state.incident_id,
            suggested_action_type=adv_draft.suggested_action_type,
            target_asset_id=adv_draft.target_asset_id,
            rationale=adv_draft.rationale,
            evidence_refs=verified_adv_refs,
            recommended_by=self.role,
            advisory_only=True,
        )

        discovered_asset_ids = (
            await self._collect_discovered_asset_ids(
                start_node_id=start_node_id,
                dep_result=dep_result,
                path_result=path_result,
            )
            if graph_found
            else []
        )

        attack_paths = [p.path for p in path_result.paths]
        updated_incident = state.incident
        if updated_incident is not None:
            fallback_tag = (
                fallback_refs[0] if fallback_refs else f"network_flow:{state.event.event_id}"
            )
            new_timeline = [
                *updated_incident.timeline,
                TimelineEntry(
                    timestamp=datetime.now(UTC),
                    actor="agent:investigation",
                    description=(
                        f"Bounded graph traversal from '{start_node_id}' found "
                        f"{len(dep_result.reachable_nodes)} dependency node(s) and "
                        f"{len(attack_paths)} attack path(s) [{fallback_tag}]."
                    ),
                    evidence_refs=fallback_refs,
                ),
            ]
            merged_affected_assets = list(
                dict.fromkeys([*updated_incident.affected_asset_ids, *discovered_asset_ids])
            )
            updated_incident = updated_incident.model_copy(
                update={
                    "affected_asset_ids": merged_affected_assets,
                    "attack_paths": attack_paths,
                    "timeline": sorted(new_timeline, key=lambda t: t.timestamp),
                    "evidence_ids": list(state.evidence_ids),
                }
            )

        audit_refs = tuple(state.graph_evidence_ids) if state.graph_evidence_ids else tuple(
            fallback_refs
        )
        await ctx.audit_repository.append_in_session(
            ctx.session,
            AuditAppendInput(
                event_type=AuditEventType.INVESTIGATION_DECISION,
                actor="investigation_agent",
                incident_id=state.incident_id,
                entity_type="graph_investigation",
                entity_id=start_node_id,
                correlation_id=state.correlation_id,
                summary=(
                    f"Investigation explored '{start_node_id}': "
                    f"{len(dep_result.reachable_nodes)} reachable dependencies, "
                    f"{len(attack_paths)} attack paths; issued advisory "
                    f"'{advisory.suggested_action_type.value}'."
                ),
                details={
                    "start_node_id": start_node_id,
                    "reachable_count": len(dep_result.reachable_nodes),
                    "attack_path_count": len(attack_paths),
                    "advisory_recommendation_id": advisory.recommendation_id,
                    "advisory_only": True,
                },
                evidence_refs=audit_refs,
            ),
        )

        if ctx.event_bus is not None:
            await ctx.event_bus.publish_investigation_updated(
                incident_id=state.incident_id,
                attack_path_count=len(attack_paths),
                reachable_node_count=len(dep_result.reachable_nodes),
                graph_evidence_ids=state.graph_evidence_ids,
                correlation_id=state.correlation_id,
            )

        return state.model_copy(
            update={
                "dependency_reachability": dep_result,
                "attack_paths_result": path_result,
                "advisory_recommendation": advisory,
                "incident": updated_incident,
                "warnings": warnings,
                "executed_agents": [*state.executed_agents, self.role],
            }
        )
