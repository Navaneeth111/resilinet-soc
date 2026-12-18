"""Network graph orchestration service registering traversal findings in Evidence Map."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from resilinet_soc.audit.repository import AuditAppendInput, SqlAlchemyAuditRepository
from resilinet_soc.core.config import Neo4jSettings
from resilinet_soc.domain.enums import AuditEventType, DataOrigin, EvidenceSourceType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.evidence.repository import SqlAlchemyEvidenceMapRepository
from resilinet_soc.graph.models import (
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    GraphRelationshipType,
    TraversalConstraints,
)
from resilinet_soc.graph.repository import NetworkGraphRepositoryProtocol


@dataclass(frozen=True, slots=True)
class GraphDependencyOutcome:
    """BFS dependency reachability result paired with its registered EvidenceItem ID."""

    result: DependencyReachabilityResult
    evidence_id: str


@dataclass(frozen=True, slots=True)
class GraphAttackPathOutcome:
    """DFS attack-path discovery result paired with registered EvidenceItem IDs."""

    result: AttackPathDiscoveryResult
    summary_evidence_id: str
    path_evidence_ids: tuple[str, ...]


def _stable_graph_evidence_id(prefix: str, payload: dict[str, object]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"ev-graph-{prefix}-{hashlib.sha256(encoded).hexdigest()[:20]}"


class NetworkGraphService:
    """Coordinates bounded Neo4j/in-memory graph exploration and Evidence Map registration."""

    def __init__(
        self,
        *,
        graph_repository: NetworkGraphRepositoryProtocol,
        settings: Neo4jSettings | None = None,
        evidence_repository: SqlAlchemyEvidenceMapRepository | None = None,
        audit_repository: SqlAlchemyAuditRepository | None = None,
    ) -> None:
        self._graph_repo = graph_repository
        self._settings = settings or Neo4jSettings()
        self._evidence_repo = evidence_repository or SqlAlchemyEvidenceMapRepository()
        self._audit_repo = audit_repository or SqlAlchemyAuditRepository()

    def build_constraints(
        self,
        *,
        max_depth: int,
        max_paths: int | None = None,
        max_visited_nodes: int = 500,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        apply_default_time_window: bool = False,
        allowed_relationship_types: tuple[GraphRelationshipType, ...] | None = None,
    ) -> TraversalConstraints:
        """Build validated traversal bounds applying configured defaults when requested."""
        resolved_end = window_end
        resolved_start = window_start
        if apply_default_time_window and resolved_start is None:
            anchor = resolved_end or datetime.now(UTC)
            resolved_end = anchor
            resolved_start = anchor - timedelta(hours=self._settings.default_time_window_hours)

        return TraversalConstraints(
            max_depth=max_depth,
            max_paths=max_paths or self._settings.max_path_results,
            max_visited_nodes=max_visited_nodes,
            window_start=resolved_start,
            window_end=resolved_end,
            allowed_relationship_types=allowed_relationship_types,
        )

    async def explore_dependencies(
        self,
        session: AsyncSession,
        start_node_id: str,
        *,
        event_id: str | None = None,
        incident_id: str | None = None,
        max_depth: int | None = None,
        max_visited_nodes: int = 500,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        apply_default_time_window: bool = False,
        allowed_relationship_types: tuple[GraphRelationshipType, ...] | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        record_audit: bool = True,
    ) -> GraphDependencyOutcome:
        """Run bounded BFS dependency traversal and register findings in Evidence Map."""
        constraints = self.build_constraints(
            max_depth=max_depth or self._settings.max_bfs_depth,
            max_visited_nodes=max_visited_nodes,
            window_start=window_start,
            window_end=window_end,
            apply_default_time_window=apply_default_time_window,
            allowed_relationship_types=allowed_relationship_types,
        )
        result = await self._graph_repo.bfs_dependencies(start_node_id, constraints)

        reachable_ids = [hop.node.node_id for hop in result.reachable_nodes]
        supporting_ev_ids = list(
            dict.fromkeys(
                [
                    *(
                        eid
                        for hop in result.reachable_nodes
                        for eid in hop.node.source_evidence_ids
                    ),
                    *(
                        eid
                        for edge in result.traversed_edges
                        for eid in edge.source_evidence_ids
                    ),
                ]
            )
        )
        evidence_id = _stable_graph_evidence_id(
            "bfs",
            {
                "incident_id": incident_id,
                "start": start_node_id,
                "max_depth": constraints.max_depth,
                "reachable": reachable_ids,
                "window_start": constraints.window_start.isoformat()
                if constraints.window_start
                else None,
                "window_end": constraints.window_end.isoformat()
                if constraints.window_end
                else None,
            },
        )
        content = (
            f"Bounded BFS dependency exploration from '{start_node_id}' "
            f"(max_depth={constraints.max_depth}) identified {len(reachable_ids)} reachable "
            f"entity/entities: [{', '.join(reachable_ids) if reachable_ids else 'none'}]"
            + (" (truncated by traversal bounds)." if result.truncated else ".")
        )
        ev_item = EvidenceItem(
            evidence_id=evidence_id,
            source_type=EvidenceSourceType.NEO4J_GRAPH,
            source_ref=f"neo4j_graph:bfs:{start_node_id}",
            event_id=event_id,
            incident_id=incident_id,
            content=content,
            confidence=1.0,
            reliability=1.0,
            provenance="graph:bounded_bfs_dependency_explorer",
            data_origin=data_origin,
        )
        stored, created = await self._evidence_repo.register_evidence(
            session,
            ev_item,
            evidence_role="inferred_correlation",
            metadata={
                "algorithm": "bfs",
                "start_node_id": start_node_id,
                "max_depth_applied": result.max_depth_applied,
                "reachable_node_ids": reachable_ids,
                "hop_distances": {
                    hop.node.node_id: hop.hop_distance for hop in result.reachable_nodes
                },
                "truncated": result.truncated,
                "depth_limited": result.depth_limited,
                "node_limit_reached": result.node_limit_reached,
                "supporting_source_evidence_ids": supporting_ev_ids,
                "window_start": result.window_start.isoformat() if result.window_start else None,
                "window_end": result.window_end.isoformat() if result.window_end else None,
            },
        )
        if created and record_audit:
            await self._audit_repo.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.EVIDENCE_CREATED,
                    actor="network_graph_service",
                    incident_id=incident_id,
                    entity_type="evidence_item",
                    entity_id=stored.item.evidence_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"Registered bounded BFS graph dependency evidence for '{start_node_id}'."
                    ),
                    details={
                        "algorithm": "bfs",
                        "reachable_count": len(reachable_ids),
                        "truncated": result.truncated,
                    },
                    evidence_refs=(stored.item.evidence_id,),
                ),
            )
        return GraphDependencyOutcome(result=result, evidence_id=stored.item.evidence_id)

    async def discover_attack_paths(
        self,
        session: AsyncSession,
        start_node_id: str,
        *,
        target_node_id: str | None = None,
        stop_at_critical_assets: bool = True,
        event_id: str | None = None,
        incident_id: str | None = None,
        max_depth: int | None = None,
        max_paths: int | None = None,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        apply_default_time_window: bool = False,
        allowed_relationship_types: tuple[GraphRelationshipType, ...] | None = None,
        data_origin: DataOrigin = DataOrigin.SIMULATED,
        correlation_id: str | None = None,
        record_audit: bool = True,
    ) -> GraphAttackPathOutcome:
        """Run bounded DFS attack-path enumeration and register findings in Evidence Map."""
        constraints = self.build_constraints(
            max_depth=max_depth or self._settings.max_dfs_depth,
            max_paths=max_paths or self._settings.max_path_results,
            window_start=window_start,
            window_end=window_end,
            apply_default_time_window=apply_default_time_window,
            allowed_relationship_types=allowed_relationship_types,
        )
        result = await self._graph_repo.dfs_attack_paths(
            start_node_id,
            constraints,
            target_node_id=target_node_id,
            stop_at_critical_assets=stop_at_critical_assets,
        )

        path_ev_ids: list[str] = []
        for discovered in result.paths:
            path_ev_id = _stable_graph_evidence_id(
                "dfs-path",
                {
                    "incident_id": incident_id,
                    "path_id": discovered.path.path_id,
                    "nodes": discovered.path.node_ids,
                    "edges": discovered.path.edge_types,
                },
            )
            path_desc = " -> ".join(discovered.path.node_ids)
            path_item = EvidenceItem(
                evidence_id=path_ev_id,
                source_type=EvidenceSourceType.NEO4J_GRAPH,
                source_ref=f"neo4j_graph:path:{discovered.path.path_id}",
                event_id=event_id,
                incident_id=incident_id,
                content=(
                    f"Potential attack/dependency path ({discovered.path.hop_count} hops, "
                    f"reaches_critical_asset={discovered.path.reaches_critical_asset}): "
                    f"{path_desc}"
                ),
                confidence=1.0,
                reliability=1.0,
                provenance="graph:bounded_dfs_attack_path",
                data_origin=data_origin,
            )
            stored_path, created = await self._evidence_repo.register_evidence(
                session,
                path_item,
                evidence_role="inferred_correlation",
                metadata={
                    "algorithm": "dfs",
                    "path_id": discovered.path.path_id,
                    "node_ids": discovered.path.node_ids,
                    "edge_types": discovered.path.edge_types,
                    "hop_count": discovered.path.hop_count,
                    "reaches_critical_asset": discovered.path.reaches_critical_asset,
                    "supporting_source_evidence_ids": list(discovered.supporting_evidence_ids),
                    "edge_provenances": list(discovered.edge_provenances),
                },
            )
            path_ev_ids.append(stored_path.item.evidence_id)
            if created and record_audit:
                await self._audit_repo.append_in_session(
                    session,
                    AuditAppendInput(
                        event_type=AuditEventType.EVIDENCE_CREATED,
                        actor="network_graph_service",
                        incident_id=incident_id,
                        entity_type="evidence_item",
                        entity_id=stored_path.item.evidence_id,
                        correlation_id=correlation_id,
                        summary=(
                            f"Registered DFS attack path '{discovered.path.path_id}' "
                            f"from '{start_node_id}'."
                        ),
                        details={
                            "algorithm": "dfs",
                            "path_id": discovered.path.path_id,
                            "hop_count": discovered.path.hop_count,
                        },
                        evidence_refs=(stored_path.item.evidence_id,),
                    ),
                )

        summary_id = _stable_graph_evidence_id(
            "dfs-summary",
            {
                "incident_id": incident_id,
                "start": start_node_id,
                "target": target_node_id,
                "max_depth": constraints.max_depth,
                "max_paths": constraints.max_paths,
                "paths": [p.path.path_id for p in result.paths],
                "window_start": constraints.window_start.isoformat()
                if constraints.window_start
                else None,
                "window_end": constraints.window_end.isoformat()
                if constraints.window_end
                else None,
            },
        )
        summary_item = EvidenceItem(
            evidence_id=summary_id,
            source_type=EvidenceSourceType.NEO4J_GRAPH,
            source_ref=f"neo4j_graph:dfs:{start_node_id}",
            event_id=event_id,
            incident_id=incident_id,
            content=(
                f"Bounded DFS from '{start_node_id}' (max_depth={constraints.max_depth}, "
                f"max_paths={constraints.max_paths}) discovered {len(result.paths)} path(s)."
            ),
            confidence=1.0,
            reliability=1.0,
            provenance="graph:bounded_dfs_summary",
            data_origin=data_origin,
        )
        stored_summary, summary_created = await self._evidence_repo.register_evidence(
            session,
            summary_item,
            evidence_role="inferred_correlation",
            metadata={
                "algorithm": "dfs",
                "start_node_id": start_node_id,
                "target_node_id": target_node_id,
                "path_count": len(result.paths),
                "path_evidence_ids": path_ev_ids,
                "truncated_by_max_paths": result.truncated_by_max_paths,
                "truncated_by_depth": result.truncated_by_depth,
            },
        )
        if summary_created and record_audit:
            await self._audit_repo.append_in_session(
                session,
                AuditAppendInput(
                    event_type=AuditEventType.EVIDENCE_CREATED,
                    actor="network_graph_service",
                    incident_id=incident_id,
                    entity_type="evidence_item",
                    entity_id=stored_summary.item.evidence_id,
                    correlation_id=correlation_id,
                    summary=(
                        f"Registered bounded DFS summary from '{start_node_id}' "
                        f"({len(result.paths)} path(s))."
                    ),
                    details={
                        "algorithm": "dfs",
                        "path_count": len(result.paths),
                        "truncated_by_max_paths": result.truncated_by_max_paths,
                    },
                    evidence_refs=(stored_summary.item.evidence_id,),
                ),
            )

        return GraphAttackPathOutcome(
            result=result,
            summary_evidence_id=stored_summary.item.evidence_id,
            path_evidence_ids=tuple(path_ev_ids),
        )
