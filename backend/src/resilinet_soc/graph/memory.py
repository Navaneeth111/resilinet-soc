"""In-memory network graph repository for deterministic tests and offline dev."""

from collections import defaultdict

from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.graph.models import (
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    GraphEdge,
    GraphNodeUnion,
    GraphRelationshipType,
    TraversalConstraints,
    make_edge_key,
)
from resilinet_soc.graph.traversal import run_bounded_bfs, run_bounded_dfs_paths


def _union_evidence(existing: tuple[str, ...], incoming: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys([*existing, *incoming]))


class InMemoryNetworkGraphRepository:
    """In-memory graph store preserving provenance and deduplicating relationships."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNodeUnion] = {}
        self._edges: dict[str, GraphEdge] = {}
        self._outgoing: dict[str, set[str]] = defaultdict(set)

    async def upsert_node(self, node: GraphNodeUnion) -> GraphNodeUnion:
        """Idempotently insert or merge node metadata while preserving prior evidence."""
        existing = self._nodes.get(node.node_id)
        if existing is None:
            self._nodes[node.node_id] = node
            return node

        merged_evidence = _union_evidence(existing.source_evidence_ids, node.source_evidence_ids)
        merged_meta = {**existing.metadata, **node.metadata}
        merged = node.model_copy(
            update={
                "source_evidence_ids": merged_evidence,
                "metadata": merged_meta,
            }
        )
        self._nodes[node.node_id] = merged
        return merged

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        """Idempotently merge edges by (source, target, type), never duplicating links."""
        if edge.source_node_id not in self._nodes:
            raise ResourceNotFoundError(
                f"Source node '{edge.source_node_id}' does not exist.",
                details={"node_id": edge.source_node_id},
            )
        if edge.target_node_id not in self._nodes:
            raise ResourceNotFoundError(
                f"Target node '{edge.target_node_id}' does not exist.",
                details={"node_id": edge.target_node_id},
            )

        edge_key = make_edge_key(
            edge.source_node_id, edge.target_node_id, edge.relationship_type
        )
        existing = self._edges.get(edge_key)
        if existing is None:
            stored = edge.model_copy(update={"edge_id": edge_key})
            self._edges[edge_key] = stored
            self._outgoing[edge.source_node_id].add(edge_key)
            return stored

        merged = existing.model_copy(
            update={
                "source_evidence_ids": _union_evidence(
                    existing.source_evidence_ids, edge.source_evidence_ids
                ),
                "first_seen_at": min(existing.first_seen_at, edge.first_seen_at),
                "last_seen_at": max(existing.last_seen_at, edge.last_seen_at),
                "weight": edge.weight,
                "metadata": {**existing.metadata, **edge.metadata},
            }
        )
        self._edges[edge_key] = merged
        return merged

    async def get_node(self, node_id: str) -> GraphNodeUnion | None:
        return self._nodes.get(node_id)

    async def get_outgoing_edges(
        self,
        node_id: str,
        *,
        allowed_types: tuple[GraphRelationshipType, ...] | None = None,
    ) -> list[GraphEdge]:
        keys = self._outgoing.get(node_id, set())
        edges = [self._edges[k] for k in keys]
        if allowed_types is not None:
            allowed_set = set(allowed_types)
            edges = [e for e in edges if e.relationship_type in allowed_set]
        return edges

    async def list_edges(
        self,
        *,
        source_node_id: str | None = None,
        target_node_id: str | None = None,
        relationship_type: GraphRelationshipType | None = None,
    ) -> list[GraphEdge]:
        results: list[GraphEdge] = []
        for edge in self._edges.values():
            if source_node_id is not None and edge.source_node_id != source_node_id:
                continue
            if target_node_id is not None and edge.target_node_id != target_node_id:
                continue
            if relationship_type is not None and edge.relationship_type != relationship_type:
                continue
            results.append(edge)
        return results

    async def bfs_dependencies(
        self,
        start_node_id: str,
        constraints: TraversalConstraints,
    ) -> DependencyReachabilityResult:
        return await run_bounded_bfs(self, start_node_id, constraints)

    async def dfs_attack_paths(
        self,
        start_node_id: str,
        constraints: TraversalConstraints,
        *,
        target_node_id: str | None = None,
        stop_at_critical_assets: bool = True,
    ) -> AttackPathDiscoveryResult:
        return await run_bounded_dfs_paths(
            self,
            start_node_id,
            constraints,
            target_node_id=target_node_id,
            stop_at_critical_assets=stop_at_critical_assets,
        )
