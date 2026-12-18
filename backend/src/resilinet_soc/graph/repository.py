"""Repository protocol and neighbor-reader abstraction for network graph stores."""

from typing import Protocol

from resilinet_soc.graph.models import (
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    GraphEdge,
    GraphNodeUnion,
    GraphRelationshipType,
    TraversalConstraints,
)


class GraphNeighborReaderProtocol(Protocol):
    """Minimal read contract shared across InMemory and Neo4j Bolt backends."""

    async def get_node(self, node_id: str) -> GraphNodeUnion | None: ...

    async def get_outgoing_edges(
        self,
        node_id: str,
        *,
        allowed_types: tuple[GraphRelationshipType, ...] | None = None,
    ) -> list[GraphEdge]: ...


class NetworkGraphRepositoryProtocol(GraphNeighborReaderProtocol, Protocol):
    """Full persistence and bounded traversal contract for network topology graphs."""

    async def upsert_node(self, node: GraphNodeUnion) -> GraphNodeUnion: ...

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge: ...

    async def list_edges(
        self,
        *,
        source_node_id: str | None = None,
        target_node_id: str | None = None,
        relationship_type: GraphRelationshipType | None = None,
    ) -> list[GraphEdge]: ...

    async def bfs_dependencies(
        self,
        start_node_id: str,
        constraints: TraversalConstraints,
    ) -> DependencyReachabilityResult: ...

    async def dfs_attack_paths(
        self,
        start_node_id: str,
        constraints: TraversalConstraints,
        *,
        target_node_id: str | None = None,
        stop_at_critical_assets: bool = True,
    ) -> AttackPathDiscoveryResult: ...
