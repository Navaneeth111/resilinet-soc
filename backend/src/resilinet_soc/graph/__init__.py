"""Module E: Neo4j network topology graph modeling and bounded BFS/DFS traversal."""

from resilinet_soc.graph.memory import InMemoryNetworkGraphRepository
from resilinet_soc.graph.models import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    DeviceNode,
    DiscoveredAttackPath,
    GraphEdge,
    GraphNodeBase,
    GraphNodeLabel,
    GraphNodeUnion,
    GraphRelationshipType,
    IncidentNode,
    IPAddressNode,
    ReachableNodeHop,
    ServiceNode,
    TraversalConstraints,
    make_edge_key,
)
from resilinet_soc.graph.neo4j_adapter import (
    Neo4jBoltGraphRepository,
    build_upsert_edge_cypher,
    build_upsert_node_cypher,
)
from resilinet_soc.graph.repository import (
    GraphNeighborReaderProtocol,
    NetworkGraphRepositoryProtocol,
)
from resilinet_soc.graph.service import (
    GraphAttackPathOutcome,
    GraphDependencyOutcome,
    NetworkGraphService,
)

__all__ = [
    "AssetNode",
    "AttackPathDiscoveryResult",
    "DependencyReachabilityResult",
    "DeviceNode",
    "DiscoveredAttackPath",
    "GraphAttackPathOutcome",
    "GraphDependencyOutcome",
    "GraphEdge",
    "GraphNeighborReaderProtocol",
    "GraphNodeBase",
    "GraphNodeLabel",
    "GraphNodeUnion",
    "GraphRelationshipType",
    "IPAddressNode",
    "InMemoryNetworkGraphRepository",
    "IncidentNode",
    "Neo4jBoltGraphRepository",
    "NetworkGraphRepositoryProtocol",
    "NetworkGraphService",
    "ReachableNodeHop",
    "ServiceNode",
    "TraversalConstraints",
    "build_upsert_edge_cypher",
    "build_upsert_node_cypher",
    "make_edge_key",
]
