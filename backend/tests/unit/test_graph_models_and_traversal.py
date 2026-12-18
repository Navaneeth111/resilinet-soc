"""Unit tests for graph models, cycle-safe BFS/DFS, bounds, windows, and Neo4j adapter."""

import builtins
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from resilinet_soc.core.config import Neo4jSettings
from resilinet_soc.core.exceptions import ExternalDependencyError, ResourceNotFoundError
from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.graph import (
    AssetNode,
    DeviceNode,
    GraphEdge,
    GraphNodeLabel,
    GraphRelationshipType,
    IncidentNode,
    InMemoryNetworkGraphRepository,
    IPAddressNode,
    Neo4jBoltGraphRepository,
    ServiceNode,
    TraversalConstraints,
    build_upsert_edge_cypher,
    build_upsert_node_cypher,
)


def _asset(
    node_id: str,
    *,
    hostname: str | None = None,
    critical: bool = False,
    evidence: tuple[str, ...] = ("ev-inv-1",),
) -> AssetNode:
    return AssetNode(
        node_id=node_id,
        hostname=hostname or f"{node_id}.internal",
        is_critical_asset=critical,
        source_evidence_ids=evidence,
        provenance="cmdb_snapshot",
        data_origin=DataOrigin.SIMULATED,
    )


@pytest.mark.unit
async def test_duplicate_nodes_and_edges_merge_provenance_without_duplication() -> None:
    repo = InMemoryNetworkGraphRepository()
    t0 = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 3, 11, 0, tzinfo=UTC)

    await repo.upsert_node(_asset("a1", evidence=("ev-1",)))
    merged_node = await repo.upsert_node(_asset("a1", evidence=("ev-2", "ev-1")))
    assert merged_node.source_evidence_ids == ("ev-1", "ev-2")

    await repo.upsert_node(_asset("a2", evidence=("ev-3",)))

    await repo.upsert_edge(
        GraphEdge(
            source_node_id="a1",
            target_node_id="a2",
            relationship_type=GraphRelationshipType.DEPENDS_ON,
            source_evidence_ids=("ev-edge-1",),
            provenance="flow_telemetry",
            first_seen_at=t1,
            last_seen_at=t1,
        )
    )
    merged_edge = await repo.upsert_edge(
        GraphEdge(
            source_node_id="a1",
            target_node_id="a2",
            relationship_type=GraphRelationshipType.DEPENDS_ON,
            source_evidence_ids=("ev-edge-2", "ev-edge-1"),
            provenance="flow_telemetry",
            first_seen_at=t0,
            last_seen_at=t0,
        )
    )
    all_edges = await repo.list_edges(source_node_id="a1")
    assert len(all_edges) == 1
    assert merged_edge.source_evidence_ids == ("ev-edge-1", "ev-edge-2")
    assert merged_edge.first_seen_at == t0
    assert merged_edge.last_seen_at == t1

    with pytest.raises(ResourceNotFoundError):
        await repo.upsert_edge(
            GraphEdge(
                source_node_id="a1",
                target_node_id="missing-node",
                relationship_type=GraphRelationshipType.CONNECTED_TO,
                provenance="test",
            )
        )


@pytest.mark.unit
async def test_cycles_and_disconnected_assets_handled_safely() -> None:
    repo = InMemoryNetworkGraphRepository()
    for node in (
        _asset("a", evidence=("ev-a",)),
        _asset("b", evidence=("ev-b",)),
        _asset("c", evidence=("ev-c",)),
        _asset("crit", critical=True, evidence=("ev-crit",)),
        _asset("isolated", evidence=("ev-iso",)),
        _asset("other-x", evidence=("ev-x",)),
        _asset("other-y", evidence=("ev-y",)),
    ):
        await repo.upsert_node(node)

    # Cycle: a -> a (self-loop), a -> b -> c -> a, plus b -> crit; disconnected: other-x -> other-y
    for src, dst in (
        ("a", "a"),
        ("a", "b"),
        ("b", "c"),
        ("c", "a"),
        ("b", "crit"),
        ("other-x", "other-y"),
    ):
        await repo.upsert_edge(
            GraphEdge(
                source_node_id=src,
                target_node_id=dst,
                relationship_type=GraphRelationshipType.CONNECTED_TO,
                provenance="netflow",
                source_evidence_ids=(f"ev-{src}-{dst}",),
            )
        )

    bfs = await repo.bfs_dependencies("a", TraversalConstraints(max_depth=5))
    hops = {h.node.node_id: h.hop_distance for h in bfs.reachable_nodes}
    assert hops == {"b": 1, "c": 2, "crit": 2}
    assert "isolated" not in hops
    assert "other-x" not in hops

    dfs = await repo.dfs_attack_paths("a", TraversalConstraints(max_depth=5, max_paths=10))
    assert len(dfs.paths) == 1
    assert dfs.paths[0].path.node_ids == ["a", "b", "crit"]
    assert dfs.paths[0].path.reaches_critical_asset is True
    assert "ev-a-b" in dfs.paths[0].supporting_evidence_ids

    # Disconnected isolated node yields empty traversals cleanly
    iso_bfs = await repo.bfs_dependencies("isolated", TraversalConstraints(max_depth=3))
    assert iso_bfs.reachable_nodes == ()
    assert iso_bfs.truncated is False
    iso_dfs = await repo.dfs_attack_paths("isolated", TraversalConstraints(max_depth=3))
    assert iso_dfs.paths == ()

    with pytest.raises(ResourceNotFoundError):
        await repo.bfs_dependencies("does-not-exist", TraversalConstraints())


@pytest.mark.unit
async def test_depth_limits_and_max_path_bounds_enforced() -> None:
    repo = InMemoryNetworkGraphRepository()
    for i in range(5):
        await repo.upsert_node(_asset(f"n{i}", critical=(i == 4)))
    for i in range(4):
        await repo.upsert_edge(
            GraphEdge(
                source_node_id=f"n{i}",
                target_node_id=f"n{i + 1}",
                relationship_type=GraphRelationshipType.DEPENDS_ON,
                provenance="topology",
            )
        )

    bfs_bounded = await repo.bfs_dependencies("n0", TraversalConstraints(max_depth=2))
    assert [h.node.node_id for h in bfs_bounded.reachable_nodes] == ["n1", "n2"]
    assert bfs_bounded.depth_limited is True
    assert bfs_bounded.truncated is True

    dfs_too_shallow = await repo.dfs_attack_paths("n0", TraversalConstraints(max_depth=2))
    assert dfs_too_shallow.paths == ()
    assert dfs_too_shallow.truncated_by_depth is True

    # Diamond fan-out with 4 simple paths capped at max_paths=2
    dag = InMemoryNetworkGraphRepository()
    for nid, crit in (("s", False), ("m1", False), ("m2", False), ("k1", False), ("k2", False),
                      ("t", True)):
        await dag.upsert_node(_asset(nid, critical=crit))
    for src, dst in (
        ("s", "m1"),
        ("s", "m2"),
        ("m1", "k1"),
        ("m1", "k2"),
        ("m2", "k1"),
        ("m2", "k2"),
        ("k1", "t"),
        ("k2", "t"),
    ):
        await dag.upsert_edge(
            GraphEdge(
                source_node_id=src,
                target_node_id=dst,
                relationship_type=GraphRelationshipType.CONNECTED_TO,
                provenance="dag",
            )
        )
    capped = await dag.dfs_attack_paths("s", TraversalConstraints(max_depth=5, max_paths=2))
    assert len(capped.paths) == 2
    assert capped.truncated_by_max_paths is True


@pytest.mark.unit
async def test_time_window_filters_stale_and_future_edges() -> None:
    repo = InMemoryNetworkGraphRepository()
    now = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
    for node in (
        IncidentNode(
            node_id="inc-1",
            incident_id="inc-1",
            title="SSH Intrusion",
            severity=SeverityLevel.HIGH,
            provenance="triage",
            observed_at=now,
        ),
        IPAddressNode(node_id="ip-1", ip="10.0.0.5", provenance="net", observed_at=now),
        DeviceNode(node_id="dev-1", device_type="server", provenance="cmdb", observed_at=now),
        ServiceNode(
            node_id="svc-ssh",
            service_name="ssh",
            port=22,
            provenance="cmdb",
            observed_at=now,
        ),
        _asset("db-core", critical=True),
    ):
        await repo.upsert_node(node)

    # Fresh edge inside window
    await repo.upsert_edge(
        GraphEdge(
            source_node_id="inc-1",
            target_node_id="ip-1",
            relationship_type=GraphRelationshipType.AFFECTS,
            provenance="alert",
            first_seen_at=now - timedelta(minutes=30),
            last_seen_at=now,
        )
    )
    # Stale historical edge outside window (3 days old)
    await repo.upsert_edge(
        GraphEdge(
            source_node_id="ip-1",
            target_node_id="db-core",
            relationship_type=GraphRelationshipType.CONNECTED_TO,
            provenance="old_flow",
            first_seen_at=now - timedelta(days=4),
            last_seen_at=now - timedelta(days=3),
        )
    )

    constraints = TraversalConstraints(
        max_depth=4,
        window_start=now - timedelta(hours=2),
        window_end=now + timedelta(minutes=5),
    )
    bfs = await repo.bfs_dependencies("inc-1", constraints)
    assert [h.node.node_id for h in bfs.reachable_nodes] == ["ip-1"]

    dfs = await repo.dfs_attack_paths("inc-1", constraints, target_node_id="db-core")
    assert dfs.paths == ()

    with pytest.raises(ValidationError, match="window_start"):
        TraversalConstraints(window_start=now, window_end=now - timedelta(hours=1))


@pytest.mark.unit
async def test_neo4j_cypher_builders_and_driver_adapter() -> None:
    node_cypher = build_upsert_node_cypher(GraphNodeLabel.ASSET)
    edge_cypher = build_upsert_edge_cypher(GraphRelationshipType.DEPENDS_ON)
    assert "MERGE (n:Asset {node_id: $node_id})" in node_cypher
    assert "MERGE (a)-[r:DEPENDS_ON {edge_key: $edge_key}]->(b)" in edge_cypher

    # Missing neo4j extra raises clean ExternalDependencyError
    real_import = builtins.__import__

    def _block_neo4j(name: str, *args: object, **kwargs: object) -> object:
        if name == "neo4j":
            raise ImportError("No module named 'neo4j'")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(builtins, "__import__", _block_neo4j)
    try:
        adapter = Neo4jBoltGraphRepository(Neo4jSettings(enabled=True))
        with pytest.raises(ExternalDependencyError, match="neo4j driver is not installed"):
            await adapter.start()
    finally:
        monkeypatch.undo()

    # Exercise Neo4jBoltGraphRepository query serialization with a fake async driver
    now_iso = datetime(2026, 12, 3, 12, 0, tzinfo=UTC).isoformat()

    class _FakeResult:
        def __init__(self, single_row: dict[str, Any] | None = None, rows: list[Any] | None = None):
            self._single = single_row
            self._rows = rows or []

        async def single(self) -> dict[str, Any] | None:
            return self._single

        async def data(self) -> list[dict[str, Any]]:
            return self._rows

    class _FakeSession:
        def __init__(self) -> None:
            self.queries: list[tuple[str, dict[str, Any]]] = []

        async def __aenter__(self) -> "_FakeSession":
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def run(self, query: str, params: dict[str, Any] | None = None) -> _FakeResult:
            self.queries.append((query, params or {}))
            if "MERGE (n:Asset" in query:
                return _FakeResult(
                    single_row={
                        "labels": ["Asset"],
                        "props": {
                            "node_id": "srv-1",
                            "hostname": "srv-1.local",
                            "asset_role": "server",
                            "importance": 0.9,
                            "is_critical_asset": True,
                            "provenance": "cmdb",
                            "data_origin": "simulated",
                            "observed_at": now_iso,
                            "source_evidence_ids": ["ev-1"],
                            "metadata_json": "{}",
                        },
                    }
                )
            if "RETURN a.node_id AS src" in query:
                return _FakeResult(
                    rows=[
                        {
                            "src": "srv-1",
                            "dst": "srv-1",
                            "rel_type": "DEPENDS_ON",
                            "props": {
                                "edge_key": "srv-1->DEPENDS_ON->srv-1",
                                "weight": 1.0,
                                "source_evidence_ids": ["ev-1"],
                                "provenance": "cmdb",
                                "data_origin": "simulated",
                                "first_seen_at": now_iso,
                                "last_seen_at": now_iso,
                                "metadata_json": "{}",
                            },
                        }
                    ]
                )
            return _FakeResult(
                single_row={
                    "labels": ["Asset"],
                    "props": {
                        "node_id": "srv-1",
                        "hostname": "srv-1.local",
                        "asset_role": "server",
                        "importance": 0.9,
                        "is_critical_asset": True,
                        "provenance": "cmdb",
                        "data_origin": "simulated",
                        "observed_at": now_iso,
                        "source_evidence_ids": ["ev-1"],
                        "metadata_json": "{}",
                    },
                }
            )

    class _FakeDriver:
        def session(self, **_kwargs: object) -> _FakeSession:
            return _FakeSession()

        async def close(self) -> None:
            return None

    repo = Neo4jBoltGraphRepository(Neo4jSettings(enabled=True))
    repo._driver = _FakeDriver()
    upserted = await repo.upsert_node(_asset("srv-1", critical=True, evidence=("ev-1",)))
    assert upserted.node_id == "srv-1"
    edges = await repo.list_edges(source_node_id="srv-1")
    assert len(edges) == 1
    await repo.ensure_constraints()
    await repo.stop()
