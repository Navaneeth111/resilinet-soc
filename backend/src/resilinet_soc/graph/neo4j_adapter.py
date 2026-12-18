"""Neo4j async Bolt adapter using strictly parameterized Cypher queries."""

import importlib
import json
from datetime import datetime
from typing import Any

from resilinet_soc.core.config import Neo4jSettings
from resilinet_soc.core.exceptions import ExternalDependencyError, ResourceNotFoundError
from resilinet_soc.domain.enums import DataOrigin
from resilinet_soc.graph.models import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    DeviceNode,
    GraphEdge,
    GraphNodeLabel,
    GraphNodeUnion,
    GraphRelationshipType,
    IncidentNode,
    IPAddressNode,
    ServiceNode,
    TraversalConstraints,
    make_edge_key,
)
from resilinet_soc.graph.traversal import run_bounded_bfs, run_bounded_dfs_paths

_LABEL_TO_MODEL: dict[GraphNodeLabel, type[GraphNodeUnion]] = {
    GraphNodeLabel.ASSET: AssetNode,
    GraphNodeLabel.IP_ADDRESS: IPAddressNode,
    GraphNodeLabel.DEVICE: DeviceNode,
    GraphNodeLabel.SERVICE: ServiceNode,
    GraphNodeLabel.INCIDENT: IncidentNode,
}

_SAFE_LABELS: dict[GraphNodeLabel, str] = {lbl: lbl.value for lbl in GraphNodeLabel}
_SAFE_REL_TYPES: dict[GraphRelationshipType, str] = {
    rel: rel.value for rel in GraphRelationshipType
}


def build_upsert_node_cypher(label: GraphNodeLabel) -> str:
    """Return parameterized MERGE query for a validated node label."""
    safe_label = _SAFE_LABELS[label]
    return (
        f"MERGE (n:{safe_label} {{node_id: $node_id}}) "
        "ON CREATE SET "
        "n = $props, "
        "n.source_evidence_ids = $source_evidence_ids "
        "ON MATCH SET "
        "n += $props, "
        "n.source_evidence_ids = coalesce(n.source_evidence_ids, []) + "
        "[eid IN $source_evidence_ids WHERE NOT eid IN coalesce(n.source_evidence_ids, [])] "
        "RETURN labels(n) AS labels, properties(n) AS props"
    )


def build_upsert_edge_cypher(rel_type: GraphRelationshipType) -> str:
    """Return parameterized MERGE query for a validated relationship type."""
    safe_rel = _SAFE_REL_TYPES[rel_type]
    return (
        "MATCH (a {node_id: $source_node_id}), (b {node_id: $target_node_id}) "
        f"MERGE (a)-[r:{safe_rel} {{edge_key: $edge_key}}]->(b) "
        "ON CREATE SET "
        "r = $props, "
        "r.edge_key = $edge_key, "
        "r.source_evidence_ids = $source_evidence_ids, "
        "r.first_seen_at = $first_seen_at, "
        "r.last_seen_at = $last_seen_at "
        "ON MATCH SET "
        "r += $props, "
        "r.source_evidence_ids = coalesce(r.source_evidence_ids, []) + "
        "[eid IN $source_evidence_ids WHERE NOT eid IN coalesce(r.source_evidence_ids, [])], "
        "r.first_seen_at = CASE WHEN r.first_seen_at < $first_seen_at "
        "THEN r.first_seen_at ELSE $first_seen_at END, "
        "r.last_seen_at = CASE WHEN r.last_seen_at > $last_seen_at "
        "THEN r.last_seen_at ELSE $last_seen_at END "
        "RETURN type(r) AS rel_type, properties(r) AS props"
    )


def _node_to_props(node: GraphNodeUnion) -> dict[str, Any]:
    raw = node.model_dump(mode="json")
    raw.pop("label", None)
    raw.pop("source_evidence_ids", None)
    raw["metadata_json"] = json.dumps(raw.pop("metadata", {}), sort_keys=True)
    return raw


def _props_to_node(labels: list[str], props: dict[str, Any]) -> GraphNodeUnion:
    label_enum = next((GraphNodeLabel(lbl) for lbl in labels if lbl in _SAFE_LABELS.values()), None)
    if label_enum is None:
        raise ExternalDependencyError(f"Unexpected Neo4j node labels: {labels}")
    data = dict(props)
    data["label"] = label_enum.value
    meta_raw = data.pop("metadata_json", "{}")
    data["metadata"] = json.loads(meta_raw) if isinstance(meta_raw, str) else dict(meta_raw)
    data["source_evidence_ids"] = tuple(data.get("source_evidence_ids") or ())
    return _LABEL_TO_MODEL[label_enum].model_validate(data)


def _props_to_edge(
    *,
    source_node_id: str,
    target_node_id: str,
    rel_type: str,
    props: dict[str, Any],
) -> GraphEdge:
    meta_raw = props.get("metadata_json", "{}")
    metadata = json.loads(meta_raw) if isinstance(meta_raw, str) else dict(meta_raw)
    return GraphEdge(
        edge_id=str(props.get("edge_key") or make_edge_key(
            source_node_id, target_node_id, GraphRelationshipType(rel_type)
        )),
        source_node_id=source_node_id,
        target_node_id=target_node_id,
        relationship_type=GraphRelationshipType(rel_type),
        weight=float(props.get("weight", 1.0)),
        source_evidence_ids=tuple(props.get("source_evidence_ids") or ()),
        provenance=str(props.get("provenance", "neo4j")),
        data_origin=DataOrigin(str(props.get("data_origin", DataOrigin.SIMULATED.value))),
        first_seen_at=datetime.fromisoformat(str(props["first_seen_at"])),
        last_seen_at=datetime.fromisoformat(str(props["last_seen_at"])),
        metadata=metadata,
    )


class Neo4jBoltGraphRepository:
    """Async Neo4j Bolt graph repository (lazy-imports neo4j driver for [infra])."""

    def __init__(self, settings: Neo4jSettings) -> None:
        self._settings = settings
        self._driver: Any = None

    async def start(self) -> None:
        try:
            neo4j_mod = importlib.import_module("neo4j")
        except ImportError as exc:
            raise ExternalDependencyError(
                "neo4j driver is not installed. Install optional dependency group '[infra]'."
            ) from exc

        self._driver = neo4j_mod.AsyncGraphDatabase.driver(
            self._settings.uri,
            auth=(self._settings.username, self._settings.password.get_secret_value()),
        )

    async def stop(self) -> None:
        if self._driver is not None:
            await self._driver.close()
            self._driver = None

    def _require_driver(self) -> Any:
        if self._driver is None:
            raise ExternalDependencyError("Neo4j driver has not been started.")
        return self._driver

    async def ensure_constraints(self) -> None:
        """Create unique node_id constraints for all RESILINET-SOC graph labels."""
        driver = self._require_driver()
        async with driver.session(database=self._settings.database) as session:
            for label_str in _SAFE_LABELS.values():
                await session.run(
                    f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{label_str}) "
                    "REQUIRE n.node_id IS UNIQUE"
                )

    async def upsert_node(self, node: GraphNodeUnion) -> GraphNodeUnion:
        driver = self._require_driver()
        cypher = build_upsert_node_cypher(GraphNodeLabel(node.label))
        params = {
            "node_id": node.node_id,
            "props": _node_to_props(node),
            "source_evidence_ids": list(node.source_evidence_ids),
        }
        async with driver.session(database=self._settings.database) as session:
            result = await session.run(cypher, params)
            record = await result.single()
            if record is None:
                raise ExternalDependencyError("Neo4j node upsert returned no record.")
            return _props_to_node(list(record["labels"]), dict(record["props"]))

    async def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        driver = self._require_driver()
        edge_key = make_edge_key(
            edge.source_node_id, edge.target_node_id, edge.relationship_type
        )
        cypher = build_upsert_edge_cypher(edge.relationship_type)
        params = {
            "source_node_id": edge.source_node_id,
            "target_node_id": edge.target_node_id,
            "edge_key": edge_key,
            "source_evidence_ids": list(edge.source_evidence_ids),
            "first_seen_at": edge.first_seen_at.isoformat(),
            "last_seen_at": edge.last_seen_at.isoformat(),
            "props": {
                "weight": edge.weight,
                "provenance": edge.provenance,
                "data_origin": edge.data_origin.value,
                "metadata_json": json.dumps(edge.metadata, sort_keys=True),
            },
        }
        async with driver.session(database=self._settings.database) as session:
            result = await session.run(cypher, params)
            record = await result.single()
            if record is None:
                raise ResourceNotFoundError(
                    "Cannot create graph edge: source or target node not found.",
                    details={
                        "source_node_id": edge.source_node_id,
                        "target_node_id": edge.target_node_id,
                    },
                )
            return _props_to_edge(
                source_node_id=edge.source_node_id,
                target_node_id=edge.target_node_id,
                rel_type=str(record["rel_type"]),
                props=dict(record["props"]),
            )

    async def get_node(self, node_id: str) -> GraphNodeUnion | None:
        driver = self._require_driver()
        cypher = (
            "MATCH (n {node_id: $node_id}) "
            "RETURN labels(n) AS labels, properties(n) AS props LIMIT 1"
        )
        async with driver.session(database=self._settings.database) as session:
            result = await session.run(cypher, {"node_id": node_id})
            record = await result.single()
            if record is None:
                return None
            return _props_to_node(list(record["labels"]), dict(record["props"]))

    async def get_outgoing_edges(
        self,
        node_id: str,
        *,
        allowed_types: tuple[GraphRelationshipType, ...] | None = None,
    ) -> list[GraphEdge]:
        driver = self._require_driver()
        cypher = (
            "MATCH (a {node_id: $node_id})-[r]->(b) "
            "WHERE $allowed_types IS NULL OR type(r) IN $allowed_types "
            "RETURN a.node_id AS src, b.node_id AS dst, type(r) AS rel_type, properties(r) AS props"
        )
        params = {
            "node_id": node_id,
            "allowed_types": [t.value for t in allowed_types] if allowed_types else None,
        }
        async with driver.session(database=self._settings.database) as session:
            result = await session.run(cypher, params)
            records = await result.data()
            return [
                _props_to_edge(
                    source_node_id=str(rec["src"]),
                    target_node_id=str(rec["dst"]),
                    rel_type=str(rec["rel_type"]),
                    props=dict(rec["props"]),
                )
                for rec in records
            ]

    async def list_edges(
        self,
        *,
        source_node_id: str | None = None,
        target_node_id: str | None = None,
        relationship_type: GraphRelationshipType | None = None,
    ) -> list[GraphEdge]:
        driver = self._require_driver()
        cypher = (
            "MATCH (a)-[r]->(b) "
            "WHERE ($src IS NULL OR a.node_id = $src) "
            "AND ($dst IS NULL OR b.node_id = $dst) "
            "AND ($rel_type IS NULL OR type(r) = $rel_type) "
            "RETURN a.node_id AS src, b.node_id AS dst, type(r) AS rel_type, properties(r) AS props"
        )
        params = {
            "src": source_node_id,
            "dst": target_node_id,
            "rel_type": relationship_type.value if relationship_type else None,
        }
        async with driver.session(database=self._settings.database) as session:
            result = await session.run(cypher, params)
            records = await result.data()
            return [
                _props_to_edge(
                    source_node_id=str(rec["src"]),
                    target_node_id=str(rec["dst"]),
                    rel_type=str(rec["rel_type"]),
                    props=dict(rec["props"]),
                )
                for rec in records
            ]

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
