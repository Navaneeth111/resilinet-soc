"""Deterministic mapper converting bounded graph outputs into BlastRadiusInput."""

from dataclasses import dataclass

from resilinet_soc.core.exceptions import ValidationError
from resilinet_soc.domain.risk import AssetImpactNode, BlastRadiusInput
from resilinet_soc.graph.models import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    GraphNodeUnion,
    GraphRelationshipType,
    ServiceNode,
)


@dataclass(frozen=True, slots=True)
class MappedBlastRadiusContext:
    """Mapped BlastRadiusInput paired with graph provenance and data-completeness notes."""

    blast_input: BlastRadiusInput
    unique_asset_ids: tuple[str, ...]
    unique_dependency_ids: tuple[str, ...]
    impacted_services: tuple[str, ...]
    source_graph_evidence_ids: tuple[str, ...]
    missing_data_warnings: tuple[str, ...]


def _merge_unique_str(*groups: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for group in groups:
        for item in group:
            if item not in seen:
                seen.add(item)
                ordered.append(item)
    return tuple(ordered)


class GraphToBlastRadiusMapper:
    """Converts BFS reachability and DFS attack-path findings into BlastRadiusInput.

    Deduplicates assets appearing across multiple paths and surfaces missing or
    incomplete graph metadata explicitly instead of silently assuming zero risk.
    """

    def __init__(
        self,
        *,
        default_unknown_asset_importance: float = 0.50,
        default_unknown_service_criticality: float = 0.50,
    ) -> None:
        if not (0.0 < default_unknown_asset_importance <= 1.0):
            raise ValueError("default_unknown_asset_importance must be in (0.0, 1.0].")
        if not (0.0 < default_unknown_service_criticality <= 1.0):
            raise ValueError("default_unknown_service_criticality must be in (0.0, 1.0].")
        self._unknown_asset_importance = default_unknown_asset_importance
        self._unknown_service_criticality = default_unknown_service_criticality

    def map(
        self,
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
    ) -> MappedBlastRadiusContext:
        """Build BlastRadiusInput from graph results without double-counting assets."""
        if reachability is None and attack_paths is None:
            raise ValidationError(
                "At least one of reachability or attack_paths must be provided to map "
                "blast radius."
            )
        if total_graph_assets is None or total_graph_assets < 1:
            raise ValidationError(
                "total_graph_assets must be explicitly provided and >= 1; missing topology "
                "inventory must not be guessed or zeroed."
            )
        if operational_impact_factor is None or not (0.0 <= operational_impact_factor <= 1.0):
            raise ValidationError(
                "operational_impact_factor must be explicitly provided within [0.0, 1.0]."
            )

        warnings: list[str] = []
        nodes_by_id: dict[str, GraphNodeUnion] = dict(extra_nodes or {})
        min_hops: dict[str, int] = {}
        asset_services: dict[str, list[ServiceNode]] = {}
        evidence_groups: list[tuple[str, ...]] = [graph_evidence_ids]

        if start_node is not None:
            nodes_by_id[start_node.node_id] = start_node
            min_hops[start_node.node_id] = 0
            evidence_groups.append(start_node.source_evidence_ids)

        if reachability is not None:
            if reachability.truncated:
                warnings.append(
                    "BFS dependency exploration was truncated by traversal bounds; actual "
                    "blast radius may exceed discovered scope."
                )
            for hop in reachability.reachable_nodes:
                nid = hop.node.node_id
                nodes_by_id[nid] = hop.node
                prev = min_hops.get(nid)
                min_hops[nid] = hop.hop_distance if prev is None else min(prev, hop.hop_distance)
                evidence_groups.append(hop.node.source_evidence_ids)
                evidence_groups.append(hop.edge_evidence_ids)

            for edge in reachability.traversed_edges:
                evidence_groups.append(edge.source_evidence_ids)
                if edge.relationship_type == GraphRelationshipType.RUNS_SERVICE:
                    svc = nodes_by_id.get(edge.target_node_id)
                    if isinstance(svc, ServiceNode):
                        asset_services.setdefault(edge.source_node_id, []).append(svc)

        if attack_paths is not None:
            if attack_paths.truncated_by_max_paths or attack_paths.truncated_by_depth:
                warnings.append(
                    "DFS attack-path enumeration was truncated by depth or path limits; "
                    "additional paths may exist."
                )
            for discovered in attack_paths.paths:
                evidence_groups.append(discovered.supporting_evidence_ids)
                for hop_idx, nid in enumerate(discovered.path.node_ids):
                    prev = min_hops.get(nid)
                    min_hops[nid] = hop_idx if prev is None else min(prev, hop_idx)

        if not nodes_by_id and not min_hops:
            raise ValidationError(
                "No graph nodes or reachable assets present in inputs; missing graph "
                "information cannot silently evaluate to zero risk."
            )

        # Build deduplicated AssetImpactNode list and unique service disruption context
        impact_nodes: dict[str, AssetImpactNode] = {}
        impacted_services: list[str] = []
        seen_service_labels: set[str] = set()

        for nid, hop_dist in sorted(min_hops.items()):
            node = nodes_by_id.get(nid)
            if isinstance(node, AssetNode):
                linked_svcs = asset_services.get(nid, [])
                if linked_svcs:
                    svc_crit = max(s.criticality for s in linked_svcs)
                    for s in linked_svcs:
                        label = (
                            f"{s.service_name}:{s.port}"
                            if s.port is not None
                            else s.service_name
                        )
                        if label not in seen_service_labels:
                            seen_service_labels.add(label)
                            impacted_services.append(label)
                else:
                    svc_crit = self._unknown_service_criticality
                    warnings.append(
                        f"Asset '{nid}' has no linked ServiceNode in graph results; applied "
                        f"conservative unknown-service criticality {svc_crit:.2f} instead of 0.0."
                    )

                impact_nodes[nid] = AssetImpactNode(
                    asset_id=nid,
                    hostname=node.hostname,
                    asset_importance=node.importance,
                    service_criticality=svc_crit,
                    hop_distance=hop_dist,
                )
            elif isinstance(node, ServiceNode):
                label = (
                    f"{node.service_name}:{node.port}"
                    if node.port is not None
                    else node.service_name
                )
                if label not in seen_service_labels:
                    seen_service_labels.add(label)
                    impacted_services.append(label)

        # If graph traversal had no AssetNodes (e.g. only IP/Device/Service nodes), do NOT emit 0
        if not impact_nodes:
            max_service_crit = max(
                (n.criticality for n in nodes_by_id.values() if isinstance(n, ServiceNode)),
                default=self._unknown_service_criticality,
            )
            has_service = any(isinstance(n, ServiceNode) for n in nodes_by_id.values())
            warnings.append(
                f"No AssetNode metadata available for target '{target_asset_id}'; applied "
                f"conservative asset importance {self._unknown_asset_importance:.2f}"
                + (
                    f" and observed service criticality {max_service_crit:.2f}."
                    if has_service
                    else f" and conservative service criticality {max_service_crit:.2f}."
                )
            )
            impact_nodes[target_asset_id] = AssetImpactNode(
                asset_id=target_asset_id,
                hostname=None,
                asset_importance=self._unknown_asset_importance,
                service_criticality=max_service_crit,
                hop_distance=0,
            )

        # Unique dependent nodes exclude the starting/target node itself
        root_id = (
            reachability.start_node_id
            if reachability is not None
            else (
                attack_paths.start_node_id
                if attack_paths is not None
                else target_asset_id
            )
        )
        dependency_ids = sorted(
            nid
            for nid in min_hops
            if nid not in {root_id, target_asset_id}
            and isinstance(nodes_by_id.get(nid), (AssetNode, ServiceNode))
        )
        if not dependency_ids and min_hops:
            # Count unique reachable non-root entities even if represented only as Device/IP nodes
            dependency_ids = sorted(
                nid for nid in min_hops if nid not in {root_id, target_asset_id}
            )

        affected_list = [impact_nodes[k] for k in sorted(impact_nodes.keys())]
        blast_input = BlastRadiusInput(
            incident_id=incident_id,
            target_asset_id=target_asset_id,
            affected_assets=affected_list,
            reachable_dependency_count=len(dependency_ids),
            total_graph_assets=total_graph_assets,
            operational_impact_factor=operational_impact_factor,
            severity_confidence_multiplier=severity_confidence_multiplier,
        )

        return MappedBlastRadiusContext(
            blast_input=blast_input,
            unique_asset_ids=tuple(sorted(impact_nodes.keys())),
            unique_dependency_ids=tuple(dependency_ids),
            impacted_services=tuple(impacted_services),
            source_graph_evidence_ids=_merge_unique_str(*evidence_groups),
            missing_data_warnings=tuple(dict.fromkeys(warnings)),
        )
