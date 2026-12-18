"""Shared cycle-safe, bounded, time-windowed BFS and DFS graph algorithms."""

import hashlib
from collections import deque

from resilinet_soc.core.exceptions import ResourceNotFoundError
from resilinet_soc.domain.incident import AttackPath
from resilinet_soc.graph.models import (
    AssetNode,
    AttackPathDiscoveryResult,
    DependencyReachabilityResult,
    DiscoveredAttackPath,
    GraphEdge,
    GraphNodeLabel,
    GraphNodeUnion,
    ReachableNodeHop,
    TraversalConstraints,
)
from resilinet_soc.graph.repository import GraphNeighborReaderProtocol


def _edge_within_window(edge: GraphEdge, constraints: TraversalConstraints) -> bool:
    if constraints.window_start is not None and edge.last_seen_at < constraints.window_start:
        return False
    return not (constraints.window_end is not None and edge.first_seen_at > constraints.window_end)


def _node_within_window(node: GraphNodeUnion, constraints: TraversalConstraints) -> bool:
    return not (constraints.window_end is not None and node.observed_at > constraints.window_end)


def _is_critical_asset_node(node: GraphNodeUnion) -> bool:
    return isinstance(node, AssetNode) and node.is_critical_asset


def _merge_unique_str(*groups: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for item in group:
            if item not in seen:
                seen.add(item)
                merged.append(item)
    return tuple(merged)


async def run_bounded_bfs(
    reader: GraphNeighborReaderProtocol,
    start_node_id: str,
    constraints: TraversalConstraints,
) -> DependencyReachabilityResult:
    """Explore outgoing network dependencies via cycle-safe bounded BFS."""
    start_node = await reader.get_node(start_node_id)
    if start_node is None:
        raise ResourceNotFoundError(
            f"Graph node '{start_node_id}' was not found.",
            details={"node_id": start_node_id},
        )

    visited: set[str] = {start_node_id}
    queue: deque[tuple[str, int]] = deque([(start_node_id, 0)])
    reachable: list[ReachableNodeHop] = []
    traversed_edges: list[GraphEdge] = []
    depth_limited = False
    node_limit_reached = False

    while queue:
        current_id, current_depth = queue.popleft()
        outgoing = await reader.get_outgoing_edges(
            current_id,
            allowed_types=constraints.allowed_relationship_types,
        )
        outgoing.sort(key=lambda e: (e.relationship_type.value, e.target_node_id))

        for edge in outgoing:
            if not _edge_within_window(edge, constraints):
                continue
            target_id = edge.target_node_id
            if target_id in visited:
                continue

            if current_depth >= constraints.max_depth:
                depth_limited = True
                continue

            target_node = await reader.get_node(target_id)
            if target_node is None or not _node_within_window(target_node, constraints):
                continue

            if len(visited) >= constraints.max_visited_nodes:
                node_limit_reached = True
                break

            visited.add(target_id)
            traversed_edges.append(edge)
            reachable.append(
                ReachableNodeHop(
                    node=target_node,
                    hop_distance=current_depth + 1,
                    via_relationship=edge.relationship_type,
                    parent_node_id=current_id,
                    edge_evidence_ids=edge.source_evidence_ids,
                )
            )
            queue.append((target_id, current_depth + 1))

        if node_limit_reached:
            break

    return DependencyReachabilityResult(
        start_node_id=start_node_id,
        max_depth_applied=constraints.max_depth,
        window_start=constraints.window_start,
        window_end=constraints.window_end,
        depth_limited=depth_limited,
        node_limit_reached=node_limit_reached,
        truncated=depth_limited or node_limit_reached,
        reachable_nodes=tuple(reachable),
        traversed_edges=tuple(traversed_edges),
    )


async def run_bounded_dfs_paths(
    reader: GraphNeighborReaderProtocol,
    start_node_id: str,
    constraints: TraversalConstraints,
    *,
    target_node_id: str | None = None,
    stop_at_critical_assets: bool = True,
) -> AttackPathDiscoveryResult:
    """Enumerate simple attack paths via cycle-safe, depth/path-bounded DFS."""
    start_node = await reader.get_node(start_node_id)
    if start_node is None:
        raise ResourceNotFoundError(
            f"Graph node '{start_node_id}' was not found.",
            details={"node_id": start_node_id},
        )

    discovered: list[DiscoveredAttackPath] = []
    truncated_by_max_paths = False
    truncated_by_depth = False

    async def _dfs(
        current_node: GraphNodeUnion,
        path_nodes: list[GraphNodeUnion],
        path_edges: list[GraphEdge],
        on_path: set[str],
    ) -> None:
        nonlocal truncated_by_max_paths, truncated_by_depth

        if len(discovered) >= constraints.max_paths:
            truncated_by_max_paths = True
            return

        hop_count = len(path_edges)
        if hop_count > 0:
            is_target = target_node_id is not None and current_node.node_id == target_node_id
            is_critical = _is_critical_asset_node(current_node)
            if is_target or (target_node_id is None and stop_at_critical_assets and is_critical):
                node_ids = [n.node_id for n in path_nodes]
                edge_types = [e.relationship_type.value for e in path_edges]
                path_sig = "|".join([*node_ids, *edge_types])
                path_id = f"path-{hashlib.sha256(path_sig.encode('utf-8')).hexdigest()[:16]}"

                evidence_ids = _merge_unique_str(
                    *(n.source_evidence_ids for n in path_nodes),
                    *(e.source_evidence_ids for e in path_edges),
                )
                provenances = _merge_unique_str([e.provenance for e in path_edges])
                discovered.append(
                    DiscoveredAttackPath(
                        path=AttackPath(
                            path_id=path_id,
                            traversal_algorithm="dfs",
                            node_ids=node_ids,
                            edge_types=edge_types,
                            hop_count=hop_count,
                            reaches_critical_asset=any(
                                _is_critical_asset_node(n) for n in path_nodes
                            ),
                        ),
                        node_labels=tuple(GraphNodeLabel(n.label) for n in path_nodes),
                        supporting_evidence_ids=evidence_ids,
                        edge_provenances=provenances,
                    )
                )
                if len(discovered) >= constraints.max_paths:
                    truncated_by_max_paths = True
                    return
                if is_target:
                    return

        outgoing = await reader.get_outgoing_edges(
            current_node.node_id,
            allowed_types=constraints.allowed_relationship_types,
        )
        outgoing.sort(key=lambda e: (e.relationship_type.value, e.target_node_id))

        for edge in outgoing:
            if len(discovered) >= constraints.max_paths:
                truncated_by_max_paths = True
                return
            if not _edge_within_window(edge, constraints):
                continue
            next_id = edge.target_node_id
            if next_id in on_path:
                continue
            if hop_count >= constraints.max_depth:
                truncated_by_depth = True
                continue

            next_node = await reader.get_node(next_id)
            if next_node is None or not _node_within_window(next_node, constraints):
                continue

            on_path.add(next_id)
            path_nodes.append(next_node)
            path_edges.append(edge)
            await _dfs(next_node, path_nodes, path_edges, on_path)
            path_edges.pop()
            path_nodes.pop()
            on_path.remove(next_id)

    await _dfs(start_node, [start_node], [], {start_node_id})

    # If target_node_id is None and stop_at_critical_assets=False,
    # enumerate all maximal bounded simple paths.
    if not target_node_id and not stop_at_critical_assets and not discovered:
        # Enumerate maximal bounded simple paths when explicitly requested
        await _collect_maximal_simple_paths(
            reader=reader,
            start_node=start_node,
            constraints=constraints,
            discovered=discovered,
            flag_holder=[truncated_by_max_paths, truncated_by_depth],
        )

    return AttackPathDiscoveryResult(
        start_node_id=start_node_id,
        target_node_id=target_node_id,
        max_depth_applied=constraints.max_depth,
        max_paths_applied=constraints.max_paths,
        window_start=constraints.window_start,
        window_end=constraints.window_end,
        truncated_by_max_paths=truncated_by_max_paths,
        truncated_by_depth=truncated_by_depth,
        paths=tuple(discovered),
    )


async def _collect_maximal_simple_paths(
    *,
    reader: GraphNeighborReaderProtocol,
    start_node: GraphNodeUnion,
    constraints: TraversalConstraints,
    discovered: list[DiscoveredAttackPath],
    flag_holder: list[bool],
) -> None:
    async def _walk(
        current: GraphNodeUnion,
        nodes: list[GraphNodeUnion],
        edges: list[GraphEdge],
        on_path: set[str],
    ) -> None:
        if len(discovered) >= constraints.max_paths:
            flag_holder[0] = True
            return

        outgoing = [
            e
            for e in await reader.get_outgoing_edges(
                current.node_id,
                allowed_types=constraints.allowed_relationship_types,
            )
            if _edge_within_window(e, constraints) and e.target_node_id not in on_path
        ]
        outgoing.sort(key=lambda e: (e.relationship_type.value, e.target_node_id))

        expanded = False
        if len(edges) < constraints.max_depth:
            for edge in outgoing:
                if len(discovered) >= constraints.max_paths:
                    flag_holder[0] = True
                    return
                nxt = await reader.get_node(edge.target_node_id)
                if nxt is None or not _node_within_window(nxt, constraints):
                    continue
                expanded = True
                on_path.add(nxt.node_id)
                nodes.append(nxt)
                edges.append(edge)
                await _walk(nxt, nodes, edges, on_path)
                edges.pop()
                nodes.pop()
                on_path.remove(nxt.node_id)
        elif outgoing:
            flag_holder[1] = True

        if not expanded and edges:
            node_ids = [n.node_id for n in nodes]
            edge_types = [e.relationship_type.value for e in edges]
            path_sig = "|".join([*node_ids, *edge_types])
            path_id = f"path-{hashlib.sha256(path_sig.encode('utf-8')).hexdigest()[:16]}"
            discovered.append(
                DiscoveredAttackPath(
                    path=AttackPath(
                        path_id=path_id,
                        traversal_algorithm="dfs",
                        node_ids=node_ids,
                        edge_types=edge_types,
                        hop_count=len(edges),
                        reaches_critical_asset=any(_is_critical_asset_node(n) for n in nodes),
                    ),
                    node_labels=tuple(GraphNodeLabel(n.label) for n in nodes),
                    supporting_evidence_ids=_merge_unique_str(
                        *(n.source_evidence_ids for n in nodes),
                        *(e.source_evidence_ids for e in edges),
                    ),
                    edge_provenances=_merge_unique_str([e.provenance for e in edges]),
                )
            )

    await _walk(start_node, [start_node], [], {start_node.node_id})
