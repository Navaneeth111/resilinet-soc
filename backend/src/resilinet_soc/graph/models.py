"""Typed network topology node, relationship, and bounded traversal domain models."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import ConfigDict, Field, IPvAnyAddress, field_validator, model_validator

from resilinet_soc.domain.enums import DataOrigin, SeverityLevel
from resilinet_soc.domain.incident import AttackPath
from resilinet_soc.domain.ocsf import DomainModel, _ensure_utc


class GraphNodeLabel(StrEnum):
    """Canonical Neo4j node labels for RESILINET-SOC topology graphs."""

    ASSET = "Asset"
    IP_ADDRESS = "IPAddress"
    DEVICE = "Device"
    SERVICE = "Service"
    INCIDENT = "Incident"


class GraphRelationshipType(StrEnum):
    """Canonical directed relationship types connecting network topology entities."""

    HAS_IP = "HAS_IP"
    RUNS_SERVICE = "RUNS_SERVICE"
    CONNECTED_TO = "CONNECTED_TO"
    DEPENDS_ON = "DEPENDS_ON"
    AFFECTS = "AFFECTS"


class GraphNodeBase(DomainModel):
    """Base network graph node preserving source evidence and provenance."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
        use_enum_values=False,
    )

    node_id: str = Field(..., min_length=1, max_length=128)
    label: GraphNodeLabel
    source_evidence_ids: tuple[str, ...] = Field(default=())
    provenance: str = Field(..., min_length=1, max_length=256)
    data_origin: DataOrigin = DataOrigin.SIMULATED
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("observed_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class AssetNode(GraphNodeBase):
    """Logical or physical network asset (host, server, database, gateway)."""

    label: Literal[GraphNodeLabel.ASSET] = GraphNodeLabel.ASSET
    hostname: str = Field(..., min_length=1, max_length=255)
    asset_role: str = Field(default="server", min_length=1, max_length=64)
    importance: float = Field(default=0.5, ge=0.0, le=1.0)
    is_critical_asset: bool = False
    zone: str | None = Field(default=None, max_length=64)


class IPAddressNode(GraphNodeBase):
    """Network IPv4/IPv6 address entity."""

    label: Literal[GraphNodeLabel.IP_ADDRESS] = GraphNodeLabel.IP_ADDRESS
    ip: IPvAnyAddress
    is_internal: bool = True
    subnet: str | None = Field(default=None, max_length=64)


class DeviceNode(GraphNodeBase):
    """Hardware or virtual host device entity."""

    label: Literal[GraphNodeLabel.DEVICE] = GraphNodeLabel.DEVICE
    device_type: str = Field(..., min_length=1, max_length=64)
    os_family: str | None = Field(default=None, max_length=64)
    vendor: str | None = Field(default=None, max_length=128)


class ServiceNode(GraphNodeBase):
    """Network service running on a host/asset."""

    label: Literal[GraphNodeLabel.SERVICE] = GraphNodeLabel.SERVICE
    service_name: str = Field(..., min_length=1, max_length=64)
    port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(default="TCP", min_length=1, max_length=32)
    product_name: str | None = Field(default=None, max_length=128)
    product_version: str | None = Field(default=None, max_length=64)
    criticality: float = Field(default=0.5, ge=0.0, le=1.0)


class IncidentNode(GraphNodeBase):
    """Security incident node linked to affected assets/IPs."""

    label: Literal[GraphNodeLabel.INCIDENT] = GraphNodeLabel.INCIDENT
    incident_id: str = Field(..., min_length=3, max_length=128)
    title: str = Field(..., min_length=1, max_length=256)
    severity: SeverityLevel


GraphNodeUnion = Annotated[
    AssetNode | IPAddressNode | DeviceNode | ServiceNode | IncidentNode,
    Field(discriminator="label"),
]


def make_edge_key(
    source_node_id: str,
    target_node_id: str,
    relationship_type: GraphRelationshipType,
) -> str:
    """Build canonical deterministic edge key preventing duplicate relationships."""
    return f"{source_node_id}->{relationship_type.value}->{target_node_id}"


class GraphEdge(DomainModel):
    """Directed graph relationship preserving provenance, evidence, and time window."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
        use_enum_values=False,
    )

    edge_id: str | None = Field(default=None, min_length=3, max_length=256)
    source_node_id: str = Field(..., min_length=1, max_length=128)
    target_node_id: str = Field(..., min_length=1, max_length=128)
    relationship_type: GraphRelationshipType
    weight: float = Field(default=1.0, ge=0.0)
    source_evidence_ids: tuple[str, ...] = Field(default=())
    provenance: str = Field(..., min_length=1, max_length=256)
    data_origin: DataOrigin = DataOrigin.SIMULATED
    first_seen_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @model_validator(mode="after")
    def verify_edge_invariants(self) -> "GraphEdge":
        if self.first_seen_at > self.last_seen_at:
            raise ValueError("first_seen_at cannot be later than last_seen_at.")
        if self.edge_id is None:
            object.__setattr__(
                self,
                "edge_id",
                make_edge_key(self.source_node_id, self.target_node_id, self.relationship_type),
            )
        return self


class TraversalConstraints(DomainModel):
    """Configurable depth, path count, cycle-safety, and time-window bounds."""

    max_depth: int = Field(default=4, ge=1, le=12)
    max_paths: int = Field(default=25, ge=1, le=200)
    max_visited_nodes: int = Field(default=500, ge=1, le=5000)
    window_start: datetime | None = None
    window_end: datetime | None = None
    allowed_relationship_types: tuple[GraphRelationshipType, ...] | None = None

    @field_validator("window_start", "window_end")
    @classmethod
    def normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _ensure_utc(value) if value is not None else None

    @model_validator(mode="after")
    def validate_window_order(self) -> "TraversalConstraints":
        if (
            self.window_start is not None
            and self.window_end is not None
            and self.window_start > self.window_end
        ):
            raise ValueError("window_start cannot be later than window_end.")
        return self


class ReachableNodeHop(DomainModel):
    """Single node reached via bounded BFS dependency exploration."""

    node: GraphNodeUnion
    hop_distance: int = Field(..., ge=1)
    via_relationship: GraphRelationshipType
    parent_node_id: str = Field(..., min_length=1, max_length=128)
    edge_evidence_ids: tuple[str, ...] = Field(default=())


class DependencyReachabilityResult(DomainModel):
    """Outcome of bounded BFS dependency exploration from a starting entity."""

    start_node_id: str
    max_depth_applied: int
    window_start: datetime | None = None
    window_end: datetime | None = None
    depth_limited: bool = False
    node_limit_reached: bool = False
    truncated: bool = False
    reachable_nodes: tuple[ReachableNodeHop, ...] = Field(default=())
    traversed_edges: tuple[GraphEdge, ...] = Field(default=())


class DiscoveredAttackPath(DomainModel):
    """Bounded DFS attack path carrying full node/edge evidence provenance."""

    path: AttackPath
    node_labels: tuple[GraphNodeLabel, ...] = Field(default=())
    supporting_evidence_ids: tuple[str, ...] = Field(default=())
    edge_provenances: tuple[str, ...] = Field(default=())


class AttackPathDiscoveryResult(DomainModel):
    """Outcome of bounded DFS attack-path enumeration."""

    start_node_id: str
    target_node_id: str | None = None
    max_depth_applied: int
    max_paths_applied: int
    window_start: datetime | None = None
    window_end: datetime | None = None
    truncated_by_max_paths: bool = False
    truncated_by_depth: bool = False
    paths: tuple[DiscoveredAttackPath, ...] = Field(default=())
