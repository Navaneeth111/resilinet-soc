"""Curated Sigma rule matching module inspired by Cognitive SOC."""

from dataclasses import dataclass

from resilinet_soc.domain.enums import DataOrigin, EvidenceSourceType, SeverityLevel
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import SigmaMatchRef
from resilinet_soc.domain.ocsf import SecurityFindingEvent


@dataclass(frozen=True, slots=True)
class SigmaRuleDefinition:
    """Declarative Sigma-style detection rule over OCSF event fields."""

    rule_id: str
    title: str
    level: SeverityLevel
    alert_substrings: tuple[str, ...] = ()
    dest_ports: tuple[int, ...] = ()
    protocols: tuple[str, ...] = ()
    min_bytes_in: int | None = None
    min_packets_in: int | None = None


DEFAULT_CURATED_SIGMA_RULES: tuple[SigmaRuleDefinition, ...] = (
    SigmaRuleDefinition(
        rule_id="sigma_net_001",
        title="Network Port Scanning Activity",
        level=SeverityLevel.MEDIUM,
        alert_substrings=("portscan", "port scan", "reconnaissance"),
    ),
    SigmaRuleDefinition(
        rule_id="sigma_net_002",
        title="High-Volume DoS / DDoS Network Flood",
        level=SeverityLevel.CRITICAL,
        alert_substrings=("ddos", "dos hulk", "dos goldeneye", "dos slowloris"),
        min_packets_in=5,
    ),
    SigmaRuleDefinition(
        rule_id="sigma_net_003",
        title="SSH / FTP Credential Brute-Force Attempt",
        level=SeverityLevel.HIGH,
        alert_substrings=("brute force", "ssh-patator", "ftp-patator", "credential stuffing"),
        dest_ports=(21, 22),
        protocols=("TCP",),
    ),
    SigmaRuleDefinition(
        rule_id="sigma_net_004",
        title="Suspicious Web Exploitation Traffic",
        level=SeverityLevel.HIGH,
        alert_substrings=("sql injection", "xss", "heartbleed", "web attack"),
        dest_ports=(80, 443, 8080, 8443),
        protocols=("TCP",),
    ),
    SigmaRuleDefinition(
        rule_id="sigma_net_005",
        title="SMB / RDP Lateral Service Exposure",
        level=SeverityLevel.HIGH,
        alert_substrings=("lateral", "smb", "infiltration"),
        dest_ports=(445, 3389),
        protocols=("TCP",),
    ),
)


class SigmaRuleMatcher:
    """Evaluates OCSF SecurityFindingEvents against a curated Sigma rule subset."""

    def __init__(
        self,
        rules: tuple[SigmaRuleDefinition, ...] | None = None,
    ) -> None:
        self._rules = rules or DEFAULT_CURATED_SIGMA_RULES

    def match_event(
        self,
        event: SecurityFindingEvent,
    ) -> list[tuple[SigmaMatchRef, EvidenceItem, dict[str, object]]]:
        """Match an OCSF event against curated Sigma rules and emit EvidenceItems."""
        if event.severity == "info" and "benign" in event.alert_type.lower():
            return []

        alert_lower = event.alert_type.lower()
        dest_port = event.destination.port if event.destination is not None else None
        proto = event.traffic.protocol.upper() if event.traffic is not None else None
        bytes_in = event.traffic.bytes_in if event.traffic is not None else 0
        packets_in = event.traffic.packets_in if event.traffic is not None else 0

        matches: list[tuple[SigmaMatchRef, EvidenceItem, dict[str, object]]] = []
        for rule in self._rules:
            conditions_checked = 0
            matched_fields: list[str] = []

            if rule.alert_substrings:
                conditions_checked += 1
                if any(sub in alert_lower for sub in rule.alert_substrings):
                    matched_fields.append("alert_type")
                else:
                    continue

            if rule.dest_ports:
                conditions_checked += 1
                if dest_port is not None and dest_port in rule.dest_ports:
                    matched_fields.append("destination.port")
                else:
                    continue

            if rule.protocols:
                conditions_checked += 1
                if proto is not None and proto in rule.protocols:
                    matched_fields.append("traffic.protocol")
                else:
                    continue

            if rule.min_bytes_in is not None:
                conditions_checked += 1
                if bytes_in >= rule.min_bytes_in:
                    matched_fields.append("traffic.bytes_in")
                else:
                    continue

            if rule.min_packets_in is not None:
                conditions_checked += 1
                if packets_in >= rule.min_packets_in:
                    matched_fields.append("traffic.packets_in")
                else:
                    continue

            if not matched_fields or conditions_checked == 0:
                continue

            match_ratio = round(len(matched_fields) / conditions_checked, 4)
            sigma_ref = SigmaMatchRef(
                rule_id=rule.rule_id,
                title=rule.title,
                level=rule.level,
                matched_fields=matched_fields,
            )
            evidence_id = f"ev-sigma-{event.event_id}-{rule.rule_id}"
            source_ref = f"sigma:{rule.rule_id}:{event.event_id}"
            content = (
                f"Matched Sigma rule '{rule.rule_id}' ({rule.title}, level={rule.level.value}) "
                f"on fields [{', '.join(matched_fields)}] for event '{event.event_id}'."
            )
            evidence = EvidenceItem(
                evidence_id=evidence_id,
                source_type=EvidenceSourceType.SIGMA,
                source_ref=source_ref,
                event_id=event.event_id,
                content=content,
                confidence=match_ratio,
                reliability=1.0,
                provenance="enrichment:sigma_curated_matcher",
                data_origin=DataOrigin(event.data_origin),
                created_at=event.ingested_at,
            )
            metadata: dict[str, object] = {
                "rule_id": rule.rule_id,
                "matched_fields": matched_fields,
                "rule_level": rule.level.value,
                "score_type": "heuristic_uncalibrated",
                "calculation_method": "matched_conditions_over_total_rule_conditions",
                "conditions_checked": conditions_checked,
                "is_inferred": True,
            }
            matches.append((sigma_ref, evidence, metadata))

        return matches
