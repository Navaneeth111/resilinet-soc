"""MITRE ATT&CK technique mapper with local JSON cache and offline fallback."""

import json
from dataclasses import dataclass
from pathlib import Path

from resilinet_soc.domain.enums import DataOrigin, EvidenceSourceType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import MitreTechniqueRef
from resilinet_soc.domain.ocsf import SecurityFindingEvent


@dataclass(frozen=True, slots=True)
class MitreMappingRule:
    """Deterministic mapping entry from alert keywords/ports to a MITRE technique."""

    technique_id: str
    technique_name: str
    tactic: str
    keywords: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()


_BUILTIN_MITRE_FALLBACK: tuple[MitreMappingRule, ...] = (
    MitreMappingRule(
        technique_id="T1110.001",
        technique_name="Brute Force: Password Guessing",
        tactic="Credential Access",
        keywords=("brute force", "ssh-patator", "ftp-patator", "credential stuffing"),
        ports=(21, 22),
    ),
    MitreMappingRule(
        technique_id="T1046",
        technique_name="Network Service Discovery",
        tactic="Discovery",
        keywords=("portscan", "port scan", "reconnaissance", "scan"),
    ),
    MitreMappingRule(
        technique_id="T1498",
        technique_name="Network Denial of Service",
        tactic="Impact",
        keywords=("ddos", "dos ", "dos hulk", "dos goldeneye", "dos slowloris", "slowhttptest"),
    ),
    MitreMappingRule(
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic="Initial Access",
        keywords=("sql injection", "xss", "heartbleed", "web attack", "exploit"),
        ports=(80, 443),
    ),
    MitreMappingRule(
        technique_id="T1071",
        technique_name="Application Layer Protocol",
        tactic="Command and Control",
        keywords=("bot", "beacon", "c2", "command and control"),
    ),
    MitreMappingRule(
        technique_id="T1021.002",
        technique_name="Remote Services: SMB/Windows Admin Shares",
        tactic="Lateral Movement",
        keywords=("lateral", "smb", "infiltration"),
        ports=(445, 3389),
    ),
)


class MitreAttackMapper:
    """Maps OCSF security events to MITRE ATT&CK techniques with local caching."""

    def __init__(
        self,
        *,
        rules: tuple[MitreMappingRule, ...] | None = None,
        cache_path: Path | None = None,
    ) -> None:
        self._cache_path = cache_path
        self._rules = rules or self._load_or_seed_rules(cache_path)
        self._source_mode = "local_cache" if (cache_path and cache_path.exists()) else "fallback"

    @property
    def source_mode(self) -> str:
        return self._source_mode

    def _load_or_seed_rules(self, cache_path: Path | None) -> tuple[MitreMappingRule, ...]:
        if cache_path is None or not cache_path.exists():
            return _BUILTIN_MITRE_FALLBACK
        try:
            raw = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                loaded: list[MitreMappingRule] = []
                for entry in raw:
                    if isinstance(entry, dict) and "technique_id" in entry:
                        loaded.append(
                            MitreMappingRule(
                                technique_id=str(entry["technique_id"]),
                                technique_name=str(entry["technique_name"]),
                                tactic=str(entry["tactic"]),
                                keywords=tuple(str(k) for k in entry.get("keywords", [])),
                                ports=tuple(int(p) for p in entry.get("ports", [])),
                            )
                        )
                if loaded:
                    return tuple(loaded)
        except (OSError, ValueError, TypeError):
            pass
        return _BUILTIN_MITRE_FALLBACK

    def save_cache(self, cache_path: Path | None = None) -> Path:
        """Persist active MITRE rules to a local JSON cache file."""
        target = cache_path or self._cache_path
        if target is None:
            raise ValueError("cache_path must be specified to persist MITRE cache.")
        target.parent.mkdir(parents=True, exist_ok=True)
        serialized = [
            {
                "technique_id": r.technique_id,
                "technique_name": r.technique_name,
                "tactic": r.tactic,
                "keywords": list(r.keywords),
                "ports": list(r.ports),
            }
            for r in self._rules
        ]
        target.write_text(json.dumps(serialized, indent=2), encoding="utf-8")
        return target

    def map_event(
        self,
        event: SecurityFindingEvent,
    ) -> list[tuple[MitreTechniqueRef, EvidenceItem, dict[str, object]]]:
        """Map an OCSF event to MITRE techniques and build inferred EvidenceItems."""
        if event.alert_type.lower().endswith(":benign") or event.severity == "info":
            return []

        alert_lower = event.alert_type.lower()
        dest_port = event.destination.port if event.destination is not None else None
        results: list[tuple[MitreTechniqueRef, EvidenceItem, dict[str, object]]] = []

        for rule in self._rules:
            keyword_hit = any(kw in alert_lower for kw in rule.keywords)
            port_hit = dest_port is not None and dest_port in rule.ports
            if not keyword_hit:
                continue

            # Heuristic uncalibrated match ratio over observed signals
            # (not statistically calibrated)
            possible_signals = 2 if rule.ports else 1
            matched_signals = 1 + (1 if port_hit else 0)
            signal_ratio = round(matched_signals / possible_signals, 4)
            matched_signal_names = ["alert_type_keyword"]
            if port_hit:
                matched_signal_names.append(f"dest_port:{dest_port}")

            tech_ref = MitreTechniqueRef(
                technique_id=rule.technique_id,
                technique_name=rule.technique_name,
                tactic=rule.tactic,
                confidence=signal_ratio,
            )
            evidence_id = f"ev-mitre-{event.event_id}-{rule.technique_id}"
            source_ref = f"mitre:{rule.technique_id}:{event.event_id}"
            content = (
                f"Heuristic MITRE ATT&CK mapping {rule.technique_id} ({rule.technique_name}, "
                f"tactic={rule.tactic}) from alert_type='{event.alert_type}'"
                + (f" and dest_port={dest_port}." if port_hit else ".")
            )
            evidence = EvidenceItem(
                evidence_id=evidence_id,
                source_type=EvidenceSourceType.MITRE,
                source_ref=source_ref,
                event_id=event.event_id,
                content=content,
                confidence=signal_ratio,
                reliability=1.0,
                provenance=f"enrichment:mitre_mapper:{self._source_mode}",
                data_origin=DataOrigin(event.data_origin),
                created_at=event.ingested_at,
            )
            metadata: dict[str, object] = {
                "technique_id": rule.technique_id,
                "tactic": rule.tactic,
                "score_type": "heuristic_uncalibrated",
                "calculation_method": "matched_signals_over_rule_signals",
                "matched_signals": matched_signal_names,
                "keyword_matched": True,
                "port_matched": port_hit,
                "is_inferred": True,
            }
            results.append((tech_ref, evidence, metadata))
        return results
