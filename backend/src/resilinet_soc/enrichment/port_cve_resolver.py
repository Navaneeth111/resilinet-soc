"""Deterministic port -> service -> CVE context resolver inspired by Cognitive SOC."""

from dataclasses import dataclass

from resilinet_soc.domain.enums import DataOrigin, EvidenceSourceType
from resilinet_soc.domain.evidence import EvidenceItem
from resilinet_soc.domain.incident import CveContextRef
from resilinet_soc.domain.ocsf import SecurityFindingEvent


@dataclass(frozen=True, slots=True)
class PortCveEntry:
    """Catalog entry mapping a network port/service to contextual CVE metadata."""

    port: int
    service: str
    cve_id: str
    cvss_score: float | None
    summary: str


# Representative common exploitable services aligned with ports highlighted in Cognitive SOC
DEFAULT_PORT_CVE_CATALOG: tuple[PortCveEntry, ...] = (
    PortCveEntry(
        port=21,
        service="ftp",
        cve_id="CVE-2011-2523",
        cvss_score=10.0,
        summary="vsftpd 2.3.4 backdoor command execution vulnerability on FTP control port.",
    ),
    PortCveEntry(
        port=22,
        service="ssh",
        cve_id="CVE-2023-38408",
        cvss_score=9.8,
        summary="OpenSSH ssh-agent PKCS#11 remote code execution / forwarding exposure.",
    ),
    PortCveEntry(
        port=80,
        service="http",
        cve_id="CVE-2021-41773",
        cvss_score=7.5,
        summary="Apache HTTP Server path traversal and file disclosure exposure.",
    ),
    PortCveEntry(
        port=443,
        service="https",
        cve_id="CVE-2014-0160",
        cvss_score=7.5,
        summary="OpenSSL TLS Heartbeat memory over-read (Heartbleed) exposure.",
    ),
    PortCveEntry(
        port=445,
        service="smb",
        cve_id="CVE-2017-0144",
        cvss_score=8.1,
        summary="Microsoft SMBv1 remote code execution (EternalBlue) exposure.",
    ),
    PortCveEntry(
        port=3389,
        service="rdp",
        cve_id="CVE-2019-0708",
        cvss_score=9.8,
        summary="Remote Desktop Services pre-authentication RCE (BlueKeep) exposure.",
    ),
)


class PortCveResolver:
    """Deterministically maps destination port/service to contextual CVE records."""

    def __init__(self, catalog: tuple[PortCveEntry, ...] | None = None) -> None:
        entries = catalog or DEFAULT_PORT_CVE_CATALOG
        self._by_port: dict[int, list[PortCveEntry]] = {}
        for entry in entries:
            self._by_port.setdefault(entry.port, []).append(entry)

    def resolve_event(
        self,
        event: SecurityFindingEvent,
    ) -> list[tuple[CveContextRef, EvidenceItem, dict[str, object]]]:
        """Resolve contextual CVE entries for destination port without claiming exploitation."""
        if event.destination is None or event.destination.port is None:
            return []

        port = event.destination.port
        entries = self._by_port.get(port, [])
        results: list[tuple[CveContextRef, EvidenceItem, dict[str, object]]] = []

        for entry in entries:
            cve_ref = CveContextRef(
                cve_id=entry.cve_id,
                port=entry.port,
                service=entry.service,
                cvss_score=entry.cvss_score,
                summary=entry.summary,
            )
            evidence_id = f"ev-cve-{event.event_id}-{entry.cve_id}"
            source_ref = f"cve:{entry.cve_id}:{event.event_id}"
            cvss_str = f"{entry.cvss_score:.1f}" if entry.cvss_score is not None else "unscored"
            content = (
                f"Contextual port->service->CVE catalog reference for port {entry.port} "
                f"({entry.service}): {entry.cve_id} (CVSS={cvss_str}) - {entry.summary} "
                "[Contextual exposure only; does not prove exploitation occurred.]"
            )
            evidence = EvidenceItem(
                evidence_id=evidence_id,
                source_type=EvidenceSourceType.CVE,
                source_ref=source_ref,
                event_id=event.event_id,
                content=content,
                confidence=1.0,
                reliability=1.0,
                provenance="enrichment:deterministic_port_cve_catalog",
                data_origin=DataOrigin(event.data_origin),
                created_at=event.ingested_at,
            )
            metadata: dict[str, object] = {
                "cve_id": entry.cve_id,
                "port": entry.port,
                "service": entry.service,
                "cvss_score": entry.cvss_score,
                "is_contextual_catalog": True,
                "is_event_proof": False,
                "product_version_verified": False,
                "applicability_status": "contextual_port_only",
            }
            results.append((cve_ref, evidence, metadata))

        return results
