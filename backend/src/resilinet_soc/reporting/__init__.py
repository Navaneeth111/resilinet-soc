"""Module I: Evidence-backed Cognitive SOC narrative and EN/ML bilingual reporting."""

from resilinet_soc.reporting.parity import (
    CitationParityResult,
    collect_report_citation_tags,
    extract_technical_identifiers,
    verify_bilingual_parity,
)
from resilinet_soc.reporting.repository import (
    PersistedBilingualReportsOutcome,
    SqlAlchemyIncidentReportRepository,
    sanitize_evidence_metadata,
)
from resilinet_soc.reporting.service import (
    BilingualReportOutcome,
    EvidenceBackedReportingService,
)

__all__ = [
    "BilingualReportOutcome",
    "CitationParityResult",
    "EvidenceBackedReportingService",
    "PersistedBilingualReportsOutcome",
    "SqlAlchemyIncidentReportRepository",
    "collect_report_citation_tags",
    "extract_technical_identifiers",
    "sanitize_evidence_metadata",
    "verify_bilingual_parity",
]
