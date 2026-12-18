"""Module C: Centralized Evidence Map, claim-to-evidence linking, and citation validation."""

from resilinet_soc.evidence.hook import (
    PersistentEvidenceMapHook,
    build_network_event_evidence_item,
)
from resilinet_soc.evidence.repository import (
    EvidenceMapRepositoryProtocol,
    EvidenceRole,
    SqlAlchemyEvidenceMapRepository,
    StoredEvidenceRecord,
)
from resilinet_soc.evidence.validator import (
    ClaimBatchValidationOutcome,
    ClaimCandidate,
    EvidenceClaimValidator,
    ValidatedClaimOutcome,
    extract_citation_tags,
)

__all__ = [
    "ClaimBatchValidationOutcome",
    "ClaimCandidate",
    "EvidenceClaimValidator",
    "EvidenceMapRepositoryProtocol",
    "EvidenceRole",
    "PersistentEvidenceMapHook",
    "SqlAlchemyEvidenceMapRepository",
    "StoredEvidenceRecord",
    "ValidatedClaimOutcome",
    "build_network_event_evidence_item",
    "extract_citation_tags",
]
