"""Module I (Audit): Structured append-only audit trail across all SOC lifecycle stages."""

from resilinet_soc.audit.hash_chain import (
    GENESIS_HASH,
    compute_audit_record_hash,
    normalize_utc_timestamp,
)
from resilinet_soc.audit.repository import (
    AccessScope,
    AuditAppendInput,
    AuditChainVerificationResult,
    AuditRepositoryProtocol,
    SqlAlchemyAuditRepository,
)
from resilinet_soc.audit.service import AuditService

__all__ = [
    "GENESIS_HASH",
    "AccessScope",
    "AuditAppendInput",
    "AuditChainVerificationResult",
    "AuditRepositoryProtocol",
    "AuditService",
    "SqlAlchemyAuditRepository",
    "compute_audit_record_hash",
    "normalize_utc_timestamp",
]
