"""Module A: Event ingestion, sanitization, adapters, and OCSF normalization."""

from resilinet_soc.ingestion.adapters import (
    AdapterRegistry,
    CicIds2017Adapter,
    SimulatedEventAdapter,
    iter_cic_ids2017_csv_rows,
)
from resilinet_soc.ingestion.exceptions import (
    IncompleteEventError,
    IngestionParseError,
    MalformedPayloadError,
    UnsupportedEventError,
)
from resilinet_soc.ingestion.interfaces import (
    EventSourceAdapterProtocol,
    EvidenceMapIngestionHook,
    NoOpEvidenceHook,
    ParsedEventData,
    RawEventInput,
)
from resilinet_soc.ingestion.kafka_worker import KafkaBatchResult, KafkaIngestionWorker
from resilinet_soc.ingestion.ocsf_normalizer import (
    OCSFNormalizer,
    build_deterministic_event_id,
    compute_raw_payload_snapshot,
    sanitize_value,
)
from resilinet_soc.ingestion.service import IngestionOutcome, IngestionService

__all__ = [
    "AdapterRegistry",
    "CicIds2017Adapter",
    "EventSourceAdapterProtocol",
    "EvidenceMapIngestionHook",
    "IncompleteEventError",
    "IngestionOutcome",
    "IngestionParseError",
    "IngestionService",
    "KafkaBatchResult",
    "KafkaIngestionWorker",
    "MalformedPayloadError",
    "NoOpEvidenceHook",
    "OCSFNormalizer",
    "ParsedEventData",
    "RawEventInput",
    "SimulatedEventAdapter",
    "UnsupportedEventError",
    "build_deterministic_event_id",
    "compute_raw_payload_snapshot",
    "iter_cic_ids2017_csv_rows",
    "sanitize_value",
]
