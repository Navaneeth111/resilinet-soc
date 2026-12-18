"""Kafka ingestion worker with retry, dead-letter queue, and durable offset commits."""

import asyncio
import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from resilinet_soc.core.config import KafkaSettings
from resilinet_soc.core.logging import get_logger
from resilinet_soc.domain.enums import DataOrigin
from resilinet_soc.infrastructure.kafka.interfaces import (
    KafkaConsumerProtocol,
    KafkaMessage,
    KafkaProducerProtocol,
)
from resilinet_soc.ingestion.interfaces import RawEventInput
from resilinet_soc.ingestion.service import IngestionOutcome, IngestionService

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class KafkaBatchResult:
    """Summary of one Kafka poll-process-commit batch cycle."""

    polled: int
    normalized: int
    duplicates: int
    dead_lettered: int
    uncommitted: int
    total_attempts: int


def _decode_kafka_raw_input(message: KafkaMessage) -> RawEventInput:
    headers = message.headers
    origin_str = headers.get("data_origin")
    source_id = headers.get("source_id") or f"kafka-{message.topic}"
    source_name = headers.get("source_name") or f"Kafka Topic {message.topic}"
    source_record_id = headers.get("source_record_id") or (
        message.key.decode("utf-8", errors="replace") if message.key else None
    )
    correlation_id = headers.get("correlation_id")

    if origin_str is None:
        try:
            decoded = json.loads(message.value.decode("utf-8"))
            if isinstance(decoded, dict) and isinstance(decoded.get("data_origin"), str):
                origin_str = decoded["data_origin"]
        except (UnicodeDecodeError, json.JSONDecodeError):
            origin_str = None

    if origin_str is not None:
        normalized_origin = origin_str.strip().lower()
        try:
            data_origin: DataOrigin | str = DataOrigin(normalized_origin)
        except ValueError:
            data_origin = normalized_origin
    else:
        data_origin = DataOrigin.SIMULATED

    return RawEventInput(
        source_id=source_id,
        source_name=source_name,
        data_origin=data_origin,
        raw_payload=message.value,
        raw_format="kafka_bytes",
        source_record_id=source_record_id,
        correlation_id=correlation_id,
        received_at=message.timestamp,
        kafka_topic=message.topic,
        kafka_partition=message.partition,
        kafka_offset=message.offset,
    )


class KafkaIngestionWorker:
    """Consumes Kafka security events, commits only after durable processing or DLQ."""

    def __init__(
        self,
        *,
        settings: KafkaSettings,
        consumer: KafkaConsumerProtocol,
        producer: KafkaProducerProtocol,
        ingestion_service: IngestionService,
    ) -> None:
        self._settings = settings
        self._consumer = consumer
        self._producer = producer
        self._ingestion_service = ingestion_service

    async def _publish_dlq(
        self,
        message: KafkaMessage,
        *,
        error_code: str,
        error_message: str,
        attempts: int,
        raw_payload_id: str | None = None,
    ) -> None:
        dlq_envelope: dict[str, Any] = {
            "original_topic": message.topic,
            "original_partition": message.partition,
            "original_offset": message.offset,
            "original_headers": dict(message.headers),
            "original_key_b64": (
                base64.b64encode(message.key).decode("ascii") if message.key else None
            ),
            "original_value_b64": base64.b64encode(message.value).decode("ascii"),
            "error_code": error_code,
            "error_message": error_message,
            "attempts": attempts,
            "raw_payload_id": raw_payload_id,
            "dead_lettered_at": datetime.now(UTC).isoformat(),
        }
        await self._producer.publish(
            self._settings.dead_letter_topic,
            json.dumps(dlq_envelope, sort_keys=True).encode("utf-8"),
            key=message.key,
            headers={"error_code": error_code, "source_topic": message.topic},
        )

    async def process_batch(
        self,
        *,
        timeout_ms: int = 100,
        max_records: int = 50,
    ) -> KafkaBatchResult:
        """Poll and process messages with retry, DLQ routing, and durable offset commits."""
        messages = await self._consumer.poll(timeout_ms=timeout_ms, max_records=max_records)
        normalized = 0
        duplicates = 0
        dead_lettered = 0
        uncommitted = 0
        total_attempts = 0

        for msg in messages:
            raw_input = _decode_kafka_raw_input(msg)
            outcome: IngestionOutcome | None = None
            last_exc: Exception | None = None
            attempts_for_msg = 0

            for attempt in range(1, self._settings.max_retries + 2):
                attempts_for_msg = attempt
                total_attempts += 1
                try:
                    outcome = await self._ingestion_service.ingest_event(
                        raw_input,
                        dead_letter_on_parse_error=True,
                        attempt_count=attempt,
                    )
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    logger.warning(
                        "kafka_message_processing_retry",
                        topic=msg.topic,
                        partition=msg.partition,
                        offset=msg.offset,
                        attempt=attempt,
                        error=type(exc).__name__,
                    )
                    if attempt <= self._settings.max_retries and (
                        self._settings.retry_backoff_seconds > 0
                    ):
                        await asyncio.sleep(self._settings.retry_backoff_seconds)

            if last_exc is not None or outcome is None:
                # Transient error exhausted retries: publish to DLQ before committing offset
                try:
                    await self._publish_dlq(
                        msg,
                        error_code=type(last_exc).__name__ if last_exc else "TRANSIENT_FAILURE",
                        error_message=str(last_exc) if last_exc else "Processing failed",
                        attempts=attempts_for_msg,
                    )
                    await self._consumer.commit_message(msg)
                    dead_lettered += 1
                except Exception as dlq_exc:
                    uncommitted += 1
                    logger.error(
                        "kafka_dlq_publish_failed_offset_not_committed",
                        topic=msg.topic,
                        partition=msg.partition,
                        offset=msg.offset,
                        error=type(dlq_exc).__name__,
                    )
                continue

            if outcome.status in ("failed", "dead_lettered"):
                try:
                    await self._publish_dlq(
                        msg,
                        error_code=outcome.error_code or "INGESTION_PARSE_ERROR",
                        error_message=outcome.error_message or "Malformed or unsupported event",
                        attempts=attempts_for_msg,
                        raw_payload_id=outcome.raw_payload_id,
                    )
                    await self._consumer.commit_message(msg)
                    dead_lettered += 1
                except Exception as dlq_exc:
                    uncommitted += 1
                    logger.error(
                        "kafka_dlq_publish_failed_offset_not_committed",
                        topic=msg.topic,
                        partition=msg.partition,
                        offset=msg.offset,
                        error=type(dlq_exc).__name__,
                    )
                continue

            # Durable persistence succeeded -> commit Kafka offset now
            await self._consumer.commit_message(msg)
            if outcome.status == "duplicate":
                duplicates += 1
            else:
                normalized += 1

        return KafkaBatchResult(
            polled=len(messages),
            normalized=normalized,
            duplicates=duplicates,
            dead_lettered=dead_lettered,
            uncommitted=uncommitted,
            total_attempts=total_attempts,
        )
