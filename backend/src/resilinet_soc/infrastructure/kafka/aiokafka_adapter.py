"""AIOKafka producer and consumer adapters (lazy-loaded for [infra] deployments)."""

import importlib
from datetime import UTC, datetime
from typing import Any

from resilinet_soc.core.config import KafkaSettings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.infrastructure.kafka.interfaces import DeliveryMetadata, KafkaMessage


def _import_aiokafka(module_name: str = "aiokafka") -> Any:
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise ExternalDependencyError(
            "aiokafka is not installed. Install optional dependency group '[infra]'."
        ) from exc


class AIOKafkaProducerAdapter:
    """Production Kafka producer using aiokafka with acks='all' and idempotence."""

    def __init__(self, settings: KafkaSettings) -> None:
        self._settings = settings
        self._producer: Any = None

    async def start(self) -> None:
        aiokafka_mod = _import_aiokafka("aiokafka")
        self._producer = aiokafka_mod.AIOKafkaProducer(
            bootstrap_servers=self._settings.bootstrap_servers,
            acks="all",
            enable_idempotence=True,
        )
        await self._producer.start()

    async def stop(self) -> None:
        if self._producer is not None:
            await self._producer.stop()
            self._producer = None

    async def publish(
        self,
        topic: str,
        value: bytes,
        *,
        key: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> DeliveryMetadata:
        if self._producer is None:
            raise ExternalDependencyError("Kafka producer has not been started.")
        raw_headers = [(k, v.encode("utf-8")) for k, v in (headers or {}).items()]
        record_meta = await self._producer.send_and_wait(
            topic, value=value, key=key, headers=raw_headers
        )
        return DeliveryMetadata(
            topic=record_meta.topic,
            partition=record_meta.partition,
            offset=record_meta.offset,
            timestamp=datetime.now(UTC),
        )


class AIOKafkaConsumerAdapter:
    """Production Kafka consumer enforcing manual post-persistence offset commits."""

    def __init__(self, settings: KafkaSettings) -> None:
        self._settings = settings
        self._consumer: Any = None

    async def start(self) -> None:
        aiokafka_mod = _import_aiokafka("aiokafka")
        self._consumer = aiokafka_mod.AIOKafkaConsumer(
            self._settings.security_events_topic,
            bootstrap_servers=self._settings.bootstrap_servers,
            group_id=self._settings.consumer_group,
            auto_offset_reset=self._settings.auto_offset_reset,
            enable_auto_commit=False,
        )
        await self._consumer.start()

    async def stop(self) -> None:
        if self._consumer is not None:
            await self._consumer.stop()
            self._consumer = None

    async def poll(
        self,
        *,
        timeout_ms: int = 100,
        max_records: int = 50,
    ) -> list[KafkaMessage]:
        if self._consumer is None:
            raise ExternalDependencyError("Kafka consumer has not been started.")
        records_map = await self._consumer.getmany(
            timeout_ms=timeout_ms, max_records=max_records
        )
        messages: list[KafkaMessage] = []
        for _tp, records in records_map.items():
            for rec in records:
                headers = {
                    str(k): v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
                    for k, v in (rec.headers or ())
                }
                messages.append(
                    KafkaMessage(
                        topic=rec.topic,
                        value=rec.value,
                        key=rec.key,
                        headers=headers,
                        partition=rec.partition,
                        offset=rec.offset,
                        timestamp=datetime.fromtimestamp(rec.timestamp / 1000.0, tz=UTC),
                    )
                )
        return messages

    async def commit_message(self, message: KafkaMessage) -> None:
        if self._consumer is None:
            raise ExternalDependencyError("Kafka consumer has not been started.")
        structs_mod = _import_aiokafka("aiokafka.structs")

        tp = structs_mod.TopicPartition(message.topic, message.partition)
        await self._consumer.commit({tp: message.offset + 1})
