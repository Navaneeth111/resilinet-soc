"""Kafka producer and consumer interfaces decoupled from transport SDKs."""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol


@dataclass(frozen=True, slots=True)
class KafkaMessage:
    """Message consumed from a Kafka topic partition."""

    topic: str
    value: bytes
    key: bytes | None = None
    headers: dict[str, str] = field(default_factory=dict)
    partition: int = 0
    offset: int = 0
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, slots=True)
class DeliveryMetadata:
    """Broker confirmation metadata returned after durable Kafka publish."""

    topic: str
    partition: int
    offset: int
    timestamp: datetime


class KafkaProducerProtocol(Protocol):
    """Async Kafka producer abstraction."""

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    async def publish(
        self,
        topic: str,
        value: bytes,
        *,
        key: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> DeliveryMetadata: ...


class KafkaConsumerProtocol(Protocol):
    """Async Kafka consumer abstraction with explicit post-processing offset commit."""

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    async def poll(
        self,
        *,
        timeout_ms: int = 100,
        max_records: int = 50,
    ) -> list[KafkaMessage]: ...

    async def commit_message(self, message: KafkaMessage) -> None: ...
