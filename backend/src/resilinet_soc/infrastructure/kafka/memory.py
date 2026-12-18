"""In-memory Kafka broker, producer, and consumer for local development and tests."""

from collections import defaultdict
from datetime import UTC, datetime

from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.infrastructure.kafka.interfaces import DeliveryMetadata, KafkaMessage


class InMemoryKafkaBroker:
    """Deterministic in-memory topic, partition, and consumer-group offset store."""

    def __init__(self) -> None:
        self._topics: dict[str, dict[int, list[KafkaMessage]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self._committed_offsets: dict[tuple[str, str, int], int] = {}
        self.fail_publish_topics: set[str] = set()

    def publish_sync(
        self,
        topic: str,
        value: bytes,
        *,
        key: bytes | None = None,
        headers: dict[str, str] | None = None,
        partition: int = 0,
    ) -> DeliveryMetadata:
        """Append a message to an in-memory topic partition."""
        if topic in self.fail_publish_topics:
            raise ExternalDependencyError(
                f"Simulated Kafka publish failure on topic '{topic}'."
            )
        partition_log = self._topics[topic][partition]
        offset = len(partition_log)
        now = datetime.now(UTC)
        msg = KafkaMessage(
            topic=topic,
            value=value,
            key=key,
            headers=dict(headers or {}),
            partition=partition,
            offset=offset,
            timestamp=now,
        )
        partition_log.append(msg)
        return DeliveryMetadata(topic=topic, partition=partition, offset=offset, timestamp=now)

    def read_topic(self, topic: str, partition: int = 0) -> list[KafkaMessage]:
        """Inspect all messages stored on a topic partition."""
        return list(self._topics[topic][partition])

    def committed_offset(
        self,
        *,
        consumer_group: str,
        topic: str,
        partition: int = 0,
    ) -> int | None:
        """Return next uncommitted offset for a consumer group, or None if never committed."""
        return self._committed_offsets.get((consumer_group, topic, partition))

    def commit_offset(
        self,
        *,
        consumer_group: str,
        topic: str,
        partition: int,
        next_offset: int,
    ) -> None:
        """Persist committed offset for a consumer group partition."""
        key = (consumer_group, topic, partition)
        current = self._committed_offsets.get(key, 0)
        if next_offset > current:
            self._committed_offsets[key] = next_offset


class InMemoryKafkaProducer:
    """In-memory KafkaProducerProtocol implementation."""

    def __init__(self, broker: InMemoryKafkaBroker) -> None:
        self._broker = broker
        self.started = False

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.started = False

    async def publish(
        self,
        topic: str,
        value: bytes,
        *,
        key: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> DeliveryMetadata:
        return self._broker.publish_sync(topic, value, key=key, headers=headers)


class InMemoryKafkaConsumer:
    """In-memory KafkaConsumerProtocol implementing manual-only offset commits."""

    def __init__(
        self,
        broker: InMemoryKafkaBroker,
        *,
        topic: str,
        consumer_group: str,
    ) -> None:
        self._broker = broker
        self._topic = topic
        self._consumer_group = consumer_group
        self._read_cursors: dict[int, int] = {}
        self.started = False

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.started = False

    def reset_to_committed(self) -> None:
        """Simulate consumer restart resuming strictly from last committed offsets."""
        self._read_cursors.clear()

    async def poll(
        self,
        *,
        timeout_ms: int = 100,
        max_records: int = 50,
    ) -> list[KafkaMessage]:
        _ = timeout_ms
        collected: list[KafkaMessage] = []
        partitions = sorted(self._broker._topics[self._topic].keys())
        for partition in partitions:
            if len(collected) >= max_records:
                break
            committed = self._broker.committed_offset(
                consumer_group=self._consumer_group,
                topic=self._topic,
                partition=partition,
            )
            cursor = self._read_cursors.get(partition, committed or 0)
            messages = self._broker._topics[self._topic][partition]
            remaining = max_records - len(collected)
            batch = messages[cursor : cursor + remaining]
            if batch:
                self._read_cursors[partition] = cursor + len(batch)
                collected.extend(batch)
        return collected

    async def commit_message(self, message: KafkaMessage) -> None:
        self._broker.commit_offset(
            consumer_group=self._consumer_group,
            topic=message.topic,
            partition=message.partition,
            next_offset=message.offset + 1,
        )
