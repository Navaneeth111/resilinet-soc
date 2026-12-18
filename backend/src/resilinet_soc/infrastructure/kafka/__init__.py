"""Kafka producer/consumer abstractions and local in-memory adapters."""

from resilinet_soc.infrastructure.kafka.aiokafka_adapter import (
    AIOKafkaConsumerAdapter,
    AIOKafkaProducerAdapter,
)
from resilinet_soc.infrastructure.kafka.interfaces import (
    DeliveryMetadata,
    KafkaConsumerProtocol,
    KafkaMessage,
    KafkaProducerProtocol,
)
from resilinet_soc.infrastructure.kafka.memory import (
    InMemoryKafkaBroker,
    InMemoryKafkaConsumer,
    InMemoryKafkaProducer,
)

__all__ = [
    "AIOKafkaConsumerAdapter",
    "AIOKafkaProducerAdapter",
    "DeliveryMetadata",
    "InMemoryKafkaBroker",
    "InMemoryKafkaConsumer",
    "InMemoryKafkaProducer",
    "KafkaConsumerProtocol",
    "KafkaMessage",
    "KafkaProducerProtocol",
]
