"""Integration tests for Kafka producer/consumer retries, DLQ, and offset commits."""

import base64
import json
from pathlib import Path

import pytest
from sqlalchemy import func, select

from resilinet_soc.core.config import DatabaseSettings, KafkaSettings, Settings
from resilinet_soc.core.exceptions import ExternalDependencyError
from resilinet_soc.infrastructure.database import (
    Base,
    IngestionRecordORM,
    ProcessingErrorORM,
    RawEventPayloadORM,
    SecurityEventORM,
    create_db_engine,
    create_session_factory,
)
from resilinet_soc.infrastructure.kafka import (
    AIOKafkaConsumerAdapter,
    AIOKafkaProducerAdapter,
    InMemoryKafkaBroker,
    InMemoryKafkaConsumer,
    InMemoryKafkaProducer,
)
from resilinet_soc.ingestion import IngestionService, KafkaIngestionWorker


@pytest.mark.integration
async def test_kafka_worker_commits_only_after_durable_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "kafka_happy.db"
    kafka_cfg = KafkaSettings(
        security_events_topic="soc.events",
        dead_letter_topic="soc.events.dlq",
        consumer_group="grp-test",
        max_retries=2,
        retry_backoff_seconds=0.0,
    )
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        kafka=kafka_cfg,
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)

    broker = InMemoryKafkaBroker()
    producer = InMemoryKafkaProducer(broker)
    consumer = InMemoryKafkaConsumer(
        broker, topic=kafka_cfg.security_events_topic, consumer_group=kafka_cfg.consumer_group
    )
    await producer.start()
    await consumer.start()

    try:
        payload = json.dumps(
            {
                "event_id": "k-1",
                "alert_type": "Malware Beacon",
                "severity": "critical",
                "occurred_at": "2026-12-03T13:00:00Z",
                "source_ip": "10.10.0.5",
                "dest_ip": "198.51.100.2",
                "dest_port": 443,
            }
        ).encode("utf-8")

        await producer.publish(
            kafka_cfg.security_events_topic,
            payload,
            key=b"k-1",
            headers={"data_origin": "simulated", "source_id": "src-kafka-sim"},
        )
        # Re-publish duplicate
        await producer.publish(
            kafka_cfg.security_events_topic,
            payload,
            key=b"k-1",
            headers={"data_origin": "simulated", "source_id": "src-kafka-sim"},
        )

        assert (
            broker.committed_offset(
                consumer_group=kafka_cfg.consumer_group,
                topic=kafka_cfg.security_events_topic,
            )
            is None
        )

        worker = KafkaIngestionWorker(
            settings=kafka_cfg,
            consumer=consumer,
            producer=producer,
            ingestion_service=IngestionService(session_factory),
        )
        batch = await worker.process_batch()
        assert batch.polled == 2
        assert batch.normalized == 1
        assert batch.duplicates == 1
        assert batch.dead_lettered == 0
        assert (
            broker.committed_offset(
                consumer_group=kafka_cfg.consumer_group,
                topic=kafka_cfg.security_events_topic,
            )
            == 2
        )

        async with session_factory() as session:
            assert await session.scalar(select(func.count(SecurityEventORM.event_id))) == 1
            assert await session.scalar(select(func.count(IngestionRecordORM.id))) == 2
    finally:
        await consumer.stop()
        await producer.stop()
        await engine.dispose()


@pytest.mark.integration
async def test_kafka_retries_and_does_not_commit_offset_when_persistence_and_dlq_fail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "kafka_retry.db"
    kafka_cfg = KafkaSettings(
        security_events_topic="soc.events",
        dead_letter_topic="soc.events.dlq",
        consumer_group="grp-retry",
        max_retries=2,
        retry_backoff_seconds=0.0,
    )
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        kafka=kafka_cfg,
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)

    broker = InMemoryKafkaBroker()
    producer = InMemoryKafkaProducer(broker)
    consumer = InMemoryKafkaConsumer(
        broker, topic=kafka_cfg.security_events_topic, consumer_group=kafka_cfg.consumer_group
    )
    ingestion_service = IngestionService(session_factory)
    worker = KafkaIngestionWorker(
        settings=kafka_cfg,
        consumer=consumer,
        producer=producer,
        ingestion_service=ingestion_service,
    )

    try:
        valid_payload = json.dumps(
            {
                "event_id": "k-retry-1",
                "alert_type": "Lateral Movement",
                "severity": "high",
                "occurred_at": "2026-12-03T13:05:00Z",
                "source_ip": "10.0.2.15",
            }
        ).encode("utf-8")
        await producer.publish(
            kafka_cfg.security_events_topic,
            valid_payload,
            headers={"data_origin": "simulated"},
        )

        # Simulate persistent DB failure + unavailable DLQ -> offset MUST NOT be committed
        call_count = 0
        original_ingest = ingestion_service.ingest_event

        async def _always_fail(*_args: object, **_kwargs: object) -> object:
            nonlocal call_count
            call_count += 1
            raise ExternalDependencyError("Transient DB lock")

        monkeypatch.setattr(ingestion_service, "ingest_event", _always_fail)
        broker.fail_publish_topics.add(kafka_cfg.dead_letter_topic)

        failed_batch = await worker.process_batch()
        assert call_count == 3  # 1 initial + 2 retries
        assert failed_batch.total_attempts == 3
        assert failed_batch.uncommitted == 1
        assert (
            broker.committed_offset(
                consumer_group=kafka_cfg.consumer_group,
                topic=kafka_cfg.security_events_topic,
            )
            is None
        )

        # Restore DB & simulate transient failure recovering on 2nd attempt
        broker.fail_publish_topics.clear()
        consumer.reset_to_committed()
        recovery_calls = 0

        async def _fail_once_then_succeed(*args: object, **kwargs: object) -> object:
            nonlocal recovery_calls
            recovery_calls += 1
            if recovery_calls == 1:
                raise ExternalDependencyError("Brief blip")
            return await original_ingest(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(ingestion_service, "ingest_event", _fail_once_then_succeed)
        recovered = await worker.process_batch()
        assert recovered.normalized == 1
        assert recovered.total_attempts == 2
        assert (
            broker.committed_offset(
                consumer_group=kafka_cfg.consumer_group,
                topic=kafka_cfg.security_events_topic,
            )
            == 1
        )
    finally:
        await engine.dispose()


@pytest.mark.integration
async def test_kafka_poison_pill_routes_to_dlq_and_preserves_error_records(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "kafka_dlq.db"
    kafka_cfg = KafkaSettings(
        security_events_topic="soc.events",
        dead_letter_topic="soc.events.dlq",
        consumer_group="grp-dlq",
        max_retries=1,
        retry_backoff_seconds=0.0,
    )
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        kafka=kafka_cfg,
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = create_session_factory(engine)

    broker = InMemoryKafkaBroker()
    producer = InMemoryKafkaProducer(broker)
    consumer = InMemoryKafkaConsumer(
        broker, topic=kafka_cfg.security_events_topic, consumer_group=kafka_cfg.consumer_group
    )
    worker = KafkaIngestionWorker(
        settings=kafka_cfg,
        consumer=consumer,
        producer=producer,
        ingestion_service=IngestionService(session_factory),
    )

    try:
        poison = b"\xff\xfe{not-json"
        await producer.publish(
            kafka_cfg.security_events_topic,
            poison,
            key=b"bad-key",
            headers={"data_origin": "simulated"},
        )
        batch = await worker.process_batch()
        assert batch.dead_lettered == 1
        assert (
            broker.committed_offset(
                consumer_group=kafka_cfg.consumer_group,
                topic=kafka_cfg.security_events_topic,
            )
            == 1
        )

        dlq_msgs = broker.read_topic(kafka_cfg.dead_letter_topic)
        assert len(dlq_msgs) == 1
        dlq_body = json.loads(dlq_msgs[0].value.decode("utf-8"))
        assert base64.b64decode(dlq_body["original_value_b64"]) == poison
        assert dlq_body["error_code"] == "MALFORMED_PAYLOAD"

        async with session_factory() as session:
            err_row = await session.scalar(select(ProcessingErrorORM))
            assert err_row is not None
            assert err_row.dead_lettered is True
            raw_row = await session.get(RawEventPayloadORM, err_row.raw_payload_id)
            assert raw_row is not None
            assert raw_row.raw_text is not None
    finally:
        await engine.dispose()


@pytest.mark.unit
async def test_aiokafka_adapters_raise_clear_error_when_extra_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import builtins

    real_import = builtins.__import__

    def _block_aiokafka(name: str, *args: object, **kwargs: object) -> object:
        if name == "aiokafka":
            raise ImportError("No module named 'aiokafka'")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", _block_aiokafka)
    cfg = KafkaSettings()
    with pytest.raises(ExternalDependencyError, match="aiokafka is not installed"):
        await AIOKafkaProducerAdapter(cfg).start()
    with pytest.raises(ExternalDependencyError, match="aiokafka is not installed"):
        await AIOKafkaConsumerAdapter(cfg).start()
