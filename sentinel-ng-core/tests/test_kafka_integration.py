"""Against a real Kafka broker (CI runs one as a service container). Skipped unless KAFKA_TEST_BROKERS is set."""
import asyncio
import json
import os
import uuid

import pytest

BROKERS = os.getenv("KAFKA_TEST_BROKERS", "")
pytestmark = pytest.mark.skipif(not BROKERS, reason="KAFKA_TEST_BROKERS not set (CI provides a broker)")


async def _read_until(topic: str, match, timeout: float = 60.0):
    from aiokafka import AIOKafkaConsumer

    consumer = AIOKafkaConsumer(topic, bootstrap_servers=BROKERS, group_id=f"test-{uuid.uuid4().hex[:8]}",
                                auto_offset_reset="earliest", value_deserializer=lambda v: json.loads(v.decode()))
    await consumer.start()
    try:
        async def scan():
            async for msg in consumer:
                if match(msg):
                    return msg
        return await asyncio.wait_for(scan(), timeout)
    finally:
        await consumer.stop()


def test_scored_events_reach_the_broker(monkeypatch):
    from app.kafka_adapter import KafkaStreamingAdapter

    monkeypatch.setenv("KAFKA_ENABLED", "true")
    monkeypatch.setenv("KAFKA_BROKERS", BROKERS)

    async def run():
        adapter = KafkaStreamingAdapter()
        assert await adapter.connect_producer(), adapter.last_error
        txn_id = f"T-{uuid.uuid4().hex}"
        await adapter.publish_scored({"transaction_id": txn_id, "risk_score": 92.5, "amount": 1000}, alert=True)
        await adapter.producer.flush()
        await asyncio.sleep(0.2)
        assert adapter.published == 2 and adapter.failed == 0
        await adapter.disconnect()
        scored = await _read_until(adapter.TOPIC_TRANSACTIONS, lambda m: m.key == txn_id.encode())
        alert = await _read_until(adapter.TOPIC_RISK_ALERTS, lambda m: m.key == txn_id.encode())
        assert scored.value["risk_score"] == 92.5 and "_kafka_timestamp" in scored.value
        assert alert.value["transaction_id"] == txn_id
    asyncio.run(run())


def test_consumer_survives_a_bad_message_and_dead_letters_it(monkeypatch):
    from aiokafka import AIOKafkaProducer

    from app.kafka_adapter import KafkaStreamingAdapter

    monkeypatch.setenv("KAFKA_ENABLED", "true")
    monkeypatch.setenv("KAFKA_BROKERS", BROKERS)
    topic = f"sentinel.test.{uuid.uuid4().hex[:8]}"

    async def run():
        raw = AIOKafkaProducer(bootstrap_servers=BROKERS, value_serializer=lambda v: json.dumps(v).encode())
        await raw.start()
        for n in range(3):
            await raw.send_and_wait(topic, {"n": n}, key=f"k{n}".encode())
        await raw.stop()

        adapter = KafkaStreamingAdapter()
        assert await adapter.connect_producer()
        await adapter.connect_consumer([topic], group_id=f"g-{uuid.uuid4().hex[:8]}")
        handled = []

        async def handler(t, key, value):
            if value["n"] == 1:
                raise ValueError("bad message")
            handled.append(value["n"])

        task = asyncio.create_task(adapter.consume_stream(handler))
        try:
            dead = await _read_until(f"{topic}.dlq", lambda m: True)
            for _ in range(100):
                if len(handled) == 2:
                    break
                await asyncio.sleep(0.1)
        finally:
            task.cancel()
            await adapter.disconnect()
        assert handled == [0, 2]
        assert dead.value["value"] == {"n": 1} and dead.value["error"] == "ValueError"
    asyncio.run(run())
