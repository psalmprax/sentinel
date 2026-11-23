"""
Kafka Streaming Adapter
High-throughput event streaming for production-scale transaction processing.
Supplements NATS for scenarios requiring guaranteed delivery and replay.
"""
import asyncio
import os
import json
import ssl
import time
import logging
from typing import Optional, Callable

logger = logging.getLogger("sentinel.kafka")


class KafkaStreamingAdapter:
    """
    Apache Kafka adapter for high-throughput transaction streaming.
    
    Use alongside NATS:
    - NATS: Low-latency pub/sub for real-time alerts (fire-and-forget)
    - Kafka: Durable streaming for audit replay, ML training data, and analytics
    
    Topics:
    - sentinel.transactions     - Raw transaction stream (for ML training)
    - sentinel.risk.alerts      - Scored risk alerts
    - sentinel.investigations   - Completed Gemini investigations
    - sentinel.federation       - Inter-bank federation events
    """

    TOPIC_TRANSACTIONS = "sentinel.transactions"
    TOPIC_RISK_ALERTS = "sentinel.risk.alerts"
    TOPIC_INVESTIGATIONS = "sentinel.investigations"
    TOPIC_FEDERATION = "sentinel.federation"

    @staticmethod
    def _security() -> dict:
        """TLS and SASL settings for brokers that require them (KAFKA_SECURITY_PROTOCOL=SASL_SSL etc.)."""
        protocol = os.getenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT").upper()
        options = {"security_protocol": protocol}
        if protocol in ("SSL", "SASL_SSL"):
            context = ssl.create_default_context(cafile=os.getenv("KAFKA_SSL_CAFILE") or None)
            if os.getenv("KAFKA_SSL_CERTFILE"):
                context.load_cert_chain(os.getenv("KAFKA_SSL_CERTFILE"), os.getenv("KAFKA_SSL_KEYFILE") or None)
            options["ssl_context"] = context
        if protocol.startswith("SASL"):
            options.update(sasl_mechanism=os.getenv("KAFKA_SASL_MECHANISM", "SCRAM-SHA-512"),
                           sasl_plain_username=os.getenv("KAFKA_SASL_USERNAME"),
                           sasl_plain_password=os.getenv("KAFKA_SASL_PASSWORD"))
        return options

    def __init__(self):
        self.producer = None
        self.consumer = None
        self.bootstrap_servers = os.getenv("KAFKA_BROKERS", "localhost:9092")
        self.is_connected = False
        self.published = 0
        self.failed = 0
        self.last_error: Optional[str] = None

    @property
    def enabled(self) -> bool:
        return os.getenv("KAFKA_ENABLED", "false").lower() == "true"

    async def connect_producer(self) -> bool:
        """Start the producer. True when connected; a failure is logged and retried by run_connector."""
        try:
            from aiokafka import AIOKafkaProducer
        except ImportError:
            self.last_error = "aiokafka is not installed"
            logger.error("[KAFKA] aiokafka is not installed")
            return False
        try:
            producer = AIOKafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
                key_serializer=lambda k: (k if isinstance(k, bytes) else k.encode("utf-8")) if k else None,
                acks="all",                 # durable: every in-sync replica has the event
                enable_idempotence=True,    # no duplicates when the producer retries
                compression_type="gzip",
                linger_ms=5,
                request_timeout_ms=int(os.getenv("KAFKA_REQUEST_TIMEOUT_MS", "15000")),
                **self._security(),
            )
            await producer.start()
        except Exception as exc:  # noqa: BLE001 - reported, then retried in the background
            self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            logger.error("[KAFKA] Producer connection to %s failed: %s", self.bootstrap_servers, self.last_error)
            return False
        self.producer, self.is_connected, self.last_error = producer, True, None
        logger.info("[KAFKA] Producer connected to %s", self.bootstrap_servers)
        return True

    async def run_connector(self, retry_seconds: float = 10.0) -> None:
        """Keep a producer connected while the app runs (started from the app's lifespan when enabled)."""
        while not self.is_connected:
            if await self.connect_producer():
                return
            await asyncio.sleep(retry_seconds)

    async def _publish(self, topic: str, key: Optional[str], value: dict) -> bool:
        """Never raises and never waits for the broker: scoring must not slow down or fail because the
        analytics stream is down. Delivery failures are counted and shown in the integration status."""
        if not self.enabled or not self.producer or not self.is_connected:
            return False
        try:
            delivery = await self.producer.send(topic, value=value, key=key)
        except Exception as exc:  # noqa: BLE001 - e.g. buffer full or producer closed
            self._delivery_failed(exc)
            return False

        def done(future) -> None:
            if future.cancelled() or future.exception() is not None:
                self._delivery_failed(future.exception() if not future.cancelled() else RuntimeError("cancelled"))
            else:
                self.published += 1
        delivery.add_done_callback(done)
        return True

    def _delivery_failed(self, exc) -> None:
        self.failed += 1
        self.last_error = f"{type(exc).__name__}: {exc}"[:300]
        logger.error("[KAFKA] Event not delivered: %s", self.last_error)

    def status(self) -> dict:
        return {"enabled": self.enabled, "connected": self.is_connected, "brokers": self.bootstrap_servers,
                "published": self.published, "failed": self.failed, "last_error": self.last_error}

    async def publish_scored(self, event: dict, alert: bool) -> None:
        """Every scored payment, plus the alert stream for payments above the alert threshold."""
        key = event.get("transaction_id")
        await self._publish(self.TOPIC_TRANSACTIONS, key, {**event, "_kafka_timestamp": time.time()})
        if alert:
            await self._publish(self.TOPIC_RISK_ALERTS, key, event)

    async def connect_consumer(self, topics: list, group_id: str = "sentinel-workers"):
        """Initialize Kafka consumer for processing events."""
        try:
            from aiokafka import AIOKafkaConsumer
            self.consumer = AIOKafkaConsumer(
                *topics,
                bootstrap_servers=self.bootstrap_servers,
                group_id=group_id,
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                auto_offset_reset="earliest",
                enable_auto_commit=False,   # commit only after the callback has handled the message
                **self._security(),
            )
            await self.consumer.start()
            logger.info(f"[KAFKA] Consumer connected, subscribed to {topics}")
        except ImportError as exc:
            logger.warning("[KAFKA] aiokafka not installed. Kafka consumer disabled.")
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka provider is not configured") from exc
        except Exception as e:
            logger.error(f"[KAFKA] Consumer connection failed: {e}")
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka consumer connection failed") from e

    async def publish_transaction(self, transaction_id: str, data: dict) -> bool:
        return await self._publish(self.TOPIC_TRANSACTIONS, transaction_id, {**data, "_kafka_timestamp": time.time()})

    async def publish_risk_alert(self, transaction_id: str, risk_data: dict) -> bool:
        return await self._publish(self.TOPIC_RISK_ALERTS, transaction_id, risk_data)

    async def publish_investigation(self, investigation_id: str, report: dict) -> bool:
        return await self._publish(self.TOPIC_INVESTIGATIONS, investigation_id, report)

    async def publish_federation_event(self, bank_code: str, event: dict) -> bool:
        return await self._publish(self.TOPIC_FEDERATION, bank_code, event)

    async def consume_stream(self, callback: Callable):
        """Process events from Kafka in a continuous loop."""
        if not self.consumer:
            logger.warning("[KAFKA] No consumer available")
            return

        async for msg in self.consumer:
            try:
                await callback(msg.topic, msg.key, msg.value)
            except Exception as exc:  # noqa: BLE001 - one bad message must not stop the stream
                logger.error("[KAFKA] Handler failed on %s offset %s: %s", msg.topic, msg.offset, type(exc).__name__)
                if self.producer and self.is_connected:
                    await self.producer.send(f"{msg.topic}.dlq", value={"value": msg.value, "error": type(exc).__name__,
                                                                         "offset": msg.offset}, key=msg.key)
            await self.consumer.commit()

    async def disconnect(self):
        """Gracefully close connections (flushes buffered events first)."""
        if self.producer:
            try:
                await self.producer.flush()
            except Exception as exc:  # noqa: BLE001
                logger.warning("[KAFKA] Flush on shutdown failed: %s", exc)
            await self.producer.stop()
        if self.consumer:
            await self.consumer.stop()
        self.is_connected = False
        logger.info("[KAFKA] Disconnected")


# Singleton
kafka_adapter = KafkaStreamingAdapter()
