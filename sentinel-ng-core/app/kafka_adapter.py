"""
Kafka Streaming Adapter
High-throughput event streaming for production-scale transaction processing.
Supplements NATS for scenarios requiring guaranteed delivery and replay.
"""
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

    async def connect_producer(self):
        """Initialize Kafka producer for publishing events."""
        try:
            from aiokafka import AIOKafkaProducer
            self.producer = AIOKafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
                key_serializer=lambda k: (k if isinstance(k, bytes) else k.encode("utf-8")) if k else None,
                acks="all",  # Guarantee durability
                compression_type="gzip",
                linger_ms=5,  # Batch for efficiency
                **self._security(),
            )
            await self.producer.start()
            self.is_connected = True
            logger.info(f"[KAFKA] Producer connected to {self.bootstrap_servers}")
        except ImportError as exc:
            logger.error("[KAFKA] aiokafka is not installed")
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka provider is not configured") from exc
            self._setup_mock_producer()
        except Exception as e:
            logger.error(f"[KAFKA] Producer connection failed: {e}")
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka producer connection failed") from e
            self._setup_mock_producer()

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

    def _setup_mock_producer(self):
        """Fallback mock producer that logs events instead of publishing."""
        class MockProducer:
            async def send(self, topic, value=None, key=None):
                logger.info(f"[KAFKA-MOCK] Would publish to {topic}: key={key}")
                return None
            async def stop(self):
                pass

        self.producer = MockProducer()
        self.is_connected = False
        logger.info("[KAFKA] Using development-only mock producer")

    async def publish_transaction(self, transaction_id: str, data: dict):
        """Publish raw transaction to the durable stream for ML training."""
        if not self.producer or not self.is_connected:
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka producer is unavailable")
            return
        await self.producer.send(self.TOPIC_TRANSACTIONS, value={**data, "_kafka_timestamp": time.time()},
                                 key=transaction_id)

    async def publish_risk_alert(self, transaction_id: str, risk_data: dict):
        """Publish scored risk alert for downstream processing."""
        if not self.producer or not self.is_connected:
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka producer is unavailable")
            return
        await self.producer.send(self.TOPIC_RISK_ALERTS, value=risk_data, key=transaction_id)

    async def publish_investigation(self, investigation_id: str, report: dict):
        """Publish completed investigation for audit trail."""
        if not self.producer or not self.is_connected:
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka producer is unavailable")
            return
        await self.producer.send(self.TOPIC_INVESTIGATIONS, value=report, key=investigation_id)

    async def publish_federation_event(self, bank_code: str, event: dict):
        """Publish inter-bank federation event."""
        if not self.producer or not self.is_connected:
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("Kafka producer is unavailable")
            return
        await self.producer.send(self.TOPIC_FEDERATION, value=event, key=bank_code)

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
        """Gracefully close connections."""
        if self.producer:
            await self.producer.stop()
        if self.consumer:
            await self.consumer.stop()
        self.is_connected = False
        logger.info("[KAFKA] Disconnected")


# Singleton
kafka_adapter = KafkaStreamingAdapter()
