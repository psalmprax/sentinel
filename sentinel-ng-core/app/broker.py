import asyncio
import nats
import json
import os
import logging
import time

class SentinelBroker:
    def __init__(self):
        self.logger = logging.getLogger("sentinel.broker")
        
        raw_url = os.getenv("NATS_URL", "nats://nats:4222")
        # Validation: Ensure it's a valid NATS URL and not an accidental API key
        if not raw_url.startswith("nats://"):
            self.logger.warning(f"Invalid NATS_URL detected: '{raw_url}'. Falling back to default.")
            self.nats_url = "nats://nats:4222"
        else:
            self.nats_url = raw_url
            
        self.nc = None
        self.js = None
        # Durable delivery: with NATS_JETSTREAM=true events are stored in a stream and the worker
        # consumes them with acknowledgements, so a worker restart or crash loses nothing.
        self.jetstream_enabled = os.getenv("NATS_JETSTREAM", "false").lower() == "true"
        self.stream_name = os.getenv("NATS_STREAM", "SENTINEL")
        self.stats = {"published": 0, "published_durable": 0, "dropped": 0, "redelivered": 0}
        self._last_attempt = 0.0
        self._retry_interval = float(os.getenv("NATS_RETRY_INTERVAL", "30"))
        self._connect_task = None

    async def _open(self):
        """Open a connection that reconnects forever once established.

        nats-py applies ``max_reconnect_attempts=-1`` to the *initial* connect too,
        which would hang forever when the server is down, so the first attempt is
        bounded with ``wait_for``.
        """
        async def _on_error(exc):
            self.logger.debug("NATS client error: %s", exc)

        return await asyncio.wait_for(
            nats.connect(
                self.nats_url,
                connect_timeout=2,
                reconnect_time_wait=2,
                max_reconnect_attempts=-1,
                error_cb=_on_error,
            ),
            timeout=5,
        )

    async def connect(self):
        """Single, bounded connection attempt (rate-limited so callers never stall)."""
        now = time.monotonic()
        if self._last_attempt and now - self._last_attempt < self._retry_interval:
            return
        self._last_attempt = now
        try:
            self.logger.info(f"Connecting to NATS at {self.nats_url}...")
            self.nc = await self._open()
            self.logger.info(f"Successfully connected to NATS at {self.nats_url}")
            await self._setup_jetstream()
        except Exception as e:
            self.logger.warning(f"NATS unavailable at {self.nats_url} ({type(e).__name__}); events will be dropped until it recovers")

    async def start_background_connector(self):
        """Starts a background task to maintain NATS connection."""
        while True:
            if not self.is_connected() and (self.nc is None or self.nc.is_closed):
                try:
                    self.logger.info(f"Background: Attempting to connect to NATS at {self.nats_url}...")
                    self._last_attempt = time.monotonic()
                    self.nc = await self._open()
                    self.logger.info(f"Background: Successfully connected to NATS at {self.nats_url}")
                    await self._setup_jetstream()
                except Exception as e:
                    self.logger.warning(f"Background: NATS connection failed, retrying in 5s: {str(e)}")
            await asyncio.sleep(5)

    async def _setup_jetstream(self):
        """Create (or update) the stream that stores every ``sentinel.*`` event for 7 days."""
        if not self.jetstream_enabled or not self.nc:
            return
        try:
            from nats.js.api import RetentionPolicy, StorageType, StreamConfig

            self.js = self.nc.jetstream()
            config = StreamConfig(
                name=self.stream_name, subjects=["sentinel.>"], storage=StorageType.FILE,
                retention=RetentionPolicy.LIMITS, max_age=7 * 24 * 3600, duplicate_window=120,
            )
            try:
                await self.js.add_stream(config)
            except Exception:
                await self.js.update_stream(config)
            self.logger.info("JetStream stream %s ready", self.stream_name)
        except Exception as exc:
            self.js = None
            self.logger.warning("JetStream unavailable (%s); using at-most-once delivery", exc)

    async def disconnect(self):
        if self.nc:
            await self.nc.close()

    def is_connected(self) -> bool:
        """Check if NATS is connected."""
        return self.nc is not None and self.nc.is_connected

    async def publish_event(self, subject: str, data: dict):
        """
        Publish event to NATS with optional bank-specific subject.
        
        Subject patterns:
        - federation.alerts.broadcast - All banks
        - federation.alerts.{bank_code} - Specific bank
        - {bank_code}.transactions - Bank-specific (internal)
        - federation.query - Cross-bank queries
        """
        if not self.is_connected():
            # Never block the request path on the broker: reconnect in the background
            # and drop this event (the system of record is the database).
            if self._connect_task is None or self._connect_task.done():
                self._connect_task = asyncio.create_task(self.connect())
            self.stats["dropped"] += 1
            self.logger.debug(f"NATS not connected; dropped event on {subject}")
            return

        if self.is_connected():
            try:
                # Enrich data with production metadata
                enriched_data = {
                    "payload": data,
                    "metadata": {
                        "timestamp": time.time(),
                        "source": "sentinel-ng-core",
                        "environment": os.getenv("ENV", "development"),
                        "subject": subject
                    }
                }
                body = json.dumps(enriched_data).encode()
                if self.js is not None and subject.startswith("sentinel."):
                    # Stored and acknowledged by the server; the msg ID de-duplicates retried publishes.
                    msg_id = str(data.get("transaction_id") or data.get("id") or "") or None
                    headers = {"Nats-Msg-Id": f"{subject}:{msg_id}"} if msg_id else None
                    try:
                        await self.js.publish(subject, body, timeout=2, headers=headers)
                        self.stats["published_durable"] += 1
                        return
                    except Exception as exc:
                        self.logger.warning("Durable publish to %s failed (%s); sending without storage", subject, exc)
                await self.nc.publish(subject, body)
                self.stats["published"] += 1
                self.logger.debug(f"Published event to {subject}")
            except Exception as e:
                self.stats["dropped"] += 1
                self.logger.error(f"Failed to publish event: {str(e)}")

    async def subscribe(self, subject: str, callback, durable: str = None):
        """Subscribe to a subject.

        With ``durable`` and JetStream enabled the subscription is a durable consumer with
        manual acknowledgement: a message is acked only after ``callback`` succeeds, and is
        redelivered (up to 5 times, with back-off) if it raises or the process dies.
        Without ``durable`` it is an ordinary fan-out subscription (e.g. dashboard relays).
        """
        if not self.is_connected():
            self._last_attempt = 0.0  # Subscriptions are worth an immediate attempt
            await self.connect()

        if self.is_connected():
            try:
                if durable and self.js is not None:
                    from nats.js.api import AckPolicy, ConsumerConfig

                    async def _handle(msg):
                        if msg.metadata and msg.metadata.num_delivered > 1:
                            self.stats["redelivered"] += 1
                        try:
                            await callback(msg)
                            await msg.ack()
                        except Exception as exc:
                            self.logger.error("Handler for %s failed (%s); will be redelivered", subject, exc)
                            await msg.nak(delay=5)

                    # queue=durable: several worker replicas share one durable consumer, each event
                    # going to exactly one of them (horizontal scaling without double processing).
                    await self.js.subscribe(
                        subject, queue=durable, durable=durable, cb=_handle, manual_ack=True,
                        config=ConsumerConfig(ack_policy=AckPolicy.EXPLICIT, max_deliver=5, ack_wait=60),
                    )
                    self.logger.info("Durable subscription %s on %s", durable, subject)
                    return
                await self.nc.subscribe(subject, cb=callback)
                self.logger.info(f"Subscribed to {subject}")
            except Exception as e:
                self.logger.error(f"Failed to subscribe to {subject}: {str(e)}")

    async def publish_bank_alert(self, bank_code: str, alert_data: dict):
        """Publish alert to a specific bank's subject."""
        await self.publish_event(f"federation.alerts.{bank_code}", alert_data)

    async def publish_broadcast_alert(self, alert_data: dict):
        """Publish alert to all federation participants."""
        await self.publish_event("federation.alerts.broadcast", alert_data)
