import asyncio
try:
    import nats
    NATS_AVAILABLE = True
except ImportError:  # Optional for source-only checks; production startup rejects it.
    nats = None
    NATS_AVAILABLE = False
import json
import os
import logging
import time

class SentinelBroker:
    def __init__(self):
        self.logger = logging.getLogger("sentinel.broker")
        
        raw_url = os.getenv("NATS_URL", "nats://nats:4222")
        # Validation: Ensure it's a valid NATS URL and not an accidental API key
        allowed_scheme = "tls://" if os.getenv("ENV", "development").lower() == "production" else "nats://"
        if not raw_url.startswith(("nats://", "tls://")) or (os.getenv("ENV", "development").lower() == "production" and not raw_url.startswith("tls://")):
            self.logger.warning(f"Invalid NATS_URL detected for {os.getenv('ENV', 'development')}: '{raw_url}'.")
            self.nats_url = ""
        else:
            self.nats_url = raw_url
            
        self.nc = None

    async def connect(self):
        """Standard connection attempt (legacy support)."""
        if not NATS_AVAILABLE:
            self.logger.error("nats-py is not installed")
            return
        try:
            if not self.nats_url:
                raise RuntimeError("NATS_URL is not valid for the active environment")
            self.logger.info(f"Connecting to NATS at {self.nats_url}...")
            self.nc = await nats.connect(self.nats_url, connect_timeout=5, max_reconnect_attempts=5)
            self.logger.info(f"Successfully connected to NATS at {self.nats_url}")
        except Exception as e:
            self.logger.error(f"Failed to connect to NATS at {self.nats_url}: {str(e)}")

    async def start_background_connector(self):
        """Starts a background task to maintain NATS connection."""
        while True:
            if not NATS_AVAILABLE:
                await asyncio.sleep(5)
                continue
            if not self.is_connected():
                try:
                    self.logger.info(f"Background: Attempting to connect to NATS at {self.nats_url}...")
                    self.nc = await nats.connect(
                        self.nats_url, 
                        connect_timeout=2,
                        reconnect_time_wait=2,
                        max_reconnect_attempts=-1 # Infinite reconnects
                    )
                    self.logger.info(f"Background: Successfully connected to NATS at {self.nats_url}")
                except Exception as e:
                    self.logger.warning(f"Background: NATS connection failed, retrying in 5s: {str(e)}")
            await asyncio.sleep(5)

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
        if not self.nc:
            await self.connect()

        if not self.nc:
            message = f"NATS is unavailable; event {subject} was not published"
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError(message)
            self.logger.warning(message)
            return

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
                await self.nc.publish(subject, json.dumps(enriched_data).encode())
                self.logger.debug(f"Published event to {subject}")
        except Exception as e:
                self.logger.error(f"Failed to publish event: {str(e)}")
                if os.getenv("ENV", "development").lower() == "production":
                    raise

    async def request(self, subject: str, data: dict, timeout_seconds: float = 3.0):
        """
        Send a NATS request and await a single reply (request-reply semantics).

        Returns the decoded JSON reply, or None when NATS is unavailable.
        Raises TimeoutError when no peer answers within the timeout, which
        callers must treat as an explicit failure rather than a silent pass.
        """
        if not self.nc:
            await self.connect()

        if not self.nc:
            message = f"NATS is unavailable; request {subject} was not sent"
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError(message)
            self.logger.warning(message)
            return None

        try:
            reply = await self.nc.request(
                subject,
                json.dumps(data).encode(),
                timeout=timeout_seconds,
            )
            return json.loads(reply.data.decode())
        except asyncio.TimeoutError:
            raise TimeoutError(f"No federation response on {subject} within {timeout_seconds}s")
        except Exception as e:
            self.logger.error(f"Request to {subject} failed: {str(e)}")
            if os.getenv("ENV", "development").lower() == "production":
                raise
            return None

    async def subscribe(self, subject: str, callback):
        """
        Subscribe to NATS subject for receiving federation events.
        """
        if not self.nc:
            await self.connect()
        
        if self.nc:
            try:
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
