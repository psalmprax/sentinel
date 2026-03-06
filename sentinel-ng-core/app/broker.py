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

    async def connect(self):
        """Standard connection attempt (legacy support)."""
        try:
            self.logger.info(f"Connecting to NATS at {self.nats_url}...")
            self.nc = await nats.connect(self.nats_url, connect_timeout=5, max_reconnect_attempts=5)
            self.logger.info(f"Successfully connected to NATS at {self.nats_url}")
        except Exception as e:
            self.logger.error(f"Failed to connect to NATS at {self.nats_url}: {str(e)}")

    async def start_background_connector(self):
        """Starts a background task to maintain NATS connection."""
        while True:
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
        
        if self.nc:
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
