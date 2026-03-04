import nats
import json
import os
import logging
import time

class SentinelBroker:
    def __init__(self):
        self.nats_url = os.getenv("NATS_URL", "nats://localhost:4222")
        self.nc = None
        self.logger = logging.getLogger("sentinel.broker")

    async def connect(self):
        try:
            self.nc = await nats.connect(self.nats_url)
            self.logger.info(f"Connected to NATS at {self.nats_url}")
        except Exception as e:
            self.logger.error(f"Failed to connect to NATS: {str(e)}")

    async def disconnect(self):
        if self.nc:
            await self.nc.close()

    async def publish_event(self, subject: str, data: dict):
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
                        "environment": os.getenv("ENV", "development")
                    }
                }
                await self.nc.publish(subject, json.dumps(enriched_data).encode())
                self.logger.debug(f"Published event to {subject}")
            except Exception as e:
                self.logger.error(f"Failed to publish event: {str(e)}")
