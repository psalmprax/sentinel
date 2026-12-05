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

def redact_url(url: str) -> str:
    """The URL without the password, for logs."""
    from urllib.parse import urlsplit, urlunsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return "<invalid NATS_URL>"
    if parts.password is None:
        return url
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, f"{parts.username}:***@{host}", parts.path, parts.query, parts.fragment))


class SentinelBroker:
    def __init__(self, *, url=None, user=None, password=None, ca_file=None, jetstream=None, inbox_prefix=None,
                 client_name=None, outbox=True):
        """The bank's own NATS from NATS_* settings; the keyword arguments configure another connection
        (federation_broker() for the inter-bank cluster)."""
        self.logger = logging.getLogger("sentinel.broker")

        raw_url = url if url is not None else os.getenv("NATS_URL", "nats://nats:4222")
        # Validation: Ensure it's a valid NATS URL and not an accidental API key
        if not raw_url.startswith(("nats://", "tls://")) or (os.getenv("ENV", "development").lower() == "production" and not raw_url.startswith("tls://")):
            self.logger.warning(f"Invalid NATS_URL detected for {os.getenv('ENV', 'development')}: '{redact_url(raw_url)}'.")
            self.nats_url = ""
        else:
            self.nats_url = raw_url
            
        # Client credentials (the server refuses anonymous clients): NATS_USER and NATS_PASSWORD, or a
        # user:password in NATS_URL. Logged URLs never carry the password.
        self.nats_user = (user if user is not None else os.getenv("NATS_USER", "")).strip() or None
        self.nats_password = (password if password is not None else os.getenv("NATS_PASSWORD", "")) or None
        self.ca_file = (ca_file if ca_file is not None else os.getenv("NATS_CA_FILE", "")).strip()
        # Replies to this client's requests arrive under this prefix (a bank may read only its own)
        self.inbox_prefix = inbox_prefix
        # Undeliverable events wait in the bank's outbox for its own NATS; another connection must not use it
        self.outbox = outbox
        self.client_name = client_name or os.getenv("NATS_CLIENT_NAME", "sentinel-ng-core")
        self.nats_where = redact_url(self.nats_url)
        self.nc = None
        self.js = None
        # Durable delivery: with NATS_JETSTREAM=true events are stored in a stream and the worker
        # consumes them with acknowledgements, so a worker restart or crash loses nothing.
        self.jetstream_enabled = (jetstream if jetstream is not None
                                  else os.getenv("NATS_JETSTREAM", "false").lower() == "true")
        self.stream_name = os.getenv("NATS_STREAM", "SENTINEL")
        self._flush_lock = None  # created lazily inside the running event loop
        self.stats = {"published": 0, "published_durable": 0, "dropped": 0, "redelivered": 0,
                      "spooled": 0, "outbox_delivered": 0}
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

        if not NATS_AVAILABLE:
            raise RuntimeError("nats-py is not installed")
        tls = None
        ca = self.ca_file
        if ca and self.nats_url.startswith("tls://"):
            import ssl

            tls = ssl.create_default_context(cafile=ca)   # the cluster's private CA (nats-tls Secret)
        return await asyncio.wait_for(
            nats.connect(
                self.nats_url,
                tls=tls,
                user=self.nats_user,
                password=self.nats_password,
                name=self.client_name,
                **({"inbox_prefix": self.inbox_prefix} if self.inbox_prefix else {}),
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
            if not self.nats_url:
                raise RuntimeError("NATS_URL is not valid for the active environment")
            self.logger.info(f"Connecting to NATS at {self.nats_where}...")
            self.nc = await self._open()
            self.logger.info(f"Successfully connected to NATS at {self.nats_where}")
            await self._setup_jetstream()
        except Exception as e:
            self.logger.warning(f"NATS unavailable at {self.nats_where} ({type(e).__name__}); "
                                "events are kept in the outbox until it recovers")

    async def start_background_connector(self):
        """Keep the NATS connection up and deliver anything waiting in the outbox."""
        while True:
            if self.is_connected():
                try:
                    await self.flush_outbox()
                except Exception as exc:  # never let the connector loop die
                    self.logger.warning("Outbox flush failed: %s", exc)
            if not self.is_connected() and (self.nc is None or self.nc.is_closed):
                try:
                    self.logger.info(f"Background: Attempting to connect to NATS at {self.nats_where}...")
                    self._last_attempt = time.monotonic()
                    self.nc = await self._open()
                    self.logger.info(f"Background: Successfully connected to NATS at {self.nats_where}")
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
        try:  # the bank's own systems, by signed webhook (queued; never blocks or fails the caller)
            from .webhooks import webhook_service

            webhook_service.dispatch(subject, data)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Webhook dispatch skipped for %s: %s", subject, exc)
        if not self.is_connected():
            # Never block (or fail) the request path on the broker: reconnect in the background
            # and keep the event in the outbox, which the connector delivers once NATS is back.
            if self._connect_task is None or self._connect_task.done():
                self._connect_task = asyncio.create_task(self.connect())
            if self.outbox:
                self._spool(subject, data, "not connected")
            else:
                self.logger.warning("NATS at %s not connected; %s not sent", self.nats_where, subject)
            return

        await self._send(subject, data)

    async def _send(self, subject: str, data: dict, spool_on_failure: bool = True) -> bool:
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
                        return True
                    except Exception as exc:
                        self.logger.warning("Durable publish to %s failed (%s); sending without storage", subject, exc)
                await self.nc.publish(subject, body)
                self.stats["published"] += 1
                self.logger.debug(f"Published event to {subject}")
                return True
            except Exception as e:
                self.logger.error(f"Failed to publish event: {str(e)}")
        if spool_on_failure and self.outbox:
            self._spool(subject, data, "publish failed")
        return False

    # ── Outbox: events that could not be published are kept in the database ──

    def _spool(self, subject: str, data: dict, reason: str) -> None:
        """Keep an undeliverable event. Only falls back to dropping when the database is down too."""
        try:
            from sqlmodel import Session

            from .database import engine
            from .models import EventOutbox

            with Session(engine) as session:
                session.add(EventOutbox(subject=subject, payload=json.dumps(data, default=str)[:1_000_000]))
                session.commit()
            self.stats["spooled"] += 1
            self.logger.info("NATS %s; event on %s kept in the outbox", reason, subject)
        except Exception as exc:
            self.stats["dropped"] += 1
            self.logger.error("Event on %s lost (NATS %s, outbox unavailable: %s)", subject, reason, exc)

    def outbox_backlog(self) -> int:
        try:
            from sqlalchemy import func
            from sqlmodel import Session, select

            from .database import engine
            from .models import EventOutbox

            with Session(engine) as session:
                return session.exec(select(func.count()).select_from(EventOutbox)
                                    .where(EventOutbox.published_at.is_(None))).one()
        except Exception:
            return -1

    async def flush_outbox(self, limit: int = 200) -> int:
        """Publish waiting events in order; stop at the first failure so ordering is kept."""
        if not self.is_connected():
            return 0
        if self._flush_lock is None:
            self._flush_lock = asyncio.Lock()
        if self._flush_lock.locked():
            return 0  # already draining in this process
        async with self._flush_lock:
            return await self._flush(limit)

    async def _flush(self, limit: int) -> int:
        from datetime import datetime, timezone

        from sqlmodel import Session, select

        from .database import engine
        from .models import EventOutbox

        sent = 0
        with Session(engine) as session:
            query = (select(EventOutbox).where(EventOutbox.published_at.is_(None))
                     .order_by(EventOutbox.id).limit(limit))
            if session.get_bind().dialect.name == "postgresql":
                # Workers on other replicas skip rows this one is publishing: no event goes out twice.
                query = query.with_for_update(skip_locked=True)
            rows = session.exec(query).all()
            for row in rows:
                row.attempts = (row.attempts or 0) + 1
                if not await self._send(row.subject, json.loads(row.payload), spool_on_failure=False):
                    session.add(row)
                    break
                row.published_at = datetime.now(timezone.utc).isoformat()
                session.add(row)
                sent += 1
            session.commit()
        if sent:
            self.stats["outbox_delivered"] += sent
            self.logger.info("Outbox: delivered %d waiting event(s)", sent)
        return sent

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


_federation_broker = None


def federation_broker():
    """The connection to the inter-bank federation NATS (FEDERATION_NATS_URL), or None when this deployment
    takes no part in federation. It is separate from the bank's own NATS, so the bank's events never reach
    the shared cluster. The bank signs in as its own user (FEDERATION_NATS_USER / FEDERATION_NATS_PASSWORD),
    and replies to its queries arrive under _INBOX_<FEDERATION_BANK_CODE>, which only it may read."""
    global _federation_broker
    url = os.getenv("FEDERATION_NATS_URL", "").strip()
    if not url:
        return None
    if _federation_broker is None:
        bank = os.getenv("FEDERATION_BANK_CODE", "").strip()
        _federation_broker = SentinelBroker(
            url=url,
            user=os.getenv("FEDERATION_NATS_USER", ""),
            password=os.getenv("FEDERATION_NATS_PASSWORD", ""),
            ca_file=os.getenv("FEDERATION_NATS_CA_FILE", ""),
            jetstream=False,   # request-reply and fan-out only; no stream on the shared cluster
            inbox_prefix=f"_INBOX_{bank}" if bank else None,
            client_name=f"sentinel-federation-{bank or 'unnamed'}",
            outbox=False,      # the alert or case is already in the database; never sent on the bank's NATS
        )
    return _federation_broker
