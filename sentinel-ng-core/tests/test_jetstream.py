"""Durable event delivery against a real nats-server with JetStream.

Skipped unless a nats-server binary is installed (NATS_SERVER_BIN or on PATH), e.g. in CI.
"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time

import pytest

BIN = os.getenv("NATS_SERVER_BIN") or shutil.which("nats-server")
needs_server = pytest.mark.skipif(not BIN, reason="nats-server binary not installed")


@pytest.fixture
def nats_js():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    store = tempfile.mkdtemp()
    proc = subprocess.Popen([BIN, "-js", "-a", "127.0.0.1", "-p", str(port), "-sd", store],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield f"nats://127.0.0.1:{port}"
    proc.terminate()
    proc.wait(5)
    shutil.rmtree(store, ignore_errors=True)


def _broker(url, monkeypatch):
    monkeypatch.setenv("NATS_URL", url)
    monkeypatch.setenv("NATS_JETSTREAM", "true")
    monkeypatch.setenv("NATS_STREAM", "SENTINEL_TEST")
    from app.broker import SentinelBroker
    return SentinelBroker()


@needs_server
def test_events_published_while_worker_is_down_are_delivered_and_retried(nats_js, monkeypatch):
    async def scenario():
        producer = _broker(nats_js, monkeypatch)
        await producer.connect()
        assert producer.js is not None
        for i in range(3):
            await producer.publish_event("sentinel.risk.alert", {"transaction_id": f"T{i}", "risk_score": 70})
        # A retried publish with the same transaction ID is de-duplicated by the stream.
        await producer.publish_event("sentinel.risk.alert", {"transaction_id": "T0", "risk_score": 70})
        assert producer.stats["published_durable"] == 4

        seen, failed_once = [], set()

        async def handler(msg):
            txn = json.loads(msg.data)["payload"]["transaction_id"]
            if txn == "T1" and txn not in failed_once:
                failed_once.add(txn)
                raise RuntimeError("database briefly unavailable")
            seen.append(txn)

        worker = _broker(nats_js, monkeypatch)
        await worker.connect()
        await worker.subscribe("sentinel.risk.alert", handler, durable="test-worker")
        for _ in range(150):
            if len(seen) >= 3:
                break
            await asyncio.sleep(0.1)
        assert sorted(seen) == ["T0", "T1", "T2"]  # nothing lost, duplicate dropped, failure retried
        assert worker.stats["redelivered"] >= 1

        # A restarted worker with the same durable name does not reprocess acknowledged events.
        await worker.disconnect()
        again = []

        async def handler2(msg):
            again.append(msg)

        restarted = _broker(nats_js, monkeypatch)
        await restarted.connect()
        await restarted.subscribe("sentinel.risk.alert", handler2, durable="test-worker")
        await asyncio.sleep(0.8)
        assert again == []
        await producer.disconnect()
        await restarted.disconnect()

    asyncio.run(scenario())


# ───────────── Logic checks that need no server (always run) ─────────────

class _FakeJS:
    def __init__(self, fail=False):
        self.published, self.fail, self.subscribed = [], fail, None

    async def publish(self, subject, body, timeout=None, headers=None):
        if self.fail:
            raise TimeoutError("no stream")
        self.published.append((subject, headers))

    async def subscribe(self, subject, queue=None, durable=None, cb=None, manual_ack=None, config=None):
        assert queue == durable  # replicas share the consumer
        self.subscribed = (subject, durable, cb, config)


class _FakeNC:
    is_connected, is_closed = True, False

    def __init__(self):
        self.core = []

    async def publish(self, subject, body):
        self.core.append(subject)


class _Msg:
    def __init__(self, delivered=1):
        self.data, self.acked, self.naked = b"{}", False, False

        class M:
            num_delivered = delivered
        self.metadata = M()

    async def ack(self):
        self.acked = True

    async def nak(self, delay=None):
        self.naked = True


def test_durable_publish_dedup_header_and_fallback():
    from app.broker import SentinelBroker

    async def run():
        b = SentinelBroker()
        b.nc, b.js = _FakeNC(), _FakeJS()
        await b.publish_event("sentinel.risk.alert", {"transaction_id": "T9"})
        assert b.js.published == [("sentinel.risk.alert", {"Nats-Msg-Id": "sentinel.risk.alert:T9"})]
        await b.publish_event("federation.alerts.broadcast", {"x": 1})  # outside the stream: plain publish
        assert b.nc.core == ["federation.alerts.broadcast"]
        b.js = _FakeJS(fail=True)  # stream missing: event still goes out
        await b.publish_event("sentinel.risk.alert", {"transaction_id": "T10"})
        assert b.nc.core[-1] == "sentinel.risk.alert" and b.stats["published"] == 2

    asyncio.run(run())


def test_durable_handler_acks_on_success_and_naks_on_failure():
    from app.broker import SentinelBroker

    async def run():
        b = SentinelBroker()
        b.nc, b.js = _FakeNC(), _FakeJS()

        async def ok(msg):
            return None

        await b.subscribe("sentinel.risk.alert", ok, durable="w")
        handle = b.js.subscribed[2]
        assert b.js.subscribed[1] == "w" and b.js.subscribed[3].max_deliver == 5
        m = _Msg()
        await handle(m)
        assert m.acked and not m.naked

        async def boom(msg):
            raise RuntimeError("db down")

        await b.subscribe("sentinel.risk.alert", boom, durable="w2")
        m2 = _Msg(delivered=2)
        await b.js.subscribed[2](m2)
        assert m2.naked and not m2.acked and b.stats["redelivered"] == 1

    asyncio.run(run())
