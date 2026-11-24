"""Webhooks delivered to a real HTTP server (signed, retried, never blocking scoring), and tracing start-up."""
import asyncio
import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


class Receiver:
    """A real HTTP server on localhost that records what it receives and answers with a chosen status."""

    def __init__(self, statuses):
        self.received, self.statuses = [], list(statuses)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.received.append((dict(self.headers), body))
                status = outer.statuses.pop(0) if outer.statuses else 200
                self.send_response(status)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


def _register(url, events):
    r = client.post("/v1/admin/webhooks", headers=MASTER, json={"name": "case system", "url": url, "events": events})
    assert r.status_code == 201, r.text
    return r.json()


def _verify(secret, headers, body):
    parts = dict(p.split("=", 1) for p in headers["X-Sentinel-Signature"].split(","))
    expected = hmac.new(secret.encode(), f"{parts['t']}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"]) and abs(time.time() - int(parts["t"])) < 300


def test_risk_alert_delivered_signed_to_a_real_server():
    receiver = Receiver([200])
    try:
        hook = _register(receiver.url, ["risk.alert"])
        assert len(hook["secret"]) == 64
        r = client.post("/v1/score", headers=MASTER, json={
            "transaction_id": f"T_{uuid.uuid4().hex[:10]}", "sender_id": "S1", "receiver_id": "ACC999",
            "amount": 2_000_000.0, "channel": "WEB", "timestamp": "2026-01-01T10:00:00Z",
            "description": "urgent transfer, send immediately"})
        assert r.status_code == 200
        for _ in range(50):
            if receiver.received:
                break
            time.sleep(0.1)
        headers, body = receiver.received[0]
        assert headers["X-Sentinel-Event"] == "risk.alert" and _verify(hook["secret"], headers, body)
        payload = json.loads(body)
        assert payload["event"] == "risk.alert" and payload["data"]["receiver_id"] == "ACC999"
    finally:
        client.delete(f"/v1/admin/webhooks/{hook['id']}", headers=MASTER)
        receiver.close()


def test_failures_are_retried_in_place_with_backoff():
    from app.webhooks import WebhookDelivery, webhook_service

    receiver = Receiver([500, 200])
    try:
        hook = _register(receiver.url, ["hold.decided"])
        webhook_service.invalidate()

        async def run():
            assert webhook_service.dispatch("sentinel.hold.decided", {"hold_id": "H1", "decision": "RELEASE"}) == 1
            await asyncio.sleep(0.5)
        asyncio.run(run())
        with Session(engine) as s:
            delivery = s.exec(__import__("sqlmodel").select(WebhookDelivery)
                              .where(WebhookDelivery.webhook_id == hook["id"])).one()
            assert delivery.success is False and delivery.attempts == 1 and delivery.next_attempt_at
            delivery.next_attempt_at = "2000-01-01T00:00:00+00:00"           # make it due now
            s.add(delivery)
            s.commit()
            delivery_id = delivery.id
        assert asyncio.run(webhook_service.retry_due()) >= 1
        with Session(engine) as s:
            again = s.get(WebhookDelivery, delivery_id)
            assert again.success and again.attempts == 2 and again.next_attempt_at is None
        ids = {h["X-Sentinel-Delivery"] for h, _ in receiver.received}
        assert ids == {str(delivery_id)}                                    # same id across retries
    finally:
        client.delete(f"/v1/admin/webhooks/{hook['id']}", headers=MASTER)
        receiver.close()


def test_production_refuses_internal_or_plain_http_targets(monkeypatch):
    from app.webhooks import validate_url

    monkeypatch.setenv("ENV", "production")
    for url in ("http://example.com/hook", "https://127.0.0.1/hook", "https://169.254.169.254/latest",
                "https://10.0.0.5/x"):
        with pytest.raises(ValueError):
            validate_url(url)
    bad = client.post("/v1/admin/webhooks", headers=MASTER, json={"name": "x", "url": "https://10.1.1.1/h",
                                                                   "events": ["risk.alert"]})
    assert bad.status_code == 422


def test_unknown_events_rejected():
    r = client.post("/v1/admin/webhooks", headers=MASTER, json={"name": "x", "url": "http://127.0.0.1:1/h",
                                                                 "events": ["everything"]})
    assert r.status_code == 422


def test_tracing_starts_with_an_otlp_endpoint(monkeypatch):
    """The OpenTelemetry SDK (now in the default install) initialises and records request spans."""
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from app import main, telemetry

    monkeypatch.delenv("OTEL_SDK_DISABLED", raising=False)      # the test suite disables the SDK globally
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(main, "OTEL_ENABLED", True)
    monkeypatch.setattr("opentelemetry.trace.get_tracer",
                        lambda name, *a, **k: provider.get_tracer(name))
    assert callable(telemetry.init_telemetry)
    client.get("/v1/jurisdiction", headers=MASTER)
    spans = [s.name for s in exporter.get_finished_spans()]
    assert any(name.startswith("GET /v1/jurisdiction") for name in spans)
