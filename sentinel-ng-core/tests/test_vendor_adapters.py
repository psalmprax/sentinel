"""Vendor adapters against their published contracts.

Rekognition calls go through botocore's Stubber, which validates every request and response against AWS's
own service model, so a misnamed parameter or field fails here. Resemble calls go through a mock transport
that checks the documented request (URL, bearer auth, Prefer: wait, multipart "file") and answers with the
documented response shapes."""
import asyncio
import datetime
import os

import httpx
import pytest
from botocore.stub import Stubber
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
SESSION = "2f8ef2f4-6c3a-4ae3-9b45-6a1a9f3c2b11"


@pytest.fixture
def rekognition(monkeypatch):
    import boto3

    from app import liveness_service

    client_ = boto3.client("rekognition", region_name="eu-west-1", aws_access_key_id="x", aws_secret_access_key="y")
    stub = Stubber(client_)
    monkeypatch.setattr(liveness_service.LivenessService, "_rekognition", staticmethod(lambda: client_))
    monkeypatch.setenv("LIVENESS_PROVIDER", "aws_rekognition")
    monkeypatch.setenv("LIVENESS_S3_BUCKET", "bank-liveness-audit")
    monkeypatch.setenv("LIVENESS_AUDIT_IMAGES", "2")
    with stub:
        yield stub


def _results(status, confidence=None):
    body = {"SessionId": SESSION, "Status": status}
    if confidence is not None:
        body["Confidence"] = confidence
    return body


def test_rekognition_session_and_confirmed_result(rekognition):
    rekognition.add_response("create_face_liveness_session", {"SessionId": SESSION}, {
        "ClientRequestToken": __import__("botocore.stub", fromlist=["ANY"]).ANY,
        "Settings": {"AuditImagesLimit": 2, "OutputConfig": {"S3Bucket": "bank-liveness-audit"}}})
    rekognition.add_response("get_face_liveness_session_results", _results("SUCCEEDED", 97.4), {"SessionId": SESSION})
    challenge = client.post("/v1/identity/liveness/challenge", params={"account_id": "ACC-7"}, headers=MASTER).json()
    assert challenge["challenge_id"] == SESSION and challenge["action_required"] == "AWS_FACE_LIVENESS"
    r = client.post("/v1/identity/liveness/verify", params={"challenge_id": SESSION}, headers=MASTER)
    assert r.status_code == 200, r.text
    assert r.json()["confidence"] == 97.4 and r.json()["account_id"] == "ACC-7"
    rekognition.assert_no_pending_responses()


@pytest.mark.parametrize("status, confidence, message", [
    ("SUCCEEDED", 62.0, "LIVENESS_CONFIDENCE_TOO_LOW"),
    ("IN_PROGRESS", None, "LIVENESS_NOT_COMPLETE"),
    ("EXPIRED", None, "LIVENESS_EXPIRED"),
    ("FAILED", None, "LIVENESS_FAILED"),
])
def test_rekognition_failures_are_refused(rekognition, status, confidence, message):
    from app.liveness_service import LivenessService

    service = LivenessService()
    rekognition.add_response("create_face_liveness_session", {"SessionId": SESSION})
    rekognition.add_response("get_face_liveness_session_results", _results(status, confidence), {"SessionId": SESSION})
    service.create_challenge("ACC-8")
    result = service.verify(SESSION)
    assert result == {"ok": False, "message": message, "confidence": confidence}


def test_rekognition_errors_fail_closed(rekognition):
    from app.liveness_service import LivenessService

    service = LivenessService()
    rekognition.add_response("create_face_liveness_session", {"SessionId": SESSION})
    rekognition.add_client_error("get_face_liveness_session_results", service_error_code="SessionNotFoundException")
    service.create_challenge("ACC-9")
    assert service.verify(SESSION)["message"].startswith("LIVENESS_PROVIDER_ERROR")


# ───────────────────────────── Resemble Detect ─────────────────────────────

def _resemble(monkeypatch, responses, seen):
    from app import integrations

    queue = list(responses)

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return queue.pop(0)
    monkeypatch.setenv("RESEMBLE_API_KEY", "rs-test-token")
    monkeypatch.setattr(integrations, "transport_override", httpx.MockTransport(handler))


def test_voice_recording_checked_synchronously(monkeypatch):
    seen = []
    _resemble(monkeypatch, [httpx.Response(200, json={"success": True, "item": {
        "uuid": "u-1", "media_type": "audio", "status": "completed",
        "metrics": {"label": "fake", "score": ["0.91", "0.88"], "consistency": "0.92", "aggregated_score": "0.9"}}})],
        seen)
    r = client.post("/v1/voice/deepfake-check", files={"audio": ("call.wav", b"RIFF....WAVEfmt ", "audio/wav")},
                    headers=MASTER)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["is_deepfake"] and body["risk_score"] == 90.0 and body["recommendation"] == "BLOCK"
    request = seen[0]
    assert str(request.url) == "https://app.resemble.ai/api/v2/detect" and request.method == "POST"
    assert request.headers["Authorization"] == "Bearer rs-test-token" and request.headers["Prefer"] == "wait"
    assert b'name="file"; filename="call.wav"' in request.content


def test_video_job_is_polled_until_complete(monkeypatch):
    seen = []
    from app import resemble_detect

    async def no_wait(_seconds):
        return None
    monkeypatch.setattr(resemble_detect.asyncio, "sleep", no_wait)
    _resemble(monkeypatch, [
        httpx.Response(200, json={"success": True, "item": {"uuid": "u-2", "status": "processing", "metrics": None}}),
        httpx.Response(200, json={"success": True, "item": {"uuid": "u-2", "status": "completed", "media_type": "video",
                                                            "video_metrics": {"label": "real", "score": 0.08,
                                                                              "certainty": 0.95}}}),
    ], seen)
    r = client.post("/v1/identity/video/deepfake-check", files={"video": ("selfie.mp4", b"\x00\x00\x00\x18ftyp", "video/mp4")},
                    headers=MASTER)
    body = r.json()
    assert body["available"] and body["is_deepfake"] is False and body["recommendation"] == "ALLOW"
    assert b'name="face_only"' in seen[0].content
    assert str(seen[1].url) == "https://app.resemble.ai/api/v2/detect/u-2" and seen[1].method == "GET"


def test_provider_errors_and_bad_input(monkeypatch):
    seen = []
    _resemble(monkeypatch, [httpx.Response(500, json={"success": False})], seen)
    r = client.post("/v1/voice/deepfake-check", files={"audio": ("a.wav", b"data", "audio/wav")}, headers=MASTER)
    assert r.json() == {"available": False, "recommendation": "MANUAL_REVIEW",
                        "error": "Resemble Detect request failed: HTTPStatusError", "provider": "resemble"}
    wrong = client.post("/v1/voice/deepfake-check", files={"audio": ("a.png", b"data", "image/png")}, headers=MASTER)
    assert wrong.status_code == 415
    monkeypatch.delenv("RESEMBLE_API_KEY")
    assert client.post("/v1/voice/deepfake-check", files={"audio": ("a.wav", b"d", "audio/wav")},
                       headers=MASTER).status_code == 503
