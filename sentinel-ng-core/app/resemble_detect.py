"""Resemble Detect: deepfake detection for voice recordings and onboarding videos.

Documented API (docs.resemble.ai/detect):
    POST https://app.resemble.ai/api/v2/detect        multipart "file"; header "Prefer: wait" for a synchronous answer
    GET  https://app.resemble.ai/api/v2/detect/{uuid}  poll a job that is still running
    Authorization: Bearer <RESEMBLE_API_KEY>

Result: item.metrics for audio {label: "fake"|"real", score: [per chunk], consistency, aggregated_score};
item.video_metrics for video {label, score, certainty}. Scores are 0-1 probabilities that the media is fake.

Voice and face recordings are biometric data. Enable Resemble's zero-retention mode on the account and put a
data-processing agreement in place before sending customer media.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any, Dict, Optional

import httpx

BASE = "https://app.resemble.ai/api/v2"
MAX_BYTES = {"audio": 20 * 1024 * 1024, "video": 100 * 1024 * 1024}


class DetectUnavailable(RuntimeError):
    pass


def configured() -> bool:
    return bool(os.getenv("RESEMBLE_API_KEY", "").strip())


def _client(**kwargs) -> httpx.AsyncClient:
    from . import integrations

    if integrations.transport_override is not None:
        kwargs["transport"] = integrations.transport_override
    return httpx.AsyncClient(**kwargs)


async def detect(content: bytes, filename: str, kind: str) -> Dict[str, Any]:
    """Submit one recording and return the normalised verdict. Raises DetectUnavailable on any failure:
    callers turn that into an explicit 'unavailable' result, never a pass."""
    if not configured():
        raise DetectUnavailable("RESEMBLE_API_KEY is not configured")
    if not content:
        raise DetectUnavailable("Empty media")
    if len(content) > MAX_BYTES[kind]:
        raise DetectUnavailable(f"Media larger than {MAX_BYTES[kind] // (1024 * 1024)} MB")
    headers = {"Authorization": f"Bearer {os.environ['RESEMBLE_API_KEY'].strip()}", "Prefer": "wait"}
    timeout = float(os.getenv("RESEMBLE_TIMEOUT_SECONDS", "30"))
    data = {"face_only": "true"} if kind == "video" else {}
    try:
        async with _client(timeout=timeout) as client:
            resp = await client.post(f"{BASE}/detect", headers=headers, files={"file": (filename, content)}, data=data)
            resp.raise_for_status()
            item = (resp.json() or {}).get("item") or {}
            deadline = asyncio.get_running_loop().time() + timeout
            while _status(item) not in ("completed", "failed") and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(1.0)
                poll = await client.get(f"{BASE}/detect/{item.get('uuid')}", headers=headers)
                poll.raise_for_status()
                item = (poll.json() or {}).get("item") or {}
    except httpx.HTTPError as exc:
        raise DetectUnavailable(f"Resemble Detect request failed: {type(exc).__name__}") from exc
    except ValueError as exc:
        raise DetectUnavailable("Resemble Detect returned invalid JSON") from exc
    if _status(item) != "completed":
        raise DetectUnavailable(f"Resemble Detect did not finish (status {_status(item) or 'unknown'})")
    return _verdict(item, kind)


def _status(item: Dict[str, Any]) -> Optional[str]:
    status = item.get("status")
    if status is None and (item.get("metrics") or item.get("video_metrics")):
        return "completed"                      # synchronous responses may omit the status
    return status


def _verdict(item: Dict[str, Any], kind: str) -> Dict[str, Any]:
    metrics = (item.get("video_metrics") if kind == "video" else None) or item.get("metrics") or {}
    label = str(metrics.get("label") or "").lower()
    raw = metrics.get("aggregated_score", metrics.get("score"))
    if isinstance(raw, list):
        raw = max((float(x) for x in raw), default=0.0)
    try:
        probability = max(0.0, min(float(raw), 1.0))
    except (TypeError, ValueError):
        raise DetectUnavailable("Resemble Detect returned no usable score")
    if label not in ("fake", "real"):
        raise DetectUnavailable("Resemble Detect returned no label")
    threshold = float(os.getenv("DEEPFAKE_THRESHOLD", "0.5"))
    return {
        "provider": "resemble",
        "job": item.get("uuid"),
        "label": label,
        "is_deepfake": label == "fake" or probability >= threshold,
        "probability_fake": round(probability, 4),
        "consistency": metrics.get("consistency") or metrics.get("certainty"),
    }
