"""Bank-to-bank fraud-account checks by private set intersection (ECDH-PSI over X25519).

Each member bank shares the accounts it has confirmed as fraudulent (its "set") without revealing the set,
and checks an account against other banks' sets without revealing the account.

    Responder (bank B, secret scalar b):
      GET  /v1/federation/psi/snapshot   -> {version, elements: [H(y)^b for y in B's set]}
      POST /v1/federation/psi/evaluate   {elements: [H(x)^a, ...]} -> {elements: [H(x)^ab, ...]}
    Querier (bank A, secret scalar a, fresh per process):
      re-blinds B's snapshot once per version: S = {(H(y)^b)^a}
      to check x: sends H(x)^a, receives H(x)^ab, and x is in B's set exactly when H(x)^ab is in S.

B never sees x (only H(x)^a under A's unknown scalar). A learns only membership, never B's other accounts.
X25519 scalar multiplication commutes, which is what makes (H(y)^b)^a == (H(y)^a)^b.

Identifiers are "<bank code>:<account>" (account numbers are only unique within a bank), upper-cased.
What a bank shares: the receiving accounts in its confirmed fraud cases (analyst-confirmed and approved
disputes, last FEDERATION_SHARE_DAYS days) whose bank is known, plus block-list entries it marks for sharing
(source "federation", value "BANKCODE:ACCOUNT").

Peers and trust (FEDERATION_PEERS):
    {"BANKB": {"url": "https://psi.bankb.example", "secret": "<shared HMAC secret, 32+ chars>", "name": "Bank B"}}
Every request is signed: HMAC-SHA256(secret, member|timestamp|method|path|sha256(body)), with a 5-minute window
against replays. Production requires https peer URLs; add mutual TLS at the gateway as your network policy
requires. Each peer's evaluate calls are rate-limited (FEDERATION_EVALUATE_PER_MINUTE), so the membership
oracle can't be used to enumerate account numbers.

This bank's identity: FEDERATION_MEMBER_ID (as peers know it), FEDERATION_BANK_CODE (its own bank code, for
accounts it holds), FEDERATION_PSI_SCALAR (base64 32 bytes, stable: snapshots are cached by peers).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from .security import verify_api_key

logger = logging.getLogger("sentinel.federation_psi")
router = APIRouter(prefix="/v1/federation/psi", tags=["Federation"])

LABEL = b"SentinelNG-FedPSI-v1"
SIGNATURE_WINDOW_SECONDS = 300
MAX_BATCH = 100


# ───────────────────────────── crypto ─────────────────────────────

def _point(identifier: str) -> bytes:
    """Hash an identifier to an X25519 u-coordinate."""
    return hashlib.sha512(LABEL + b":" + identifier.encode()).digest()[:32]


class Scalar:
    def __init__(self, raw: Optional[bytes] = None):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        self._key = X25519PrivateKey.from_private_bytes(raw) if raw else X25519PrivateKey.generate()

    def mul(self, point: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        return self._key.exchange(X25519PublicKey.from_public_bytes(point))

    def blind(self, identifier: str) -> bytes:
        return self.mul(_point(identifier))


def identifier(bank_code: Optional[str], account: str) -> Optional[str]:
    bank, acct = (bank_code or "").strip().upper(), (account or "").strip().upper()
    return f"{bank}:{acct}" if bank and acct else None


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(text: str) -> bytes:
    raw = base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise ValueError("elements are 32-byte X25519 coordinates")
    return raw


# ───────────────────────────── configuration ─────────────────────────────

def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def peers() -> Dict[str, Dict[str, str]]:
    try:
        data = json.loads(os.getenv("FEDERATION_PEERS", "{}") or "{}")
    except ValueError:
        return {}
    out = {}
    for code, cfg in (data or {}).items():
        if isinstance(cfg, dict) and cfg.get("secret"):
            out[str(code)] = {"url": str(cfg.get("url", "")).rstrip("/"), "secret": str(cfg["secret"]),
                              "name": str(cfg.get("name", code))}
    return out


def configuration_errors() -> List[str]:
    errors = []
    if not os.getenv("FEDERATION_MEMBER_ID", "").strip():
        errors.append("FEDERATION_MEMBER_ID")
    if not os.getenv("FEDERATION_BANK_CODE", "").strip():
        errors.append("FEDERATION_BANK_CODE")
    try:
        raw = base64.b64decode(os.getenv("FEDERATION_PSI_SCALAR", ""), validate=True)
        if len(raw) != 32:
            errors.append("FEDERATION_PSI_SCALAR must be 32 bytes, base64")
    except ValueError:
        errors.append("FEDERATION_PSI_SCALAR must be base64")
    for code, cfg in peers().items():
        if len(cfg["secret"]) < 32:
            errors.append(f"FEDERATION_PEERS.{code}.secret must be 32+ characters")
        if _production() and not cfg["url"].startswith("https://"):
            errors.append(f"FEDERATION_PEERS.{code}.url must be https:// in production")
    return errors


def _own_scalar() -> Scalar:
    raw = os.getenv("FEDERATION_PSI_SCALAR", "")
    if not raw:
        if _production():
            raise HTTPException(status_code=503, detail="FEDERATION_PSI_SCALAR is not configured")
        return _dev_scalar
    return Scalar(base64.b64decode(raw))


_dev_scalar = Scalar()


# ───────────────────────────── request signing ─────────────────────────────

def sign(secret: str, member: str, method: str, path: str, body: bytes, timestamp: Optional[str] = None) -> Dict[str, str]:
    ts = timestamp or str(int(time.time()))
    message = f"{member}|{ts}|{method.upper()}|{path}|{hashlib.sha256(body).hexdigest()}".encode()
    return {"X-Federation-Member": member, "X-Federation-Timestamp": ts,
            "X-Federation-Signature": hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()}


async def _authenticate(request: Request) -> str:
    member = request.headers.get("X-Federation-Member", "")
    cfg = peers().get(member)
    if cfg is None:
        raise HTTPException(status_code=401, detail="Unknown federation member")
    try:
        ts = int(request.headers.get("X-Federation-Timestamp", "0"))
    except ValueError:
        raise HTTPException(status_code=401, detail="Bad timestamp")
    if abs(time.time() - ts) > SIGNATURE_WINDOW_SECONDS:
        raise HTTPException(status_code=401, detail="Request outside the signature window")
    body = await request.body()
    expected = sign(cfg["secret"], member, request.method, request.url.path, body, str(ts))["X-Federation-Signature"]
    if not hmac.compare_digest(expected, request.headers.get("X-Federation-Signature", "")):
        raise HTTPException(status_code=401, detail="Bad signature")
    return member


class _RateLimiter:
    def __init__(self):
        self._calls: Dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, member: str, count: int) -> bool:
        limit = int(os.getenv("FEDERATION_EVALUATE_PER_MINUTE", "600"))
        now = time.monotonic()
        with self._lock:
            window = self._calls.setdefault(member, deque())
            while window and now - window[0] > 60:
                window.popleft()
            if len(window) + count > limit:
                return False
            window.extend([now] * count)
            return True


_limiter = _RateLimiter()


# ───────────────────────────── responder ─────────────────────────────

def shared_identifiers(session: Session) -> Set[str]:
    """This bank's confirmed fraudulent accounts, as "<bank code>:<account>"."""
    from .lists import EntityType, ListEntry, ListType
    from .reporting_formats import confirmed_cases

    own_bank = os.getenv("FEDERATION_BANK_CODE", "").strip()
    since = (datetime.now(timezone.utc) - timedelta(days=int(os.getenv("FEDERATION_SHARE_DAYS", "365")))).date().isoformat()
    out: Set[str] = set()
    for _, txn, _ in confirmed_cases(session, since, None):
        inbound = (txn.direction or "outflow") == "inflow"
        bank = own_bank if inbound else txn.receiver_bank_code
        ident = identifier(bank, txn.receiver_id)
        if ident:
            out.add(ident)
    rows = session.exec(select(ListEntry).where(ListEntry.list_type == ListType.BLOCK.value,
                                                ListEntry.entity_type == EntityType.ACCOUNT.value,
                                                ListEntry.source == "federation",
                                                ListEntry.is_active == True)).all()  # noqa: E712
    for row in rows:
        bank, _, account = (row.value or "").partition(":")
        ident = identifier(bank, account)
        if ident:
            out.add(ident)
    return out


_snapshot_cache: Dict[str, object] = {"at": 0.0, "value": None}


def snapshot(session: Session) -> Dict:
    if time.monotonic() - _snapshot_cache["at"] < 300 and _snapshot_cache["value"] is not None:
        return _snapshot_cache["value"]
    scalar = _own_scalar()
    elements = sorted(_b64(scalar.blind(i)) for i in shared_identifiers(session))
    value = {"member": os.getenv("FEDERATION_MEMBER_ID", "DEV"),
             "version": hashlib.sha256("".join(elements).encode()).hexdigest()[:16],
             "count": len(elements), "elements": elements,
             "generated_at": datetime.now(timezone.utc).isoformat()}
    _snapshot_cache.update(at=time.monotonic(), value=value)
    return value


class EvaluateRequest(BaseModel):
    elements: List[str] = Field(min_length=1, max_length=MAX_BATCH)


@router.get("/snapshot")
async def psi_snapshot(request: Request):
    from fastapi.concurrency import run_in_threadpool

    from .database import engine

    member = await _authenticate(request)

    def build():
        with Session(engine) as session:
            return snapshot(session)
    result = await run_in_threadpool(build)
    logger.info("[FEDERATION] Snapshot v%s (%d) served to %s", result["version"], result["count"], member)
    return result


@router.post("/evaluate")
async def psi_evaluate(request: Request):
    member = await _authenticate(request)
    try:
        body = EvaluateRequest.model_validate_json(await request.body())
        points = [_unb64(e) for e in body.elements]
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:300])
    if not _limiter.allow(member, len(points)):
        raise HTTPException(status_code=429, detail="Federation evaluate rate limit exceeded")
    scalar = _own_scalar()
    try:
        out = [_b64(scalar.mul(p)) for p in points]
    except ValueError:
        raise HTTPException(status_code=422, detail="An element is not a valid curve point")
    logger.info("[FEDERATION] %d evaluation(s) for %s", len(out), member)
    return {"elements": out}


# ───────────────────────────── querier ─────────────────────────────

class Querier:
    """Checks identifiers against every configured peer. One instance per process; its scalar is fresh, so a
    peer cannot link this process's queries to an earlier process's."""

    def __init__(self, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.scalar = Scalar()
        self.transport = transport
        self._reblinded: Dict[str, Tuple[str, Set[bytes]]] = {}      # peer -> (version, {(H(y)^b)^a})
        self._lock = asyncio.Lock()

    def _client(self) -> httpx.AsyncClient:
        kwargs = {"timeout": float(os.getenv("FEDERATION_TIMEOUT_SECONDS", "5"))}
        if self.transport is not None:
            kwargs["transport"] = self.transport
        return httpx.AsyncClient(**kwargs)

    async def _signed(self, client: httpx.AsyncClient, peer: Dict[str, str], method: str, path: str,
                      payload: Optional[dict] = None) -> dict:
        body = json.dumps(payload).encode() if payload is not None else b""
        headers = sign(peer["secret"], os.getenv("FEDERATION_MEMBER_ID", "DEV"), method, path, body)
        if payload is not None:
            headers["Content-Type"] = "application/json"
        resp = await client.request(method, peer["url"] + path, content=body or None, headers=headers)
        resp.raise_for_status()
        return resp.json()

    async def _peer_set(self, client, code: str, peer: Dict[str, str]) -> Set[bytes]:
        snap = await self._signed(client, peer, "GET", "/v1/federation/psi/snapshot")
        cached = self._reblinded.get(code)
        if cached and cached[0] == snap["version"]:
            return cached[1]
        reblinded = {self.scalar.mul(_unb64(e)) for e in snap["elements"]}
        self._reblinded[code] = (snap["version"], reblinded)
        return reblinded

    async def check(self, identifiers: Iterable[str]) -> Dict[str, Dict[str, Optional[bool]]]:
        """{peer: {identifier: True | False | None}}: None when that peer could not answer."""
        idents = [i for i in dict.fromkeys(identifiers) if i][:MAX_BATCH]
        blinded = [_b64(self.scalar.blind(i)) for i in idents]
        results: Dict[str, Dict[str, Optional[bool]]] = {}

        async def one(code: str, peer: Dict[str, str]) -> None:
            try:
                async with self._client() as client:
                    peer_set = await self._peer_set(client, code, peer)
                    answer = await self._signed(client, peer, "POST", "/v1/federation/psi/evaluate",
                                                {"elements": blinded})
                evaluated = [_unb64(e) for e in answer["elements"]]
                if len(evaluated) != len(idents):
                    raise ValueError("peer returned the wrong number of elements")
                results[code] = {i: (e in peer_set) for i, e in zip(idents, evaluated)}
            except Exception as exc:  # noqa: BLE001 - one unreachable peer must not hide the others
                logger.warning("[FEDERATION] Peer %s unavailable: %s", code, type(exc).__name__)
                results[code] = {i: None for i in idents}

        if idents:
            await asyncio.gather(*(one(code, peer) for code, peer in peers().items() if peer["url"]))
        return results


querier = Querier()


check_router = APIRouter(prefix="/v1/federation", tags=["Federation"])


@check_router.post("/check", dependencies=[Depends(verify_api_key)])
async def check_account(bank_code: str, account: str):
    """Check one account against every peer bank's confirmed-fraud set (private set intersection)."""
    ident = identifier(bank_code, account)
    if not ident:
        raise HTTPException(status_code=422, detail="bank_code and account are required")
    answers = await querier.check([ident])
    banks = {code: answer[ident] for code, answer in answers.items()}
    reporting = sorted(code for code, hit in banks.items() if hit)
    return {"identifier": ident, "peers": banks, "reported_by": reporting,
            "unavailable": sorted(code for code, hit in banks.items() if hit is None),
            "threat_level": "CRITICAL" if len(reporting) >= 2 else "HIGH" if reporting else "LOW"}
