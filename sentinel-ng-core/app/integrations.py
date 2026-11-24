"""Outbound integrations: one resilient HTTP layer and every external provider's live/simulated state.

Each provider is *live* when its configuration is present and *simulated*
otherwise. Simulated providers never pretend to succeed silently: their results
carry ``"simulated": true`` and the console's Integrations view shows the mode,
so a bank can see at a glance what is really connected.

Resilience for every live call
  * timeouts, and retries with exponential backoff on network errors and 5xx/429
    (never on other 4xx, which won't succeed on retry)
  * a circuit breaker per provider: after 5 consecutive failures calls fail fast
    for 60 s instead of piling up behind a dead dependency
  * optional mutual TLS and HMAC request signing for the bank's internal APIs
  * idempotency keys on state-changing calls so retries can't double-reverse
"""
import asyncio
import hashlib
import hmac
import json
import re
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger("sentinel.integrations")

# Tests inject an httpx.MockTransport here.
transport_override: Optional[httpx.AsyncBaseTransport] = None


class CircuitOpenError(RuntimeError):
    pass


class ProviderError(RuntimeError):
    pass


def production() -> bool:
    return os.getenv("ENV", "development").strip().lower() == "production"


class NotConfiguredError(ProviderError):
    """Raised in production instead of simulating: a fraud action must never report a success that didn't happen."""


class ProviderStatus:
    def __init__(self, name: str, kind: str):
        self.name, self.kind = name, kind
        self.last_success_at: Optional[str] = None
        self.last_error_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.consecutive_failures = 0
        self.calls = 0
        self.open_until = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "last_success_at": self.last_success_at, "last_error_at": self.last_error_at,
            "last_error": self.last_error, "consecutive_failures": self.consecutive_failures,
            "calls": self.calls, "circuit": "open" if time.monotonic() < self.open_until else "closed",
        }


_status: Dict[str, ProviderStatus] = {}


def status_for(name: str, kind: str) -> ProviderStatus:
    if name not in _status:
        _status[name] = ProviderStatus(name, kind)
    return _status[name]


def reset_status() -> None:
    _status.clear()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ResilientClient:
    """HTTP calls to one provider with retries, a circuit breaker, mTLS and signing."""

    FAILURE_THRESHOLD = 5
    OPEN_SECONDS = 60

    def __init__(self, name: str, kind: str, timeout: float = 8.0, retries: int = 2,
                 cert: Optional[tuple] = None, verify: Any = True, signing_secret: Optional[str] = None):
        self.name, self.kind = name, kind
        self.timeout, self.retries = timeout, retries
        self.cert, self.verify, self.signing_secret = cert, verify, signing_secret

    @property
    def status(self) -> ProviderStatus:
        return status_for(self.name, self.kind)

    def _sign(self, method: str, url: str, body: bytes) -> Dict[str, str]:
        if not self.signing_secret:
            return {}
        ts = str(int(time.time()))
        path = httpx.URL(url).raw_path.decode()
        msg = b"\n".join([ts.encode(), method.upper().encode(), path.encode(), body])
        sig = hmac.new(self.signing_secret.encode(), msg, hashlib.sha256).hexdigest()
        return {"X-Sentinel-Timestamp": ts, "X-Sentinel-Signature": f"sha256={sig}"}

    async def request(self, method: str, url: str, *, json_body: Any = None, data: Any = None,
                      headers: Optional[Dict[str, str]] = None, auth: Any = None,
                      idempotency_key: Optional[str] = None, expected: tuple = ()) -> httpx.Response:
        """`expected`: statuses that are normal answers here (e.g. 404 for "no such profile"): returned as is,
        without counting toward the circuit breaker."""
        st = self.status
        if time.monotonic() < st.open_until:
            raise CircuitOpenError(f"{self.name} is unavailable (circuit open after repeated failures)")
        body = json.dumps(json_body, separators=(",", ":")).encode() if json_body is not None else b""
        hdrs = dict(headers or {})
        if json_body is not None:
            hdrs["Content-Type"] = "application/json"
        if idempotency_key:
            hdrs["Idempotency-Key"] = idempotency_key
        hdrs.update(self._sign(method, url, body))

        last_exc: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            st.calls += 1
            try:
                kwargs: Dict[str, Any] = {"timeout": self.timeout}
                if transport_override is not None:
                    kwargs["transport"] = transport_override
                else:
                    kwargs.update(verify=self.verify, cert=self.cert)
                async with httpx.AsyncClient(**kwargs) as client:
                    resp = await client.request(method, url, content=body or None, data=data, headers=hdrs, auth=auth)
                if resp.status_code in expected:
                    st.consecutive_failures = 0
                    return resp
                if resp.status_code >= 500 or resp.status_code == 429:
                    raise ProviderError(f"{self.name} returned {resp.status_code}")
                if resp.status_code >= 400:
                    # A client error won't fix itself; record it and stop.
                    self._fail(f"{self.name} rejected the request ({resp.status_code}): {resp.text[:200]}")
                    raise ProviderError(st.last_error)
                st.consecutive_failures = 0
                st.last_success_at = _now()
                return resp
            except (httpx.TransportError, ProviderError) as exc:
                if isinstance(exc, ProviderError) and "rejected the request" in str(exc):
                    raise
                last_exc = exc
                if attempt < self.retries:
                    await asyncio.sleep(min(2.0, 0.2 * (2 ** attempt)))
        self._fail(str(last_exc))
        raise ProviderError(f"{self.name} failed after {self.retries + 1} attempts: {last_exc}")

    def _fail(self, message: str) -> None:
        st = self.status
        st.consecutive_failures += 1
        st.last_error, st.last_error_at = message[:300], _now()
        if st.consecutive_failures >= self.FAILURE_THRESHOLD:
            st.open_until = time.monotonic() + self.OPEN_SECONDS
            logger.error("%s circuit opened after %d failures", self.name, st.consecutive_failures)


# ─────────────────────────────── Phone numbers ───────────────────────────────

def to_e164_ng(phone: str) -> str:
    """Nigerian numbers to E.164: 08031234567 / 2348031234567 / +2348031234567 -> +2348031234567."""
    digits = "".join(ch for ch in str(phone) if ch.isdigit())
    if digits.startswith("234"):
        return "+" + digits
    if digits.startswith("0") and len(digits) == 11:
        return "+234" + digits[1:]
    return "+" + digits if str(phone).strip().startswith("+") else digits


# ─────────────────────────────── Device attestation ───────────────────────────────

class PlayIntegrityVerifier:
    """Decodes Android Play Integrity tokens with Google, so a modified app can't report a clean session.

    PLAY_INTEGRITY_PACKAGE         the banking app's package name
    GOOGLE_APPLICATION_CREDENTIALS service-account JSON with access to the Play Integrity API

    The app must request the token with ``requestHash`` = hex SHA-256 of the SentinelNG ``session_id``,
    which binds the verdict to this payment session. Tokens older than 10 minutes are rejected.
    """

    SCOPE = "https://www.googleapis.com/auth/playintegrity"

    def __init__(self) -> None:
        self.client = ResilientClient("play_integrity", "attestation", timeout=8, retries=1)
        self._credentials = None

    @property
    def package(self) -> str:
        return os.getenv("PLAY_INTEGRITY_PACKAGE", "")

    @property
    def configured(self) -> bool:
        return bool(self.package and os.getenv("GOOGLE_APPLICATION_CREDENTIALS"))

    def _access_token(self) -> str:
        from google.auth.transport.requests import Request as GoogleRequest
        from google.oauth2 import service_account

        if self._credentials is None:
            self._credentials = service_account.Credentials.from_service_account_file(
                os.environ["GOOGLE_APPLICATION_CREDENTIALS"], scopes=[self.SCOPE])
        if not self._credentials.valid:
            self._credentials.refresh(GoogleRequest())
        return self._credentials.token

    async def verify(self, token: str, session_id: str) -> Dict[str, Any]:
        """Return an integrity verdict dict (see ``session_intel.IntegrityVerdict``)."""
        access = await asyncio.to_thread(self._access_token)
        resp = await self.client.request(
            "POST", f"https://playintegrity.googleapis.com/v1/{self.package}:decodeIntegrityToken",
            json_body={"integrity_token": token}, headers={"Authorization": f"Bearer {access}"})
        return self.interpret(resp.json().get("tokenPayloadExternal", {}), session_id, self.package)

    @staticmethod
    def interpret(payload: Dict[str, Any], session_id: str, package: str) -> Dict[str, Any]:
        details = payload.get("requestDetails", {})
        expected_hash = hashlib.sha256(session_id.encode()).hexdigest()
        problems = []
        if details.get("requestPackageName") != package:
            problems.append("token issued for another app")
        if details.get("requestHash") != expected_hash:
            problems.append("token not bound to this session")
        try:
            age_ms = time.time() * 1000 - int(details.get("timestampMillis", 0))
        except (TypeError, ValueError):
            age_ms = float("inf")
        if age_ms > 10 * 60 * 1000:
            problems.append("token is stale")
        if problems:
            # The token itself can't be trusted, which is a failed attestation, not an unknown one.
            return {"verified": True, "provider": "play_integrity", "app_recognized": False,
                    "device_integrity": False, "detail": "; ".join(problems)}
        app_ok = payload.get("appIntegrity", {}).get("appRecognitionVerdict") == "PLAY_RECOGNIZED"
        device_ok = "MEETS_DEVICE_INTEGRITY" in (payload.get("deviceIntegrity", {}).get("deviceRecognitionVerdict") or [])
        detail = None if app_ok and device_ok else ", ".join(
            p for p, bad in (("app not recognised by Play", not app_ok), ("device fails integrity", not device_ok)) if bad)
        return {"verified": True, "provider": "play_integrity", "app_recognized": app_ok,
                "device_integrity": device_ok, "detail": detail}


play_integrity = PlayIntegrityVerifier()


# ─────────────────────────────── SMS ───────────────────────────────

class SmsGateway:
    """Termii and Africa's Talking (Nigerian coverage, DND-route support) or Twilio.

    SMS_PROVIDER=termii        TERMII_API_KEY, TERMII_SENDER_ID, TERMII_CHANNEL (dnd|generic), TERMII_BASE_URL
    SMS_PROVIDER=africastalking AT_USERNAME, AT_API_KEY, AT_SENDER_ID, AT_BASE_URL
    SMS_PROVIDER=twilio        TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM
    SMS_PROVIDER=http          the bank's own notification service: NOTIFICATION_PROVIDER_URL and
                               NOTIFICATION_PROVIDER_API_KEY (POST {url}/messages); also used when
                               NOTIFICATIONS_ENABLED=true and SMS_PROVIDER is unset
    unset                      simulated outside production (messages are logged, not sent);
                               in production nothing is sent and NotConfiguredError is raised
    """

    def __init__(self) -> None:
        self.client = ResilientClient("sms", "sms", timeout=10, retries=2)

    @property
    def provider(self) -> str:
        p = os.getenv("SMS_PROVIDER", "").lower()
        required = {"termii": ["TERMII_API_KEY"], "africastalking": ["AT_USERNAME", "AT_API_KEY"],
                    "twilio": ["TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM"]}
        if p in required and all(os.getenv(k) for k in required[p]):
            return p
        if (p == "http" or (not p and os.getenv("NOTIFICATIONS_ENABLED", "false").lower() == "true")) \
                and http_notification_configured():
            return "http"
        return "simulated"

    async def send(self, phone: str, message: str) -> Dict[str, Any]:
        to = to_e164_ng(phone)
        provider = self.provider
        if provider == "simulated":
            if production():
                raise NotConfiguredError("No SMS provider is configured; the customer was not alerted")
            logger.info("[SMS simulated -> %s] %s", to, message)
            return {"provider": "simulated", "simulated": True, "to": to}
        if provider == "http":
            return await send_http_notification(self.client, "sms", to, message)
        if provider == "termii":
            base = os.getenv("TERMII_BASE_URL", "https://api.ng.termii.com").rstrip("/")
            resp = await self.client.request("POST", f"{base}/api/sms/send", json_body={
                "api_key": os.environ["TERMII_API_KEY"], "to": to.lstrip("+"),
                "from": os.getenv("TERMII_SENDER_ID", "SentinelNG"), "sms": message,
                "type": "plain", "channel": os.getenv("TERMII_CHANNEL", "dnd"),
            })
            data = resp.json()
            return {"provider": "termii", "simulated": False, "to": to, "message_id": data.get("message_id")}
        if provider == "africastalking":
            base = os.getenv("AT_BASE_URL", "https://api.africastalking.com").rstrip("/")
            form = {"username": os.environ["AT_USERNAME"], "to": to, "message": message}
            if os.getenv("AT_SENDER_ID"):
                form["from"] = os.environ["AT_SENDER_ID"]
            resp = await self.client.request("POST", f"{base}/version1/messaging", data=form,
                                             headers={"apiKey": os.environ["AT_API_KEY"], "Accept": "application/json"})
            recipients = resp.json().get("SMSMessageData", {}).get("Recipients", [])
            return {"provider": "africastalking", "simulated": False, "to": to,
                    "message_id": recipients[0].get("messageId") if recipients else None}
        sid = os.environ["TWILIO_ACCOUNT_SID"]
        resp = await self.client.request(
            "POST", f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            data={"To": to, "From": os.environ["TWILIO_FROM"], "Body": message},
            auth=(sid, os.environ["TWILIO_AUTH_TOKEN"]))
        return {"provider": "twilio", "simulated": False, "to": to, "message_id": resp.json().get("sid")}


def http_notification_configured() -> bool:
    return bool(os.getenv("NOTIFICATION_PROVIDER_URL", "").strip() and os.getenv("NOTIFICATION_PROVIDER_API_KEY", "").strip())


async def send_http_notification(client: "ResilientClient", channel: str, recipient: str, message: str,
                                 subject: str = "") -> Dict[str, Any]:
    """The bank's own notification service: POST {NOTIFICATION_PROVIDER_URL}/messages."""
    base = os.environ["NOTIFICATION_PROVIDER_URL"].strip().rstrip("/")
    resp = await client.request(
        "POST", f"{base}/messages",
        json_body={"channel": channel, "recipient": recipient, "message": message, "subject": subject},
        headers={"Authorization": f"Bearer {os.environ['NOTIFICATION_PROVIDER_API_KEY'].strip()}"},
    )
    data = resp.json() if resp.content else {}
    return {"provider": "http", "simulated": False, "to": recipient, "message_id": data.get("id") or data.get("message_id")}


# ─────────────────────────────── Email ───────────────────────────────

class EmailGateway:
    """SMTP (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM, SMTP_STARTTLS); simulated when unset."""

    def __init__(self) -> None:
        self.client = ResilientClient("email", "email", timeout=10, retries=2)

    @property
    def provider(self) -> str:
        if os.getenv("SMTP_HOST") and os.getenv("SMTP_FROM"):
            return "smtp"
        if os.getenv("NOTIFICATIONS_ENABLED", "false").lower() == "true" and http_notification_configured():
            return "http"
        return "simulated"

    async def send(self, to: str, subject: str, body: str) -> Dict[str, Any]:
        if self.provider == "simulated":
            if production():
                raise NotConfiguredError("No email provider is configured; the customer was not alerted")
            logger.info("[EMAIL simulated -> %s | %s] %s", to, subject, body)
            return {"provider": "simulated", "simulated": True, "to": to}
        if self.provider == "http":
            return await send_http_notification(self.client, "email", to, body, subject)
        import smtplib
        from email.message import EmailMessage

        st = status_for("email", "email")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = os.environ["SMTP_FROM"], to, subject
        msg.set_content(body)

        def _send():
            with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "587")), timeout=15) as smtp:
                if os.getenv("SMTP_STARTTLS", "true").lower() == "true":
                    smtp.starttls()
                if os.getenv("SMTP_USER"):
                    smtp.login(os.environ["SMTP_USER"], os.getenv("SMTP_PASSWORD", ""))
                smtp.send_message(msg)

        st.calls += 1
        try:
            await asyncio.to_thread(_send)
        except Exception as exc:
            st.consecutive_failures += 1
            st.last_error, st.last_error_at = str(exc)[:300], _now()
            raise ProviderError(f"email failed: {exc}")
        st.consecutive_failures, st.last_success_at = 0, _now()
        return {"provider": "smtp", "simulated": False, "to": to}


# ─────────────────────────────── Core banking ───────────────────────────────

class CoreMapping:
    """Maps SentinelNG's core-banking operations onto the bank's own API (or its middleware).

    CORE_BANKING_MAPPING names a JSON file (docs/core-banking/mapping.template.json):

        {"headers": {"X-Channel": "SENTINEL"},
         "operations": {
           "restrict": {"method": "POST", "path": "/accounts/{account_id}/lien",
                        "body": {"account": "{account_id}", "code": "PND", "narration": "{reason}"},
                        "response": {"reference": "data.referenceId"}},
           "profile":  {"method": "GET", "path": "/customers/{account_id}",
                        "response": {"holder.first_name": "result.firstName", "holder.address.city": "result.addr.city"}}}}

    Operations: reverse, restrict, lift_restriction, contact, profile. Placeholders: {account_id}, {reason},
    {transaction_id}; in paths they are URL-encoded. "response" maps SentinelNG's fields (dotted) to paths in the
    bank's reply (dotted, list items by number: "items.0.phone"). Operations the file leaves out use the default
    contract above.
    """

    OPERATIONS = {"reverse": ("transaction_id", "reason"), "restrict": ("account_id", "reason"),
                  "lift_restriction": ("account_id",), "contact": ("account_id",), "profile": ("account_id",)}
    READ_ONLY = ("contact", "profile")

    def __init__(self) -> None:
        self._cache: Dict[str, Any] = {"key": None, "data": None}

    def _data(self) -> Optional[Dict[str, Any]]:
        path = os.getenv("CORE_BANKING_MAPPING", "").strip()
        if not path:
            return None
        try:
            key = (path, os.path.getmtime(path))
        except OSError:
            raise NotConfiguredError(f"CORE_BANKING_MAPPING file not found: {path}")
        if self._cache["key"] != key:
            with open(path, encoding="utf-8") as fh:
                self._cache.update(key=key, data=json.load(fh))
        return self._cache["data"]

    def operation(self, name: str) -> Optional[Dict[str, Any]]:
        data = self._data()
        return (data or {}).get("operations", {}).get(name)

    def errors(self) -> List[str]:
        """Problems in the mapping file, for the admin check."""
        try:
            data = self._data()
        except (NotConfiguredError, ValueError) as exc:
            return [str(exc)]
        if data is None:
            return []
        problems = []
        for name, spec in (data.get("operations") or {}).items():
            if name not in self.OPERATIONS:
                problems.append(f"{name}: unknown operation (one of {sorted(self.OPERATIONS)})")
                continue
            if str(spec.get("method", "")).upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                problems.append(f"{name}: method must be GET, POST, PUT, PATCH or DELETE")
            if not str(spec.get("path", "")).startswith("/"):
                problems.append(f"{name}: path must start with /")
            used = set(re.findall(r"\{(\w+)\}", json.dumps([spec.get("path"), spec.get("body")])))
            unknown = used - set(self.OPERATIONS[name])
            if unknown:
                problems.append(f"{name}: unknown placeholders {sorted(unknown)}")
            if name == "profile" and not spec.get("response"):
                problems.append("profile: needs a response mapping onto the customer profile fields")
        return problems

    def request(self, name: str, base: str, values: Dict[str, str]):
        from urllib.parse import quote

        spec = self.operation(name)
        data = self._data() or {}
        path = re.sub(r"\{(\w+)\}", lambda m: quote(str(values.get(m.group(1), "")), safe=""), spec["path"])

        def fill(node):
            if isinstance(node, str):
                return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m.group(1), "")), node)
            if isinstance(node, dict):
                return {k: fill(v) for k, v in node.items()}
            if isinstance(node, list):
                return [fill(v) for v in node]
            return node

        body = fill(spec["body"]) if spec.get("body") is not None else None
        headers = {str(k): str(v) for k, v in (data.get("headers") or {}).items()}
        return str(spec.get("method", "GET")).upper(), base + path, body, headers

    @staticmethod
    def _get(node: Any, dotted: str) -> Any:
        for part in dotted.split("."):
            if isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            elif isinstance(node, dict):
                node = node.get(part)
            else:
                return None
        return node

    def extract(self, name: str, reply: Any) -> Dict[str, Any]:
        """The bank's reply mapped onto SentinelNG's fields (nested by the dotted keys)."""
        mapping = (self.operation(name) or {}).get("response") or {}
        out: Dict[str, Any] = {}
        for ours, theirs in mapping.items():
            value = self._get(reply, theirs)
            if value is None:
                continue
            node = out
            parts = ours.split(".")
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value
        return out



class CoreBankingClient:
    """The bank's core (Finacle, T24, Flexcube…) behind a small REST facade the bank exposes.

    CORE_BANKING_URL              base URL of the facade (unset = simulated)
    CORE_BANKING_SIGNING_SECRET   HMAC secret; requests carry X-Sentinel-Timestamp / X-Sentinel-Signature
    CORE_BANKING_CLIENT_CERT/KEY  client certificate for mutual TLS
    CORE_BANKING_CA_BUNDLE        CA bundle for the facade's certificate
    CORE_BANKING_API_KEY          optional bearer token
    CORE_BANKING_MTLS_CERT_PATH / _KEY_PATH / _CA_PATH   alternative mTLS names (validated at boot)

    Outside production an unconnected core is simulated and every result says so. In production
    nothing is simulated: reversals and restrictions raise NotConfiguredError.

    Contract (see docs/INTEGRATIONS.md), unless CORE_BANKING_MAPPING names a mapping file (see CoreMapping):
      POST   /reversals                            {transaction_id, reason}           -> {reference}
      POST   /accounts/{id}/restrictions           {type: "PND", reason}              -> {reference}
      DELETE /accounts/{id}/restrictions/PND                                          -> {reference}
      GET    /customers/{id}/contact                                                  -> {phone, email}
      GET    /customers/{id}/profile                  CustomerProfile (app/customer_profiles.py), for filings
    """

    def __init__(self) -> None:
        self._client: Optional[ResilientClient] = None
        self.mapping = CoreMapping()

    @property
    def base(self) -> str:
        return os.getenv("CORE_BANKING_URL", "").rstrip("/")

    async def _mapped(self, operation: str, values: Dict[str, str], expected=()) -> Optional[Any]:
        """Run ``operation`` from the mapping file; None when the file does not define it."""
        spec = self.mapping.operation(operation)
        if spec is None:
            return None
        method, url, body, headers = self.mapping.request(operation, self.base, values)
        resp = await self.client.request(method, url, json_body=body, headers={**self._headers(), **headers},
                                         expected=tuple(expected),
                                         idempotency_key=(f"{operation}-{values.get('transaction_id') or values.get('account_id')}"
                                                          f"-{uuid.uuid4().hex[:8]}" if method != "GET" else None))
        return resp

    @property
    def live(self) -> bool:
        return bool(self.base)

    @property
    def client(self) -> ResilientClient:
        from .tls_client import mtls_client_kwargs

        cert, verify = None, os.getenv("CORE_BANKING_CA_BUNDLE") or True
        if os.getenv("CORE_BANKING_CLIENT_CERT"):
            cert = (os.environ["CORE_BANKING_CLIENT_CERT"], os.getenv("CORE_BANKING_CLIENT_KEY"))
        mtls = mtls_client_kwargs("CORE_BANKING")  # raises on half-configured material
        cert, verify = mtls.get("cert", cert), mtls.get("verify", verify)
        return ResilientClient("core_banking", "core_banking", timeout=10, retries=2, cert=cert, verify=verify,
                               signing_secret=os.getenv("CORE_BANKING_SIGNING_SECRET"))

    @staticmethod
    def _headers() -> Dict[str, str]:
        key = os.getenv("CORE_BANKING_API_KEY", "").strip()
        return {"Authorization": f"Bearer {key}"} if key else {}

    @staticmethod
    def _refuse_simulation(action: str) -> None:
        if production():
            raise NotConfiguredError(f"Core banking is not connected (CORE_BANKING_URL unset); {action} was not performed")

    async def reverse(self, transaction_id: str, reason: str) -> Dict[str, Any]:
        if not self.live:
            self._refuse_simulation("the reversal")
            logger.info("[CORE simulated] reverse %s: %s", transaction_id, reason)
            return {"status": "success", "simulated": True, "core_reference_id": f"SIM-REV-{transaction_id[-6:]}",
                    "message": "Simulated: no core banking system is connected, so no funds moved."}
        mapped = await self._mapped("reverse", {"transaction_id": transaction_id, "reason": reason})
        if mapped is not None:
            return {"status": "success", "simulated": False,
                    "core_reference_id": self.mapping.extract("reverse", mapped.json()).get("reference"),
                    "message": "Reversal accepted by core banking"}
        resp = await self.client.request("POST", f"{self.base}/reversals",
                                         json_body={"transaction_id": transaction_id, "reason": reason},
                                         headers=self._headers(), idempotency_key=f"reverse-{transaction_id}")
        data = resp.json()
        return {"status": "success", "simulated": False, "core_reference_id": data.get("reference"),
                "message": data.get("message", "Reversal accepted by core banking")}

    async def restrict(self, account_id: str, reason: str) -> Dict[str, Any]:
        """Place a Post-No-Debit restriction (how Nigerian cores freeze outbound movement)."""
        if not self.live:
            self._refuse_simulation("the Post-No-Debit restriction")
            return {"status": "success", "simulated": True, "restriction": "PND"}
        mapped = await self._mapped("restrict", {"account_id": account_id, "reason": reason})
        if mapped is not None:
            return {"status": "success", "simulated": False, "restriction": "PND",
                    "reference": self.mapping.extract("restrict", mapped.json()).get("reference")}
        resp = await self.client.request("POST", f"{self.base}/accounts/{account_id}/restrictions",
                                         json_body={"type": "PND", "reason": reason}, headers=self._headers(),
                                         idempotency_key=f"pnd-{account_id}-{uuid.uuid4().hex[:8]}")
        return {"status": "success", "simulated": False, "restriction": "PND", "reference": resp.json().get("reference")}

    async def lift_restriction(self, account_id: str) -> Dict[str, Any]:
        if not self.live:
            self._refuse_simulation("lifting the restriction")
            return {"status": "success", "simulated": True}
        mapped = await self._mapped("lift_restriction", {"account_id": account_id})
        if mapped is not None:
            return {"status": "success", "simulated": False,
                    "reference": self.mapping.extract("lift_restriction", mapped.json()).get("reference")}
        resp = await self.client.request("DELETE", f"{self.base}/accounts/{account_id}/restrictions/PND",
                                         headers=self._headers())
        return {"status": "success", "simulated": False, "reference": resp.json().get("reference")}

    async def profile(self, account_id: str):
        """KYC profile for regulatory filings; None when the core has none or the call fails."""
        if not self.live:
            return None
        from urllib.parse import quote

        from .customer_profiles import parse_core_profile

        try:
            mapped = await self._mapped("profile", {"account_id": account_id}, expected=(404,))
            if mapped is not None:
                if mapped.status_code == 404:
                    return None
                return parse_core_profile(self.mapping.extract("profile", mapped.json()))
            resp = await self.client.request("GET", f"{self.base}/customers/{quote(account_id, safe='')}/profile",
                                             headers=self._headers(), expected=(404,))
        except (ProviderError, CircuitOpenError) as exc:
            logger.warning("Profile lookup failed: %s", exc)
            return None
        if resp.status_code == 404:
            return None
        return parse_core_profile(resp.json())

    async def contact(self, account_id: str) -> Optional[Dict[str, Any]]:
        if not self.live:
            return None
        try:
            mapped = await self._mapped("contact", {"account_id": account_id})
            if mapped is not None:
                return self.mapping.extract("contact", mapped.json())
            resp = await self.client.request("GET", f"{self.base}/customers/{account_id}/contact",
                                             headers=self._headers())
            return resp.json()
        except (ProviderError, CircuitOpenError) as exc:
            logger.warning("Contact lookup for %s failed: %s", account_id, exc)
            return None


sms_gateway = SmsGateway()
email_gateway = EmailGateway()
core_banking = CoreBankingClient()


def _kafka_entry(entry) -> Dict[str, Any]:
    from .kafka_adapter import kafka_adapter

    k = kafka_adapter.status()
    out = entry("kafka", "Event stream (Kafka)", "Kafka" if k["enabled"] else None, k["enabled"] and k["connected"],
                f"{k['published']} events delivered, {k['failed']} failed")
    out.update(kafka=k)
    return out


def integration_status() -> Dict[str, Any]:
    """Every outbound dependency, whether it is live, and how its last calls went."""
    from . import nibss_adapter

    def entry(name, kind, provider, live, detail):
        return {"name": name, "kind": kind, "provider": provider, "mode": "live" if live else "simulated",
                "detail": detail, **status_for(name, kind).as_dict()}

    sms_provider = sms_gateway.provider
    from .consortium import consortium

    return {"integrations": [
        entry("core_banking", "Core banking", "REST facade" if core_banking.live else None, core_banking.live,
              "Reversals, Post-No-Debit restrictions and customer contact details"),
        entry("sms", "Customer SMS", sms_provider if sms_provider != "simulated" else None,
              sms_provider != "simulated", "Fraud alerts to the account holder"),
        entry("email", "Customer email", "SMTP" if email_gateway.provider == "smtp" else None,
              email_gateway.provider == "smtp", "Fraud alerts to the account holder"),
        entry("nibss_fraud", "NIBSS fraud reporting", "NIBSS" if nibss_adapter.NIBSS_FRAUD_API_KEY else None,
              bool(nibss_adapter.NIBSS_FRAUD_API_KEY), "Automatic reports for critical cases"),
        entry("nibss_bvn", "NIBSS BVN verification", "NIBSS" if nibss_adapter.NIBSS_BVN_API_KEY else None,
              bool(nibss_adapter.NIBSS_BVN_API_KEY), "Identity checks against the BVN database"),
        _kafka_entry(entry),
        entry("consortium", "Consortium intelligence", f"member {consortium.member_id}" if consortium.configured else None,
              consortium.configured, f"{len(consortium.peers())} peer(s) configured"),
    ]}
