import asyncio
import time
from urllib.parse import quote

import httpx
from typing import Optional, Dict, List, Any

from pydantic import BaseModel


class SentinelError(Exception):
    """Base exception for Sentinel SDK."""
    pass


class SentinelAuthError(SentinelError):
    """Raised when API Key validation fails."""
    pass


class SentinelConnectionError(SentinelError):
    """Raised when the Sentinel API cannot be reached after all retries."""
    pass


class SentinelAPIError(SentinelError):
    """Raised when the API returns an error."""
    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"API Error {status_code}: {detail}")


class Transaction(BaseModel):
    transaction_id: str
    sender_id: str
    receiver_id: str
    amount: float
    timestamp: str
    channel: str
    hardware_imei: Optional[str] = None
    device_fingerprint: Optional[str] = None
    ip_address: Optional[str] = None
    location: Optional[str] = None
    terminal_id: Optional[str] = None
    mandate_id: Optional[str] = None
    # Leave unset to use the bank's reporting currency (the API's default); an ISO 4217 code otherwise.
    currency: Optional[str] = None
    description: Optional[str] = None
    direction: Optional[str] = None            # "outflow" (default) or "inflow"
    session_id: Optional[str] = None           # links the payment to session signals (coaching, remote access)
    # Names and countries: payee checks, sanctions screening, cross-border and mule typologies
    sender_name: Optional[str] = None
    receiver_name: Optional[str] = None
    sender_country: Optional[str] = None       # ISO 3166-1 alpha-2
    receiver_country: Optional[str] = None
    # Each party's bank: a BIC or the national bank/sort/routing code, and its name (filings need them)
    sender_bank_code: Optional[str] = None
    sender_bank_name: Optional[str] = None
    receiver_bank_code: Optional[str] = None
    receiver_bank_name: Optional[str] = None
    # Confirmation of Payee / Verification of Payee result from your scheme, if you ran one
    payee_name_verdict: Optional[str] = None   # MATCH | CLOSE_MATCH | NO_MATCH | UNAVAILABLE
    payee_check_code: Optional[str] = None
    payee_account_type: Optional[str] = None   # personal | business
    payee_risk_score: Optional[float] = None   # 0-100 from a payee-risk provider
    sender_balance: Optional[float] = None     # available balance before this payment
    initiation: Optional[str] = None           # e.g. push, request_to_pay, qr, standing_order, card, direct_debit
    sender_phone: Optional[str] = None         # E.164, for the operator SIM-swap check
    ussd_imsi: Optional[str] = None
    ussd_lac: Optional[str] = None
    voice_sample_hash: Optional[str] = None
    # Channel signal payloads — scorers skip the corresponding checks when absent
    crypto_asset: Optional[str] = None
    vasp_name: Optional[str] = None
    vasp_jurisdiction: Optional[str] = None
    mcc: Optional[str] = None
    terminal_tenure_days: Optional[int] = None
    video_facial_jitter: Optional[float] = None
    video_texture_entropy: Optional[float] = None
    video_blink_rate_bpm: Optional[float] = None
    video_audio_sync_diff_ms: Optional[float] = None


def _present(fields: Dict[str, Any]) -> Dict[str, Any]:
    """Optional fields that were given (None means "not sent")."""
    return {k: v for k, v in fields.items() if v is not None}


def _payload(txn: "Transaction") -> Dict[str, Any]:
    """Only the fields you set: unset ones take the API's defaults (e.g. your reporting currency)."""
    dump = txn.model_dump if hasattr(txn, "model_dump") else txn.dict
    return dump(exclude_none=True)


class SentinelClient:
    """
    Official Python SDK for SentinelNG Fraud Prevention.
    Supports Synchronous and Asynchronous operations.

    Transient failures (connection errors, 429 and 5xx responses) are retried
    automatically with exponential backoff. Auth failures (401/403) and other
    4xx responses are raised immediately as typed exceptions.
    """

    RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}

    def __init__(
        self,
        api_key: str,
        base_url: str = "http://localhost:8000",
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.25,
    ):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max(0, max_retries)
        self.backoff_base_seconds = backoff_base_seconds
        self.headers = {
            "X-Sentinel-Key": self.api_key,
            "Content-Type": "application/json"
        }

    def _backoff(self, attempt: int) -> float:
        """Exponential backoff with full jitter, capped at 8s."""
        ceiling = min(self.backoff_base_seconds * (2 ** attempt), 8.0)
        import random
        return random.uniform(0, ceiling)

    async def _request_async(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        last_error: Exception = SentinelConnectionError("no attempt made")
        for attempt in range(self.max_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    response = await client.request(method, url, headers=self.headers, **kwargs)
                return self._handle_response(response)
            except httpx.HTTPError as exc:
                last_error = exc
            except SentinelAPIError as exc:
                if exc.status_code not in self.RETRYABLE_STATUS_CODES or attempt == self.max_retries:
                    raise
            if attempt < self.max_retries:
                await asyncio.sleep(self._backoff(attempt))
        raise SentinelConnectionError(f"Failed to reach {self.base_url} after {self.max_retries + 1} attempts: {last_error}")

    def _request_sync(self, method: str, url: str, **kwargs) -> Dict[str, Any]:
        last_error: Exception = SentinelConnectionError("no attempt made")
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(timeout=self.timeout) as client:
                    response = client.request(method, url, headers=self.headers, **kwargs)
                return self._handle_response(response)
            except httpx.HTTPError as exc:
                last_error = exc
            except SentinelAPIError as exc:
                if exc.status_code not in self.RETRYABLE_STATUS_CODES or attempt == self.max_retries:
                    raise
            if attempt < self.max_retries:
                time.sleep(self._backoff(attempt))
        raise SentinelConnectionError(f"Failed to reach {self.base_url} after {self.max_retries + 1} attempts: {last_error}")

    async def score_transaction_async(self, txn: Transaction) -> Dict[str, Any]:
        """Asynchronously score a transaction for fraud risk."""
        return await self._request_async("POST", f"{self.base_url}/v1/score", json=_payload(txn))

    def score_transaction(self, txn: Transaction) -> Dict[str, Any]:
        """Synchronously score a transaction for fraud risk."""
        return self._request_sync("POST", f"{self.base_url}/v1/score", json=_payload(txn))

    async def onboard_identity(self, reg_data: Dict[str, str]) -> Dict[str, Any]:
        """Score a new account registration for synthetic identity risk."""
        return await self._request_async("POST", f"{self.base_url}/v1/identity/onboard", json=reg_data)

    async def get_liveness_challenge(self, account_id: str) -> Dict[str, Any]:
        """Request a cryptographic liveness challenge."""
        return await self._request_async(
            "POST",
            f"{self.base_url}/v1/identity/liveness/challenge",
            params={"account_id": account_id},
        )

    # ── Logins and sensitive actions ──────────────────────────────────────────────────────────

    def authorize(self, account_id: str, action: str = "login", **fields: Any) -> Dict[str, Any]:
        """Risk-based authentication before a login or a sensitive action (``add_beneficiary``,
        ``change_phone``, ``change_email``, ``reset_credentials``, ``enrol_device``, ``high_value_payment``).

        Returns ``decision`` (ALLOW, STEP_UP or DENY), the ``step_up_methods`` still safe in this situation and
        the ``reasons``. Optional fields: ``device_id``, ``ip_address``, ``session_id``, ``phone`` (E.164)."""
        return self._request_sync("POST", f"{self.base_url}/v1/authorize",
                                  json={"account_id": account_id, "action": action, **_present(fields)})

    async def authorize_async(self, account_id: str, action: str = "login", **fields: Any) -> Dict[str, Any]:
        """``authorize`` for asyncio callers."""
        return await self._request_async("POST", f"{self.base_url}/v1/authorize",
                                         json={"account_id": account_id, "action": action, **_present(fields)})

    def session_check(self, account_id: str, event: str = "session_check", **fields: Any) -> Dict[str, Any]:
        """Account-takeover risk of a session, and the place to report login outcomes (``event``:
        ``login_success``, ``login_failure``, ``step_up_passed``...) so each account's history builds."""
        return self._request_sync("POST", f"{self.base_url}/v1/auth/session-check",
                                  json={"account_id": account_id, "event": event, **_present(fields)})

    # ── Insider risk (admin keys) ──────────────────────────────────────────────────────────────

    def report_staff_activity(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Send staff audit events (``staff_id``, ``event_type``: customer_lookup, contact_change,
        account_change, override, export or login; ``account_id``, ``record_count``, ``occurred_at``),
        up to 5,000 per call."""
        return self._request_sync("POST", f"{self.base_url}/v1/staff-activity", json={"events": events})

    def insider_score(self, staff_id: str, days: int = 30) -> Dict[str, Any]:
        """One staff member's findings over ``days``, each with its evidence."""
        return self._request_sync("GET", f"{self.base_url}/v1/insider-score/{quote(staff_id, safe='')}",
                                  params={"days": days})

    def insider_leads(self, days: int = 30) -> Dict[str, Any]:
        """Staff with findings, highest score first."""
        return self._request_sync("GET", f"{self.base_url}/v1/insider-leads", params={"days": days})

    def open_insider_case(self, staff_id: str, days: int = 30) -> Dict[str, Any]:
        """Open an investigation case from a staff member's findings (or get the one already open)."""
        return self._request_sync("POST", f"{self.base_url}/v1/insider-score/{quote(staff_id, safe='')}/case",
                                  params={"days": days})

    # ── Cross-border ──────────────────────────────────────────────────────────────────────────

    def score_cross_border(self, payment: Dict[str, Any]) -> Dict[str, Any]:
        """Score an international wire (``receiver_country``, ``amount``, ``currency``, ``sender_id``...):
        FATF jurisdictions, corridor and correspondent risk."""
        return self._request_sync("POST", f"{self.base_url}/v1/cross-border/score", json=payment)

    def _handle_response(self, response: httpx.Response) -> Dict[str, Any]:
        if response.status_code == 401:
            raise SentinelAuthError("Invalid API Key")
        if response.status_code == 403:
            raise SentinelAuthError("This API key lacks the permission for this call")
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", "Unknown error")
            except Exception:
                detail = response.text
            raise SentinelAPIError(response.status_code, detail)
        return response.json()
