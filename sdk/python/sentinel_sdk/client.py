import httpx
from typing import Optional, Dict, List, Any, Tuple
from pydantic import BaseModel

class SentinelError(Exception):
    """Base exception for Sentinel SDK."""
    pass

class SentinelAuthError(SentinelError):
    """Raised when API Key validation fails."""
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
    currency: str = "NGN"
    description: Optional[str] = None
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

class SentinelClient:
    """
    Official Python SDK for SentinelNG Fraud Prevention.
    Supports Synchronous and Asynchronous operations.
    """
    
    def __init__(self, api_key: str, base_url: str = "http://localhost:8000"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "X-Sentinel-Key": self.api_key,
            "Content-Type": "application/json"
        }

    async def score_transaction_async(self, txn: Transaction) -> Dict[str, Any]:
        """Asynchronously score a transaction for fraud risk."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{self.base_url}/v1/score",
                json=txn.dict(),
                headers=self.headers
            )
            return self._handle_response(response)

    def score_transaction(self, txn: Transaction) -> Dict[str, Any]:
        """Synchronously score a transaction for fraud risk."""
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                f"{self.base_url}/v1/score",
                json=txn.dict(),
                headers=self.headers
            )
            return self._handle_response(response)

    async def onboard_identity(self, reg_data: Dict[str, str]) -> Dict[str, Any]:
        """Score a new account registration for synthetic identity risk."""
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{self.base_url}/v1/identity/onboard",
                json=reg_data,
                headers=self.headers
            )
            return self._handle_response(response)

    async def get_liveness_challenge(self, account_id: str) -> Dict[str, Any]:
        """Request a cryptographic liveness challenge."""
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{self.base_url}/v1/identity/liveness/challenge",
                params={"account_id": account_id},
                headers=self.headers
            )
            return self._handle_response(response)

    def _handle_response(self, response: httpx.Response) -> Dict[str, Any]:
        if response.status_code == 403:
            raise SentinelAuthError("Invalid API Key")
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", "Unknown error")
            except:
                detail = response.text
            raise SentinelAPIError(response.status_code, detail)
        return response.json()
