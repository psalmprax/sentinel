"""Core-ledger adapter; no local success simulation is allowed in production."""

from __future__ import annotations

import os

import httpx


class CoreBankingAdapter:
    def __init__(self):
        self.enabled = os.getenv("CORE_BANKING_ENABLED", "false").lower() == "true"
        self.url = os.getenv("CORE_BANKING_URL", "").strip().rstrip("/")
        self.api_key = os.getenv("CORE_BANKING_API_KEY", "").strip()

    async def reverse_transaction(self, transaction_id: str, reason: str) -> dict:
        production = os.getenv("ENV", "development").lower() == "production"
        if not self.enabled or not self.url or not self.api_key:
            if production:
                raise RuntimeError("Core banking reversal provider is not configured")
            return {"status": "NOT_CONFIGURED", "transaction_id": transaction_id}

        try:
            from .tls_client import mtls_client_kwargs
            async with httpx.AsyncClient(
                timeout=float(os.getenv("CORE_BANKING_TIMEOUT_SECONDS", "5")),
                **mtls_client_kwargs("CORE_BANKING"),
            ) as client:
                response = await client.post(
                    f"{self.url}/v1/reversals",
                    json={"transaction_id": transaction_id, "reason": reason},
                    headers={"Authorization": f"Bearer {self.api_key}"},
                )
                response.raise_for_status()
                data = response.json()
            if data.get("status") not in {"success", "accepted", "pending"}:
                raise RuntimeError("Core banking provider returned an unknown status")
            return data
        except Exception as exc:
            raise RuntimeError("Core banking reversal failed") from exc


core_adapter = CoreBankingAdapter()
