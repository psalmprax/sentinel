"""Outbound fraud notifications through a configured provider."""

from __future__ import annotations

import os

import httpx

from app.models import Action, RiskLevel


class NotificationService:
    def __init__(self):
        self.enabled = os.getenv("NOTIFICATIONS_ENABLED", "false").lower() == "true"
        self.url = os.getenv("NOTIFICATION_PROVIDER_URL", "").strip().rstrip("/")
        self.api_key = os.getenv("NOTIFICATION_PROVIDER_API_KEY", "").strip()

    async def _send(self, channel: str, recipient: str, message: str, subject: str = "") -> dict:
        production = os.getenv("ENV", "development").lower() == "production"
        if not self.enabled or not self.url or not self.api_key:
            if production:
                raise RuntimeError("Notification provider is not configured")
            return {"status": "NOT_CONFIGURED", "channel": channel}
        async with httpx.AsyncClient(timeout=float(os.getenv("NOTIFICATION_TIMEOUT_SECONDS", "5"))) as client:
            response = await client.post(
                f"{self.url}/messages",
                json={"channel": channel, "recipient": recipient, "message": message, "subject": subject},
                headers={"Authorization": f"Bearer {self.api_key}"},
            )
            response.raise_for_status()
            return response.json()

    async def send_sms(self, phone_number: str, message: str):
        return await self._send("sms", phone_number, message)

    async def send_email(self, email_address: str, subject: str, body: str):
        return await self._send("email", email_address, body, subject)

    async def dispatch_fraud_alert(self, account_id: str, risk_level: RiskLevel, action: Action,
                                   amount: float, location: str, phone_number: str | None = None,
                                   email_address: str | None = None):
        if not phone_number and not email_address:
            if os.getenv("ENV", "development").lower() == "production":
                raise RuntimeError("No customer notification recipient is configured")
            return {"status": "NO_RECIPIENT"}
        message = f"Sentinel fraud alert: action={action.value}, amount={amount}, location={location}"
        results = []
        if phone_number:
            results.append(await self.send_sms(phone_number, message))
        if email_address:
            results.append(await self.send_email(email_address, "Sentinel fraud alert", message))
        return {"status": "SENT", "deliveries": results}
