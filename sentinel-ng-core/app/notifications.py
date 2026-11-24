"""Customer fraud alerts over SMS and email, through the live gateways in ``integrations``."""
import logging
from typing import Any, Dict, Optional

from sqlmodel import Session

from .integrations import CircuitOpenError, ProviderError, core_banking, email_gateway, sms_gateway
from .models import Action, RiskLevel

logger = logging.getLogger("sentinel.notifications")


class NotificationService:
    async def send_sms(self, phone_number: str, message: str) -> Dict[str, Any]:
        return await sms_gateway.send(phone_number, message)

    async def send_email(self, email_address: str, subject: str, body: str) -> Dict[str, Any]:
        return await email_gateway.send(email_address, subject, body)

    @staticmethod
    def _channels_enabled() -> Dict[str, bool]:
        try:
            from .database import engine
            from .rules_engine import rules_provider

            with Session(engine) as session:
                rules = rules_provider.get(session)
            return {"sms": bool(rules.get("notification_sms_enabled", True)),
                    "email": bool(rules.get("notification_email_enabled", True))}
        except Exception:
            return {"sms": True, "email": True}

    async def dispatch_fraud_alert(self, account_id: str, risk_level: Optional[RiskLevel], action: Action,
                                   amount: float, location: str, phone_number: Optional[str] = None,
                                   email_address: Optional[str] = None,
                                   currency: Optional[str] = None) -> Dict[str, Any]:
        """Tell the account holder about a frozen or held payment (amount in ``currency``, default the
        reporting currency).

        Contact details are the ones passed in, or else core banking's. Without them nothing is
        sent (we never guess a number).
        """
        if action not in (Action.FREEZE, Action.MFA, Action.REVIEW):
            return {"sent": False, "reason": "no customer alert needed"}
        contact = ({"phone": phone_number, "email": email_address} if (phone_number or email_address)
                   else await core_banking.contact(account_id))
        if not contact:
            logger.info("No contact details on file for %s; customer alert not sent", account_id)
            return {"sent": False, "reason": "no contact details (core banking not connected or no record)"}

        from .fx import money

        amount_text = money(amount, currency, 2)
        if action == Action.FREEZE:
            msg = (f"Your bank stopped a payment of {amount_text} and paused outgoing transfers to protect you. "
                   "If you did not make it, call the number on your card. We will never ask for your PIN or OTP.")
            subject = "We stopped a payment from your account"
        else:
            msg = (f"Your bank is holding a payment of {amount_text} for a security check. Open your banking app "
                   "to approve or cancel it. We will never ask for your PIN or OTP.")
            subject = "Please confirm a payment"

        channels, results = self._channels_enabled(), {}
        for name, enabled, target, send in (
            ("sms", channels["sms"], contact.get("phone"), lambda t: self.send_sms(t, msg)),
            ("email", channels["email"] and action == Action.FREEZE, contact.get("email"),
             lambda t: self.send_email(t, subject, msg)),
        ):
            if not enabled or not target:
                continue
            try:
                results[name] = await send(target)
            except (ProviderError, CircuitOpenError) as exc:
                logger.error("Customer %s alert for %s failed: %s", name, account_id, exc)
                results[name] = {"error": str(exc)}
        return {"sent": any("error" not in r for r in results.values()), "channels": results}
