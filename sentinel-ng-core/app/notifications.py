import logging
from app.models import RiskLevel, Action

logger = logging.getLogger("sentinel.notifications")

class NotificationService:
    def __init__(self):
        pass

    async def send_sms(self, phone_number: str, message: str):
        """
        Mocks sending an SMS via Twilio or SNS.
        """
        logger.info(f"[SMS OUTBOUND -> {phone_number}]: {message}")
        # In production: await twilio_client.messages.create(...)

    async def send_email(self, email_address: str, subject: str, body: str):
        """
        Mocks sending an Email via SendGrid or SES.
        """
        logger.info(f"[EMAIL OUTBOUND -> {email_address} | {subject}]:\n{body}")
        # In production: await sendgrid_client.send(...)

    async def dispatch_fraud_alert(self, account_id: str, risk_level: RiskLevel, action: Action, amount: float, location: str):
        """
        Determines the appropriate communication channel and message based on risk severity.
        """
        # Mock lookup: in production these come from the user database
        mock_phone = "+1555019999"
        mock_email = f"{account_id}@mail.sentinel.internal"

        if action == Action.BLOCK:
            msg = f"URGENT: Sentinel blocked a highly suspicious transaction of {amount} near {location}. If this was not you, please secure your account immediately."
            await self.send_sms(mock_phone, msg)
            await self.send_email(
                mock_email, 
                "Security Alert: Transaction Blocked", 
                msg + "\n\nLog into your Sentinel Dashboard to review the details."
            )
            
        elif action == Action.MFA or action == Action.REVIEW:
            msg = f"Sentinel Alert: We intercepted an unusual transaction of {amount}. Please open your app to authorize or decline."
            await self.send_sms(mock_phone, msg)
            
        elif action == Action.FREEZE:
            msg = "CRITICAL: Your account has been temporarily FROZEN due to detected compromise. Please contact support."
            await self.send_sms(mock_phone, msg)
            await self.send_email(mock_email, "Account Frozen", msg)
