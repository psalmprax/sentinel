"""
Mobile SDK Integration Hooks
Server-side endpoints and utilities for bank mobile app integration.

Provides:
- Device registration and fingerprinting
- Push notification token management
- Session management for mobile auth
- SDK configuration endpoint
- Transaction signing verification
"""
import hashlib
import secrets
import hmac
import os
import time
import logging
from typing import Optional, Dict, List
from datetime import datetime, timedelta, timezone

import httpx

logger = logging.getLogger("sentinel.mobile")

PUSH_PROVIDER_URL = os.getenv("PUSH_PROVIDER_URL", "").strip().rstrip("/")
PUSH_PROVIDER_API_KEY = os.getenv("PUSH_PROVIDER_API_KEY", "")
PUSH_PROVIDER_TIMEOUT = float(os.getenv("PUSH_PROVIDER_TIMEOUT_SECONDS", "3"))


class MobileSession:
    """Represents an authenticated mobile banking session."""

    def __init__(self, session_id: str, account_id: str, device_id: str):
        self.session_id = session_id
        self.account_id = account_id
        self.device_id = device_id
        self.created_at = time.time()
        self.last_active = time.time()
        self.is_active = True
        self.biometric_verified = False
        self.push_token: Optional[str] = None
        self.app_version: str = ""
        self.os_type: str = ""  # android/ios
        self.os_version: str = ""

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "account_id": self.account_id,
            "device_id": self.device_id,
            "is_active": self.is_active,
            "biometric_verified": self.biometric_verified,
            "session_age_seconds": int(time.time() - self.created_at),
            "last_active_seconds_ago": int(time.time() - self.last_active),
        }


class MobileSDKService:
    """
    Server-side service for mobile banking SDK integration.
    
    Integration Flow:
    1. Mobile app registers device via POST /v1/mobile/register
    2. App retrieves SDK config via GET /v1/mobile/config
    3. On each transaction, app sends device fingerprint + transaction data
    4. Server validates device, checks session, scores transaction
    5. Push notification sent for high-risk alerts
    """

    SDK_VERSION = "2.0.0"
    SESSION_TTL_HOURS = 24
    MAX_SESSIONS_PER_ACCOUNT = 5

    def __init__(self):
        self.sessions: Dict[str, MobileSession] = {}
        self.registered_devices: Dict[str, dict] = {}  # device_id → registration
        self.push_tokens: Dict[str, str] = {}  # account_id → push_token
        self.stats = {"registrations": 0, "sessions_created": 0, "push_sent": 0}

    def get_sdk_config(self) -> dict:
        """
        Returns SDK configuration for mobile app initialization.
        Called once on app startup.
        """
        return {
            "sdk_version": self.SDK_VERSION,
            "api_base_url": "/v1",
            "websocket_url": "/ws/alerts",
            "features": {
                "biometric_auth": True,
                "device_fingerprint_v2": False,   # not implemented server-side
                "push_notifications": True,
                "transaction_signing": True,
                "offline_mode": False,
            },
            "fingerprint_config": {
                "collect_canvas": True,
                "collect_audio": True,
                "collect_webgl": True,
                "collect_fonts": False,  # Performance-heavy on mobile
                "send_interval_minutes": 30,
            },
            "security": {
                "pin_required": True,
                "biometric_required_above_ngn": 100000,
                "session_timeout_minutes": 30,
                "max_failed_attempts": 5,
            },
            "scoring": {
                "risk_thresholds": {
                    "auto_approve_below": 15,
                    "require_biometric_above": 50,
                    "block_above": 85,
                },
            },
        }

    def register_device(self, account_id: str, device_id: str,
                         push_token: Optional[str] = None,
                         app_version: str = "", os_type: str = "",
                         os_version: str = "") -> dict:
        """Register a mobile device for an account."""
        device_hash = hashlib.sha256(device_id.encode()).hexdigest()[:16]

        self.registered_devices[device_hash] = {
            "account_id": account_id,
            "device_id": device_hash,
            "raw_device_id_hash": hashlib.sha256(device_id.encode()).hexdigest(),
            "app_version": app_version,
            "os_type": os_type,
            "os_version": os_version,
            "registered_at": datetime.now(timezone.utc).isoformat(),
        }

        if push_token:
            self.push_tokens[account_id] = push_token

        self.stats["registrations"] += 1
        logger.info(f"[MOBILE] Device registered for {account_id}: {os_type} {os_version}")

        return {
            "status": "registered",
            "device_hash": device_hash,
            "sdk_config": self.get_sdk_config(),
        }

    def create_session(self, account_id: str, device_id: str,
                        biometric_verified: bool = False) -> dict:
        """Create a new mobile session after authentication."""
        session_id = secrets.token_hex(16)  # unguessable (a hash of account, device and time is not)

        session = MobileSession(session_id, account_id, device_id)
        session.biometric_verified = biometric_verified

        # Enforce max sessions per account
        account_sessions = [
            s for s in self.sessions.values()
            if s.account_id == account_id and s.is_active
        ]
        if len(account_sessions) >= self.MAX_SESSIONS_PER_ACCOUNT:
            oldest = min(account_sessions, key=lambda s: s.created_at)
            oldest.is_active = False

        self.sessions[session_id] = session
        self.stats["sessions_created"] += 1

        return {
            "session_id": session_id,
            "expires_at": datetime.now(timezone.utc) + timedelta(hours=self.SESSION_TTL_HOURS),
            "biometric_verified": biometric_verified,
        }

    def validate_session(self, session_id: str) -> dict:
        """Validate a mobile session is active and not expired."""
        session = self.sessions.get(session_id)
        if not session:
            return {"valid": False, "reason": "Session not found"}

        if not session.is_active:
            return {"valid": False, "reason": "Session deactivated"}

        age_hours = (time.time() - session.created_at) / 3600
        if age_hours > self.SESSION_TTL_HOURS:
            session.is_active = False
            return {"valid": False, "reason": "Session expired"}

        session.last_active = time.time()
        return {"valid": True, "session": session.to_dict()}

    def verify_transaction_signature(self, transaction_data: str,
                                      signature: str, device_id: str) -> dict:
        """
        Verify a transaction was signed by the registered device.
        The mobile SDK signs each transaction with a device-specific key.
        """
        device_hash = hashlib.sha256(device_id.encode()).hexdigest()[:16]
        device = self.registered_devices.get(device_hash)

        if not device:
            return {"verified": False, "reason": "Device not registered"}

        # Verify HMAC signature (device uses raw_device_id_hash as key)
        expected = hmac.new(
            device["raw_device_id_hash"].encode(),
            transaction_data.encode(),
            hashlib.sha256
        ).hexdigest()

        is_valid = hmac.compare_digest(signature, expected)

        return {
            "verified": is_valid,
            "device_hash": device_hash,
            "account_id": device["account_id"],
        }

    def send_push_alert(self, account_id: str, alert_type: str,
                         message: str, transaction_id: str = "") -> dict:
        """
        Deliver a push notification for a mobile device via the configured
        FCM/APNS-compatible provider. Fails closed: without a registered push
        token or a configured provider the result reports sent=False with an
        explicit reason — never a fabricated delivery confirmation.
        """
        push_token = self.push_tokens.get(account_id)

        if not push_token:
            return {"sent": False, "reason": "NO_PUSH_TOKEN_REGISTERED"}

        if not PUSH_PROVIDER_URL or not PUSH_PROVIDER_API_KEY:
            return {"sent": False, "reason": "PUSH_PROVIDER_NOT_CONFIGURED"}

        payload = {
            "to": push_token,
            "notification": {
                "title": f"SentinelNG: {alert_type}",
                "body": message,
            },
            "data": {
                "alert_type": alert_type,
                "transaction_id": transaction_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        }

        try:
            with httpx.Client(timeout=PUSH_PROVIDER_TIMEOUT) as client:
                response = client.post(
                    f"{PUSH_PROVIDER_URL}/send",
                    json=payload,
                    headers={"Authorization": f"Bearer {PUSH_PROVIDER_API_KEY}"},
                )
        except Exception as exc:
            logger.error("[MOBILE] Push provider unreachable for %s: %s", account_id, exc)
            return {"sent": False, "reason": "PUSH_PROVIDER_UNREACHABLE"}

        if response.status_code not in (200, 201):
            logger.warning(
                "[MOBILE] Push provider rejected notification for %s: HTTP %s",
                account_id, response.status_code,
            )
            return {"sent": False, "reason": f"PUSH_PROVIDER_ERROR_{response.status_code}"}

        self.stats["push_sent"] += 1
        logger.info(f"[MOBILE] Push sent to {account_id}: {alert_type}")

        return {"sent": True, "provider_message_id": response.json().get("message_id")}

    def get_stats(self) -> dict:
        active_sessions = sum(1 for s in self.sessions.values() if s.is_active)
        return {
            **self.stats,
            "active_sessions": active_sessions,
            "registered_devices": len(self.registered_devices),
            "push_tokens": len(self.push_tokens),
        }


# Singleton
mobile_sdk = MobileSDKService()
