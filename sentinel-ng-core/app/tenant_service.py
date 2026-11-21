"""
Tenant Service - Multi-bank API Gateway Middleware
Handles bank identification and tenant isolation for the SentinelNG platform.
"""
import hashlib
import secrets
from typing import Optional
from fastapi import Header, HTTPException, Depends, Request
from sqlmodel import Session, select
from .database import get_session
from .multi_tenant import Bank, BankAPIKey


class TenantContext:
    """Holds the current bank/tenant context for the request."""
    def __init__(self, bank_id: int, bank_code: str, bank_name: str, is_federated: bool):
        self.bank_id = bank_id
        self.bank_code = bank_code
        self.bank_name = bank_name
        self.is_federated = is_federated


async def get_current_bank(
    x_sentinel_key: Optional[str] = Header(None, alias="X-Sentinel-Key"),
    x_bank_code: Optional[str] = Header(None, alias="X-Bank-Code"),
    session: Session = Depends(get_session)
) -> TenantContext:
    """
    Extracts and validates the bank from the API key.
    Supports both single-bank and multi-bank deployments.
    """
    if not x_sentinel_key:
        raise HTTPException(status_code=401, detail="Missing X-Sentinel-Key header")
    
    # Hash the provided key
    key_hash = hashlib.sha256(x_sentinel_key.encode()).hexdigest()
    
    # Look up the API key
    statement = select(BankAPIKey).where(BankAPIKey.key_hash == key_hash)
    api_key_record = session.exec(statement).first()
    
    if not api_key_record or not api_key_record.is_active:
        raise HTTPException(status_code=403, detail="Invalid or inactive API key")
    
    # Check expiration
    if api_key_record.expires_at:
        from datetime import datetime, timezone
        if datetime.fromisoformat(api_key_record.expires_at) < datetime.now(timezone.utc):
            raise HTTPException(status_code=403, detail="API key has expired")
    
    # Get the bank details
    bank = session.get(Bank, api_key_record.bank_id)
    if not bank:
        raise HTTPException(status_code=403, detail="Bank not found")
    
    if bank.status != "ACTIVE":
        raise HTTPException(status_code=403, detail=f"Bank is not active: {bank.status}")
    
    return TenantContext(
        bank_id=bank.id,
        bank_code=bank.bank_code,
        bank_name=bank.bank_name,
        is_federated=bank.is_federation_enabled
    )


async def get_optional_bank(
    x_sentinel_key: Optional[str] = Header(None, alias="X-Sentinel-Key"),
    session: Session = Depends(get_session)
) -> Optional[TenantContext]:
    """
    Optional bank context - returns None if no key provided (single-bank mode).
    """
    if not x_sentinel_key:
        return None
    
    try:
        return await get_current_bank(x_sentinel_key, session=session)
    except HTTPException:
        return None


def generate_api_key() -> tuple[str, str]:
    """
    Generates a new secure API key.
    Returns (full_key, hashed_key_for_storage).
    """
    full_key = f"sk_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(full_key.encode()).hexdigest()
    return full_key, key_hash
