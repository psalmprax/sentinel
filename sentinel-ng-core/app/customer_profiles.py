"""Customer profiles (KYC data) for regulatory filings.

A complete goAML report needs the bank's own customer in full: account type and status, branch, opening date,
and the account holder's identity, address and occupation. A FinCEN SAR needs the subject's name, address,
date of birth and identification. SentinelNG doesn't hold KYC data itself; it reads it when a filing is built.

Two sources, checked in this order:
1. The profile table, which the bank can bulk-load with PUT /v1/admin/customer-profiles. Profiles are sealed
   with AES-256-GCM under CUSTOMER_DATA_KEYS: stored encrypted, and decrypted only while a filing is built.
2. The bank's core-banking facade (CORE_BANKING_URL): GET /customers/{account}/profile, returning the
   CustomerProfile JSON below.

Nothing is cached beyond the request that needed it.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import secrets
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Literal, Optional

from pydantic import BaseModel, Field as PField, field_validator
from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger("sentinel.customer_profiles")


# ───────────────────────────── the profile shape ─────────────────────────────

from .tenancy import by_account, account_key_index

class Address(BaseModel):
    line1: str = PField(min_length=1, max_length=200)
    city: str = PField(min_length=1, max_length=100)
    state: Optional[str] = PField(default=None, max_length=100)
    postcode: Optional[str] = PField(default=None, max_length=20)
    country: str = PField(min_length=2, max_length=2)                 # ISO 3166-1 alpha-2
    type: Literal["private", "business"] = "private"

    @field_validator("country")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.upper()


class Phone(BaseModel):
    number: str = PField(min_length=4, max_length=30)
    type: Literal["mobile", "landline"] = "mobile"
    country_prefix: Optional[str] = PField(default=None, max_length=5)


class Identification(BaseModel):
    type: Literal["passport", "national_id", "drivers_licence", "tax_id", "birth_certificate", "other"]
    number: str = PField(min_length=1, max_length=60)
    issue_country: str = PField(min_length=2, max_length=2)
    issue_date: Optional[str] = None                                    # YYYY-MM-DD
    expiry_date: Optional[str] = None


class Person(BaseModel):
    first_name: str = PField(min_length=1, max_length=100)
    middle_name: Optional[str] = PField(default=None, max_length=100)
    last_name: str = PField(min_length=1, max_length=100)
    gender: Optional[Literal["F", "M", "O"]] = None
    birth_date: Optional[str] = None                                    # YYYY-MM-DD
    nationality: Optional[str] = PField(default=None, min_length=2, max_length=2)
    residence: Optional[str] = PField(default=None, min_length=2, max_length=2)
    occupation: Optional[str] = PField(default=None, max_length=255)
    employer_name: Optional[str] = PField(default=None, max_length=255)
    email: Optional[str] = PField(default=None, max_length=255)
    tax_number: Optional[str] = PField(default=None, max_length=100)   # SSN/TIN where the regulator wants it
    phone: Optional[Phone] = None
    address: Optional[Address] = None
    identification: Optional[Identification] = None


class Entity(BaseModel):
    name: str = PField(min_length=1, max_length=255)
    legal_form: Literal["private_limited", "public_limited", "partnership", "sole_trader", "ngo", "government",
                        "other"] = "private_limited"
    incorporation_number: Optional[str] = PField(default=None, max_length=50)
    incorporation_country: str = PField(min_length=2, max_length=2)
    incorporation_date: Optional[str] = None
    business: str = PField(default="Not stated", max_length=255)        # nature of business
    tax_number: Optional[str] = PField(default=None, max_length=100)
    phone: Optional[Phone] = None
    address: Address
    directors: List[Person] = PField(default_factory=list, max_length=20)


class CustomerProfile(BaseModel):
    account: str = PField(min_length=1, max_length=128)
    account_name: Optional[str] = PField(default=None, max_length=255)
    account_type: Literal["personal", "business"]
    # The product, which is what goAML's "personal_account_type" codes describe
    product: Literal["current", "savings", "wallet", "card", "loan", "deposit", "other"] = "current"
    status: Literal["ACTIVE", "DORMANT", "INACTIVE", "FROZEN", "CLOSED"] = "ACTIVE"
    currency: Optional[str] = PField(default=None, min_length=3, max_length=3)
    branch: str = PField(default="Head office", max_length=255)
    opened: Optional[str] = None
    closed: Optional[str] = None
    client_number: Optional[str] = PField(default=None, max_length=30)
    iban: Optional[str] = PField(default=None, max_length=34)
    holder: Person | Entity
    signatories: List[Person] = PField(default_factory=list, max_length=10)   # defaults to the holder

    @property
    def is_person(self) -> bool:
        return isinstance(self.holder, Person)

    def account_persons(self) -> List[Person]:
        if self.signatories:
            return list(self.signatories)
        return [self.holder] if isinstance(self.holder, Person) else list(self.holder.directors[:1])


# ───────────────────────────── sealed storage ─────────────────────────────

class CustomerProfileRecord(SQLModel, table=True):
    __tablename__ = "customer_profile"
    __table_args__ = (account_key_index("customer_profile"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True, max_length=128)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    sealed: str                                             # "v1:<key id>:<base64 nonce|ciphertext>"
    source: str = Field(default="upload", max_length=32)
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ProfileKeyError(RuntimeError):
    pass


def _keys() -> Dict[str, bytes]:
    """CUSTOMER_DATA_KEYS="kid2:<base64 32 bytes>,kid1:<...>": the first seals, all can open (rotation)."""
    keys: Dict[str, bytes] = {}
    for part in (os.getenv("CUSTOMER_DATA_KEYS", "") or "").split(","):
        if ":" not in part:
            continue
        kid, b64 = part.strip().split(":", 1)
        try:
            raw = base64.b64decode(b64.strip(), validate=True)
        except (ValueError, TypeError):
            raise ProfileKeyError(f"CUSTOMER_DATA_KEYS entry {kid!r} is not base64")
        if len(raw) != 32:
            raise ProfileKeyError(f"CUSTOMER_DATA_KEYS entry {kid!r} must be 32 bytes (AES-256)")
        keys[kid.strip()] = raw
    return keys


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def seal(data: bytes) -> str:
    keys = _keys()
    if not keys:
        if _production():
            raise ProfileKeyError("CUSTOMER_DATA_KEYS is required to store customer profiles in production")
        return "plain:" + base64.b64encode(data).decode()       # development only
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    kid, key = next(iter(keys.items()))
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(key).encrypt(nonce, data, b"sentinel-customer-profile")
    return f"v1:{kid}:{base64.b64encode(nonce + sealed).decode()}"


def unseal(value: str) -> bytes:
    if value.startswith("plain:"):
        if _production():
            raise ProfileKeyError("An unencrypted profile was found in production; reload it with CUSTOMER_DATA_KEYS set")
        return base64.b64decode(value[6:])
    _, kid, b64 = value.split(":", 2)
    key = _keys().get(kid)
    if key is None:
        raise ProfileKeyError(f"No key {kid!r} in CUSTOMER_DATA_KEYS to open this profile")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = base64.b64decode(b64)
    return AESGCM(key).decrypt(raw[:12], raw[12:], b"sentinel-customer-profile")


def store(session: Session, profiles: Iterable[CustomerProfile], tenant_id: Optional[str] = None,
          source: str = "upload") -> int:
    count = 0
    for profile in profiles:
        record = by_account(session, CustomerProfileRecord, profile.account) or CustomerProfileRecord(account_id=profile.account,
                                                                                            sealed="")
        record.sealed = seal(profile.model_dump_json().encode())
        record.tenant_id, record.source = tenant_id, source
        record.updated_at = datetime.now(timezone.utc).isoformat()
        session.add(record)
        count += 1
    session.commit()
    return count


def stored(session: Session, account: str) -> Optional[CustomerProfile]:
    record = by_account(session, CustomerProfileRecord, account)
    if record is None:
        return None
    return CustomerProfile.model_validate_json(unseal(record.sealed))


def delete(session: Session, account: str) -> bool:
    record = by_account(session, CustomerProfileRecord, account)
    if record is None:
        return False
    session.delete(record)
    session.commit()
    return True


# ───────────────────────────── lookup ─────────────────────────────

async def profiles_for(session: Session, accounts: Iterable[str]) -> Dict[str, CustomerProfile]:
    """Profiles for the bank's own accounts in a filing: the table first, then the core-banking facade.
    Accounts with no profile are simply absent; the filing says which ones are incomplete."""
    from .integrations import core_banking

    found: Dict[str, CustomerProfile] = {}
    for account in dict.fromkeys(a for a in accounts if a):
        try:
            profile = stored(session, account)
        except (ProfileKeyError, ValueError) as exc:
            logger.error("[PROFILES] Stored profile for an account could not be read: %s", exc)
            profile = None
        if profile is None and core_banking.live:
            profile = await core_banking.profile(account)
        if profile is not None:
            found[account] = profile
    return found


def parse_core_profile(data: dict) -> Optional[CustomerProfile]:
    try:
        return CustomerProfile.model_validate(data)
    except ValueError as exc:
        logger.warning("[PROFILES] Core banking returned a profile that does not match the contract: %s",
                       str(exc)[:300])
        return None


def profile_json_schema() -> dict:
    return CustomerProfile.model_json_schema()


def dumps(profile: CustomerProfile) -> str:
    return json.dumps(profile.model_dump(), default=str)
