import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlmodel import Field, Session, SQLModel, select

from .database import engine


def _as_utc(value: str) -> datetime:
    """Keys created before 2.8 stored naive UTC times; newer ones carry +00:00."""
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class APIKey(SQLModel, table=True):
    __tablename__ = "api_key"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    key_id: str = Field(unique=True, index=True)
    key_hash: str
    name: str
    tenant_id: Optional[str] = None
    scopes: str = Field(default="read")
    rate_limit: int = Field(default=100)
    is_active: bool = Field(default=True)
    expires_at: Optional[str] = None
    last_used_at: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class APIKeyManager:
    """Managed API keys with scopes, expiry, revocation and rotation.

    Only a SHA-256 hash of each key is stored; the plaintext is returned exactly
    once, at creation or rotation time.
    """

    @staticmethod
    def hash_key(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()

    @staticmethod
    def _serialize(k: "APIKey") -> dict:
        return {
            "key_id": k.key_id,
            "name": k.name,
            "tenant_id": k.tenant_id,
            "scopes": [s for s in k.scopes.split(",") if s],
            "rate_limit": k.rate_limit,
            "is_active": k.is_active,
            "expires_at": k.expires_at,
            "last_used_at": k.last_used_at,
            "created_at": k.created_at,
        }

    def create_key(
        self,
        name: str,
        tenant_id: Optional[str] = None,
        scopes: Optional[List[str]] = None,
        rate_limit: int = 100,
        expires_days: Optional[int] = None,
    ) -> dict:
        from .tenancy import NO_BANK

        if tenant_id == NO_BANK:
            raise ValueError(f"'{NO_BANK}' is reserved (it selects data that belongs to no bank)")
        key_id = f"sk_{secrets.token_hex(8)}"
        full_key = f"{key_id}_{secrets.token_hex(24)}"
        scopes = [s.strip() for s in (scopes or ["read"]) if s and s.strip()] or ["read"]
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(days=expires_days)).isoformat() if expires_days else None
        )
        api_key = APIKey(
            key_id=key_id,
            key_hash=self.hash_key(full_key),
            name=name,
            tenant_id=tenant_id,
            scopes=",".join(scopes),
            rate_limit=rate_limit,
            expires_at=expires_at,
        )
        with Session(engine) as session:
            session.add(api_key)
            session.commit()
        return {
            "key_id": key_id,
            "key": full_key,
            "name": name,
            "tenant_id": tenant_id,
            "scopes": scopes,
            "rate_limit": rate_limit,
            "expires_at": expires_at,
        }

    def verify_key(self, key: str) -> Optional[dict]:
        # Format: sk_<16 hex>_<48 hex>
        if not key or not key.startswith("sk_") or key.count("_") < 2:
            return None
        key_id = "_".join(key.split("_", 2)[:2])
        with Session(engine) as session:
            api_key = session.exec(select(APIKey).where(APIKey.key_id == key_id)).first()
            if not api_key or not api_key.is_active:
                return None
            if api_key.expires_at and _as_utc(api_key.expires_at) < datetime.now(timezone.utc):
                return None
            if not hmac.compare_digest(api_key.key_hash, self.hash_key(key)):
                return None
            api_key.last_used_at = datetime.now(timezone.utc).isoformat()
            session.add(api_key)
            session.commit()
            return {
                "key_id": api_key.key_id,
                "name": api_key.name,
                "tenant_id": api_key.tenant_id,
                "scopes": api_key.scopes.split(","),
                "rate_limit": api_key.rate_limit,
            }

    def revoke_key(self, key_id: str) -> bool:
        with Session(engine) as session:
            api_key = session.exec(select(APIKey).where(APIKey.key_id == key_id)).first()
            if not api_key:
                return False
            api_key.is_active = False
            session.add(api_key)
            session.commit()
        self._invalidate_auth_cache()
        return True

    @staticmethod
    def _invalidate_auth_cache() -> None:
        """Revocation and rotation take effect at once in this process, whatever the cache TTL."""
        from .security import invalidate_key_cache

        invalidate_key_cache()

    def list_keys(self, tenant_id: Optional[str] = None) -> List[dict]:
        with Session(engine) as session:
            query = select(APIKey).order_by(APIKey.created_at.desc())
            if tenant_id:
                query = query.where(APIKey.tenant_id == tenant_id)
            return [self._serialize(k) for k in session.exec(query).all()]

    def rotate_key(self, key_id: str) -> Optional[dict]:
        """Issue a replacement key with the same settings and revoke the old one."""
        with Session(engine) as session:
            old = session.exec(select(APIKey).where(APIKey.key_id == key_id)).first()
            if not old or not old.is_active:
                return None
            settings = dict(
                name=old.name,
                tenant_id=old.tenant_id,
                scopes=old.scopes.split(","),
                rate_limit=old.rate_limit,
            )
        new_key = self.create_key(**settings)
        self.revoke_key(key_id)
        new_key["rotated_from"] = key_id
        return new_key


api_key_manager = APIKeyManager()
