import secrets
import hashlib
import os
from datetime import datetime
from typing import Optional, List
from sqlmodel import SQLModel, Field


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
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


class APIKeyManager:
    """API Key Management with rotation support."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
    
    @staticmethod
    def hash_key(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()
    
    def create_key(
        self,
        name: str,
        tenant_id: Optional[str] = None,
        scopes: List[str] = None,
        rate_limit: int = 100,
        expires_days: Optional[int] = None
    ) -> dict:
        from sqlmodel import create_engine, Session
        engine = create_engine(self.db_url, echo=False)
        
        key_id = f"sk_{secrets.token_hex(8)}"
        full_key = f"{key_id}_{secrets.token_hex(24)}"
        
        expires_at = None
        if expires_days:
            from datetime import timedelta
            expires_at = (datetime.utcnow() + timedelta(days=expires_days)).isoformat()
        
        api_key = APIKey(
            key_id=key_id,
            key_hash=self.hash_key(full_key),
            name=name,
            tenant_id=tenant_id,
            scopes=",".join(scopes) if scopes else "read",
            rate_limit=rate_limit,
            expires_at=expires_at
        )
        
        with Session(engine) as session:
            session.add(api_key)
            session.commit()
        
        return {
            "key_id": key_id,
            "key": full_key,
            "name": name,
            "scopes": scopes or ["read"],
            "rate_limit": rate_limit,
            "expires_at": expires_at
        }
    
    def verify_key(self, key: str) -> Optional[dict]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        if not key.startswith("sk_"):
            return None
        
        parts = key.split("_", 1)
        if len(parts) != 2:
            return None
        
        key_id, key_part = parts
        full_key_hash = self.hash_key(f"{key_id}_{key_part}")
        
        with Session(engine) as session:
            api_key = session.exec(
                select(APIKey).where(APIKey.key_id == key_id)
            ).first()
            
            if not api_key:
                return None
            
            if not api_key.is_active:
                return None
            
            if api_key.expires_at:
                if datetime.fromisoformat(api_key.expires_at) < datetime.utcnow():
                    return None
            
            if api_key.key_hash != full_key_hash:
                return None
            
            api_key.last_used_at = datetime.utcnow().isoformat()
            session.commit()
            
            return {
                "key_id": api_key.key_id,
                "name": api_key.name,
                "tenant_id": api_key.tenant_id,
                "scopes": api_key.scopes.split(","),
                "rate_limit": api_key.rate_limit
            }
    
    def revoke_key(self, key_id: str) -> bool:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            api_key = session.exec(
                select(APIKey).where(APIKey.key_id == key_id)
            ).first()
            
            if api_key:
                api_key.is_active = False
                session.commit()
                return True
        
        return False
    
    def list_keys(self, tenant_id: Optional[str] = None) -> List[dict]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            query = select(APIKey)
            if tenant_id:
                query = query.where(APIKey.tenant_id == tenant_id)
            
            keys = session.exec(query).all()
            
            return [
                {
                    "key_id": k.key_id,
                    "name": k.name,
                    "scopes": k.scopes.split(","),
                    "is_active": k.is_active,
                    "expires_at": k.expires_at,
                    "last_used_at": k.last_used_at,
                    "created_at": k.created_at
                }
                for k in keys
            ]
    
    def rotate_key(self, key_id: str) -> Optional[dict]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            api_key = session.exec(
                select(APIKey).where(APIKey.key_id == key_id)
            ).first()
            
            if not api_key:
                return None
        
        return self.create_key(
            name=api_key.name,
            tenant_id=api_key.tenant_id,
            scopes=api_key.scopes.split(","),
            rate_limit=api_key.rate_limit
        )


api_key_manager = APIKeyManager()
