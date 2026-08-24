import os
import secrets
import hashlib
import time
import json
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any
from sqlmodel import SQLModel, Field
from enum import Enum


class OAuthProvider(str, Enum):
    GOOGLE = "google"
    MICROSOFT = "microsoft"
    CUSTOM = "custom"


class OAuthClient(SQLModel, table=True):
    __tablename__ = "oauth_client"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    client_id: str = Field(unique=True, index=True)
    client_secret_hash: str
    name: str
    tenant_id: Optional[str] = None
    redirect_uris: str = Field(default="[]")
    scopes: str = Field(default="read,write")
    grant_types: str = Field(default="authorization_code,client_credentials")
    is_active: bool = Field(default=True)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None


class OAuthAccessToken(SQLModel, table=True):
    __tablename__ = "oauth_access_token"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    access_token: str = Field(unique=True, index=True)
    refresh_token: Optional[str] = Field(default=None, unique=True)
    client_id: str
    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    scopes: str = Field(default="read")
    expires_at: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AuthorizationCode(SQLModel, table=True):
    __tablename__ = "oauth_authorization_code"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    code: str = Field(unique=True, index=True)
    client_id: str
    redirect_uri: str
    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    scopes: str = Field(default="read")
    expires_at: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class OAuth2Service:
    """OAuth2/OIDC provider for bank integrations."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        self.secret_key = os.getenv("JWT_SECRET", secrets.token_hex(32))
    
    @staticmethod
    def hash_secret(secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()
    
    def create_client(
        self,
        name: str,
        redirect_uris: List[str],
        scopes: List[str] = None,
        grant_types: List[str] = None,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        from sqlmodel import create_engine, Session
        engine = create_engine(self.db_url, echo=False)
        
        client_id = secrets.token_urlsafe(16)
        client_secret = secrets.token_urlsafe(32)
        
        oauth_client = OAuthClient(
            client_id=client_id,
            client_secret_hash=self.hash_secret(client_secret),
            name=name,
            redirect_uris=json.dumps(redirect_uris),
            scopes=",".join(scopes or ["read"]),
            grant_types=",".join(grant_types or ["authorization_code"]),
            tenant_id=tenant_id
        )
        
        with Session(engine) as session:
            session.add(oauth_client)
            session.commit()
        
        return {
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uris": redirect_uris,
            "scopes": scopes or ["read"]
        }
    
    def authorize(
        self,
        client_id: str,
        redirect_uri: str,
        response_type: str,
        scope: str,
        state: str,
        user_id: str,
        tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            client = session.exec(
                select(OAuthClient).where(OAuthClient.client_id == client_id)
            ).first()
            
            if not client or not client.is_active:
                return {"error": "invalid_client"}
            
            try:
                registered_redirect_uris = json.loads(client.redirect_uris)
            except (TypeError, json.JSONDecodeError):
                return {"error": "invalid_client_metadata"}
            if redirect_uri not in registered_redirect_uris:
                return {"error": "invalid_redirect_uri"}
            
            code = secrets.token_urlsafe(32)
            expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
            
            auth_code = AuthorizationCode(
                code=code,
                client_id=client_id,
                redirect_uri=redirect_uri,
                tenant_id=tenant_id,
                user_id=user_id,
                scopes=scope,
                expires_at=expires
            )
            
            session.add(auth_code)
            session.commit()
        
        return {
            "code": code,
            "state": state
        }
    
    def token(
        self,
        grant_type: str,
        code: Optional[str] = None,
        refresh_token: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        redirect_uri: Optional[str] = None
    ) -> Dict[str, Any]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        if not client_id or not client_secret:
            return {"error": "invalid_client"}
        
        with Session(engine) as session:
            client = session.exec(
                select(OAuthClient).where(OAuthClient.client_id == client_id)
            ).first()
            
            if not client or not client.is_active:
                return {"error": "invalid_client"}
            
            if self.hash_secret(client_secret) != client.client_secret_hash:
                return {"error": "invalid_client"}
        
        if grant_type == "authorization_code":
            if not code or not redirect_uri:
                return {"error": "invalid_request"}
            
            with Session(engine) as session:
                auth_code = session.exec(
                    select(AuthorizationCode).where(AuthorizationCode.code == code)
                ).first()
                
                if not auth_code:
                    return {"error": "invalid_grant"}
                
                if datetime.fromisoformat(auth_code.expires_at) < datetime.now(timezone.utc):
                    return {"error": "invalid_grant"}
                
                if auth_code.redirect_uri != redirect_uri:
                    return {"invalid_grant": "redirect_uri mismatch"}
                
                access_token = secrets.token_urlsafe(32)
                refresh = secrets.token_urlsafe(32)
                expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
                
                token_entry = OAuthAccessToken(
                    access_token=access_token,
                    refresh_token=refresh,
                    client_id=client_id,
                    tenant_id=auth_code.tenant_id,
                    user_id=auth_code.user_id,
                    scopes=auth_code.scopes,
                    expires_at=expires
                )
                
                session.delete(auth_code)
                session.add(token_entry)
                session.commit()
            
            return {
                "access_token": access_token,
                "refresh_token": refresh,
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": auth_code.scopes
            }
        
        elif grant_type == "client_credentials":
            access_token = secrets.token_urlsafe(32)
            expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            
            with Session(engine) as session:
                token_entry = OAuthAccessToken(
                    access_token=access_token,
                    client_id=client_id,
                    tenant_id=client.tenant_id,
                    scopes=client.scopes,
                    expires_at=expires
                )
                session.add(token_entry)
                session.commit()
            
            return {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": client.scopes
            }
        
        elif grant_type == "refresh_token":
            if not refresh_token:
                return {"error": "invalid_request"}
            
            with Session(engine) as session:
                old_token = session.exec(
                    select(OAuthAccessToken).where(
                        OAuthAccessToken.refresh_token == refresh_token
                    ).where(OAuthAccessToken.client_id == client_id)
                ).first()
                
                if not old_token:
                    return {"error": "invalid_grant"}
                
                access_token = secrets.token_urlsafe(32)
                new_refresh = secrets.token_urlsafe(32)
                expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
                
                old_token.access_token = access_token
                old_token.refresh_token = new_refresh
                old_token.expires_at = expires
                session.commit()
            
            return {
                "access_token": access_token,
                "refresh_token": new_refresh,
                "token_type": "Bearer",
                "expires_in": 3600
            }
        
        return {"error": "unsupported_grant_type"}
    
    def validate_token(self, access_token: str) -> Optional[Dict[str, Any]]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            token = session.exec(
                select(OAuthAccessToken).where(
                    OAuthAccessToken.access_token == access_token
                )
            ).first()
            
            if not token:
                return None
            
            if datetime.fromisoformat(token.expires_at) < datetime.now(timezone.utc):
                return None
            
            return {
                "client_id": token.client_id,
                "tenant_id": token.tenant_id,
                "user_id": token.user_id,
                "scopes": token.scopes.split(",")
            }
    
    def revoke_token(self, token: str) -> bool:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            token_entry = session.exec(
                select(OAuthAccessToken).where(
                    (OAuthAccessToken.access_token == token) |
                    (OAuthAccessToken.refresh_token == token)
                )
            ).first()
            
            if token_entry:
                session.delete(token_entry)
                session.commit()
                return True
        
        return False


oauth2_service = OAuth2Service()
