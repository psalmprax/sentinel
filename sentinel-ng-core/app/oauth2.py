"""OAuth2 for bank integrations: client credentials, authorization code and refresh tokens.

Security properties:

* Client secrets, access tokens, refresh tokens and authorization codes are stored only as
  SHA-256 digests. They are 256-bit random values, so a plain digest is enough, and a copy
  of the database holds no usable credential.
* A client can only use the grant types it was registered for, and can never receive a
  scope it was not granted at registration (requested scopes are intersected with them).
* Authorization codes are single use and short lived; a code presented twice, or with the
  wrong redirect URI, is consumed and refused.
* Refresh tokens rotate on use and expire (OAUTH_REFRESH_TOKEN_DAYS); access tokens last
  OAUTH_ACCESS_TOKEN_SECONDS. Deactivating a client stops its tokens at once.
* Revocation (RFC 7009) clears the verified-token cache in this process.
"""
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from sqlalchemy import delete, or_
from sqlmodel import Field, Session, SQLModel, select

from .database import engine

ACCESS_TOKEN_SECONDS = int(os.getenv("OAUTH_ACCESS_TOKEN_SECONDS", "3600"))
REFRESH_TOKEN_DAYS = int(os.getenv("OAUTH_REFRESH_TOKEN_DAYS", "30"))
CODE_SECONDS = 600
SUPPORTED_GRANTS = ("client_credentials", "authorization_code", "refresh_token")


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
    scopes: str = Field(default="read")
    grant_types: str = Field(default="client_credentials")
    is_active: bool = Field(default=True)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None


class OAuthAccessToken(SQLModel, table=True):
    """``access_token`` and ``refresh_token`` hold SHA-256 digests, never the tokens."""
    __tablename__ = "oauth_access_token"

    id: Optional[int] = Field(default=None, primary_key=True)
    access_token: str = Field(unique=True, index=True)
    refresh_token: Optional[str] = Field(default=None, unique=True)
    client_id: str
    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    scopes: str = Field(default="read")
    expires_at: str
    refresh_expires_at: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AuthorizationCode(SQLModel, table=True):
    """``code`` holds the SHA-256 digest of the code."""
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


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _expired(iso: Optional[str]) -> bool:
    if not iso:
        return False
    try:
        when = datetime.fromisoformat(iso)
    except ValueError:
        return True
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)) < _now()


def _split(value: Optional[str]) -> List[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


class OAuth2Service:
    """OAuth2 provider for bank integrations."""

    @staticmethod
    def hash_secret(secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()

    # ─── Clients ───

    def create_client(self, name: str, redirect_uris: List[str], scopes: List[str] = None,
                      grant_types: List[str] = None, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        grants = [g for g in (grant_types or ["client_credentials"]) if g]
        unknown = [g for g in grants if g not in SUPPORTED_GRANTS]
        if unknown:
            raise ValueError(f"Unsupported grant types: {', '.join(unknown)}")
        if "authorization_code" in grants and not redirect_uris:
            raise ValueError("The authorization_code grant needs at least one redirect URI")
        client_id = secrets.token_urlsafe(16)
        client_secret = secrets.token_urlsafe(32)
        granted = [s for s in (scopes or ["read"]) if s]
        with Session(engine) as session:
            session.add(OAuthClient(client_id=client_id, client_secret_hash=self.hash_secret(client_secret),
                                    name=name, redirect_uris=json.dumps(redirect_uris or []),
                                    scopes=",".join(granted), grant_types=",".join(grants), tenant_id=tenant_id))
            session.commit()
        return {"client_id": client_id, "client_secret": client_secret, "redirect_uris": redirect_uris or [],
                "scopes": granted, "grant_types": grants, "tenant_id": tenant_id}

    def deactivate_client(self, client_id: str) -> bool:
        with Session(engine) as session:
            client = session.exec(select(OAuthClient).where(OAuthClient.client_id == client_id)).first()
            if not client:
                return False
            client.is_active = False
            session.add(client)
            session.execute(delete(OAuthAccessToken).where(OAuthAccessToken.client_id == client_id))
            session.commit()
        self._clear_cache()
        return True

    def _authenticate_client(self, session: Session, client_id: Optional[str],
                             client_secret: Optional[str]) -> Optional[OAuthClient]:
        if not client_id or not client_secret:
            return None
        client = session.exec(select(OAuthClient).where(OAuthClient.client_id == client_id)).first()
        if not client or not client.is_active or _expired(client.expires_at):
            # Hash anyway so an unknown client takes as long as a wrong secret.
            secrets.compare_digest(self.hash_secret(client_secret), "0" * 64)
            return None
        if not secrets.compare_digest(self.hash_secret(client_secret), client.client_secret_hash):
            return None
        return client

    # ─── Authorization code ───

    def authorize(self, client_id: str, redirect_uri: str, response_type: str, scope: str, state: str,
                  user_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        if response_type != "code":
            return {"error": "unsupported_response_type"}
        with Session(engine) as session:
            client = session.exec(select(OAuthClient).where(OAuthClient.client_id == client_id)).first()
            if not client or not client.is_active:
                return {"error": "invalid_client"}
            if "authorization_code" not in _split(client.grant_types):
                return {"error": "unauthorized_client"}
            try:
                registered = json.loads(client.redirect_uris)
            except (TypeError, json.JSONDecodeError):
                return {"error": "invalid_client_metadata"}
            if redirect_uri not in registered:  # exact match only
                return {"error": "invalid_redirect_uri"}
            allowed = set(_split(client.scopes))
            requested = _split(scope) or sorted(allowed)
            if not set(requested) <= allowed:
                return {"error": "invalid_scope"}
            code = secrets.token_urlsafe(32)
            session.add(AuthorizationCode(code=self.hash_secret(code), client_id=client_id, redirect_uri=redirect_uri,
                                          tenant_id=client.tenant_id or tenant_id, user_id=user_id,
                                          scopes=",".join(requested),
                                          expires_at=(_now() + timedelta(seconds=CODE_SECONDS)).isoformat()))
            session.commit()
        return {"code": code, "state": state}

    # ─── Token endpoint ───

    def _issue(self, session: Session, client_id: str, tenant_id: Optional[str], user_id: Optional[str],
               scopes: List[str], with_refresh: bool) -> Dict[str, Any]:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32) if with_refresh else None
        # Housekeeping: this client's expired access tokens without a live refresh token.
        now_iso = _now().isoformat()
        session.execute(delete(OAuthAccessToken).where(
            OAuthAccessToken.client_id == client_id, OAuthAccessToken.expires_at < now_iso,
            or_(OAuthAccessToken.refresh_token.is_(None), OAuthAccessToken.refresh_expires_at < now_iso)))
        session.add(OAuthAccessToken(
            access_token=self.hash_secret(access), refresh_token=self.hash_secret(refresh) if refresh else None,
            client_id=client_id, tenant_id=tenant_id, user_id=user_id, scopes=",".join(scopes),
            expires_at=(_now() + timedelta(seconds=ACCESS_TOKEN_SECONDS)).isoformat(),
            refresh_expires_at=(_now() + timedelta(days=REFRESH_TOKEN_DAYS)).isoformat() if refresh else None))
        session.commit()
        body = {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TOKEN_SECONDS,
                "scope": " ".join(scopes)}
        if refresh:
            body["refresh_token"] = refresh
        return body

    def token(self, grant_type: str, code: Optional[str] = None, refresh_token: Optional[str] = None,
              client_id: Optional[str] = None, client_secret: Optional[str] = None,
              redirect_uri: Optional[str] = None, scope: Optional[str] = None) -> Dict[str, Any]:
        with Session(engine) as session:
            client = self._authenticate_client(session, client_id, client_secret)
            if client is None:
                return {"error": "invalid_client"}
            if grant_type not in SUPPORTED_GRANTS:
                return {"error": "unsupported_grant_type"}
            if grant_type not in _split(client.grant_types):
                return {"error": "unauthorized_client"}
            granted = _split(client.scopes)

            if grant_type == "client_credentials":
                requested = _split(scope.replace(" ", ",") if scope else None) or granted
                if not set(requested) <= set(granted):
                    return {"error": "invalid_scope"}
                return self._issue(session, client.client_id, client.tenant_id, None, requested, with_refresh=False)

            if grant_type == "authorization_code":
                if not code or not redirect_uri:
                    return {"error": "invalid_request"}
                auth_code = session.exec(select(AuthorizationCode).where(
                    AuthorizationCode.code == self.hash_secret(code))).first()
                if not auth_code or auth_code.client_id != client.client_id:
                    return {"error": "invalid_grant"}
                # Single use whatever the outcome: a stolen code can't be retried.
                session.delete(auth_code)
                session.commit()
                if _expired(auth_code.expires_at) or auth_code.redirect_uri != redirect_uri:
                    return {"error": "invalid_grant"}
                scopes = [s for s in _split(auth_code.scopes) if s in granted]
                return self._issue(session, client.client_id, auth_code.tenant_id, auth_code.user_id, scopes,
                                   with_refresh=True)

            # refresh_token: rotate; the old pair stops working.
            if not refresh_token:
                return {"error": "invalid_request"}
            old = session.exec(select(OAuthAccessToken).where(
                OAuthAccessToken.refresh_token == self.hash_secret(refresh_token),
                OAuthAccessToken.client_id == client.client_id)).first()
            if not old or _expired(old.refresh_expires_at):
                return {"error": "invalid_grant"}
            scopes = [s for s in _split(old.scopes) if s in granted]  # never more than the client has now
            tenant, user = old.tenant_id, old.user_id
            session.delete(old)
            session.commit()
            self._clear_cache()
            return self._issue(session, client.client_id, tenant, user, scopes, with_refresh=True)

    # ─── Verification and revocation ───

    def validate_token(self, access_token: str) -> Optional[Dict[str, Any]]:
        with Session(engine) as session:
            token = session.exec(select(OAuthAccessToken).where(
                OAuthAccessToken.access_token == self.hash_secret(access_token))).first()
            if not token or _expired(token.expires_at):
                return None
            client = session.exec(select(OAuthClient).where(OAuthClient.client_id == token.client_id)).first()
            if not client or not client.is_active:
                return None
            return {"client_id": token.client_id, "tenant_id": token.tenant_id, "user_id": token.user_id,
                    "scopes": _split(token.scopes)}

    def revoke_token(self, token: str, client_id: Optional[str] = None, client_secret: Optional[str] = None) -> bool:
        """RFC 7009. With client credentials, only that client's tokens can be revoked."""
        digest = self.hash_secret(token)
        with Session(engine) as session:
            if client_id is not None and self._authenticate_client(session, client_id, client_secret) is None:
                return False
            query = select(OAuthAccessToken).where(or_(OAuthAccessToken.access_token == digest,
                                                       OAuthAccessToken.refresh_token == digest))
            if client_id is not None:
                query = query.where(OAuthAccessToken.client_id == client_id)
            entry = session.exec(query).first()
            if entry:
                session.delete(entry)
                session.commit()
        self._clear_cache()
        return bool(entry)

    @staticmethod
    def _clear_cache() -> None:
        try:
            from .security import invalidate_key_cache

            invalidate_key_cache()
        except Exception:
            pass


oauth2_service = OAuth2Service()
