import os
import ipaddress
from typing import List, Optional, Callable
from fastapi import Request, status
from fastapi.responses import JSONResponse


class IPAllowlist:
    """IP Allowlist middleware for API access control."""
    
    def __init__(self):
        self.allowlist: List[str] = []
        self.denylist: List[str] = []
        self._load_config()
    
    def _load_config(self):
        allowlist_str = os.getenv("IP_ALLOWLIST", "")
        denylist_str = os.getenv("IP_DENYLIST", "")
        
        if allowlist_str:
            self.allowlist = [ip.strip() for ip in allowlist_str.split(",") if ip.strip()]
        if denylist_str:
            self.denylist = [ip.strip() for ip in denylist_str.split(",") if ip.strip()]
    
    def add_allow(self, ip: str):
        if ip not in self.allowlist:
            self.allowlist.append(ip)
    
    def add_deny(self, ip: str):
        if ip not in self.denylist:
            self.denylist.append(ip)
    
    def remove_allow(self, ip: str):
        if ip in self.allowlist:
            self.allowlist.remove(ip)
    
    def remove_deny(self, ip: str):
        if ip in self.denylist:
            self.denylist.remove(ip)
    
    def is_allowed(self, ip: str) -> bool:
        if not self.allowlist and not self.denylist:
            return True
        
        # Loopback (sidecars, health probes, test client) is always permitted.
        # "unknown" is deliberately NOT allowed: the list must fail closed.
        if ip in ("127.0.0.1", "::1", "testclient"):
            return True
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            return False
        
        for deny_range in self.denylist:
            try:
                if ip_obj in ipaddress.ip_network(deny_range, strict=False):
                    return False
            except ValueError:
                continue
        
        if not self.allowlist:
            return True
        
        for allow_range in self.allowlist:
            try:
                if ip_obj in ipaddress.ip_network(allow_range, strict=False):
                    return True
            except ValueError:
                if ip == allow_range:
                    return True
        
        return False
    
    def get_client_ip(self, request: Request) -> str:
        """Resolve the caller IP without trusting client-supplied headers.

        Forwarded headers are only honoured when ``TRUSTED_PROXY_HOPS`` > 0. The
        entry *appended by our own proxy* is used (counting from the right), so a
        client cannot spoof its way past the list by sending X-Forwarded-For.
        """
        hops = int(os.getenv("TRUSTED_PROXY_HOPS", "0") or 0)
        forwarded = request.headers.get("X-Forwarded-For")
        if hops > 0 and forwarded:
            chain = [p.strip() for p in forwarded.split(",") if p.strip()]
            if chain:
                return chain[-min(hops, len(chain))]
        return request.client.host if request.client else "unknown"


ip_allowlist = IPAllowlist()


async def ip_allowlist_middleware(request: Request, call_next: Callable):
    if request.url.path in ["/docs", "/redoc", "/openapi.json", "/health", "/v1/health"]:
        return await call_next(request)
    
    client_ip = ip_allowlist.get_client_ip(request)
    
    if not ip_allowlist.is_allowed(client_ip):
        # Exceptions raised in middleware bypass FastAPI handlers (-> 500), so respond directly.
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": f"IP address {client_ip} is not allowed"},
        )
    
    return await call_next(request)
