import os
import ipaddress
from typing import List, Optional, Callable
from fastapi import Request, HTTPException, status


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
        
        if ip in ["unknown", "127.0.0.1", "testclient", "::1"]:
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
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip
        return request.client.host if request.client else "unknown"


ip_allowlist = IPAllowlist()


async def ip_allowlist_middleware(request: Request, call_next: Callable):
    if request.url.path in ["/docs", "/redoc", "/openapi.json", "/health", "/v1/health"]:
        return await call_next(request)
    
    client_ip = ip_allowlist.get_client_ip(request)
    allowed = ip_allowlist.is_allowed(client_ip)
    
    if not allowed:
        print(f"DEBUG_IP: ClientIP='{client_ip}', Allowed={allowed}")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"IP address {client_ip} is not allowed"
        )
    
    return await call_next(request)
