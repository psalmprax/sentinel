"""Trust for the cluster's private CA (the nats-tls and redis-tls Secrets).

``REDIS_CA_FILE``: added to a ``rediss://`` REDIS_URL as ``ssl_ca_certs``, which every Redis client in the
process reads from the URL (the cache, shared counters, the rate limiter, metrics). Done once at package
import, before any client is created. ``NATS_CA_FILE`` is read by app.broker.

Without these the system trust store is used, which only works for publicly issued certificates.
"""
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def redis_url_with_ca(url: str, ca_file: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "rediss" or not ca_file:
        return url
    query = dict(parse_qsl(parts.query))
    query.setdefault("ssl_ca_certs", ca_file)
    return urlunsplit(parts._replace(query=urlencode(query)))


def apply() -> None:
    ca = os.getenv("REDIS_CA_FILE", "").strip()
    url = os.getenv("REDIS_URL", "")
    if ca and url:
        os.environ["REDIS_URL"] = redis_url_with_ca(url, ca)
