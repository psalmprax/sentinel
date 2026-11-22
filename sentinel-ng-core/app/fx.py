"""Currency conversion to the reporting currency.

Every amount rule, behavioural profile and regulatory threshold works in one currency per
deployment: the *reporting currency* (the jurisdiction pack's currency, or
``SENTINEL_REPORTING_CURRENCY``). Payments in other currencies are converted before they are
scored and the converted value is stored with the transaction (``base_amount``), so profiles
and velocity sums never add euros to naira.

Rates are published by the bank (its treasury feed, a market-data provider or a daily file)
to ``PUT /v1/admin/fx/rates`` and kept in the database, so every replica converts with the
same rates. ``FX_RATES_PATH`` (a JSON file of the same shape) seeds them at start-up. A rate
set older than ``FX_MAX_AGE_HOURS`` (default 48) is still used but marked stale; a currency
with no rate is never guessed: the payment goes to review.
"""
from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger("sentinel.fx")

CURRENCY_RE = re.compile(r"^[A-Z]{3,5}$")  # ISO 4217, plus 4-5 letter digital currencies (USDT, USDC)
_CACHE_SECONDS = 60


class FxRateSet(SQLModel, table=True):
    """One published set of rates: units of each currency per one unit of ``base``."""
    __tablename__ = "fx_rate_set"

    id: Optional[int] = Field(default=None, primary_key=True)
    base: str = Field(max_length=5)
    rates: str  # JSON {"EUR": 0.92, "GBP": 0.79, ...}
    as_of: str = Field(max_length=40, index=True)
    source: str = Field(default="api", max_length=120)
    published_by: Optional[str] = Field(default=None, max_length=128)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), index=True)


@dataclass(frozen=True)
class Conversion:
    amount: float          # in the target currency
    currency: str
    rate: float            # target units per source unit
    as_of: Optional[str]
    stale: bool


def normalise_code(code: Optional[str]) -> str:
    return (code or "").strip().upper()


def reporting_currency() -> str:
    explicit = normalise_code(os.getenv("SENTINEL_REPORTING_CURRENCY"))
    if explicit:
        return explicit
    from .jurisdictions import get_jurisdiction

    return get_jurisdiction().default_currency


def money(amount: float, currency: Optional[str] = None, decimals: int = 0) -> str:
    """'EUR 1,250' — for customer and analyst messages."""
    return f"{currency or reporting_currency()} {amount:,.{decimals}f}"


class FxService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cached: Optional[Tuple[str, Dict[str, float], Optional[str]]] = None
        self._loaded_at = 0.0
        self._seeded = False

    # ── rates ──
    @staticmethod
    def validate(base: str, rates: Dict[str, float]) -> Tuple[str, Dict[str, float]]:
        base = normalise_code(base)
        if not CURRENCY_RE.match(base):
            raise ValueError(f"'{base}' is not a currency code")
        clean: Dict[str, float] = {base: 1.0}
        for code, value in (rates or {}).items():
            code = normalise_code(code)
            if not CURRENCY_RE.match(code):
                raise ValueError(f"'{code}' is not a currency code")
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ValueError(f"Rate for {code} is not a number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"Rate for {code} must be a positive number")
            if code == base and abs(value - 1.0) > 1e-9:
                raise ValueError(f"The base currency {base} must have rate 1")
            clean[code] = value
        if len(clean) < 2:
            raise ValueError("Publish at least one rate besides the base currency")
        return base, clean

    def publish(self, session: Session, base: str, rates: Dict[str, float], as_of: Optional[str] = None,
                source: str = "api", published_by: Optional[str] = None) -> FxRateSet:
        base, clean = self.validate(base, rates)
        if as_of:
            try:
                when = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
            except ValueError:
                raise ValueError("as_of must be an ISO 8601 date or time")
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
            if when > datetime.now(timezone.utc).replace(microsecond=0) and (
                    when - datetime.now(timezone.utc)).total_seconds() > 3600:
                raise ValueError("as_of is in the future")
            as_of = when.isoformat()
        else:
            as_of = datetime.now(timezone.utc).isoformat()
        row = FxRateSet(base=base, rates=json.dumps(clean, sort_keys=True), as_of=as_of, source=source[:120],
                        published_by=published_by)
        session.add(row)
        session.commit()
        session.refresh(row)
        self.invalidate()
        logger.info("[FX] Published %d rates against %s as of %s (%s)", len(clean) - 1, base, as_of, source)
        return row

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None

    def _seed_from_file(self, session: Session) -> None:
        path = os.getenv("FX_RATES_PATH", "").strip()
        if not path or self._seeded:
            return
        self._seeded = True
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            latest = session.exec(select(FxRateSet).order_by(FxRateSet.as_of.desc())).first()
            as_of = data.get("as_of")
            if latest is None or (as_of and as_of > latest.as_of):
                self.publish(session, data["base"], data["rates"], as_of, source=f"file:{os.path.basename(path)}")
        except Exception as exc:
            logger.error("[FX] Could not seed rates from %s: %s", path, exc)

    def current(self) -> Optional[Tuple[str, Dict[str, float], Optional[str]]]:
        """(base, rates, as_of) of the newest published set, cached briefly."""
        with self._lock:
            if self._cached is not None and time.monotonic() - self._loaded_at < _CACHE_SECONDS:
                return self._cached
        from .database import engine

        try:
            with Session(engine) as session:
                self._seed_from_file(session)
                row = session.exec(select(FxRateSet).order_by(FxRateSet.as_of.desc(), FxRateSet.id.desc())).first()
        except Exception as exc:
            logger.warning("[FX] Rates unavailable: %s", exc)
            row = None
        value = (row.base, json.loads(row.rates), row.as_of) if row else None
        with self._lock:
            self._cached, self._loaded_at = value, time.monotonic()
        return value

    @staticmethod
    def _is_stale(as_of: Optional[str]) -> bool:
        if not as_of:
            return True
        try:
            when = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
        except ValueError:
            return True
        when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        max_age = float(os.getenv("FX_MAX_AGE_HOURS", "48"))
        return (datetime.now(timezone.utc) - when).total_seconds() > max_age * 3600

    # ── conversion ──
    def convert(self, amount: float, source: Optional[str], target: Optional[str] = None) -> Optional[Conversion]:
        """``amount`` in ``source`` expressed in ``target`` (default the reporting currency), or None when
        no published rate covers the pair. The same currency always converts at 1."""
        target = normalise_code(target) or reporting_currency()
        source = normalise_code(source) or target
        if source == target:
            return Conversion(float(amount), target, 1.0, None, False)
        current = self.current()
        if current is None:
            return None
        _, rates, as_of = current
        if source not in rates or target not in rates:
            return None
        rate = rates[target] / rates[source]
        return Conversion(float(amount) * rate, target, rate, as_of, self._is_stale(as_of))


fx_service = FxService()
