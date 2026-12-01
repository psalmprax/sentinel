"""FATF high-risk and monitored jurisdictions, for wire and crypto scoring.

The FATF updates both lists after each plenary (February, June, October). The defaults below are the
30 October 2026 statements; operators override them without a release:

- ``PUT /v1/admin/jurisdictions/fatf`` (platform admins): stored in the database, used by every worker
- ``FATF_CALL_FOR_ACTION`` / ``FATF_INCREASED_MONITORING``: comma-separated ISO 3166-1 alpha-2 codes

``GET /v1/admin/jurisdictions/fatf`` says which lists are in force and whether they have missed a plenary
(older than FATF_LISTS_STALE_DAYS, 130); ``/v1/ready`` reports the same.

Sources: fatf-gafi.org, "High-Risk Jurisdictions subject to a Call for Action - 30 October 2026" and
"Jurisdictions under Increased Monitoring - 30 October 2026".
"""
from __future__ import annotations

import os
import re
from typing import FrozenSet, Optional

LISTS_AS_OF = "2026-10-30"

# DPRK and Iran: countermeasures. Myanmar: enhanced due diligence.
_CALL_FOR_ACTION = "KP,IR,MM"
_INCREASED_MONITORING = "AO,BO,BA,CM,HT,IQ,KE,KW,LA,LB,NP,PG,SS,SY,VE,VN,VG,YE"

_CODE = re.compile(r"^[A-Z]{2}$")
# ISO 9362: 4 bank, 2 country, 2 location, optional 3 branch.
_BIC = re.compile(r"^[A-Z0-9]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$")


# Lists set at runtime (PUT /v1/admin/jurisdictions/fatf) live in the database and win over the environment,
# which wins over the defaults above. Read at most once a minute.
_DB_KEYS = {"FATF_CALL_FOR_ACTION": "fatf_call_for_action", "FATF_INCREASED_MONITORING": "fatf_increased_monitoring"}
_cache = {"at": 0.0, "values": {}}
# The FATF meets three times a year; lists older than this have missed at least one plenary.
STALE_AFTER_DAYS = int(os.getenv("FATF_LISTS_STALE_DAYS", "130"))


def _stored() -> dict:
    import time

    if time.monotonic() - _cache["at"] < 60:
        return _cache["values"]
    values = {}
    try:
        from sqlmodel import Session, select

        from .database import engine
        from .models import SystemRule

        with Session(engine) as session:
            for rule in session.exec(select(SystemRule).where(SystemRule.rule_key.startswith("fatf_"))
                                     .execution_options(skip_tenant_scope=True)).all():
                values[rule.rule_key] = rule.rule_value
    except Exception as exc:
        # Keep the last lists read: falling back to the built-in ones on a database hiccup would silently
        # drop jurisdictions an operator added. Retry at the next minute.
        import logging

        logging.getLogger(__name__).warning("FATF lists not refreshed (%s); keeping the last ones read", exc)
        _cache["at"] = time.monotonic()
        return _cache["values"]
    _cache.update(at=time.monotonic(), values=values)
    return values


def invalidate() -> None:
    _cache["at"] = 0.0


def _codes(env: str, default: str) -> FrozenSet[str]:
    raw = _stored().get(_DB_KEYS.get(env, ""))
    if raw is None:
        raw = os.getenv(env)
    raw = default if raw is None else raw
    return frozenset(c for c in (p.strip().upper() for p in raw.split(",")) if _CODE.match(c))


def call_for_action() -> FrozenSet[str]:
    return _codes("FATF_CALL_FOR_ACTION", _CALL_FOR_ACTION)


def increased_monitoring() -> FrozenSet[str]:
    return _codes("FATF_INCREASED_MONITORING", _INCREASED_MONITORING) - call_for_action()


def lists_as_of() -> str:
    return _stored().get("fatf_lists_as_of") or os.getenv("FATF_LISTS_AS_OF") or LISTS_AS_OF


def status() -> dict:
    """The lists in force, their date and whether they have missed a plenary."""
    from datetime import date

    as_of = lists_as_of()
    try:
        age = (date.today() - date.fromisoformat(as_of[:10])).days
    except ValueError:
        age = None
    return {"as_of": as_of, "age_days": age, "stale": age is None or age > STALE_AFTER_DAYS,
            "call_for_action": sorted(call_for_action()), "increased_monitoring": sorted(increased_monitoring()),
            "source": "database" if _stored().get("fatf_call_for_action") else
                      "environment" if os.getenv("FATF_CALL_FOR_ACTION") else "built-in"}


def update(session, call_for_action_codes, increased_monitoring_codes, as_of: str, actor=None) -> dict:
    """Store new lists (after a plenary) for every worker; codes are validated ISO 3166-1 alpha-2."""
    from datetime import date

    from .models import SystemRule

    date.fromisoformat(as_of)   # ValueError on a bad date
    lists = {}
    for key, codes in (("fatf_call_for_action", call_for_action_codes),
                       ("fatf_increased_monitoring", increased_monitoring_codes)):
        clean = sorted({c.strip().upper() for c in codes})
        bad = [c for c in clean if not _CODE.match(c)]
        if bad:
            raise ValueError(f"not ISO 3166-1 alpha-2 codes: {', '.join(bad)}")
        lists[key] = ",".join(clean)
    lists["fatf_lists_as_of"] = as_of
    for key, value in lists.items():
        rule = session.get(SystemRule, key) or SystemRule(rule_key=key, rule_value=value, category="aml")
        rule.rule_value = value
        rule.description = f"FATF list (PUT /v1/admin/jurisdictions/fatf){' by ' + actor if actor else ''}"
        session.add(rule)
    session.commit()
    invalidate()
    return status()


def classify(country: Optional[str]) -> Optional[str]:
    """"CALL_FOR_ACTION", "INCREASED_MONITORING" or None for an ISO country code."""
    code = (country or "").strip().upper()
    if code in call_for_action():
        return "CALL_FOR_ACTION"
    if code in increased_monitoring():
        return "INCREASED_MONITORING"
    return None


def normalise_bic(bic: Optional[str]) -> Optional[str]:
    """Upper-case BIC without spaces, or None if it is not a valid ISO 9362 BIC."""
    if not isinstance(bic, str):
        return None
    value = re.sub(r"\s", "", bic).upper()
    return value if _BIC.match(value) else None


def bic_country(bic: Optional[str]) -> Optional[str]:
    """Country of a BIC (characters 5-6)."""
    value = normalise_bic(bic)
    return value[4:6] if value else None
