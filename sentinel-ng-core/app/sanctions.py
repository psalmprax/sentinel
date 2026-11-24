"""Sanctions screening of the people and companies in a payment.

Screens payer and payee *names* (the way regulators expect; account IDs never appear on a
sanctions list) against the official lists, loaded by the bank from the publishers' own files:

=========  ==============================================================  ===========
Source     List                                                            File
=========  ==============================================================  ===========
UN         UN Security Council Consolidated List                           XML
OFAC       US Treasury OFAC Specially Designated Nationals (SDN)           sdn.csv (+ alt.csv, add.csv)
EU         EU Consolidated Financial Sanctions File (FSF)                  XML
UK         UK Sanctions List (the single UK list since 28 January 2026)    CSV
CUSTOM     Any other list (a national list, an internal list)              CSV: ref,name,aliases,type,dob,countries,program
=========  ==============================================================  ===========

Lists live in the database (``sanctions_entry``), so every replica screens against the same
version, and each upload replaces that source's previous version in one transaction.

Matching is fuzzy, because real names arrive with typos, reordered parts, missing middle
names, accents and transliteration variants: names are normalised (case, accents,
punctuation, titles, legal-form suffixes), candidates are found through a token index, and
each candidate is scored with token-order-insensitive similarity. A party's country, when the
payment carries one, raises or lowers the score.

A potential match is never auto-cleared and never treated as proof: the payment is held for
compliance review (``SANCTIONS_POTENTIAL_MATCH``). An analyst who clears a false positive
records a clearance, so the same name is not stopped again for the same list entry.
"""
from __future__ import annotations

import csv
import functools
import hashlib
import io
import json
import logging
import re
import threading
import time
import unicodedata
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from rapidfuzz import fuzz as _fuzz
from rapidfuzz import process as _process
from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger("sentinel.sanctions")

SOURCES = {
    "UN": "UN Security Council Consolidated List (XML)",
    "OFAC": "US OFAC Specially Designated Nationals list (sdn.csv, optionally with alt.csv and add.csv)",
    "EU": "EU Consolidated Financial Sanctions File (FSF XML)",
    "UK": "UK Sanctions List (CSV)",
    "CUSTOM": "Generic CSV: ref,name,aliases,type,dob,countries,program (aliases and countries separated by ';')",
}

DEFAULT_THRESHOLD = 88.0
_REFRESH_SECONDS = 60


# ───────────────────────────── storage ─────────────────────────────

class SanctionsListVersion(SQLModel, table=True):
    __tablename__ = "sanctions_list_version"

    id: Optional[int] = Field(default=None, primary_key=True)
    source: str = Field(index=True, max_length=16)
    entries: int = 0
    names: int = 0
    file_sha256: str = Field(max_length=64)
    filename: Optional[str] = Field(default=None, max_length=255)
    active: bool = Field(default=True, index=True)
    loaded_by: Optional[str] = Field(default=None, max_length=128)
    loaded_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), index=True)


class SanctionsEntry(SQLModel, table=True):
    __tablename__ = "sanctions_entry"

    id: Optional[int] = Field(default=None, primary_key=True)
    version_id: int = Field(index=True)
    source: str = Field(index=True, max_length=16)
    ref: str = Field(max_length=64)                     # the publisher's identifier
    entity_type: str = Field(default="unknown", max_length=16)   # individual | entity | vessel | aircraft
    primary_name: str = Field(max_length=500)
    names: str                                          # JSON list: primary name, variations and aliases
    dates_of_birth: str = Field(default="[]")           # JSON list of strings as published
    countries: str = Field(default="[]")                # JSON list of ISO-2 codes or names
    programs: Optional[str] = Field(default=None, max_length=500)


class SanctionsClearance(SQLModel, table=True):
    """An analyst's decision that a name is *not* a given list entry (a false positive)."""
    __tablename__ = "sanctions_clearance"

    id: Optional[int] = Field(default=None, primary_key=True)
    name_key: str = Field(index=True, max_length=500)   # normalised party name
    source: str = Field(max_length=16)
    ref: str = Field(max_length=64)
    reason: str = Field(max_length=1000)
    cleared_by: str = Field(max_length=128)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


# ───────────────────────────── names ─────────────────────────────

_TITLES = {"mr", "mrs", "ms", "miss", "dr", "prof", "sir", "dame", "sheikh", "shaykh", "haji", "hajji",
           "alhaji", "chief", "hon", "honourable", "general", "gen", "colonel", "col", "major", "capt"}
_LEGAL = {"ltd", "limited", "llc", "inc", "incorporated", "corp", "corporation", "co", "company", "plc", "gmbh",
          "ag", "sa", "sarl", "srl", "spa", "bv", "nv", "jsc", "pjsc", "ojsc", "cjsc", "ooo", "oao", "zao", "llp",
          "lp", "pte", "pty", "sdn", "bhd", "fze", "fzco", "the", "of", "and"}
_CYRILLIC = dict(zip("абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
                     ["a", "b", "v", "g", "d", "e", "e", "zh", "z", "i", "y", "k", "l", "m", "n", "o", "p", "r", "s",
                      "t", "u", "f", "kh", "ts", "ch", "sh", "shch", "", "y", "", "e", "yu", "ya"]))


def normalise_name(name: Optional[str], entity: bool = False) -> str:
    """Comparable form: lower case, Latin letters, no accents, punctuation, titles (or legal forms)."""
    if not name:
        return ""
    text = "".join(_CYRILLIC.get(ch, ch) for ch in name.casefold())
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = re.sub(r"[^a-z0-9]+", " ", text)
    drop = _TITLES | (_LEGAL if entity else set())
    tokens = [t for t in text.split() if t not in drop]
    if not tokens:  # never reduce a name to nothing ("The Company Ltd")
        tokens = text.split()
    return " ".join(tokens)


def _keys(normalised: str) -> Set[str]:
    """Blocking keys: each token's first and last three letters (a typo rarely hits both)."""
    keys: Set[str] = set()
    for token in normalised.split():
        if len(token) < 3:
            continue
        keys.add("p:" + token[:3])
        keys.add("s:" + token[-3:])
    return keys


# ───────────────────────────── parsers ─────────────────────────────

@dataclass
class ParsedEntry:
    ref: str
    entity_type: str
    primary_name: str
    names: List[str] = field(default_factory=list)
    dates_of_birth: List[str] = field(default_factory=list)
    countries: List[str] = field(default_factory=list)
    programs: str = ""


def _clean(value: Optional[str]) -> str:
    value = (value or "").strip()
    return "" if value in ("-0-", "-0- ", "NULL", "null") else value


def _ofac_name(raw: str, individual: bool) -> str:
    """OFAC writes individuals as 'LASTNAME, First Middle'. Entity names keep their commas ('SUEX OTC, S.R.O.')."""
    raw = _clean(raw)
    if individual and "," in raw:
        last, first = raw.split(",", 1)
        return f"{first.strip()} {last.strip()}".strip()
    return raw


def _ofac_programs(raw: str) -> str:
    """'SDGT] [NPWMD] [IFSR' (OFAC's bracket-separated field) -> 'SDGT; NPWMD; IFSR'."""
    return "; ".join(p.strip(" []") for p in _clean(raw).split("] [") if p.strip(" []"))


def parse_ofac(sdn_csv: str, alt_csv: Optional[str] = None, add_csv: Optional[str] = None) -> List[ParsedEntry]:
    """OFAC's legacy CSV files: sdn.csv (designations), alt.csv (aliases) and add.csv (addresses: countries)."""
    entries: Dict[str, ParsedEntry] = {}
    for row in csv.reader(io.StringIO(sdn_csv)):
        if len(row) < 3 or not _clean(row[0]) or not _clean(row[1]):
            continue
        ref, kind = _clean(row[0]), _clean(row[2]).lower()
        remarks = _clean(row[11]) if len(row) > 11 else ""
        entry = ParsedEntry(ref=ref, entity_type=kind if kind in ("individual", "vessel", "aircraft") else "entity",
                            primary_name=_ofac_name(row[1], kind == "individual"),
                            programs=_ofac_programs(row[3]) if len(row) > 3 else "")
        entry.names.append(entry.primary_name)
        entry.dates_of_birth = [d.strip() for d in re.findall(r"DOB ([^;]+)", remarks)]
        entry.countries = [c.strip(" .") for c in re.findall(r"(?:nationality|citizen) ([^;(]+)", remarks)]
        entries[ref] = entry
    for row in csv.reader(io.StringIO(alt_csv or "")):
        parent = entries.get(_clean(row[0])) if row else None
        if parent is not None and len(row) >= 4 and _clean(row[3]):
            parent.names.append(_ofac_name(row[3], parent.entity_type == "individual"))
    for row in csv.reader(io.StringIO(add_csv or "")):
        parent = entries.get(_clean(row[0])) if row else None
        if parent is not None and len(row) >= 5 and _clean(row[4]):
            parent.countries.append(_clean(row[4]))
    return list(entries.values())


# Publisher spellings pycountry does not resolve on its own.
_COUNTRY_ALIASES = {
    "RUSSIA": "RU", "IRAN": "IR", "SYRIA": "SY", "NORTH KOREA": "KP", "KOREA, NORTH": "KP", "DPRK": "KP",
    "SOUTH KOREA": "KR", "KOREA, SOUTH": "KR", "BURMA": "MM", "MYANMAR": "MM", "VENEZUELA": "VE", "BOLIVIA": "BO",
    "TANZANIA": "TZ", "VIETNAM": "VN", "LAOS": "LA", "MOLDOVA": "MD", "TURKEY": "TR", "TURKIYE": "TR",
    "CONGO, DEMOCRATIC REPUBLIC OF THE": "CD", "DEMOCRATIC REPUBLIC OF THE CONGO": "CD", "DRC": "CD",
    "CONGO, REPUBLIC OF THE": "CG", "CONGO": "CG", "IVORY COAST": "CI", "COTE D'IVOIRE": "CI", "PALESTINE": "PS",
    "WEST BANK": "PS", "GAZA": "PS", "KOSOVO": "XK", "UNITED KINGDOM": "GB", "UK": "GB", "UNITED STATES": "US",
    "USA": "US", "UAE": "AE", "UNITED ARAB EMIRATES": "AE", "CZECHIA": "CZ", "CZECH REPUBLIC": "CZ",
    "MACAU": "MO", "TAIWAN": "TW", "BRUNEI": "BN", "CAPE VERDE": "CV", "THE GAMBIA": "GM", "GAMBIA, THE": "GM",
    "BAHAMAS, THE": "BS", "SWAZILAND": "SZ", "ESWATINI": "SZ", "MACEDONIA": "MK", "NORTH MACEDONIA": "MK",
}


def iso2(country: Optional[str]) -> Optional[str]:
    """ISO 3166-1 alpha-2 code for a country as publishers write it, or None if it is not a country."""
    value = re.sub(r"\s+", " ", (country or "").strip().strip(".")).upper()
    if not value:
        return None
    if re.fullmatch(r"[A-Z]{2}", value):
        return value
    if value in _COUNTRY_ALIASES:
        return _COUNTRY_ALIASES[value]
    try:
        import pycountry

        return pycountry.countries.lookup(value).alpha_2
    except (LookupError, ImportError):
        return None


def _iso_countries(values: Iterable[str]) -> List[str]:
    """Unique ISO-2 codes; names that are not countries ('Region: Crimea', 'undetermined') are dropped."""
    return list(dict.fromkeys(code for code in (iso2(v) for v in values) if code))


def _strip_ns(root: ET.Element) -> ET.Element:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def _parse_xml(content: str) -> ET.Element:
    """Parse a publisher's file with defusedxml: no DTDs, entity expansion or external references,
    whatever the file contains (a tampered or spoofed list file is an attack surface)."""
    from defusedxml import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
    from defusedxml.ElementTree import fromstring

    try:
        root = fromstring(content, forbid_dtd=True)
    except (DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden):
        raise ValueError("XML with DOCTYPE/ENTITY declarations is refused")
    except ET.ParseError as exc:
        raise ValueError(f"Not well-formed XML: {exc}")
    return _strip_ns(root)


def parse_un(xml_text: str) -> List[ParsedEntry]:
    root = _parse_xml(xml_text)
    out: List[ParsedEntry] = []
    for tag, kind in (("INDIVIDUAL", "individual"), ("ENTITY", "entity")):
        for node in root.iter(tag):
            parts = [(node.findtext(p) or "").strip() for p in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")]
            primary = " ".join(p for p in parts if p)
            if not primary:
                continue
            ref = (node.findtext("REFERENCE_NUMBER") or node.findtext("DATAID") or "").strip()
            entry = ParsedEntry(ref=ref, entity_type=kind, primary_name=primary, names=[primary],
                                programs=(node.findtext("UN_LIST_TYPE") or "").strip())
            for alias in node.iter(f"{tag}_ALIAS"):
                name = (alias.findtext("ALIAS_NAME") or "").strip()
                if name:
                    entry.names.append(name)
            for dob in node.iter(f"{tag}_DATE_OF_BIRTH"):
                value = (dob.findtext("DATE") or dob.findtext("YEAR") or "").strip()
                if value:
                    entry.dates_of_birth.append(value)
            for nat in node.iter("NATIONALITY"):
                entry.countries.extend(v.text.strip() for v in nat.iter("VALUE") if v.text and v.text.strip())
            out.append(entry)
    return out


def parse_eu(xml_text: str) -> List[ParsedEntry]:
    root = _parse_xml(xml_text)
    out: List[ParsedEntry] = []
    for node in root.iter("sanctionEntity"):
        names = [a.get("wholeName", "").strip() for a in node.iter("nameAlias") if a.get("wholeName", "").strip()]
        if not names:
            continue
        subject = node.find("subjectType")
        code = (subject.get("code") if subject is not None else "") or ""
        kind = {"person": "individual", "enterprise": "entity"}.get(code, code or "entity")
        regulation = node.find("regulation")
        entry = ParsedEntry(ref=node.get("logicalId") or node.get("euReferenceNumber") or "", entity_type=kind,
                            primary_name=names[0], names=names,
                            programs=(regulation.get("programme", "") if regulation is not None else ""))
        entry.dates_of_birth = [b.get("birthdate") for b in node.iter("birthdate") if b.get("birthdate")]
        entry.countries = [c.get("countryIso2Code") for c in node.iter("citizenship") if c.get("countryIso2Code")]
        out.append(entry)
    return out


def _csv_rows_from_header(text: str, required: str) -> csv.DictReader:
    """Publishers sometimes put a 'Report Date' line above the header: start at the real header."""
    lines = text.splitlines()
    for i, line in enumerate(lines[:20]):
        if required in line:
            return csv.DictReader(io.StringIO("\n".join(lines[i:])))
    raise ValueError(f"No header row containing '{required}' found")


def parse_uk(csv_text: str) -> List[ParsedEntry]:
    """UK Sanctions List CSV: one row per name; rows sharing a Unique ID are one designation."""
    entries: Dict[str, ParsedEntry] = {}
    for row in _csv_rows_from_header(csv_text, "Unique ID"):
        ref = (row.get("Unique ID") or "").strip()
        parts = [(row.get(f"Name {i}") or "").strip() for i in (1, 2, 3, 4, 5, 6)]
        name = " ".join(p for p in parts if p)
        if not ref or not name:
            continue
        kind_raw = (row.get("Individual, Entity, Ship") or "").strip().lower()
        kind = {"individual": "individual", "entity": "entity", "ship": "vessel"}.get(kind_raw, "entity")
        entry = entries.get(ref)
        if entry is None:
            entry = entries[ref] = ParsedEntry(ref=ref, entity_type=kind, primary_name=name,
                                               programs=(row.get("Regime Name") or "").strip())
        if (row.get("Name type") or "").strip().lower() == "primary name":
            entry.primary_name = name
        entry.names.append(name)
        dob = (row.get("D.O.B") or "").strip()
        if dob and dob not in entry.dates_of_birth:
            entry.dates_of_birth.append(dob)
        for country in re.split(r"[;,]", row.get("Nationality(/ies)") or ""):
            if country.strip() and country.strip() not in entry.countries:
                entry.countries.append(country.strip())
    return list(entries.values())


def parse_custom(csv_text: str) -> List[ParsedEntry]:
    out = []
    for row in _csv_rows_from_header(csv_text, "name"):
        name = (row.get("name") or "").strip()
        if not name:
            continue
        aliases = [a.strip() for a in (row.get("aliases") or "").split(";") if a.strip()]
        out.append(ParsedEntry(
            ref=(row.get("ref") or hashlib.sha256(name.encode()).hexdigest()[:16]).strip(),
            entity_type=(row.get("type") or "unknown").strip().lower() or "unknown", primary_name=name,
            names=[name] + aliases, dates_of_birth=[d.strip() for d in (row.get("dob") or "").split(";") if d.strip()],
            countries=[c.strip() for c in (row.get("countries") or "").split(";") if c.strip()],
            programs=(row.get("program") or "").strip()))
    return out


PARSERS = {"UN": parse_un, "EU": parse_eu, "UK": parse_uk, "CUSTOM": parse_custom}


# ───────────────────────────── loading ─────────────────────────────

def load_list(session: Session, source: str, content: str, extra: Optional[str] = None,
              filename: Optional[str] = None, loaded_by: Optional[str] = None,
              addresses: Optional[str] = None) -> SanctionsListVersion:
    """Parse a publisher's file and make it the active version of ``source`` (atomically)."""
    source = source.upper()
    if source not in SOURCES:
        raise ValueError(f"Unknown list '{source}'. Available: {', '.join(SOURCES)}")
    entries = parse_ofac(content, extra, addresses) if source == "OFAC" else PARSERS[source](content)
    entries = [e for e in entries if e.primary_name and e.ref]
    for e in entries:          # every source to ISO-2, so the payment's country code can be compared
        e.countries = _iso_countries(e.countries)
    if not entries:
        raise ValueError(f"No designations found in the {source} file: is it the right format? ({SOURCES[source]})")
    previous = session.exec(select(SanctionsListVersion).where(SanctionsListVersion.source == source,
                                                               SanctionsListVersion.active == True)).first()  # noqa: E712
    if previous is not None and previous.entries > 50 and len(entries) < previous.entries * 0.5:
        raise ValueError(f"The {source} file has {len(entries)} designations, under half the {previous.entries} "
                         "currently loaded: refusing a likely truncated file")
    digest = hashlib.sha256((content + (extra or "") + (addresses or "")).encode()).hexdigest()
    version = SanctionsListVersion(source=source, entries=len(entries), names=sum(len(set(e.names)) for e in entries),
                                   file_sha256=digest, filename=(filename or "")[:255] or None, loaded_by=loaded_by)
    session.add(version)
    session.flush()
    for old in session.exec(select(SanctionsListVersion).where(SanctionsListVersion.source == source,
                                                               SanctionsListVersion.id != version.id)).all():
        old.active = False
        session.add(old)
    from sqlalchemy import delete

    session.exec(delete(SanctionsEntry).where(SanctionsEntry.source == source))
    for e in entries:
        session.add(SanctionsEntry(
            version_id=version.id, source=source, ref=e.ref[:64], entity_type=e.entity_type[:16],
            primary_name=e.primary_name[:500], names=json.dumps(list(dict.fromkeys(e.names))),
            dates_of_birth=json.dumps(e.dates_of_birth), countries=json.dumps(e.countries),
            programs=(e.programs or "")[:500] or None))
    session.commit()
    session.refresh(version)
    screener.invalidate()
    logger.info("[SANCTIONS] Loaded %s: %d designations, %d names", source, version.entries, version.names)
    return version


# ───────────────────────────── screening ─────────────────────────────

@dataclass
class SanctionsHit:
    source: str
    ref: str
    listed_name: str
    matched_name: str
    entity_type: str
    score: float
    programs: Optional[str]
    countries: List[str]

    def as_dict(self) -> Dict:
        return {"source": self.source, "ref": self.ref, "listed_name": self.listed_name,
                "matched_name": self.matched_name, "entity_type": self.entity_type, "score": round(self.score, 1),
                "programs": self.programs, "countries": self.countries}


@dataclass
class _Indexed:
    entry_id: int
    source: str
    ref: str
    entity_type: str
    primary_name: str
    name: str
    normalised: str
    countries: List[str]
    programs: Optional[str]
    core: Tuple[str, ...] = ()          # tokens without particles, precomputed for the pruning step


_PARTICLES = {"al", "el", "bin", "ibn", "ben", "abu", "abd", "de", "da", "del", "der", "di", "du", "la", "le", "van",
              "von", "y", "e"}


_SKELETON = [("ph", "f"), ("ck", "k"), ("kh", "h"), ("gh", "g"), ("th", "t"), ("sch", "sh"), ("ou", "u"),
             ("oo", "u"), ("ee", "i"), ("w", "v"), ("q", "k"), ("x", "ks"), ("y", "i"), ("j", "i"), ("z", "s"),
             ("c", "k")]


_REPEATS = re.compile(r"(.)\1+")


@functools.lru_cache(maxsize=65536)
def _skeleton(token: str) -> str:
    """Spelling-variant key: transliterations of one name (Iwan/Ivan, Mohammed/Muhamad, Yusuf/Jusuf)
    collapse to the same letters. Cached: lists and payee names reuse a small vocabulary of tokens."""
    for a, b in _SKELETON:
        token = token.replace(a, b)
    return _REPEATS.sub(r"\1", token)


@functools.lru_cache(maxsize=262144)
def _token_score(a: str, b: str) -> float:
    return max(float(_fuzz.ratio(a, b)), float(_fuzz.ratio(_skeleton(a), _skeleton(b))) - 2)


def _aligned(short: List[str], long: List[str]) -> float:
    """Every token of the shorter name matched to its best token in the longer one (typos and
    initials allowed); the longer name's extra tokens (middle names) cost a little."""
    total, used = 0.0, set()
    for token in short:
        best, best_j = 0.0, None
        for j, other in enumerate(long):
            if j in used:
                continue
            if len(token) == 1 or len(other) == 1:
                score = 90.0 if token[0] == other[0] else 0.0
            else:
                score = _token_score(token, other)
            if score > best:
                best, best_j = score, j
        if best < 75:
            return 0.0
        used.add(best_j)
        total += best
    extra = len(long) - len(short)
    return total / len(short) - min(6.0, 2.0 * extra)


def _similarity(query: str, candidate: str) -> float:
    fuzz = _fuzz
    score = float(fuzz.token_sort_ratio(query, candidate))
    q, c = query.split(), candidate.split()
    q_core, c_core = [t for t in q if t not in _PARTICLES], [t for t in c if t not in _PARTICLES]
    # Missing middle names, reordered parts and small typos shouldn't hide a match, but one shared
    # given name ("Ali", "Ivan") is not one: the shorter name needs two real tokens.
    short, long = (q_core, c_core) if len(q_core) <= len(c_core) else (c_core, q_core)
    if len(short) >= 2:
        score = max(score, _aligned(short, long))
    if len(q_core) <= 1 or len(c_core) <= 1:
        score = min(score, float(fuzz.ratio(query, candidate)))  # single names must match closely as a whole
    return score


class SanctionsScreener:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: List[_Indexed] = []
        self._index: Dict[str, Set[int]] = {}
        self._stamp: Optional[Tuple] = None
        self._checked_at = 0.0
        self.sources: Dict[str, Dict] = {}

    def invalidate(self) -> None:
        with self._lock:
            self._checked_at = 0.0

    def _refresh(self) -> None:
        if time.monotonic() - self._checked_at < _REFRESH_SECONDS and self._stamp is not None:
            return
        from .database import engine

        with Session(engine) as session:
            versions = session.exec(select(SanctionsListVersion).where(SanctionsListVersion.active == True)).all()  # noqa: E712
            stamp = tuple(sorted((v.source, v.id) for v in versions))
            if stamp == self._stamp:
                self._checked_at = time.monotonic()
                return
            rows = session.exec(select(SanctionsEntry)).all()
        entries: List[_Indexed] = []
        index: Dict[str, Set[int]] = {}
        for row in rows:
            entity = row.entity_type != "individual"
            for name in json.loads(row.names or "[]"):
                normalised = normalise_name(name, entity=entity)
                if not normalised:
                    continue
                idx = len(entries)
                entries.append(_Indexed(row.id, row.source, row.ref, row.entity_type, row.primary_name, name,
                                        normalised, _iso_countries(json.loads(row.countries or "[]")), row.programs,
                                        tuple(t for t in normalised.split() if t not in _PARTICLES)))
                for key in _keys(normalised) or {"w:" + normalised}:
                    index.setdefault(key, set()).add(idx)
        with self._lock:
            self._entries, self._index, self._stamp = entries, index, stamp
            self._checked_at = time.monotonic()
            self.sources = {v.source: {"version": v.id, "designations": v.entries, "names": v.names,
                                       "loaded_at": v.loaded_at, "sha256": v.file_sha256} for v in versions}
        logger.info("[SANCTIONS] Index built: %d names from %s", len(entries), ", ".join(s for s, _ in stamp) or "none")

    def loaded(self) -> bool:
        self._refresh()
        return bool(self._entries)

    def screen(self, name: Optional[str], country: Optional[str] = None, threshold: float = DEFAULT_THRESHOLD,
               cleared: Iterable[Tuple[str, str]] = (), limit: int = 5) -> List[SanctionsHit]:
        """Potential matches for one party name, best first."""
        self._refresh()
        if not name or not self._entries:
            return []
        queries = {normalise_name(name), normalise_name(name, entity=True)} - {""}
        cleared = set(cleared)
        candidates: Set[int] = set()
        for q in queries:
            for key in _keys(q) or {"w:" + q}:
                candidates |= self._index.get(key, set())
        best: Dict[Tuple[str, str], SanctionsHit] = {}
        country_code = (country or "").strip().upper()
        # Exact pruning (same results, far less work on common names): _similarity can only exceed
        # token_sort_ratio through the token alignment, and that needs at least two candidate tokens with a
        # close partner (score >= 75, or a matching initial) in the query. A candidate without two such
        # tokens scores at most token_sort_ratio + 3 (the country bonus), so it is skipped below threshold.
        query_tokens = [[t for t in q.split() if t not in _PARTICLES] for q in queries]
        partner: Dict[str, bool] = {}

        def has_partner(token: str) -> bool:
            if token not in partner:
                partner[token] = any((token[0] == qt[0]) if (len(token) == 1 or len(qt) == 1)
                                     else _token_score(qt, token) >= 75
                                     for tokens in query_tokens for qt in tokens)
            return partner[token]

        order = [idx for idx in candidates if (self._entries[idx].source, self._entries[idx].ref) not in cleared]
        if not order:
            return []
        ceilings = _process.cdist(list(queries), [self._entries[i].normalised for i in order],
                                  scorer=_fuzz.token_sort_ratio, workers=1).max(axis=0) + 3
        for idx, ceiling in zip(order, ceilings.tolist()):
            e = self._entries[idx]
            if ceiling < threshold and sum(1 for t in e.core if has_partner(t)) < 2:
                continue
            score = max(_similarity(q, e.normalised) for q in queries)
            listed = set(e.countries)                    # ISO-2 (converted when the index is built)
            if country_code and listed:
                score += 3 if country_code in listed else -5
            if score < threshold:
                continue
            key = (e.source, e.ref)
            if key not in best or score > best[key].score:
                best[key] = SanctionsHit(e.source, e.ref, e.primary_name, e.name, e.entity_type, min(score, 100.0),
                                         e.programs, e.countries)
        return sorted(best.values(), key=lambda h: -h.score)[:limit]


screener = SanctionsScreener()


def clearances_for(session: Session, name: str) -> List[Tuple[str, str]]:
    keys = {normalise_name(name), normalise_name(name, entity=True)} - {""}
    if not keys:
        return []
    rows = session.exec(select(SanctionsClearance).where(SanctionsClearance.name_key.in_(list(keys)))).all()
    return [(r.source, r.ref) for r in rows]


def clear(session: Session, name: str, source: str, ref: str, reason: str, cleared_by: str) -> SanctionsClearance:
    if not reason or len(reason.strip()) < 10:
        raise ValueError("Give the reason the party is not the listed person or company (at least 10 characters)")
    row = SanctionsClearance(name_key=normalise_name(name), source=source.upper(), ref=ref, reason=reason.strip(),
                             cleared_by=cleared_by)
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


def screen_payment(session: Session, txn, threshold: float) -> Tuple[List[Dict], bool]:
    """Screen both parties of a payment. Returns (hits with roles, lists_loaded)."""
    if not screener.loaded():
        return [], False
    hits: List[Dict] = []
    for role, name_attr, country_attr in (("payer", "sender_name", "sender_country"),
                                          ("payee", "receiver_name", "receiver_country")):
        name = getattr(txn, name_attr, None)
        if not name:
            continue
        for hit in screener.screen(name, getattr(txn, country_attr, None), threshold, clearances_for(session, name)):
            hits.append({"role": role, "party_name": name, **hit.as_dict()})
    return hits, True
