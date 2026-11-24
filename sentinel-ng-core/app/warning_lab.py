"""Warning experiments and scam intelligence from text.

Warning experiments
-------------------
A warning only helps if it stops scam payments without driving honest customers away. An experiment shows
two or more wordings of one warning (say, REPORTED_RECEIVER) to different customers and measures, per
wording: how often customers cancel, and how often those who went ahead were later confirmed as scammed.
Assignment is per customer (a hash of experiment and sender), so a customer always sees the same wording.
Results include a two-proportion z-test on the cancel rate of each variant against the first (the control).

Scam intelligence
-----------------
Scam scripts change faster than any lexicon. Analysts and channels submit what victims say (complaints, call
notes, scam reports); SentinelNG finds the phrases that recur in those reports but are rare in ordinary
payment references, suggests the scam family from the reports they appear in, and lists them for an analyst.
Approved phrases join the narrative lexicon used on every payment within a minute. Nothing is added without
an analyst's approval.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field as PField
from sqlmodel import Field, Session, SQLModel, select

from .database import engine, get_session
from .security import current_actor, verify_api_key


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ─────────────────────────────── experiments ───────────────────────────────

TEXT_FIELDS = ("title", "message", "confirm_label", "cancel_label", "sms")


class WarningExperiment(SQLModel, table=True):
    __tablename__ = "warning_experiment"
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(max_length=128)
    warning_code: str = Field(index=True, max_length=64)
    language: Optional[str] = Field(default=None, max_length=16)      # None = every language
    variants: str = Field(max_length=20_000)                          # JSON list of {"name", overrides...}
    status: str = Field(default="RUNNING", index=True, max_length=12)
    created_by: Optional[str] = Field(default=None, max_length=128)
    created_at: str = Field(default_factory=lambda: _now().isoformat())
    stopped_at: Optional[str] = None


_running: Dict[str, Any] = {"at": 0.0, "rows": []}


def _running_experiments() -> List[WarningExperiment]:
    if time.monotonic() - _running["at"] > 10:
        try:
            with Session(engine) as s:
                _running["rows"] = s.exec(select(WarningExperiment).where(WarningExperiment.status == "RUNNING")).all()
        except Exception:                      # table missing during first start-up
            _running["rows"] = []
        _running["at"] = time.monotonic()
    return _running["rows"]


def invalidate() -> None:
    _running["at"] = 0.0


def assign(warning: Optional[Dict[str, Any]], customer_id: str) -> Optional[Dict[str, Any]]:
    """Apply a running experiment's variant to the warning about to be shown (stable per customer)."""
    if not warning:
        return warning
    for exp in _running_experiments():
        if exp.warning_code != warning.get("code") or (exp.language and exp.language != warning.get("language")):
            continue
        variants = json.loads(exp.variants)
        bucket = int(hashlib.sha256(f"{exp.id}:{customer_id}".encode()).hexdigest(), 16) % len(variants)
        chosen = variants[bucket]
        out = {**warning, **{k: v for k, v in chosen.items() if k in TEXT_FIELDS and v}}
        out["variant"] = f"{exp.id}:{chosen['name']}"
        if out.get("sms") != warning.get("sms"):
            from .session_intel import ussd_text

            out["ussd"] = ussd_text(out)
        return out
    return warning


def _two_proportion_p(x1: int, n1: int, x2: int, n2: int) -> Optional[float]:
    if min(n1, n2) == 0:
        return None
    pooled = (x1 + x2) / (n1 + n2)
    se = math.sqrt(pooled * (1 - pooled) * (1 / n1 + 1 / n2))
    if se == 0:
        return None
    z = (x1 / n1 - x2 / n2) / se
    return round(math.erfc(abs(z) / math.sqrt(2)), 4)


def results(session: Session, exp: WarningExperiment) -> Dict[str, Any]:
    from .models import InvestigationReport, RiskAssessment

    names = [v["name"] for v in json.loads(exp.variants)]
    rows = session.exec(select(RiskAssessment.transaction_id, RiskAssessment.warning_variant,
                               RiskAssessment.warning_response)
                        .where(RiskAssessment.warning_variant.like(f"{exp.id}:%"))).all()
    confirmed = set(session.exec(select(InvestigationReport.transaction_id).where(
        InvestigationReport.status == "REVERSED_BY_ANALYST",
        InvestigationReport.transaction_id.in_([r[0] for r in rows] or [""]))).all())
    stats = {n: {"shown": 0, "answered": 0, "cancelled": 0, "proceeded": 0, "proceeded_then_confirmed_fraud": 0}
             for n in names}
    for txn_id, variant, response in rows:
        st = stats.get(variant.split(":", 1)[1])
        if st is None:
            continue
        st["shown"] += 1
        if response:
            st["answered"] += 1
            st["cancelled" if response == "cancelled" else "proceeded"] += 1
            if response != "cancelled" and txn_id in confirmed:
                st["proceeded_then_confirmed_fraud"] += 1
    control = stats[names[0]]
    out = []
    for name in names:
        st = stats[name]
        st["cancel_rate"] = round(st["cancelled"] / st["answered"], 4) if st["answered"] else None
        st["fraud_after_proceeding_rate"] = (round(st["proceeded_then_confirmed_fraud"] / st["proceeded"], 4)
                                             if st["proceeded"] else None)
        if name != names[0]:
            st["p_value_cancel_rate_vs_control"] = _two_proportion_p(
                st["cancelled"], st["answered"], control["cancelled"], control["answered"])
        out.append({"variant": name, **st})
    return {"experiment": exp.model_dump(exclude={"variants"}), "variants": out,
            "note": "Compare cancel rates only once each variant has a few hundred answers; a p-value under 0.05 "
                    "is the usual bar. A wording that raises cancellations but not among later-confirmed scams "
                    "is costing honest customers."}


# ─────────────────────────────── scam intelligence ───────────────────────────────

class ScamReport(SQLModel, table=True):
    __tablename__ = "scam_report"
    id: Optional[int] = Field(default=None, primary_key=True)
    text: str = Field(max_length=4000)
    source: str = Field(default="analyst", max_length=32)
    language: Optional[str] = Field(default=None, max_length=16)
    created_at: str = Field(default_factory=lambda: _now().isoformat(), index=True)
    created_by: Optional[str] = Field(default=None, max_length=128)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class ScamPhrase(SQLModel, table=True):
    __tablename__ = "scam_phrase"
    id: Optional[int] = Field(default=None, primary_key=True)
    phrase: str = Field(index=True, max_length=120)
    family: str = Field(max_length=32)
    language: str = Field(default="en", max_length=16)
    active: bool = Field(default=True, index=True)
    approved_by: Optional[str] = Field(default=None, max_length=128)
    created_at: str = Field(default_factory=lambda: _now().isoformat())


# Function words that never start or end a useful phrase. English is always applied (mixed-language reports
# are common); the report's own language adds its list. Words are in folded form (lower case, no accents).
STOPWORDS_BY_LANGUAGE = {
    "en": """a an the and or but of to in on at for with from by is are was were be been it this that these those
             i you he she we they me my your our their his her its am do did does not no yes so if as please pls sir ma""",
    "pcm": "na di dey go come wey don una abeg sef make",
    "yo": "ni ti si fun mo o a won e re mi wa ati pe",
    "ha": "da na ta ya a ba ne ce su mu ku ka shi ita",
    "ig": "na nke m gi ya ha anyi unu bu ka di",
    "fr": """le la les un une des de du et ou mais a au aux en dans sur pour par avec est sont etait je tu il elle nous
             vous ils elles me te se mon ma mes ton ta tes son sa ses votre vos notre nos ce cette ces que qui ne pas
             oui non si svp merci""",
    "pt": """o a os as um uma de do da dos das e ou mas em no na nos nas por para com e sao foi eu voce ele ela nos
             eles elas me te se meu minha seu sua nosso que nao sim por favor obrigado""",
    "es": """el la los las un una de del y o pero en por para con es son fue yo tu usted el ella nosotros ellos me te
             se mi su nuestro que no si por favor gracias""",
    "sw": "na ya wa za la kwa ni katika au lakini hii huu hiyo hilo yangu yako sisi wao mimi wewe tafadhali asante",
    "ar": "في من الى إلى على عن مع هذا هذه ذلك التي الذي و أو لا نعم انا انت هو هي نحن هم يا",
    "hi": "का की के है हैं में से को और या पर यह वह मैं आप हम वे भी तो नहीं हाँ जी",
}
STOPWORDS = set(STOPWORDS_BY_LANGUAGE["en"].split())


def _stopwords(language: Optional[str]) -> set:
    base = (language or "en").lower().split("-")[0]
    return STOPWORDS | set(STOPWORDS_BY_LANGUAGE.get(base, "").split())


def _mine_fold(text: str) -> str:
    from .typologies import _fold

    return _fold(text)


def _phrases(text: str, n_max: int = 4, language: Optional[str] = None) -> set:
    """Candidate phrases in a report: word n-grams (2 to n_max words), or, for scripts written without spaces
    (Thai, Chinese, Japanese, Khmer, Lao, Myanmar), character n-grams of 3 to 8 characters (vowel and tone marks count)."""
    from .typologies import unsegmented

    folded = _mine_fold(text)
    out = set()
    if unsegmented(folded):
        for run in folded.split():
            for n in range(3, 9):
                for i in range(len(run) - n + 1):
                    gram = run[i:i + n]
                    if not any(ch.isdigit() for ch in gram):
                        out.add(gram)
        return out
    stop = _stopwords(language)
    words = folded.split()
    for n in range(2, n_max + 1):
        for i in range(len(words) - n + 1):
            gram = words[i:i + n]
            if gram[0] in stop or gram[-1] in stop or any(w.isdigit() for w in gram):
                continue
            out.add(" ".join(gram))
    return out


def emerging(session: Session, days: int, min_reports: int = 3, limit: int = 50,
             language: Optional[str] = None) -> List[Dict[str, Any]]:
    """Phrases recurring across recent scam reports and rare in ordinary payment references. Each report is
    mined in its own language (its stop words; character n-grams for scripts without spaces); ``language``
    limits the reports to one language."""
    from .models import InvestigationReport, Transaction
    from .typologies import _compiled, narration_signals

    since = (_now() - timedelta(days=days)).isoformat()
    query = select(ScamReport).where(ScamReport.created_at >= since)
    if language:
        query = query.where(ScamReport.language == language)
    reports = session.exec(query).all()
    support: Counter = Counter()
    families: Dict[str, Counter] = {}
    languages: Dict[str, Counter] = {}
    for report in reports:
        fams = [f for f, _ in narration_signals(report.text) if f != "URGENCY"]
        for phrase in _phrases(report.text, language=report.language):
            support[phrase] += 1
            families.setdefault(phrase, Counter()).update(fams)
            languages.setdefault(phrase, Counter())[report.language or "unknown"] += 1
    candidates = [p for p, c in support.items() if c >= min_reports]
    if not candidates:
        return []
    # Baseline: references of recent payments not confirmed as fraud
    fraud = select(InvestigationReport.transaction_id).where(InvestigationReport.status == "REVERSED_BY_ANALYST")
    refs = session.exec(select(Transaction.description).where(
        Transaction.description.is_not(None), Transaction.transaction_id.not_in(fraud))
        .order_by(Transaction.scored_at.desc()).limit(20_000)).all()
    baseline: Counter = Counter()
    wanted = set(candidates)
    for ref in refs:
        baseline.update(_phrases(ref or "") & wanted)
    known = {p.phrase for p in session.exec(select(ScamPhrase)).all()}
    lexicon = _compiled()
    out = []
    for phrase in candidates:
        if phrase in known or any(pattern.fullmatch(phrase) for pattern in lexicon.values()):
            continue
        report_rate = support[phrase] / max(1, len(reports))
        baseline_rate = baseline[phrase] / max(1, len(refs))
        lift = report_rate / baseline_rate if baseline_rate else None
        if lift is not None and lift < 20:
            continue                      # too common in honest payments to be a useful signal
        fam = families.get(phrase, Counter()).most_common(1)
        out.append({"phrase": phrase, "reports": support[phrase], "share_of_reports": round(report_rate, 3),
                    "in_ordinary_references": baseline[phrase], "lift": round(lift, 1) if lift else None,
                    "suggested_family": fam[0][0] if fam else None,
                    "language": languages[phrase].most_common(1)[0][0]})
    # Longer phrases first when they cover the same reports (avoid listing every sub-phrase)
    out.sort(key=lambda c: (-c["reports"], -len(c["phrase"].split())))
    kept: List[Dict[str, Any]] = []
    for cand in out:
        if not any(cand["phrase"] in k["phrase"] and k["reports"] >= cand["reports"] for k in kept):
            kept.append(cand)
    return kept[:limit]


_lexicon_cache: Dict[str, Any] = {"at": 0.0, "phrases": {}}


def approved_phrases() -> Dict[str, Dict[str, List[str]]]:
    """{family: {language: [phrases]}} approved by analysts (cached 30 s for the scoring path)."""
    if time.monotonic() - _lexicon_cache["at"] > 30:
        phrases: Dict[str, Dict[str, List[str]]] = {}
        try:
            with Session(engine) as s:
                for p in s.exec(select(ScamPhrase).where(ScamPhrase.active == True)).all():  # noqa: E712
                    phrases.setdefault(p.family, {}).setdefault(p.language, []).append(p.phrase)
        except Exception:
            phrases = _lexicon_cache["phrases"]
        if phrases != _lexicon_cache["phrases"]:
            from .typologies import _compiled

            _compiled.cache_clear()
        _lexicon_cache.update(at=time.monotonic(), phrases=phrases)
    return _lexicon_cache["phrases"]


def refresh_lexicon() -> None:
    _lexicon_cache["at"] = 0.0
    approved_phrases()


# ─────────────────────────────── routes ───────────────────────────────

router = APIRouter(prefix="/v1/admin", tags=["Warnings and scam intelligence"], dependencies=[Depends(verify_api_key)])


@router.get("/warnings/templates")
async def warning_templates(language: str = Query("en", max_length=16)):
    """The warnings customers see in one language, with their SMS and USSD forms, and whether the language
    file has been reviewed."""
    from .session_intel import _templates, ussd_text

    out = []
    for tpl in _templates(language):
        view = {k: tpl.get(k) for k in ("code", "severity", "title", "message", "confirm_label", "cancel_label", "sms")}
        view["language"] = tpl.get("language", "en")
        view["ussd"] = ussd_text(view)
        out.append(view)
    return {"language": language, "templates": out}


class VariantIn(BaseModel):
    name: str = PField(..., min_length=1, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    title: Optional[str] = PField(None, max_length=200)
    message: Optional[str] = PField(None, max_length=1000)
    confirm_label: Optional[str] = PField(None, max_length=80)
    cancel_label: Optional[str] = PField(None, max_length=80)
    sms: Optional[str] = PField(None, max_length=160)


class ExperimentIn(BaseModel):
    name: str = PField(..., min_length=3, max_length=128)
    warning_code: str = PField(..., min_length=3, max_length=64)
    language: Optional[str] = PField(None, max_length=16)
    variants: List[VariantIn] = PField(..., min_length=2, max_length=4)


@router.post("/warnings/experiments", status_code=201)
async def create_experiment(body: ExperimentIn, request: Request, session: Session = Depends(get_session)):
    """Start an experiment. The first variant is the control (usually with no overrides: today's wording)."""
    from .session_intel import DEFAULT_WARNINGS

    if body.warning_code not in {t["code"] for t in DEFAULT_WARNINGS}:
        raise HTTPException(422, "Unknown warning code")
    if len({v.name for v in body.variants}) != len(body.variants):
        raise HTTPException(422, "Variant names must differ")
    clash = session.exec(select(WarningExperiment).where(WarningExperiment.status == "RUNNING",
                                                         WarningExperiment.warning_code == body.warning_code,
                                                         WarningExperiment.language == body.language)).first()
    if clash:
        raise HTTPException(409, f"Experiment {clash.id} is already running on this warning")
    exp = WarningExperiment(name=body.name, warning_code=body.warning_code, language=body.language,
                            variants=json.dumps([v.model_dump(exclude_none=True) for v in body.variants]),
                            created_by=current_actor(request, None))
    session.add(exp)
    session.commit()
    session.refresh(exp)
    invalidate()
    return exp.model_dump()


@router.get("/warnings/experiments")
async def list_experiments(session: Session = Depends(get_session)):
    return {"experiments": [e.model_dump() for e in session.exec(
        select(WarningExperiment).order_by(WarningExperiment.id.desc())).all()]}


@router.get("/warnings/experiments/{experiment_id}/results")
async def experiment_results(experiment_id: int, session: Session = Depends(get_session)):
    exp = session.get(WarningExperiment, experiment_id)
    if not exp:
        raise HTTPException(404, "No such experiment")
    return results(session, exp)


@router.post("/warnings/experiments/{experiment_id}/stop")
async def stop_experiment(experiment_id: int, session: Session = Depends(get_session)):
    exp = session.get(WarningExperiment, experiment_id)
    if not exp:
        raise HTTPException(404, "No such experiment")
    if exp.status != "RUNNING":
        raise HTTPException(409, "Experiment already stopped")
    exp.status, exp.stopped_at = "STOPPED", _now().isoformat()
    session.add(exp)
    session.commit()
    invalidate()
    return results(session, exp)


class ReportsIn(BaseModel):
    reports: List[str] = PField(..., min_length=1, max_length=500)
    source: str = PField("analyst", max_length=32)
    language: Optional[str] = PField(None, max_length=16)


@router.post("/scam-intel/reports", status_code=201)
async def submit_reports(body: ReportsIn, request: Request, session: Session = Depends(get_session)):
    """What victims said: complaint text, call notes, scam reports. Personal details are not needed; strip
    them before sending."""
    actor = current_actor(request, None)
    for text in body.reports:
        session.add(ScamReport(text=text[:4000], source=body.source, language=body.language, created_by=actor))
    session.commit()
    return {"received": len(body.reports)}


@router.get("/scam-intel/emerging")
async def emerging_phrases(days: int = Query(30, ge=1, le=365), min_reports: int = Query(3, ge=2, le=1000),
                           language: Optional[str] = Query(None, max_length=16),
                           session: Session = Depends(get_session)):
    """Candidate scam phrases for an analyst to approve or ignore, each with the language it was found in.
    Reports are mined in their own language; pass language to see one."""
    return {"days": days, "language": language,
            "candidates": emerging(session, days, min_reports, language=language)}


class PhraseIn(BaseModel):
    phrase: str = PField(..., min_length=3, max_length=120)
    family: str = PField(..., min_length=3, max_length=32)
    language: str = PField("en", max_length=16)


@router.post("/scam-intel/phrases", status_code=201)
async def approve_phrase(body: PhraseIn, request: Request, session: Session = Depends(get_session)):
    """Add a phrase to the scam-narrative lexicon used on every payment."""
    from .typologies import NARRATIVE_POINTS, _fold

    family = body.family.upper()
    if family not in NARRATIVE_POINTS:
        raise HTTPException(422, f"Unknown family; one of {sorted(NARRATIVE_POINTS)}")
    phrase = _fold(body.phrase)
    if len(phrase) < 3:
        raise HTTPException(422, "Phrase too short")
    row = ScamPhrase(phrase=phrase, family=family, language=body.language, approved_by=current_actor(request, None))
    session.add(row)
    session.commit()
    session.refresh(row)
    refresh_lexicon()
    return row.model_dump()


@router.get("/scam-intel/phrases")
async def list_phrases(session: Session = Depends(get_session)):
    return {"phrases": [p.model_dump() for p in session.exec(select(ScamPhrase).order_by(ScamPhrase.id.desc())).all()]}


@router.delete("/scam-intel/phrases/{phrase_id}")
async def retire_phrase(phrase_id: int, session: Session = Depends(get_session)):
    row = session.get(ScamPhrase, phrase_id)
    if not row:
        raise HTTPException(404, "No such phrase")
    row.active = False
    session.add(row)
    session.commit()
    refresh_lexicon()
    return row.model_dump()
