"""Hot-path optimisations must not change results: pruned sanctions screening equals exhaustive screening,
and entity links are counted without loading the table."""
import importlib.util
import io
import random
import sys
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from sqlmodel import Session

import app.main  # noqa: F401  (registers every table)
from app import sanctions as S
from app.database import engine, init_db


@pytest.fixture(autouse=True, scope="module")
def _tables():
    init_db()

GENERATOR = Path(__file__).resolve().parents[2] / "loadtest" / "synthetic_sanctions.py"


def _synthetic_list(designations: int) -> str:
    spec = importlib.util.spec_from_file_location("synthetic_sanctions", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    buffer = io.StringIO()
    argv = sys.argv
    sys.argv = ["synthetic_sanctions", "--designations", str(designations), "--seed", "11"]
    try:
        with redirect_stdout(buffer):
            module.main()
    finally:
        sys.argv = argv
    return buffer.getvalue()


def _exhaustive(screener, name, country=None, threshold=S.DEFAULT_THRESHOLD, limit=5):
    """The screening loop without any pruning: the reference the optimised path must equal."""
    queries = {S.normalise_name(name), S.normalise_name(name, entity=True)} - {""}
    candidates = set()
    for q in queries:
        for key in S._keys(q) or {"w:" + q}:
            candidates |= screener._index.get(key, set())
    best = {}
    for idx in candidates:
        e = screener._entries[idx]
        score = max(S._similarity(q, e.normalised) for q in queries)
        if country and e.countries:
            score += 3 if country.upper() in {c.upper() for c in e.countries} else -5
        if score >= threshold:
            key = (e.source, e.ref)
            best[key] = max(best.get(key, 0.0), score)
    return sorted(((k, round(min(v, 100.0), 6)) for k, v in best.items()), key=lambda kv: -kv[1])[:limit]


def test_pruned_screening_equals_exhaustive_screening():
    with Session(engine) as session:
        S.load_list(session, "CUSTOM", _synthetic_list(1500))
    S.screener.invalidate()
    S.screener._refresh()
    rng = random.Random(5)
    names = [e.name for e in rng.sample(S.screener._entries, 300)]
    queries = []
    for name in names:
        tokens = name.split()
        queries += [name, " ".join(reversed(tokens)), " ".join([tokens[0], tokens[-1]]),
                    name.replace("Muhammad", "Mohamed"), name[:-1] + "x"]
    queries += ["Muhammad Sani Abubakar", "Ali Hassan Bello", "Global Trading Ltd", "Grace Eze"]
    with_hits = 0
    for q in queries:
        country = rng.choice([None, "IR", "NG"])
        pruned = [((h.source, h.ref), round(h.score, 6)) for h in S.screener.screen(q, country)]
        assert pruned == _exhaustive(S.screener, q, country), q
        with_hits += bool(pruned)
    assert with_hits > len(queries) // 2          # the comparison covered real matches, not just misses


def test_entity_links_are_counted_not_reloaded():
    from app.entity_resolution import EntityResolutionService

    service = EntityResolutionService()
    account = f"ACC_{uuid.uuid4().hex[:8]}"
    device = f"DEV-{uuid.uuid4().hex[:8]}"
    links = [{"account_id": account, "identifier_type": "DEVICE", "value": device},
             {"account_id": account, "identifier_type": "DEVICE", "value": device},     # repeated in one batch
             {"account_id": account, "identifier_type": "IP", "value": "10.1.2.3"},
             {"account_id": "", "identifier_type": "IP", "value": "10.1.2.4"}]          # invalid: skipped
    assert service.link_identifiers(links) == {"links_added": 2, "links_refreshed": 1}
    assert service.link_identifiers(links[:1]) == {"links_added": 0, "links_refreshed": 1}
