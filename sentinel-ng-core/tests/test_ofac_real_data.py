"""Screening against real OFAC records (tests/fixtures/ofac, see its README)."""
from pathlib import Path

from sqlmodel import Session

from app.database import engine
from app.sanctions import iso2, load_list, parse_ofac, screener

DATA = Path(__file__).parent / "fixtures" / "ofac"


def _files():
    return [(DATA / f).read_text() for f in ("sdn.csv", "alt.csv", "add.csv")]


def test_parser_reads_the_real_files():
    entries = {e.ref: e for e in parse_ofac(*_files())}
    assert len(entries) == 18
    assert entries["33151"].primary_name == "SUEX OTC, S.R.O."                   # entity commas are kept
    assert entries["48603"].primary_name == "Dmitry Yuryevich KHOROSHEV"          # individuals: First LAST
    assert "Dmitrii Yuryevich KHOROSHEV" in entries["48603"].names                # aliases attached
    assert entries["11195"].programs == "NPWMD; IFSR; IRAN-CON-ARMS-EO"
    assert "HESA TRADE CENTER" in entries["11195"].names
    assert "Iran" in entries["11195"].countries                                   # from add.csv
    assert entries["40716"].entity_type == "vessel"


def test_countries_become_iso2():
    assert [iso2(c) for c in ("Russia", "Iran", "Korea, North", "Burma", "Belize", "RU", "Region: Crimea")] == \
        ["RU", "IR", "KP", "MM", "BZ", "RU", None]


def test_real_designations_are_found_and_country_agrees():
    with Session(engine) as s:
        load_list(s, "OFAC", *_files()[:2], filename="sdn.csv", addresses=_files()[2])
    hits = screener.screen("Dmitrii Khoroshev", country="RU")
    assert hits and hits[0].ref == "48603"
    same, other = screener.screen("Dmitry Khoroshev", country="RU"), screener.screen("Dmitry Khoroshev", country="BR")
    assert same[0].score > other[0].score                  # the listed country raises the score, never lowers it
    assert screener.screen("Hesa Trade Center", country="IR")[0].ref == "11195"
    assert screener.screen("Honor Bank ZAO")[0].ref == "12028"
    assert not screener.screen("Daniel Morales")            # common first name alone is not a hit
