# Real OFAC SDN records

`sdn.csv`, `alt.csv` and `add.csv` are 18 real designations (with their aliases and addresses) from OFAC's
legacy CSV files, in OFAC's own format. US government data, public domain. This excerpt is taken from the test
data of moov-io/watchman (Apache-2.0), `internal/ofactest/testdata/`, retrieved 2026-11-23.

They check that the parser reads the real files (OFAC's name order, bracketed program lists, `-0-` nulls,
aliases, addresses). They are too few to load-test screening: `loadtest/synthetic_sanctions.py` builds a list
the size of the full SDN list for that.
