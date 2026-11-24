#!/usr/bin/env python3
"""Hub-account look-back queries: before (window on riskassessment.created_at) vs after (transaction.scored_at).

Builds a PostgreSQL table where one merchant has --hub-rows inbound payments spread over 120 days, next to
--other-rows ordinary payments, then times the fan-in, inflow and profile queries the score path runs for that
receiver. "Before" is the SQL the score path ran up to 2.7.1; "after" calls the current functions.

Run against a scratch database at Alembic head (it truncates the transaction tables):

    cd sentinel-ng-core
    DATABASE_URL=postgresql://user:pass@host/scratch python ../loadtest/bench_hub_queries.py --hub-rows 2000000
"""
import argparse
import os
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa

sys.path.insert(0, os.getcwd())

OLD_FAN_IN_EARLIER = ('SELECT DISTINCT t.sender_id FROM "transaction" t JOIN riskassessment r ON r.transaction_id = '
                      't.transaction_id WHERE t.receiver_id = :acct AND r.created_at < :since '
                      'AND t.sender_id IN :recent')
OLD = {
    # 2.7.1 receiver_fan_in ran this, then OLD_FAN_IN_EARLIER for the payers it found
    "fan_in (24h)": 'SELECT DISTINCT t.sender_id FROM "transaction" t JOIN riskassessment r ON r.transaction_id = '
                    't.transaction_id WHERE t.receiver_id = :acct AND r.created_at >= :since',
    "inflows (60 min)": 'SELECT COALESCE(SUM(COALESCE(t.base_amount, t.amount)), 0), COUNT(DISTINCT t.sender_id) '
                        'FROM "transaction" t JOIN riskassessment r ON r.transaction_id = t.transaction_id '
                        'WHERE t.receiver_id = :acct AND r.created_at >= :since60',
    "profile (90d, 500 rows)": 'SELECT COALESCE(t.base_amount, t.amount) FROM "transaction" t JOIN riskassessment r '
                               'ON r.transaction_id = t.transaction_id WHERE t.receiver_id = :acct AND '
                               'r.created_at >= :since90 ORDER BY r.id DESC LIMIT 500',
}


def new_queries():
    """The functions the score path calls now."""
    from sqlmodel import Session

    from app import decisioning
    from app.database import engine

    def run(fn):
        def go():
            with Session(engine) as s:
                return fn(s)
        return go

    return {
        "fan_in (24h)": run(lambda s: decisioning.receiver_fan_in(s, "HUB", 24)),
        "inflows (60 min)": run(lambda s: decisioning.recent_inflows(s, "HUB", 60)),
        "profile (90d, 500 rows)": run(lambda s: decisioning.inflow_profile(s, "HUB")),
    }


def build(conn, hub_rows: int, other_rows: int) -> None:
    conn.execute(sa.text('TRUNCATE riskassessment, "transaction" CASCADE'))
    now = datetime.now(timezone.utc).isoformat()
    for label, rows, receiver in (("hub", hub_rows, "'HUB'"), ("oth", other_rows, "'R' || (g % 50000)")):
        # Payments evenly spread over the last 120 days, newest first.
        conn.execute(sa.text(f'''
            INSERT INTO "transaction" (transaction_id, sender_id, receiver_id, amount, currency, channel, timestamp,
                                       direction, scored_at)
            SELECT '{label}' || g, 'C' || (g % 400000), {receiver}, 10 + g % 90, 'USD', 'CARD', :now, 'outflow',
                   to_char(((:now)::timestamptz - (g::float / :n) * interval '120 days') AT TIME ZONE 'UTC',
                           'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')
            FROM generate_series(1, :n) g'''), {"n": rows, "now": now})
    conn.execute(sa.text('''INSERT INTO riskassessment (transaction_id, risk_score, risk_level, recommended_action,
                            flags, analysis, created_at)
                            SELECT transaction_id, 1, 'LOW', 'APPROVE', '', '', scored_at FROM "transaction"'''))
    conn.execute(sa.text('ANALYZE "transaction"'))
    conn.execute(sa.text("ANALYZE riskassessment"))


def old_fan_in(conn, params):
    recent = {r[0] for r in conn.execute(sa.text(OLD["fan_in (24h)"]), params)}
    if not recent:
        return 0
    earlier_sql = sa.text(OLD_FAN_IN_EARLIER).bindparams(sa.bindparam("recent", expanding=True))
    earlier = {r[0] for r in conn.execute(earlier_sql, {**params, "recent": list(recent)})}
    return len(recent - earlier)


def timed(fn, repeats: int):
    fn()                                     # warm the cache: compare plans, not disk reads
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples), max(samples)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hub-rows", type=int, default=2_000_000)
    ap.add_argument("--other-rows", type=int, default=1_000_000)
    ap.add_argument("--repeats", type=int, default=7)
    ap.add_argument("--reuse", action="store_true", help="keep the data from the last run")
    args = ap.parse_args()
    url = os.environ["DATABASE_URL"]
    if url.startswith(("postgresql://", "postgres://")):          # psycopg2, as in app/database.py
        url = "postgresql+psycopg2://" + url.split("://", 1)[1]
    engine = sa.create_engine(url, isolation_level="AUTOCOMMIT")
    if not args.reuse:
        with engine.connect() as conn:
            start = time.time()
            build(conn, args.hub_rows, args.other_rows)
            print(f"built {args.hub_rows:,} hub + {args.other_rows:,} other payments in {time.time() - start:.0f}s")
    now = datetime.now(timezone.utc)
    params = {"acct": "HUB", "since": (now - timedelta(hours=24)).isoformat(),
              "since60": (now - timedelta(minutes=60)).isoformat(), "since90": (now - timedelta(days=90)).isoformat()}
    new = new_queries()
    print(f"{'query':26} {'before: median / max ms':>26} {'after: median / max ms':>26}")
    with engine.connect() as conn:
        for name, sql in OLD.items():
            if name.startswith("fan_in"):
                assert old_fan_in(conn, params) == new[name](), "fan-in results differ"
                before = timed(lambda: old_fan_in(conn, params), args.repeats)
            else:
                before = timed(lambda: conn.execute(sa.text(sql), params).all(), args.repeats)
            after = timed(new[name], args.repeats)
            print(f"{name:26} {before[0]:>14.1f} / {before[1]:<9.1f} {after[0]:>14.1f} / {after[1]:<9.1f}")


if __name__ == "__main__":
    main()
