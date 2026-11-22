"""Measure detection quality on labelled payments, and compare with the system a bank runs today.

"Better than system X" only means something on the same payments, at the same alert volume,
judged against confirmed outcomes. This module does exactly that:

1. Replays a bank's labelled history (CSV, oldest first) through the full decision pipeline, so
   profiles, velocity and payee history build up as they would have in production.
2. Reports detection at the engine's own operating point: alerts, precision, recall (share of
   fraud caught), the false-positive ratio (genuine alerts per fraud caught, the industry's
   usual cost measure) and the share of fraud *value* caught.
3. Ranks by score to report recall at fixed alert rates and ROC AUC, so different thresholds
   can be compared fairly.
4. With an ``incumbent_alert`` column (the current system's alert on each payment), compares
   head to head: fraud each system caught that the other missed, and — the fair test —
   Sentinel's recall when it raises exactly as many alerts as the incumbent did.

Input columns: the /v1/score fields (transaction_id, sender_id, receiver_id, amount, currency,
channel, timestamp, description, receiver_name, ... any subset), ``label`` (1 = confirmed fraud,
0 = genuine), and optionally ``incumbent_alert`` (1/0), ``incumbent_score``, ``fraud_type`` and
``warmup`` (1 = replay to build history, but leave out of the metrics: send the months before
the evaluation period this way, or every customer starts with no history).

Run it on an isolated database: ``scripts/benchmark.py`` creates a throwaway one.
"""
from __future__ import annotations

import csv
import math
import statistics
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

PAYLOAD_FIELDS = {
    "transaction_id", "sender_id", "receiver_id", "amount", "currency", "channel", "timestamp", "description",
    "location", "device_fingerprint", "ip_address", "terminal_id", "direction", "sender_name", "receiver_name",
    "sender_country", "receiver_country", "payee_name_verdict", "sender_balance", "initiation", "sender_phone",
    "vasp_name", "mcc", "session_id", "branch_id",
}
NUMERIC = {"amount", "sender_balance"}


@dataclass
class Row:
    payload: Dict
    label: int
    incumbent_alert: Optional[int] = None
    incumbent_score: Optional[float] = None
    fraud_type: Optional[str] = None
    warmup: bool = False
    score: float = 0.0
    action: str = ""
    latency_ms: float = 0.0
    typologies: List[str] = field(default_factory=list)

    @property
    def alerted(self) -> bool:
        return self.action not in ("APPROVE", "")

    @property
    def amount(self) -> float:
        return float(self.payload.get("amount") or 0.0)


def read_csv(path: str) -> List[Row]:
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        for raw in csv.DictReader(handle):
            payload = {}
            for key, value in raw.items():
                if key in PAYLOAD_FIELDS and value not in (None, ""):
                    payload[key] = float(value) if key in NUMERIC else value
            rows.append(Row(payload, int(float(raw.get("label") or 0)),
                            int(float(raw["incumbent_alert"])) if raw.get("incumbent_alert") not in (None, "") else None,
                            float(raw["incumbent_score"]) if raw.get("incumbent_score") not in (None, "") else None,
                            raw.get("fraud_type") or None, str(raw.get("warmup") or "0") in ("1", "true", "True")))
    rows.sort(key=lambda r: str(r.payload.get("timestamp", "")))
    return rows


def replay(rows: Iterable[Row], client, headers: Dict[str, str]) -> List[Row]:
    out = []
    for row in rows:
        started = time.perf_counter()
        resp = client.post("/v1/score", json=row.payload, headers=headers)
        row.latency_ms = (time.perf_counter() - started) * 1000
        if resp.status_code != 200:
            raise RuntimeError(f"{row.payload.get('transaction_id')}: HTTP {resp.status_code} {resp.text[:200]}")
        body = resp.json()
        row.score, row.action = float(body["risk_score"]), body["recommended_action"]
        row.typologies = [t["code"] for t in body.get("typologies", [])]
        out.append(row)
    return out


def _rates(alerted: List[bool], rows: List[Row]) -> Dict:
    tp = sum(1 for a, r in zip(alerted, rows) if a and r.label)
    fp = sum(1 for a, r in zip(alerted, rows) if a and not r.label)
    fn = sum(1 for a, r in zip(alerted, rows) if not a and r.label)
    fraud_value = sum(r.amount for r in rows if r.label)
    caught_value = sum(r.amount for a, r in zip(alerted, rows) if a and r.label)
    return {"alerts": tp + fp, "alert_rate": round((tp + fp) / len(rows), 4) if rows else 0.0,
            "true_positives": tp, "false_positives": fp, "missed_fraud": fn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "false_positive_ratio": round(fp / tp, 2) if tp else None,
            "value_detection_rate": round(caught_value / fraud_value, 4) if fraud_value else None}


def _auc(scores: List[float], labels: List[int]) -> Optional[float]:
    pos = [s for s, y in zip(scores, labels) if y]
    neg = [s for s, y in zip(scores, labels) if not y]
    if not pos or not neg:
        return None
    ranked = sorted((s, i) for i, s in enumerate(scores))
    ranks = [0.0] * len(scores)
    i = 0
    while i < len(ranked):  # average ranks over ties
        j = i
        while j + 1 < len(ranked) and ranked[j + 1][0] == ranked[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks[ranked[k][1]] = (i + j) / 2 + 1
        i = j + 1
    pos_rank_sum = sum(r for r, y in zip(ranks, labels) if y)
    return round((pos_rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)), 4)


def _top_k(rows: List[Row], k: int, key) -> List[bool]:
    order = sorted(range(len(rows)), key=lambda i: -key(rows[i]))
    chosen = set(order[:k])
    return [i in chosen for i in range(len(rows))]


def evaluate(rows: List[Row]) -> Dict:
    warm = sum(1 for r in rows if r.warmup)
    rows = [r for r in rows if not r.warmup]
    n = len(rows)
    labels = [r.label for r in rows]
    report: Dict = {"payments": n, "warmup_payments": warm, "fraud": sum(labels), "fraud_rate": round(sum(labels) / n, 4) if n else 0.0,
                    "sentinel": _rates([r.alerted for r in rows], rows),
                    "sentinel_auc": _auc([r.score for r in rows], labels)}
    report["sentinel_recall_at_alert_rate"] = {
        f"{rate:.1%}": _rates(_top_k(rows, max(1, math.ceil(rate * n)), lambda r: r.score), rows)["recall"]
        for rate in (0.005, 0.01, 0.02, 0.05)}
    latencies = sorted(r.latency_ms for r in rows)
    if latencies:
        report["latency_ms"] = {"p50": round(statistics.median(latencies), 2),
                                "p95": round(latencies[int(0.95 * (len(latencies) - 1))], 2),
                                "p99": round(latencies[int(0.99 * (len(latencies) - 1))], 2)}
    by_type: Dict[str, List[Row]] = {}
    for r in rows:
        if r.label and r.fraud_type:
            by_type.setdefault(r.fraud_type, []).append(r)
    if by_type:
        report["recall_by_fraud_type"] = {t: round(sum(x.alerted for x in rs) / len(rs), 4)
                                          for t, rs in sorted(by_type.items())}
        report["typology_named_correctly"] = {
            t: round(sum(1 for x in rs if x.typologies and t in x.typologies) / len(rs), 4)
            for t, rs in sorted(by_type.items())}

    if all(r.incumbent_alert is not None for r in rows) and rows:
        inc = [bool(r.incumbent_alert) for r in rows]
        report["incumbent"] = _rates(inc, rows)
        if all(r.incumbent_score is not None for r in rows):
            report["incumbent_auc"] = _auc([r.incumbent_score for r in rows], labels)
        k = sum(inc)
        same_volume = _rates(_top_k(rows, k, lambda r: r.score), rows) if k else None
        fraud = [i for i, r in enumerate(rows) if r.label]
        sent = [r.alerted for r in rows]
        both = sum(1 for i in fraud if sent[i] and inc[i])
        only_s = sum(1 for i in fraud if sent[i] and not inc[i])
        only_i = sum(1 for i in fraud if inc[i] and not sent[i])
        # Every payment on which the two disagree, judged by the confirmed outcome
        s_right = sum(1 for r, s, i in zip(rows, sent, inc) if s != i and s == bool(r.label))
        i_right = sum(1 for r, s, i in zip(rows, sent, inc) if s != i and i == bool(r.label))
        report["head_to_head"] = {
            "fraud_caught_by_both": both, "fraud_caught_only_by_sentinel": only_s,
            "fraud_caught_only_by_incumbent": only_i, "fraud_missed_by_both": len(fraud) - both - only_s - only_i,
            "disagreements": s_right + i_right,
            "sentinel_right_when_they_disagree": round(s_right / (s_right + i_right), 4) if s_right + i_right else None,
            "sentinel_at_incumbent_alert_volume": same_volume,
            "verdict": _verdict(report["incumbent"], same_volume),
        }
    return report


def _verdict(incumbent: Dict, same_volume: Optional[Dict]) -> str:
    if not same_volume or incumbent["recall"] is None or same_volume["recall"] is None:
        return "Not enough alerts or fraud to compare."
    a, b = same_volume["recall"], incumbent["recall"]
    if a > b:
        return f"At the incumbent's alert volume Sentinel catches {a:.1%} of fraud against {b:.1%}."
    if a < b:
        return f"At the incumbent's alert volume Sentinel catches less fraud: {a:.1%} against {b:.1%}."
    return f"At the incumbent's alert volume both catch {a:.1%} of fraud."


def markdown(report: Dict, title: str = "Detection benchmark") -> str:
    s = report["sentinel"]
    lines = [f"# {title}", "",
             f"{report['payments']:,} payments, {report['fraud']:,} confirmed fraud ({report['fraud_rate']:.2%}).", "",
             "| | Sentinel" + (" | Incumbent |" if "incumbent" in report else " |"),
             "|---|---" + ("|---|" if "incumbent" in report else "|")]
    inc = report.get("incumbent", {})

    def cell(d, key, pct=True):
        v = d.get(key)
        return "n/a" if v is None else (f"{v:.1%}" if pct else f"{v:,}")
    for label, key, pct in (("Alerts", "alerts", False), ("Alert rate", "alert_rate", True),
                            ("Fraud caught (recall)", "recall", True), ("Precision", "precision", True),
                            ("False positives per fraud caught", "false_positive_ratio", False),
                            ("Fraud value caught", "value_detection_rate", True)):
        row = f"| {label} | {cell(s, key, pct)}"
        lines.append(row + (f" | {cell(inc, key, pct)} |" if inc else " |"))
    if report.get("sentinel_auc") is not None:
        lines.append(f"| ROC AUC | {report['sentinel_auc']:.3f}" +
                     (f" | {report['incumbent_auc']:.3f} |" if report.get("incumbent_auc") is not None else
                      (" | n/a |" if inc else " |")))
    if "head_to_head" in report:
        h = report["head_to_head"]
        lines += ["", "## Head to head", "", h["verdict"], "",
                  f"- Fraud caught by both: {h['fraud_caught_by_both']}",
                  f"- Caught only by Sentinel: {h['fraud_caught_only_by_sentinel']}",
                  f"- Caught only by the incumbent: {h['fraud_caught_only_by_incumbent']}",
                  f"- Missed by both: {h['fraud_missed_by_both']}"]
        if h["sentinel_right_when_they_disagree"] is not None:
            lines.append(f"- When the two disagree ({h['disagreements']} payments), Sentinel is right "
                         f"{h['sentinel_right_when_they_disagree']:.1%} of the time")
    if "recall_by_fraud_type" in report:
        lines += ["", "## By fraud type", "", "| Type | Caught | Typology named |", "|---|---|---|"]
        for t, v in report["recall_by_fraud_type"].items():
            lines.append(f"| {t} | {v:.1%} | {report['typology_named_correctly'][t]:.1%} |")
    if "latency_ms" in report:
        lat = report["latency_ms"]
        lines += ["", f"Latency per decision (in-process, includes storage): p50 {lat['p50']} ms, "
                      f"p95 {lat['p95']} ms, p99 {lat['p99']} ms."]
    return "\n".join(lines) + "\n"


# ───────────────────────────── public datasets ─────────────────────────────
# IBM AMLworld (Altman et al., NeurIPS 2023; Kaggle "IBM Transactions for Anti Money Laundering"):
#   Timestamp, From Bank, Account, To Bank, Account, Amount Received, Receiving Currency,
#   Amount Paid, Payment Currency, Payment Format, Is Laundering
# SAML-D (Oztas et al., IEEE ICEBE 2023; Kaggle): Time, Date, Sender_account, Receiver_account,
#   Amount, Payment_currency, Received_currency, Sender_bank_location, Receiver_bank_location,
#   Payment_type, Is_laundering, Laundering_type
# Both label laundering per transaction (about 0.1% of rows).

AMLWORLD_CURRENCIES = {"US Dollar": "USD", "Euro": "EUR", "Yuan": "CNY", "Yen": "JPY", "UK Pound": "GBP",
                       "Rupee": "INR", "Ruble": "RUB", "Canadian Dollar": "CAD", "Australian Dollar": "AUD",
                       "Swiss Franc": "CHF", "Mexican Peso": "MXN", "Brazil Real": "BRL", "Shekel": "ILS",
                       "Saudi Riyal": "SAR", "Bitcoin": "BTC"}
AMLWORLD_CHANNELS = {"ACH": "ACH", "Wire": "SWIFT", "Cheque": "CHEQUE", "Credit Card": "CARD", "Cash": "CASH",
                     "Reinvestment": "BANK_TRANSFER", "Bitcoin": "CRYPTO"}
# Approximate September 2022 rates (units per USD): they only size foreign amounts for the thresholds.
SEPT_2022_RATES = {"EUR": 1.0, "CNY": 6.95, "JPY": 143.0, "GBP": 0.88, "INR": 80.0, "RUB": 60.0, "CAD": 1.33,
                   "AUD": 1.50, "CHF": 0.97, "MXN": 20.0, "BRL": 5.2, "ILS": 3.45, "SAR": 3.76, "BTC": 0.00005,
                   "AED": 3.67, "NGN": 430.0, "TRY": 18.3, "MAD": 10.6, "PKR": 230.0, "ALL": 117.0}
SAMLD_COUNTRIES = {"uk": "GB", "uae": "AE", "nigeria": "NG", "turkey": "TR", "morocco": "MA", "mexico": "MX",
                   "spain": "ES", "pakistan": "PK", "albania": "AL", "italy": "IT", "germany": "DE",
                   "netherlands": "NL", "france": "FR", "usa": "US", "india": "IN", "japan": "JP", "austria": "AT",
                   "switzerland": "CH"}
SAMLD_CURRENCY_WORDS = (("pound", "GBP"), ("euro", "EUR"), ("dirham", "AED"), ("dollar", "USD"), ("yen", "JPY"),
                        ("rupee", "INR"), ("naira", "NGN"), ("lira", "TRY"), ("peso", "MXN"), ("franc", "CHF"),
                        ("lek", "ALL"))


def _amlworld_time(value: str) -> str:
    from datetime import datetime, timezone

    return datetime.strptime(value.strip(), "%Y/%m/%d %H:%M").replace(tzinfo=timezone.utc).isoformat()


def read_amlworld(path: str, limit: Optional[int] = None, warmup_fraction: float = 0.2) -> List[Row]:
    rows: List[Row] = []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        col = {name: i for i, name in enumerate(header) if name not in ("Account",)}
        accounts = [i for i, name in enumerate(header) if name.startswith("Account")]
        for n, raw in enumerate(reader):
            if limit and n >= limit:
                break
            sender = f"{raw[col['From Bank']]}:{raw[accounts[0]]}"
            receiver = f"{raw[col['To Bank']]}:{raw[accounts[1]]}"
            currency = AMLWORLD_CURRENCIES.get(raw[col["Payment Currency"]].strip(), "USD")
            fmt = raw[col["Payment Format"]].strip()
            payload = {"transaction_id": f"AW{n:09d}", "sender_id": sender, "receiver_id": receiver,
                       "amount": float(raw[col["Amount Paid"]]), "currency": currency,
                       "channel": AMLWORLD_CHANNELS.get(fmt, "BANK_TRANSFER"),
                       "timestamp": _amlworld_time(raw[col["Timestamp"]])}
            if fmt == "Bitcoin" or currency == "BTC":
                payload["vasp_name"] = "crypto"
            rows.append(Row(payload, int(raw[col["Is Laundering"]].strip() or 0)))
    return _mark_warmup(rows, warmup_fraction)


def read_samld(path: str, limit: Optional[int] = None, warmup_fraction: float = 0.2) -> List[Row]:
    from datetime import datetime, timezone

    rows: List[Row] = []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        for n, raw in enumerate(csv.DictReader(handle)):
            if limit and n >= limit:
                break
            raw = {k.strip().lower(): (v or "").strip() for k, v in raw.items()}
            when = datetime.fromisoformat(f"{raw['date']}T{raw['time']}").replace(tzinfo=timezone.utc).isoformat()
            word = raw.get("payment_currency", "").lower()
            currency = next((code for key, code in SAMLD_CURRENCY_WORDS if key in word), "GBP")
            payment_type = raw.get("payment_type", "").lower()
            channel = ("CASH" if "cash" in payment_type else "CARD" if "card" in payment_type else
                       "SWIFT" if "cross" in payment_type else "ACH" if "ach" in payment_type else
                       "CHEQUE" if "cheque" in payment_type else "BANK_TRANSFER")
            payload = {"transaction_id": f"SD{n:09d}", "sender_id": raw["sender_account"],
                       "receiver_id": raw["receiver_account"], "amount": float(raw["amount"]), "currency": currency,
                       "channel": channel, "timestamp": when}
            country = SAMLD_COUNTRIES.get(raw.get("receiver_bank_location", "").lower())
            if country:
                payload["receiver_country"] = country
            label = int(raw.get("is_laundering") or 0)
            rows.append(Row(payload, label, fraud_type=(raw.get("laundering_type") or None) if label else None))
    rows.sort(key=lambda r: r.payload["timestamp"])
    return _mark_warmup(rows, warmup_fraction)


def _mark_warmup(rows: List[Row], fraction: float) -> List[Row]:
    """The first part of the period builds history; the rest is measured (causal, like production)."""
    cut = int(len(rows) * max(0.0, min(fraction, 0.9)))
    for r in rows[:cut]:
        r.warmup = True
    return rows
