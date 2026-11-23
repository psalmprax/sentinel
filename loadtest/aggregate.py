#!/usr/bin/env python3
"""Merge bench_score.py reports from several load-generator pods into one result.

    kubectl logs -l job-name=sentinel-load --tail=-1 | python loadtest/aggregate.py

Throughput adds up (the pods run over the same period); percentiles come from the merged latency histograms,
so they are accurate to the histogram's bucket width (about 2.5%).
"""
import json
import math
import sys


def reports(text: str):
    decoder, i = json.JSONDecoder(), 0
    while True:
        i = text.find("{", i)
        if i < 0:
            return
        try:
            doc, end = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(doc, dict) and "histogram_ms" in doc:
            yield doc
        i = end


def percentile(counts, base, p):
    total = sum(counts.values())
    if not total:
        return None
    target, seen = math.ceil(total * p), 0
    for k in sorted(counts):
        seen += counts[k]
        if seen >= target:
            return round(base ** k / math.sqrt(base), 1)        # bucket midpoint (geometric)


def merge(docs):
    docs = list(docs)
    if not docs:
        raise SystemExit("no bench_score.py reports found in the input")
    base = docs[0]["histogram_ms"]["base"]
    counts, codes = {}, {}
    for d in docs:
        if d["histogram_ms"]["base"] != base:
            raise SystemExit("reports use different histogram bases")
        for k, v in d["histogram_ms"]["counts"].items():
            counts[int(k)] = counts.get(int(k), 0) + v
        for code, n in d["status_codes"].items():
            codes[code] = codes.get(code, 0) + n
    return {
        "generators": len(docs),
        "concurrency": sum(d["concurrency"] for d in docs),
        "duration_s": max(d["duration_s"] for d in docs),
        "requests_ok": sum(d["requests_ok"] for d in docs),
        "errors": sum(d["errors"] for d in docs),
        "status_codes": codes,
        "throughput_tps": round(sum(d["throughput_tps"] for d in docs), 1),
        "latency_ms": {"p50": percentile(counts, base, 0.50), "p95": percentile(counts, base, 0.95),
                       "p99": percentile(counts, base, 0.99), "max": max(d["latency_ms"]["max"] or 0 for d in docs)},
    }


if __name__ == "__main__":
    print(json.dumps(merge(reports(sys.stdin.read())), indent=2))
