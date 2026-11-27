#!/usr/bin/env python3
"""Anonymise a bank's payment history on the bank's own machine, before it is shared for a pilot.

    python scripts/pilot_anonymise.py --input history.csv --output history_anon.csv --key-file pilot.key

Uses only the Python standard library, so it runs without installing SentinelNG. The input has the
columns of docs/pilot/DATA_SPEC.md. What it does to each column:

  identifiers (accounts, devices, terminals, sessions, phones)
      keyed pseudonyms: HMAC-SHA256 with a key that stays at the bank. The same account always gets
      the same pseudonym, so fan-in, velocity and repeat payees still work; without the key they can't
      be reversed or matched to anything outside the file.
  IP addresses
      the network (/24, or /48 for IPv6) is pseudonymised and a host number kept, so "same network"
      and "new network" still work.
  names (sender_name, receiver_name)
      keyed pseudonyms of the normalised name: "the same supplier name on a new account" (invoice
      redirection) still works. Checks that read the name itself (a payee calling itself a bank,
      sanctions screening) can't run on the file; --drop-names removes names entirely.
  narration (description)
      kept, with digits, e-mail addresses and URLs masked: scam wording ("refund", "verify your
      account") survives, account numbers and phone numbers do not. --drop-narration removes it.
  everything else (amount, currency, channel, timestamp, country, label, incumbent_alert ...)
      copied unchanged.

The key file is created on first use (32 random bytes). Keep it at the bank: it is what lets the bank
map a pseudonym in the pilot report back to the real account.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sys

# Column -> pseudonym namespace. Payer and payee share one namespace: an account that pays and is paid
# must keep one identity, or mule detection (money in, money out) can't see it.
IDENTIFIERS = {"transaction_id": "txn", "sender_id": "acct", "receiver_id": "acct", "device_fingerprint": "dev",
               "hardware_imei": "dev", "terminal_id": "term", "session_id": "sess", "sender_phone": "phone"}
NAMES = {"sender_name", "receiver_name"}
DROPPED = {"email", "bvn", "id_number", "national_id", "address"}
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_URL = re.compile(r"https?://\S+|www\.\S+", re.I)
_DIGITS = re.compile(r"\d")


def load_key(path: str) -> bytes:
    if os.path.exists(path):
        with open(path, "rb") as fh:
            key = fh.read().strip()
        if len(key) < 32:
            sys.exit(f"{path}: the key must be at least 32 bytes")
        return key
    key = secrets.token_hex(32).encode()
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
        fh.write(key)
    print(f"created key {path}: keep it at the bank", file=sys.stderr)
    return key


def pseudonym(key: bytes, kind: str, value: str) -> str:
    digest = hmac.new(key, f"{kind}:{value.strip()}".encode(), hashlib.sha256).hexdigest()
    return f"{kind[:3].upper()}-{digest[:20]}"


def ip_pseudonym(key: bytes, value: str) -> str:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return ""
    prefix = 24 if addr.version == 4 else 48
    net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    host = int(addr) - int(net.network_address)
    # A synthetic address in 10.0.0.0/8 per network, so tools that parse IPs still can
    n = int(pseudonym(key, "net", str(net))[-6:], 16)
    return f"10.{(n >> 8) & 255}.{n & 255}.{host % 254 + 1}"


def scrub(text: str) -> str:
    text = _EMAIL.sub("[email]", text)
    text = _URL.sub("[url]", text)
    return _DIGITS.sub("#", text)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--key-file", default="pilot.key")
    ap.add_argument("--drop-narration", action="store_true")
    ap.add_argument("--drop-names", action="store_true")
    args = ap.parse_args()
    key = load_key(args.key_file)

    with open(args.input, newline="", encoding="utf-8-sig") as src:
        reader = csv.DictReader(src)
        if not reader.fieldnames:
            sys.exit("the input has no header row")
        columns = [c for c in reader.fieldnames if c not in DROPPED
                   and not (c == "description" and args.drop_narration)
                   and not (c in NAMES and args.drop_names)]
        with open(args.output, "w", newline="", encoding="utf-8") as dst:
            writer = csv.DictWriter(dst, fieldnames=columns)
            writer.writeheader()
            rows = 0
            for row in reader:
                out = {}
                for col in columns:
                    value = row.get(col) or ""
                    if col in IDENTIFIERS and value:
                        value = pseudonym(key, IDENTIFIERS[col], value)
                    elif col in NAMES and value:
                        value = pseudonym(key, "name", " ".join(value.lower().split()))
                    elif col == "ip_address" and value:
                        value = ip_pseudonym(key, value)
                    elif col == "description" and value:
                        value = scrub(value)
                    out[col] = value
                writer.writerow(out)
                rows += 1
    dropped = sorted(set(reader.fieldnames) - set(columns))
    print(f"{rows} rows -> {args.output}; dropped columns: {', '.join(dropped) or 'none'}", file=sys.stderr)


if __name__ == "__main__":
    main()
