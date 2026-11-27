"""The bank-side anonymiser keeps what detection needs and nothing that identifies a customer."""
import csv
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "pilot_anonymise.py"


def run(tmp_path, rows, *extra):
    src, dst, key = tmp_path / "in.csv", tmp_path / "out.csv", tmp_path / "pilot.key"
    with open(src, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    subprocess.run([sys.executable, "-I", str(SCRIPT), "--input", str(src), "--output", str(dst),
                    "--key-file", str(key), *extra], check=True, capture_output=True)
    return list(csv.DictReader(open(dst))), key


ROWS = [
    {"transaction_id": "T1", "sender_id": "0123456789", "receiver_id": "MULE-1", "amount": "50000", "channel": "WEB",
     "timestamp": "2026-10-01T10:00:00Z", "receiver_name": "Acme Supplies Ltd", "ip_address": "102.89.10.20",
     "description": "refund to 08031234567 jane@example.com", "label": "1", "bvn": "22222222222"},
    {"transaction_id": "T2", "sender_id": "MULE-1", "receiver_id": "CASHOUT-9", "amount": "49000", "channel": "WEB",
     "timestamp": "2026-10-01T10:05:00Z", "receiver_name": "acme  supplies ltd", "ip_address": "102.89.10.99",
     "description": "urgent", "label": "1", "bvn": "33333333333"},
]


def test_identities_go_and_structure_stays(tmp_path):
    out, key = run(tmp_path, ROWS)
    text = Path(tmp_path / "out.csv").read_text()
    for secret in ("0123456789", "MULE-1", "CASHOUT-9", "Acme", "08031234567", "jane@example.com", "22222222222",
                   "102.89"):
        assert secret not in text
    assert "bvn" not in out[0]
    assert out[0]["receiver_id"] == out[1]["sender_id"], "an account that is paid and pays must keep one identity"
    assert out[0]["receiver_name"] == out[1]["receiver_name"], "the same name (normalised) must match"
    assert out[0]["ip_address"].rsplit(".", 1)[0] == out[1]["ip_address"].rsplit(".", 1)[0], "same /24 network"
    assert "refund" in out[0]["description"] and "#" in out[0]["description"]
    assert out[0]["amount"] == "50000" and out[0]["label"] == "1"
    assert key.stat().st_mode & 0o077 == 0, "the key file must be private"


def test_same_key_same_pseudonyms_new_key_different(tmp_path):
    first, _ = run(tmp_path, ROWS)
    (tmp_path / "out.csv").unlink()
    again, _ = run(tmp_path, ROWS)
    assert first == again
    other = tmp_path / "other"
    other.mkdir()
    fresh, _ = run(other, ROWS)
    assert fresh[0]["sender_id"] != first[0]["sender_id"]


def test_drop_options(tmp_path):
    out, _ = run(tmp_path, ROWS, "--drop-names", "--drop-narration")
    assert "receiver_name" not in out[0] and "description" not in out[0]
