"""Verify the audit log's hash chain in the database at DATABASE_URL (used by the restore drill)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "sentinel-ng-core"))

from app.audit import audit_logger  # noqa: E402

result = audit_logger.verify_chain()
print(result)
sys.exit(0 if result.get("valid") else 1)
