"""Create the first managed admin key, so the deployment master key can be switched off.

    python -m app.bootstrap --name "ops-admin" --scopes admin,score [--tenant 044] [--expires-days 90]

The key is printed once and stored only as a hash. The action is written to the audit log.
"""
import argparse
import sys

from .api_key_manager import api_key_manager
from .audit import AuditAction, audit_logger
from .database import init_db


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", required=True)
    parser.add_argument("--scopes", default="admin")
    parser.add_argument("--tenant", default=None)
    parser.add_argument("--expires-days", type=int, default=None)
    args = parser.parse_args(argv)
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    unknown = set(scopes) - {"read", "write", "score", "admin"}
    if unknown:
        print(f"Unknown scopes: {sorted(unknown)}", file=sys.stderr)
        return 2
    init_db()
    created = api_key_manager.create_key(name=args.name, tenant_id=args.tenant, scopes=scopes,
                                         expires_days=args.expires_days)
    audit_logger.log(AuditAction.API_KEY_CREATE, actor_id="bootstrap-cli", resource_type="api_key",
                     resource_id=created["key_id"], tenant_id=args.tenant,
                     details={"name": args.name, "scopes": scopes, "via": "bootstrap"})
    print(f"key_id: {created['key_id']}")
    print(f"key:    {created['key']}")
    print("Store the key now; it cannot be shown again.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
