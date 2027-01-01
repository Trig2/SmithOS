"""Scheduled worker for durable SCIM-to-RBAC role reconciliation.

This process uses only local SQLite state. It deliberately has no network
listener and derives its sole administrative identity from root-owned config.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import time

from .identity import AdminContext, IdentityAuthorizationService
from .scim import SCIMCredentialStore, SCIMRoleReconciliationWorker


def _read_root_config(path: Path) -> dict:
    if path.is_symlink():
        raise RuntimeError("identity configuration must not be a symlink")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("identity configuration must be root-owned and not group/world writable")
    with path.open("r", encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise RuntimeError("identity configuration must be a JSON object")
    return value


def run_once(*, config_path: str | Path | None = None, limit: int = 100) -> int:
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    path = Path(config_path or os.environ.get(
        "SMITHOS_IDENTITY_CONFIG", "/etc/smithos-identity/gateway.json"
    ))
    config = _read_root_config(path)
    scim = config.get("scim")
    if not isinstance(scim, dict) or set(scim) != {
        "enabled", "tenant_id", "service_principal_id", "role_mappings"
    }:
        raise RuntimeError("invalid SCIM configuration")
    if type(scim["enabled"]) is not bool:
        raise RuntimeError("SCIM enabled must be boolean")
    if not scim["enabled"]:
        return 0

    tenant_id = scim["tenant_id"]
    principal_id = scim["service_principal_id"]
    if not isinstance(tenant_id, str) or not tenant_id or not isinstance(principal_id, str) or not principal_id:
        raise RuntimeError("SCIM tenant and service principal must be configured")
    state_dir = Path(config.get("state_directory", ""))
    if not state_dir.is_absolute() or not state_dir.is_dir() or state_dir.is_symlink():
        raise RuntimeError("SCIM state directory must be an existing absolute directory")
    state_info = state_dir.stat()
    if state_info.st_uid != os.geteuid() or state_info.st_mode & 0o077:
        raise RuntimeError("SCIM state directory must be private and owned by the service account")

    def authorize(context: AdminContext, permission: str) -> bool:
        return (
            context.principal_id == principal_id
            and context.tenant_id == tenant_id
            and permission == "identity.assignments.manage"
        )

    identity = IdentityAuthorizationService(
        state_dir / "identity.sqlite3", admin_authorizer=authorize,
    )
    store = SCIMCredentialStore(state_dir / "scim.sqlite3")
    context = AdminContext(principal_id, tenant_id, int(time.time()))
    worker = SCIMRoleReconciliationWorker(store, identity)
    started_at = int(time.time())
    processed = worker.run_once(context, limit=limit)
    finished_at = int(time.time())
    stats = worker.last_run_stats
    store.record_reconciliation_worker_run(
        tenant_id,
        started_at=started_at,
        finished_at=finished_at,
        attempted_count=stats["attempted_count"],
        succeeded_count=stats["succeeded_count"],
        failed_count=stats["failed_count"],
    )
    return processed


def main() -> int:
    parser = argparse.ArgumentParser(description="Process pending SmithOS SCIM role reconciliation events")
    parser.add_argument("--limit", type=int, default=100, help="maximum events to claim (1-1000)")
    args = parser.parse_args()
    try:
        processed = run_once(limit=args.limit)
    except Exception:
        # Keep diagnostics generic; never print configuration, payloads, or credentials.
        print("SmithOS SCIM reconciliation worker failed; inspect service logs and configuration.")
        return 1
    print(f"SmithOS SCIM reconciliation worker processed {processed} event(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
