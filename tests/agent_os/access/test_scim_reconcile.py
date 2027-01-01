import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_os_access.identity import AdminContext, IdentityAuthorizationService
from agent_os_access.scim import SCIMCredentialStore
from agent_os_access.scim_reconcile import run_once


class SCIMReconcileEntrypointTests(unittest.TestCase):
    def test_run_once_processes_pending_outbox_using_configured_service_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "state"
            state.mkdir(mode=0o700)
            now = int(time.time())
            context = AdminContext("scim-provisioner", "tenant-a", now)
            identity = IdentityAuthorizationService(
                state / "identity.sqlite3", admin_authorizer=lambda ctx, permission: True,
                clock=lambda: now,
            )
            identity.register_principal(context, "alice")
            identity.create_role(context, "engineering", "Engineering")
            store = SCIMCredentialStore(state / "scim.sqlite3", clock=lambda: 1_800_000_000)
            with store._connect() as db:
                store.enqueue_role_reconciliation(db, "tenant-a", "group-1", [{
                    "action": "assign", "principal_id": "alice", "role_id": "engineering",
                }])
            config = {
                "state_directory": str(state),
                "scim": {
                    "enabled": True,
                    "tenant_id": "tenant-a",
                    "service_principal_id": "scim-provisioner",
                    "role_mappings": {},
                },
            }
            with patch("agent_os_access.scim_reconcile._read_root_config", return_value=config):
                self.assertEqual(run_once(config_path=root / "gateway.json"), 1)
            rows = store.role_reconciliation_status("tenant-a")
            self.assertEqual(rows[0]["status"], "completed")
            with identity._connect() as db:
                assignment = db.execute(
                    "SELECT revoked_at FROM identity_principal_roles "
                    "WHERE tenant_id=? AND principal_id=? AND role_id=?",
                    ("tenant-a", "alice", "engineering"),
                ).fetchone()
            self.assertIsNotNone(assignment)
            self.assertIsNone(assignment["revoked_at"])

    def test_disabled_scim_does_not_open_state_databases(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {
                "scim": {
                    "enabled": False,
                    "tenant_id": "tenant-a",
                    "service_principal_id": "scim-provisioner",
                    "role_mappings": {},
                },
            }
            with patch("agent_os_access.scim_reconcile._read_root_config", return_value=config):
                self.assertEqual(run_once(config_path=Path(directory) / "gateway.json"), 0)


if __name__ == "__main__":
    unittest.main()
