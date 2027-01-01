import tempfile
import unittest
from pathlib import Path

from agent_os_access.identity import AdminContext, IdentityAuthorizationService
from agent_os_access.scim import SCIMCredentialStore, SCIMRoleReconciliationWorker


class Clock:
    def __init__(self):
        self.value = 1_800_000_000

    def __call__(self):
        return self.value


class SCIMRoleOutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        root = Path(self.tmp.name)
        self.store = SCIMCredentialStore(root / "scim" / "scim.sqlite3", clock=self.clock)
        self.context = AdminContext("scim-provisioner", "tenant-a", int(self.clock()))
        self.identity = IdentityAuthorizationService(
            root / "identity" / "identity.sqlite3",
            admin_authorizer=lambda context, permission: True,
            clock=self.clock,
        )
        self.identity.register_principal(self.context, "alice")
        self.identity.create_role(self.context, "engineering", "Engineering")
        self.worker = SCIMRoleReconciliationWorker(self.store, self.identity)

    def tearDown(self):
        self.tmp.cleanup()

    def _enqueue(self, action="assign"):
        with self.store._connect() as db:
            return self.store.enqueue_role_reconciliation(
                db, "tenant-a", "group-123", [
                    {"action": action, "principal_id": "alice", "role_id": "engineering"},
                ],
            )

    def test_outbox_dispatch_assigns_role_and_marks_event_complete(self):
        event_id = self._enqueue()
        self.assertEqual(self.worker.run_once(self.context), 1)
        rows = self.store.role_reconciliation_status("tenant-a")
        self.assertEqual(rows[0]["event_id"], event_id)
        self.assertEqual(rows[0]["status"], "completed")
        decision = self.identity.authorize(
            tenant_id="tenant-a", principal_id="alice", permission="identity.assignments.manage",
        )
        # Assignment is persisted even when the role currently grants no permission.
        self.assertTrue(decision.allowed is False)
        with self.identity._connect() as db:
            row = db.execute(
                "SELECT revoked_at FROM identity_principal_roles WHERE tenant_id=? AND principal_id=? AND role_id=?",
                ("tenant-a", "alice", "engineering"),
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertIsNone(row["revoked_at"])

    def test_failed_delivery_is_retried_with_backoff(self):
        self._enqueue()

        class FlakyIdentity:
            def __init__(self, wrapped):
                self.wrapped = wrapped
                self.fail = True

            def assign_role(self, *args, **kwargs):
                if self.fail:
                    self.fail = False
                    raise RuntimeError("temporary database outage")
                return self.wrapped.assign_role(*args, **kwargs)

            def revoke_role(self, *args, **kwargs):
                return self.wrapped.revoke_role(*args, **kwargs)

        flaky = FlakyIdentity(self.identity)
        worker = SCIMRoleReconciliationWorker(self.store, flaky)
        self.assertEqual(worker.run_once(self.context), 0)
        row = self.store.role_reconciliation_status("tenant-a")[0]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["attempts"], 1)
        self.assertEqual(row["last_error_code"], "reconciliation_failed")
        self.clock.value += 2
        self.assertEqual(self.worker.run_once(self.context), 1)
        row = self.store.role_reconciliation_status("tenant-a")[0]
        self.assertEqual(row["status"], "completed")

    def test_worker_claims_only_its_authenticated_tenant(self):
        self._enqueue()
        with self.store._connect() as db:
            self.store.enqueue_role_reconciliation(db, "tenant-b", "group-2", [
                {"action": "assign", "principal_id": "alice", "role_id": "engineering"},
            ])
        self.assertEqual(self.worker.run_once(self.context), 1)
        statuses_a = self.store.role_reconciliation_status("tenant-a")
        statuses_b = self.store.role_reconciliation_status("tenant-b")
        self.assertEqual(statuses_a[0]["status"], "completed")
        self.assertEqual(statuses_b[0]["status"], "pending")

    def test_worker_metrics_track_attempts_failures_and_backlog_age(self):
        self._enqueue()
        self.assertEqual(self.worker.run_once(self.context), 1)
        stats = self.worker.last_run_stats
        self.assertEqual(stats, {
            "attempted_count": 1,
            "succeeded_count": 1,
            "failed_count": 0,
        })
        self.store.record_reconciliation_worker_run(
            "tenant-a", started_at=int(self.clock()) - 3,
            finished_at=int(self.clock()), attempted_count=1,
            succeeded_count=1, failed_count=0,
        )
        metrics = self.store.role_reconciliation_observability("tenant-a")
        self.assertEqual(metrics["backlog_total"], 1)
        self.assertEqual(metrics["completed"], 1)
        self.assertEqual(metrics["last_worker_run"]["outcome"], "success")
        self.assertEqual(metrics["worker_heartbeat_age_seconds"], 0)
        self.assertEqual(metrics["oldest_pending_age_seconds"], 0)

    def test_reconciliation_actions_are_transactional_with_group_mutation(self):
        self.store.create_user("tenant-a", "external-1", "alice", "Alice", True)
        user = self.store.get_by_external("tenant-a", "external-1")
        event_id = self.store.create_group_with_members(
            "tenant-a", "group-external", "engineering", [user["resource_id"]],
            reconciliation_actions=[{
                "action": "assign", "principal_id": "alice", "role_id": "engineering",
            }],
        )
        self.assertIsNotNone(self.store.get_group("tenant-a", event_id))
        rows = self.store.role_reconciliation_status("tenant-a")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["group_id"], event_id)
        self.assertEqual(rows[0]["status"], "pending")


if __name__ == "__main__":
    unittest.main()
