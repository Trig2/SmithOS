import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from agent_os_access import (
    AccessDenied, AccessService, AuthenticatedUser, Operation,
    ProvisioningContext, WorkloadIdentity,
)


class AccessServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "access.db"
        self.allowed = True
        self.service = AccessService(
            self.db,
            lambda user, workload, tenant, operation: self.allowed,
        )
        self.user = AuthenticatedUser("user:alice", "tenant-acme", True)
        self.provisioner = ProvisioningContext(
            "admin:bootstrap", "tenant-acme", True, True
        )
        self.workload = WorkloadIdentity(
            "workload:agent-session-01", "tenant-acme", "agent", "runtime-01"
        )
        self.operation = Operation("files.read", "file", "file-123")
        self.service.register_workload(self.provisioner, self.workload)

    def tearDown(self):
        self.tmp.cleanup()

    def grant(self, **kwargs):
        return self.service.issue_delegation(
            self.user, self.workload, task_id="task-01", audience="tool-runner",
            operations=[self.operation], policy_version="policy-1", **kwargs
        )

    def test_issues_and_authorizes_scoped_operation(self):
        grant = self.grant()
        decision = self.service.authorize_execution(
            self.workload, delegation_id=grant, audience="tool-runner",
            request_id="request-001", operation=self.operation,
        )
        self.assertTrue(decision.allowed)

    def test_rejects_unauthenticated_provisioner(self):
        with self.assertRaises(AccessDenied):
            self.service.register_workload(
                ProvisioningContext("user:x", "tenant-acme", False, True),
                WorkloadIdentity("workload:new-agent", "tenant-acme", "agent", "runtime-2"),
            )

    def test_rejects_cross_tenant_delegation(self):
        with self.assertRaises(AccessDenied):
            self.service.issue_delegation(
                AuthenticatedUser("user:bob", "tenant-other", True),
                self.workload, task_id="task-02", audience="tool-runner",
                operations=[self.operation], policy_version="policy-1",
            )

    def test_rejects_operation_outside_scope(self):
        grant = self.grant()
        with self.assertRaises(AccessDenied):
            self.service.authorize_execution(
                self.workload, delegation_id=grant, audience="tool-runner",
                request_id="request-002",
                operation=Operation("files.delete", "file", "file-123"),
            )

    def test_rejects_wrong_workload(self):
        grant = self.grant()
        other = WorkloadIdentity(
            "workload:other-session", "tenant-acme", "agent", "runtime-other"
        )
        with self.assertRaises(AccessDenied):
            self.service.authorize_execution(
                other, delegation_id=grant, audience="tool-runner",
                request_id="request-003", operation=self.operation,
            )

    def test_rechecks_policy_at_execution(self):
        grant = self.grant()
        self.allowed = False
        with self.assertRaises(AccessDenied):
            self.service.authorize_execution(
                self.workload, delegation_id=grant, audience="tool-runner",
                request_id="request-004", operation=self.operation,
            )

    def test_revocation_is_enforced(self):
        grant = self.grant()
        self.service.revoke_delegation(
            delegation_id=grant, actor_id="user:alice", tenant_id="tenant-acme"
        )
        with self.assertRaises(AccessDenied):
            self.service.authorize_execution(
                self.workload, delegation_id=grant, audience="tool-runner",
                request_id="request-005", operation=self.operation,
            )

    def test_rejects_replayed_request_id(self):
        grant = self.grant()
        args = dict(
            delegation_id=grant, audience="tool-runner",
            request_id="request-replay", operation=self.operation,
        )
        self.service.authorize_execution(self.workload, **args)
        with self.assertRaises(AccessDenied):
            self.service.authorize_execution(self.workload, **args)

    def test_policy_denial_is_audited(self):
        self.allowed = False
        with self.assertRaises(AccessDenied):
            self.grant()
        events = self.service.list_audit_events(tenant_id="tenant-acme")
        self.assertTrue(any(event["event_type"] == "delegation.denied" for event in events))

    def test_caps_grant_lifetime(self):
        with self.assertRaises(ValueError):
            self.grant(ttl=timedelta(hours=2))


if __name__ == "__main__":
    unittest.main()
