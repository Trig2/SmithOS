import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_os_access.identity import (
    AdminContext,
    IdentityAuthorizationError,
    IdentityAuthorizationService,
)
from agent_os_access.lifecycle import IdentityLifecycleService
from agent_os_access.sessions import SessionError, SessionService


class IdentityLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.now = 1_800_000_000
        self.admin_permissions = {
            "identity.principals.manage",
            "identity.roles.manage",
            "identity.assignments.manage",
        }
        self.identity = IdentityAuthorizationService(
            root / "identity" / "identity.sqlite3",
            admin_authorizer=lambda context, permission: permission in self.admin_permissions,
            clock=lambda: self.now,
        )
        self.sessions = SessionService(
            root / "sessions" / "sessions.sqlite3",
            clock=lambda: self.now,
        )
        self.lifecycle = IdentityLifecycleService(self.identity, self.sessions)
        self.admin = AdminContext("issuer|admin", "tenant-a", self.now - 10)
        self.identity.register_principal(self.admin, "issuer|alice")
        self.identity.create_role(self.admin, "reader", "Reader")
        self.identity.grant_permission(self.admin, "reader", "documents.read")
        self.identity.assign_role(self.admin, "issuer|alice", "reader")
        self.identity_b = AdminContext("issuer|admin-b", "tenant-b", self.now - 10)
        self.identity.register_principal(self.identity_b, "issuer|alice")

    def tearDown(self):
        self.temp.cleanup()

    def make_session(self, tenant="tenant-a"):
        return self.sessions.create(SimpleNamespace(
            principal_id="issuer|alice",
            tenant_id=tenant,
            issuer="https://issuer.example",
            subject="alice",
            authenticated_at=self.now - 30,
        ))

    def test_disabling_principal_revokes_all_tenant_sessions(self):
        first = self.make_session()
        second = self.make_session()
        # Same principal in a different tenant must not be affected.
        other_tenant = self.make_session("tenant-b")
        revoked = self.lifecycle.set_principal_status(self.admin, "issuer|alice", "disabled")
        self.assertEqual(revoked, 2)
        for credentials in (first, second):
            with self.assertRaises(SessionError):
                self.sessions.authenticate(credentials.session_token)
        self.assertEqual(
            self.sessions.authenticate(other_tenant.session_token).tenant_id,
            "tenant-b",
        )
        decision = self.identity.authorize(
            tenant_id="tenant-a",
            principal_id="issuer|alice",
            permission="documents.read",
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "principal_disabled")

    def test_reenable_does_not_restore_sessions_or_role_assignments(self):
        credentials = self.make_session()
        self.lifecycle.set_principal_status(self.admin, "issuer|alice", "disabled")
        self.lifecycle.set_principal_status(self.admin, "issuer|alice", "active")
        with self.assertRaises(SessionError):
            self.sessions.authenticate(credentials.session_token)
        decision = self.identity.authorize(
            tenant_id="tenant-a",
            principal_id="issuer|alice",
            permission="documents.read",
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "permission_not_granted")

    def test_admin_denial_does_not_revoke_sessions(self):
        credentials = self.make_session()
        self.admin_permissions.remove("identity.principals.manage")
        with self.assertRaises(IdentityAuthorizationError):
            self.lifecycle.set_principal_status(self.admin, "issuer|alice", "disabled")
        self.assertEqual(self.sessions.authenticate(credentials.session_token).principal_id, "issuer|alice")

    def test_invalid_status_does_not_change_identity_or_sessions(self):
        credentials = self.make_session()
        with self.assertRaises(IdentityAuthorizationError):
            self.lifecycle.set_principal_status(self.admin, "issuer|alice", "suspended")
        self.assertEqual(self.sessions.authenticate(credentials.session_token).principal_id, "issuer|alice")

    def test_session_revocation_is_idempotent(self):
        credentials = self.make_session()
        self.assertEqual(
            self.sessions.revoke_principal(tenant_id="tenant-a", principal_id="issuer|alice"),
            1,
        )
        self.assertEqual(
            self.sessions.revoke_principal(tenant_id="tenant-a", principal_id="issuer|alice"),
            0,
        )
        with self.assertRaises(SessionError):
            self.sessions.authenticate(credentials.session_token)

    def test_session_revocation_requires_tenant_scope(self):
        credentials = self.make_session()
        self.assertEqual(
            self.sessions.revoke_principal(tenant_id="tenant-b", principal_id="issuer|alice"),
            0,
        )
        self.assertEqual(self.sessions.authenticate(credentials.session_token).tenant_id, "tenant-a")


if __name__ == "__main__":
    unittest.main()
