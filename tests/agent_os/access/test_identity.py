import tempfile
import unittest
from pathlib import Path

from agent_os_access.identity import (
    AdminContext,
    IdentityAuthorizationError,
    IdentityAuthorizationService,
)


class IdentityAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = 1_800_000_000
        self.allowed_admin_permissions = {
            "identity.principals.manage",
            "identity.roles.manage",
            "identity.assignments.manage",
            "identity.audit.read",
        }
        self.service = IdentityAuthorizationService(
            Path(self.temp.name) / "identity.sqlite3",
            admin_authorizer=lambda context, permission: permission in self.allowed_admin_permissions,
            clock=lambda: self.now,
        )
        self.admin = AdminContext("issuer|tenant-admin", "tenant-a", self.now - 10)
        self.service.register_principal(self.admin, "issuer|alice")
        self.service.create_role(self.admin, "reader", "Reader")
        self.service.grant_permission(self.admin, "reader", "documents.read")
        self.service.assign_role(self.admin, "issuer|alice", "reader")

    def tearDown(self):
        self.temp.cleanup()

    def test_grants_exact_permission(self):
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertTrue(result.allowed)
        self.assertEqual(result.role_ids, ("reader",))

    def test_does_not_grant_unlisted_permission(self):
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.delete"
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "permission_not_granted")

    def test_tenant_boundary_prevents_cross_tenant_access(self):
        result = self.service.authorize(
            tenant_id="tenant-b", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "principal_not_enrolled")

    def test_expired_assignment_is_denied(self):
        self.service.revoke_role(self.admin, "issuer|alice", "reader")
        self.service.assign_role(
            self.admin, "issuer|alice", "reader", expires_at=self.now + 30
        )
        self.now += 31
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertFalse(result.allowed)

    def test_revocation_is_immediate(self):
        self.service.revoke_role(self.admin, "issuer|alice", "reader")
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertFalse(result.allowed)

    def test_disabled_principal_is_denied(self):
        self.service.set_principal_status(self.admin, "issuer|alice", "disabled")
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "principal_disabled")

    def test_untrusted_admin_context_is_rejected(self):
        denied = IdentityAuthorizationService(
            Path(self.temp.name) / "denied.sqlite3",
            admin_authorizer=lambda context, permission: False,
            clock=lambda: self.now,
        )
        with self.assertRaises(IdentityAuthorizationError):
            denied.register_principal(self.admin, "issuer|mallory")

    def test_permission_revocation_is_immediate(self):
        self.service.revoke_permission(self.admin, "reader", "documents.read")
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertFalse(result.allowed)

    def test_disabling_principal_revokes_assignments_permanently(self):
        self.service.set_principal_status(self.admin, "issuer|alice", "disabled")
        self.service.set_principal_status(self.admin, "issuer|alice", "active")
        result = self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        self.assertFalse(result.allowed)
        self.assertEqual(self.service.list_roles(tenant_id="tenant-a", principal_id="issuer|alice"), ())

    def test_management_fails_closed_when_authorizer_errors(self):
        unavailable = IdentityAuthorizationService(
            Path(self.temp.name) / "unavailable.sqlite3",
            admin_authorizer=lambda context, permission: (_ for _ in ()).throw(RuntimeError()),
            clock=lambda: self.now,
        )
        with self.assertRaises(IdentityAuthorizationError):
            unavailable.create_role(self.admin, "operator", "Operator")

    def test_assignment_cannot_cross_tenant(self):
        other = AdminContext("issuer|admin-b", "tenant-b", self.now - 1)
        self.service.register_principal(other, "issuer|bob")
        with self.assertRaises(IdentityAuthorizationError):
            self.service.assign_role(other, "issuer|bob", "reader")

    def test_audit_is_tenant_filtered(self):
        self.service.authorize(
            tenant_id="tenant-a", principal_id="issuer|alice", permission="documents.read"
        )
        events = self.service.audit_events(self.admin)
        self.assertTrue(events)
        self.assertTrue(all(event["tenant_id"] == "tenant-a" for event in events))
        self.assertTrue(any(event["event_type"] == "authorization.check" for event in events))

    def test_role_listing_excludes_revoked_assignments(self):
        self.assertEqual(self.service.list_roles(tenant_id="tenant-a", principal_id="issuer|alice"), ("reader",))
        self.service.revoke_role(self.admin, "issuer|alice", "reader")
        self.assertEqual(self.service.list_roles(tenant_id="tenant-a", principal_id="issuer|alice"), ())


if __name__ == "__main__":
    unittest.main()
