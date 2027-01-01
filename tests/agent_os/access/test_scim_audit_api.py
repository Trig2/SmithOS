import json
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from agent_os_access.authorization import IdentityAuthorizationMiddleware
from agent_os_access.identity import AdminContext, IdentityAuthorizationService
from agent_os_access.oidc import HumanIdentity
from agent_os_access.scim import SCIMCredentialStore
from agent_os_access.scim_audit_api import SCIMAuditAPI
from agent_os_access.sessions import SessionService


class SCIMAuditAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.sessions = SessionService(root / "sessions" / "sessions.sqlite3")
        self.store = SCIMCredentialStore(root / "scim" / "scim.sqlite3")
        self.identity = IdentityAuthorizationService(
            root / "identity" / "identity.sqlite3",
            admin_authorizer=lambda context, permission: True,
        )
        self.api = SCIMAuditAPI(self.store)
        self.app = IdentityAuthorizationMiddleware(
            self.api,
            self.sessions,
            self.identity,
            {(method, SCIMAuditAPI.PATH): "scim.audit.read" for method in ("GET", "POST", "PUT", "PATCH", "DELETE")},
        )
        self.credentials = {}
        for tenant, principal in (("tenant-a", "admin-a"), ("tenant-b", "admin-b")):
            context = AdminContext(principal, tenant, int(time.time()))
            self.identity.register_principal(context, principal)
            self.identity.create_role(context, "audit-reader", "Audit reader")
            self.identity.grant_permission(context, "audit-reader", "scim.audit.read")
            self.identity.assign_role(context, principal, "audit-reader")
            identity = HumanIdentity(
                issuer="https://issuer.example", subject=principal,
                principal_id=principal, tenant_id=tenant,
                authenticated_at=int(time.time()), claims={},
            )
            self.credentials[tenant] = self.sessions.create(identity)
        self._add_event("tenant-a", "A" * 43)
        self._add_event("tenant-b", "B" * 43)

    def tearDown(self):
        self.tmp.cleanup()

    def _add_event(self, tenant, suffix):
        token = "sos_scim_" + suffix
        self.store.provision(token, tenant)
        _, credential_id = self.store.authenticate_with_id(token, "scim.write")
        self.store.record_failed_mutation(
            tenant, credential_id, "User", str(uuid.uuid4()), "patch",
            str(uuid.uuid4()), 409,
        )

    def _request(self, tenant=None, query="", method="GET", cookie=True):
        environ = {
            "PATH_INFO": SCIMAuditAPI.PATH,
            "REQUEST_METHOD": method,
            "QUERY_STRING": query,
            "HTTP_COOKIE": "",
        }
        if cookie and tenant:
            environ["HTTP_COOKIE"] = "__Host-smithos_session=" + self.credentials[tenant].session_token
        captured = {}
        def start_response(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = headers
        body = b"".join(self.app(environ, start_response))
        return captured, json.loads(body)

    def test_authorized_session_reads_only_its_tenant(self):
        response, body = self._request("tenant-a")
        self.assertEqual(response["status"], 200)
        self.assertEqual(body["totalResults"], 1)
        self.assertEqual(body["Resources"][0]["tenant_id"], "tenant-a")
        self.assertEqual(body["Resources"][0]["outcome"], "conflict")

    def test_other_tenant_cannot_read_first_tenants_events(self):
        response, body = self._request("tenant-b")
        self.assertEqual(response["status"], 200)
        self.assertEqual(body["totalResults"], 1)
        self.assertEqual(body["Resources"][0]["tenant_id"], "tenant-b")

    def test_missing_session_is_rejected(self):
        response, body = self._request(cookie=False)
        self.assertEqual(response["status"], 401)
        self.assertEqual(body["error"], "authentication_required")

    def test_missing_permission_is_rejected(self):
        identity = HumanIdentity(
            issuer="https://issuer.example", subject="no-role",
            principal_id="no-role", tenant_id="tenant-a",
            authenticated_at=int(time.time()), claims={},
        )
        credentials = self.sessions.create(identity)
        self.credentials["no-role"] = credentials
        response, body = self._request("no-role")
        self.assertEqual(response["status"], 403)
        self.assertEqual(body["error"], "authorization_denied")

    def test_tenant_override_and_unknown_query_fields_are_rejected(self):
        response, body = self._request("tenant-a", "tenant_id=tenant-b")
        self.assertEqual(response["status"], 400)
        self.assertEqual(body["error"], "invalid_query")

    def test_duplicate_and_out_of_range_pagination_are_rejected(self):
        for query in ("count=1&count=2", "start=0", "count=201", "start=abc"):
            response, body = self._request("tenant-a", query)
            self.assertEqual(response["status"], 400, query)
            self.assertEqual(body["error"], "invalid_query")

    def test_method_is_get_only(self):
        response, body = self._request("tenant-a", method="POST")
        self.assertEqual(response["status"], 405)
        self.assertEqual(body["error"], "method_not_allowed")


if __name__ == "__main__":
    unittest.main()
