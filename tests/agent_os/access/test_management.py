import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_os_access.identity import IdentityAuthorizationService
from agent_os_access.lifecycle import IdentityLifecycleService
from agent_os_access.management import IdentityManagementAPI
from agent_os_access.sessions import SessionService


class IdentityManagementAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.now = 1_800_000_000
        self.allowed = {
            "identity.principals.manage", "identity.principals.read",
            "identity.roles.manage", "identity.roles.read",
            "identity.assignments.manage", "identity.audit.read",
        }
        self.identity = IdentityAuthorizationService(
            root / "identity" / "db.sqlite3",
            admin_authorizer=lambda context, permission: permission in self.allowed,
            clock=lambda: self.now,
        )
        self.sessions = SessionService(root / "sessions" / "db.sqlite3", clock=lambda: self.now)
        self.lifecycle = IdentityLifecycleService(self.identity, self.sessions)
        self.api = IdentityManagementAPI(
            self.sessions, self.identity, self.lifecycle,
            public_origin="https://console.example.com",
        )
        self.credentials = self.sessions.create(SimpleNamespace(
            principal_id="issuer|admin",
            tenant_id="tenant-a",
            issuer="https://issuer.example",
            subject="admin",
            authenticated_at=self.now - 30,
        ))

    def tearDown(self):
        self.temp.cleanup()

    def request(self, method="GET", query="", body=None, csrf=True, origin=True, cookie=True):
        raw = b"" if body is None else json.dumps(body).encode()
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": "/admin/identity/v1",
            "QUERY_STRING": query,
            "CONTENT_LENGTH": str(len(raw)) if method == "POST" else "",
            "wsgi.input": io.BytesIO(raw),
        }
        if cookie:
            environ["HTTP_COOKIE"] = f"__Host-smithos_session={self.credentials.session_token}"
        if csrf:
            environ["HTTP_X_CSRF_TOKEN"] = self.credentials.csrf_token
        if origin:
            environ["HTTP_ORIGIN"] = "https://console.example.com"
        result = {}
        def start_response(status, headers):
            result["status"] = status
            result["headers"] = dict(headers)
        result["body"] = b"".join(self.api(environ, start_response))
        return result

    def test_register_principal_and_list_tenant_principals(self):
        result = self.request(method="POST", body={"action":"principal.register","principal_id":"issuer|alice"})
        self.assertEqual(result["status"], "200 OK")
        listed = self.request(query="resource=principals")
        self.assertEqual(listed["status"], "200 OK")
        self.assertIn(b"issuer|alice", listed["body"])

    def test_role_create_grant_assign_and_list(self):
        self.request(method="POST", body={"action":"principal.register","principal_id":"issuer|alice"})
        self.assertEqual(self.request(method="POST", body={
            "action":"role.create","role_id":"reader","display_name":"Reader","description":"Read documents"
        })["status"], "200 OK")
        self.assertEqual(self.request(method="POST", body={
            "action":"role.permission.grant","role_id":"reader","permission":"documents.read"
        })["status"], "200 OK")
        self.assertEqual(self.request(method="POST", body={
            "action":"role.assign","principal_id":"issuer|alice","role_id":"reader","expires_at":None
        })["status"], "200 OK")
        roles = self.request(query="resource=roles")
        self.assertIn(b"documents.read", roles["body"])

    def test_disable_principal_revokes_sessions(self):
        user = self.sessions.create(SimpleNamespace(
            principal_id="issuer|alice", tenant_id="tenant-a",
            issuer="https://issuer.example", subject="alice", authenticated_at=self.now - 20,
        ))
        self.request(method="POST", body={"action":"principal.register","principal_id":"issuer|alice"})
        result = self.request(method="POST", body={
            "action":"principal.status","principal_id":"issuer|alice","status":"disabled"
        })
        self.assertEqual(result["status"], "200 OK")
        from agent_os_access.sessions import SessionError
        with self.assertRaises(SessionError):
            self.sessions.authenticate(user.session_token)

    def test_admin_permission_denial_is_forbidden(self):
        self.allowed.remove("identity.principals.manage")
        result = self.request(method="POST", body={"action":"principal.register","principal_id":"issuer|alice"})
        self.assertEqual(result["status"], "403 Forbidden")

    def test_missing_session_is_unauthorized(self):
        result = self.request(cookie=False)
        self.assertEqual(result["status"], "401 Unauthorized")

    def test_post_requires_csrf_and_exact_origin(self):
        body = {"action":"principal.register","principal_id":"issuer|alice"}
        self.assertEqual(self.request(method="POST",body=body,csrf=False)["status"], "403 Forbidden")
        self.assertEqual(self.request(method="POST",body=body,origin=False)["status"], "403 Forbidden")

    def test_duplicate_json_keys_rejected(self):
        raw = b'{"action":"principal.register","principal_id":"issuer|alice","principal_id":"issuer|mallory"}'
        environ = {
            "REQUEST_METHOD":"POST","PATH_INFO":"/admin/identity/v1","QUERY_STRING":"",
            "CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),
            "HTTP_COOKIE":f"__Host-smithos_session={self.credentials.session_token}",
            "HTTP_X_CSRF_TOKEN":self.credentials.csrf_token,"HTTP_ORIGIN":"https://console.example.com",
        }
        result = {}
        def start(status, headers): result["status"] = status
        b"".join(self.api(environ, start))
        self.assertEqual(result["status"], "400 Bad Request")

    def test_unknown_action_and_unknown_resource_rejected(self):
        self.assertEqual(self.request(method="POST",body={"action":"identity.root"} )["status"], "400 Bad Request")
        self.assertEqual(self.request(query="resource=everything")["status"], "400 Bad Request")

    def test_wrong_method_rejected(self):
        self.assertEqual(self.request(method="DELETE")["status"], "405 Method Not Allowed")


if __name__ == "__main__":
    unittest.main()
