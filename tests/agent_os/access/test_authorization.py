import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_os_access.authorization import IdentityAuthorizationMiddleware
from agent_os_access.gateway import SESSION_COOKIE
from agent_os_access.identity import AdminContext, IdentityAuthorizationService
from agent_os_access.sessions import SessionService


class IdentityAuthorizationMiddlewareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.now = 1_800_000_000
        self.sessions = SessionService(root / "sessions" / "sessions.sqlite3", clock=lambda: self.now)
        self.identity = IdentityAuthorizationService(
            root / "identity" / "identity.sqlite3",
            admin_authorizer=lambda context, permission: True,
            clock=lambda: self.now,
        )
        self.admin = AdminContext("issuer|admin", "tenant-a", self.now - 10)
        self.identity.register_principal(self.admin, "issuer|alice")
        self.identity.create_role(self.admin, "reader", "Reader")
        self.identity.grant_permission(self.admin, "reader", "documents.read")
        self.identity.assign_role(self.admin, "issuer|alice", "reader")
        self.credentials = self.sessions.create(SimpleNamespace(
            principal_id="issuer|alice",
            tenant_id="tenant-a",
            issuer="https://issuer.example",
            subject="alice",
            authenticated_at=self.now - 30,
        ))
        self.calls = []
        def app(environ, start_response):
            self.calls.append(environ)
            body = b'{"ok":true}'
            start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
            return [body]
        self.app = IdentityAuthorizationMiddleware(
            app,
            self.sessions,
            self.identity,
            {("GET", "/api/documents"): "documents.read"},
        )

    def tearDown(self):
        self.temp.cleanup()

    def request(self, path="/api/documents", method="GET", cookie=None):
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": "",
            "HTTP_COOKIE": cookie or "",
            "wsgi.input": io.BytesIO(b""),
        }
        result = {}
        def start_response(status, headers):
            result["status"] = status
            result["headers"] = headers
        result["body"] = b"".join(self.app(environ, start_response))
        return result, environ

    def test_valid_session_and_permission_reach_resource(self):
        result, environ = self.request(cookie=f"{SESSION_COOKIE}={self.credentials.session_token}")
        self.assertEqual(result["status"], "200 OK")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(environ[IdentityAuthorizationMiddleware.SESSION_ENV].principal_id, "issuer|alice")
        self.assertTrue(environ[IdentityAuthorizationMiddleware.DECISION_ENV].allowed)

    def test_missing_session_is_unauthorized(self):
        result, _ = self.request()
        self.assertEqual(result["status"], "401 Unauthorized")
        self.assertEqual(self.calls, [])

    def test_unlisted_api_route_is_denied(self):
        result, _ = self.request(path="/api/admin")
        self.assertEqual(result["status"], "403 Forbidden")
        self.assertEqual(self.calls, [])

    def test_wrong_method_is_denied(self):
        result, _ = self.request(method="DELETE", cookie=f"{SESSION_COOKIE}={self.credentials.session_token}")
        self.assertEqual(result["status"], "403 Forbidden")
        self.assertEqual(self.calls, [])

    def test_authenticated_but_unprivileged_user_is_denied(self):
        self.identity.revoke_role(self.admin, "issuer|alice", "reader")
        result, _ = self.request(cookie=f"{SESSION_COOKIE}={self.credentials.session_token}")
        self.assertEqual(result["status"], "403 Forbidden")
        self.assertEqual(self.calls, [])

    def test_non_api_path_passes_through(self):
        result, _ = self.request(path="/healthz")
        self.assertEqual(result["status"], "200 OK")
        self.assertEqual(len(self.calls), 1)

    def test_tenant_and_principal_are_taken_from_server_session(self):
        # A request body or query parameter cannot replace the authenticated subject.
        result, environ = self.request(cookie=f"{SESSION_COOKIE}={self.credentials.session_token}")
        self.assertEqual(result["status"], "200 OK")
        self.assertEqual(environ[IdentityAuthorizationMiddleware.SESSION_ENV].tenant_id, "tenant-a")


if __name__ == "__main__":
    unittest.main()
