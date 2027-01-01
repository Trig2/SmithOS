import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_os_fleet.service import DeviceFleetService
from agent_os_access.fleet_api import FleetAdminAPI
from agent_os_access.authorization import IdentityAuthorizationMiddleware
from agent_os_access.gateway import SESSION_COOKIE
from agent_os_access.identity import AdminContext, IdentityAuthorizationService
from agent_os_access.sessions import SessionService


class FakeSessions:
    def __init__(self):
        self.calls = []
    def verify_csrf(self, token, csrf):
        self.calls.append((token, csrf))
        if token != "session-token" or csrf != "csrf-token":
            from agent_os_access.sessions import SessionError
            raise SessionError("csrf_validation_failed")


class FleetAdminAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = DeviceFleetService(Path(self.temp.name) / "fleet.sqlite3")
        self.sessions = FakeSessions()
        self.api = FleetAdminAPI(
            self.service, sessions=self.sessions, public_origin="https://smithos.example"
        )
        self.session = SimpleNamespace(principal_id="admin:alice", tenant_id="tenant-a")
        self.decision = SimpleNamespace(allowed=True)

    def tearDown(self):
        self.temp.cleanup()

    def request(self, method, path, body=None, query="", csrf=True, origin=True):
        raw = b"" if body is None else json.dumps(body).encode()
        environ = {
            "REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
            "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw),
            "smithos.identity.session": self.session,
            "smithos.identity.authorization": self.decision,
            "smithos.identity.session_token": "session-token",
        }
        if csrf:
            environ["HTTP_X_CSRF_TOKEN"] = "csrf-token"
        if origin:
            environ["HTTP_ORIGIN"] = "https://smithos.example"
        response = {}
        def start_response(status, headers):
            response["status"] = int(status.split()[0])
            response["headers"] = dict(headers)
        response["body"] = b"".join(self.api(environ, start_response))
        return response

    def test_admin_list_requires_trusted_context(self):
        response = self.request("GET", FleetAdminAPI.DEVICES_PATH)
        self.assertEqual(response["status"], 200)
        self.assertEqual(json.loads(response["body"]), {"devices": []})

    def test_enrollment_grant_write_requires_csrf_and_origin(self):
        body = {"platform": "windows", "require_approval": True}
        denied = self.request("POST", FleetAdminAPI.GRANTS_PATH, body, csrf=False)
        self.assertEqual(denied["status"], 403)
        denied_origin = self.request("POST", FleetAdminAPI.GRANTS_PATH, body, origin=False)
        self.assertEqual(denied_origin["status"], 403)
        allowed = self.request("POST", FleetAdminAPI.GRANTS_PATH, body)
        self.assertEqual(allowed["status"], 201)
        payload = json.loads(allowed["body"])
        self.assertTrue(payload["enrollment_grant"].startswith("sos_enroll_"))
        self.assertEqual(payload["secret_display"], "shown_once")
        self.assertEqual(self.sessions.calls[-1], ("session-token", "csrf-token"))

    def test_client_cannot_supply_tenant_or_actor(self):
        response = self.request(
            "POST", FleetAdminAPI.GRANTS_PATH,
            {"platform": "windows", "tenant_id": "tenant-victim", "actor_id": "root"},
        )
        self.assertEqual(response["status"], 400)

    def test_device_detail_requires_device_id(self):
        response = self.request("GET", FleetAdminAPI.DEVICE_PATH)
        self.assertEqual(response["status"], 400)


    def test_identity_middleware_enforces_fleet_rbac(self):
        root = Path(self.temp.name)
        now = 1_800_000_000
        identity = IdentityAuthorizationService(
            root / "identity.sqlite3",
            admin_authorizer=lambda context, permission: True,
            clock=lambda: now,
        )
        bootstrap = AdminContext("root:bootstrap", "tenant-a", now)
        identity.register_principal(bootstrap, "admin:alice")
        identity.create_role(bootstrap, "fleet-admin", "Fleet administrator")
        for permission in ("fleet.devices.read", "fleet.devices.enroll", "fleet.devices.manage"):
            identity.grant_permission(bootstrap, "fleet-admin", permission)
        identity.assign_role(bootstrap, "admin:alice", "fleet-admin")
        sessions = SessionService(root / "sessions.sqlite3", clock=lambda: now)
        credentials = sessions.create(SimpleNamespace(
            principal_id="admin:alice", tenant_id="tenant-a",
            issuer="https://id.example", subject="alice", authenticated_at=now,
        ))
        api = FleetAdminAPI(
            self.service, sessions=sessions, public_origin="https://smithos.example"
        )
        middleware = IdentityAuthorizationMiddleware(
            api, sessions, identity, FleetAdminAPI.ADMIN_PERMISSIONS,
        )
        raw = json.dumps({"platform": "windows"}).encode()
        environ = {
            "REQUEST_METHOD": "POST", "PATH_INFO": FleetAdminAPI.GRANTS_PATH,
            "QUERY_STRING": "", "CONTENT_LENGTH": str(len(raw)),
            "wsgi.input": io.BytesIO(raw),
            "HTTP_COOKIE": f"{SESSION_COOKIE}={credentials.session_token}",
            "HTTP_ORIGIN": "https://smithos.example",
            "HTTP_X_CSRF_TOKEN": credentials.csrf_token,
        }
        response = {}
        def start_response(status, headers):
            response["status"] = int(status.split()[0])
        response["body"] = b"".join(middleware(environ, start_response))
        self.assertEqual(response["status"], 201)
        self.assertTrue(json.loads(response["body"])["enrollment_grant"].startswith("sos_enroll_"))

    def test_unknown_route_is_not_found(self):
        response = self.request("GET", "/api/admin/fleet/anything")
        self.assertEqual(response["status"], 404)


if __name__ == "__main__":
    unittest.main()
