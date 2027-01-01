import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_os_fleet.service import DeviceFleetService
from agent_os_access.fleet_api import FleetAdminAPI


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

    def test_unknown_route_is_not_found(self):
        response = self.request("GET", "/api/admin/fleet/anything")
        self.assertEqual(response["status"], 404)


if __name__ == "__main__":
    unittest.main()
