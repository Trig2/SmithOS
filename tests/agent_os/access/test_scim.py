import io
import json
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path

from agent_os_access.identity import IdentityAuthorizationService
from agent_os_access.lifecycle import IdentityLifecycleService
from agent_os_access.sessions import SessionError, SessionService
from agent_os_access.scim import SCIMCredentialStore, SCIMUserAPI


class SCIMUserAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.clock = lambda: 1_800_000_000
        self.identity = IdentityAuthorizationService(
            root / "identity.sqlite3",
            admin_authorizer=lambda context, permission: (
                context.principal_id == "scim-provisioner"
                and permission == "identity.principals.manage"
            ),
            clock=self.clock,
        )
        self.sessions = SessionService(root / "sessions.sqlite3", clock=self.clock)
        self.lifecycle = IdentityLifecycleService(self.identity, self.sessions)
        self.credentials = SCIMCredentialStore(root / "scim.sqlite3", clock=self.clock)
        self.token = self.credentials.issue("tenant-a")
        self.api = SCIMUserAPI(self.credentials, self.identity, self.lifecycle)

    def tearDown(self):
        self.temp.cleanup()

    def request(self, method, path="/scim/v2/Users", body=None, token=None, query=""):
        raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "CONTENT_LENGTH": str(len(raw)) if method in ("POST", "PUT", "PATCH") else "",
            "wsgi.input": io.BytesIO(raw),
            "HTTP_AUTHORIZATION": "Bearer " + (self.token if token is None else token),
        }
        result = {}
        def start_response(status, headers):
            result["status"] = int(status.split()[0])
            result["headers"] = dict(headers)
        payload = b"".join(self.api(environ, start_response))
        result["body"] = json.loads(payload) if payload else None
        return result

    def test_create_get_list_and_patch_deactivate(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "entra-001", "userName": "user-001",
            "displayName": "Example User", "active": True,
        })
        self.assertEqual(created["status"], 201)
        resource_id = created["body"]["id"]
        self.assertTrue(self.identity.authorize(
            tenant_id="tenant-a", principal_id="user-001", permission="documents.read"
        ).reason == "permission_not_granted")
        listed = self.request("GET")
        self.assertEqual(listed["body"]["totalResults"], 1)
        fetched = self.request("GET", path="/scim/v2/Users/" + resource_id)
        self.assertEqual(fetched["body"]["userName"], "user-001")
        patched = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        })
        self.assertEqual(patched["status"], 200)
        self.assertFalse(patched["body"]["active"])
        self.assertEqual(self.identity.authorize(
            tenant_id="tenant-a", principal_id="user-001", permission="identity.roles.read"
        ).reason, "principal_disabled")

    def test_delete_disables_and_credentials_revoke(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "okta-1", "userName": "okta-user",
        })
        resource_id = created["body"]["id"]
        session = self.sessions.create(SimpleNamespace(
            principal_id="okta-user", tenant_id="tenant-a",
            issuer="https://id.example", subject="okta-user",
            authenticated_at=int(self.clock()),
        ))
        deleted = self.request("DELETE", path="/scim/v2/Users/" + resource_id)
        self.assertEqual(deleted["status"], 204)
        self.assertEqual(self.identity.authorize(
            tenant_id="tenant-a", principal_id="okta-user", permission="identity.roles.read"
        ).reason, "principal_disabled")
        with self.assertRaises(SessionError):
            self.sessions.authenticate(session.session_token)
        self.assertTrue(self.credentials.revoke(self.token))
        self.assertEqual(self.request("GET")["status"], 401)

    def test_tenant_isolation(self):
        other = self.credentials.issue("tenant-b")
        response = self.request("GET", token=other)
        self.assertEqual(response["body"]["totalResults"], 0)
        created = self.request("POST", token=other, body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "same-id", "userName": "tenant-b-user",
        })
        self.assertEqual(created["status"], 201)
        self.assertEqual(self.request("GET")["body"]["totalResults"], 0)

    def test_duplicate_external_id_rejected(self):
        body = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "duplicate", "userName": "first-user",
        }
        self.assertEqual(self.request("POST", body=body)["status"], 201)
        body["userName"] = "second-user"
        self.assertEqual(self.request("POST", body=body)["status"], 409)

    def test_bad_token_and_bad_patch_rejected(self):
        self.assertEqual(self.request("GET", token="wrong")["status"], 401)
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "patch-1", "userName": "patch-user",
        })
        response = self.request("PATCH", path="/scim/v2/Users/" + created["body"]["id"], body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "add", "path": "roles", "value": ["admin"]}],
        })
        self.assertEqual(response["status"], 400)


if __name__ == "__main__":
    unittest.main()
