import io
import tempfile
import unittest
from pathlib import Path

from agent_os_access.scim import SCIMCredentialStore, SCIMError, SCIMDiscoveryAPI
from agent_os_access.scim_gateway import SCIMMountedApplication


class SCIMMountedApplicationTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.gateway = self._app("gateway")
        self.discovery = self._app("discovery")
        self.users = self._app("users")
        self.groups = self._app("groups")
        self.application = SCIMMountedApplication(
            self.gateway, self.discovery, self.users, self.groups
        )

    def _app(self, name):
        def app(environ, start_response):
            self.calls.append(name)
            start_response("200 OK", [("Content-Length", "0")])
            return [b""]
        return app

    def _request(self, path):
        result = {}
        def start_response(status, headers):
            result["status"] = status
        list(self.application({"PATH_INFO": path}, start_response))
        return result["status"]

    def test_discovery_routes_without_touching_resource_apis(self):
        for path in (
            "/scim/v2/ServiceProviderConfig", "/scim/v2/Schemas", "/scim/v2/ResourceTypes",
            "/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User",
            "/scim/v2/ResourceTypes/User",
        ):
            self.assertEqual(self._request(path), "200 OK")
        self.assertEqual(self.calls, ["discovery"] * 5)

    def test_discovery_supports_individual_schema_and_resource_type_reads(self):
        api = SCIMDiscoveryAPI()
        def request(path):
            result = {}
            def start_response(status, headers):
                result["status"] = int(status.split()[0])
            payload = b"".join(api({"PATH_INFO": path, "REQUEST_METHOD": "GET"}, start_response))
            return result["status"], __import__("json").loads(payload)
        status, schema = request("/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User")
        self.assertEqual(status, 200)
        self.assertEqual(schema["name"], "User")
        status, resource_type = request("/scim/v2/ResourceTypes/Group")
        self.assertEqual(status, 200)
        self.assertEqual(resource_type["endpoint"], "/Groups")
        self.assertEqual(request("/scim/v2/Schemas/Unknown")[0], 404)
        self.assertEqual(request("/scim/v2/ResourceTypes/Unknown")[0], 404)

    def test_user_and_group_routes_are_separate(self):
        self._request("/scim/v2/Users")
        self._request("/scim/v2/Users/123")
        self._request("/scim/v2/Groups")
        self._request("/scim/v2/Groups/456")
        self.assertEqual(self.calls, ["users", "users", "groups", "groups"])

    def test_unmatched_routes_fall_through_to_browser_gateway(self):
        self._request("/auth/session")
        self._request("/console")
        self.assertEqual(self.calls, ["gateway", "gateway"])

    def test_similar_but_non_resource_paths_do_not_match_scim_routes(self):
        self._request("/scim/v2/UsersExtra")
        self._request("/scim/v2/GroupsExtra")
        self.assertEqual(self.calls, ["gateway", "gateway"])


class SCIMCredentialProvisioningTests(unittest.TestCase):
    def test_provision_is_idempotent_and_rotation_revokes_previous_token(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SCIMCredentialStore(Path(directory) / "scim.sqlite3")
            first = "sos_scim_" + "A" * 43
            second = "sos_scim_" + "B" * 43
            store.provision(first, "tenant-a")
            store.provision(first, "tenant-a")
            self.assertEqual(store.authenticate(first, "scim.read"), "tenant-a")
            store.provision(second, "tenant-a")
            with self.assertRaises(SCIMError):
                store.authenticate(first, "scim.read")
            self.assertEqual(store.authenticate(second, "scim.read"), "tenant-a")

    def test_provision_rejects_token_reuse_across_tenants(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SCIMCredentialStore(Path(directory) / "scim.sqlite3")
            token = "sos_scim_" + "C" * 43
            store.provision(token, "tenant-a")
            with self.assertRaises(ValueError):
                store.provision(token, "tenant-b")


if __name__ == "__main__":
    unittest.main()
