import io
import json
import os
import sqlite3
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path

from agent_os_access.identity import IdentityAuthorizationService
from agent_os_access.lifecycle import IdentityLifecycleService
from agent_os_access.sessions import SessionError, SessionService
from agent_os_access.scim import SCIMCredentialStore, SCIMGroupAPI, SCIMUserAPI


class SCIMUserAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.clock = lambda: 1_800_000_000
        self.identity = IdentityAuthorizationService(
            root / "identity.sqlite3",
            admin_authorizer=lambda context, permission: (
                context.principal_id == "scim-provisioner"
                and permission in ("identity.principals.manage", "identity.roles.manage", "identity.assignments.manage")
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

    def test_user_patch_applies_multiple_supported_operations(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "patch-multi", "userName": "patch-multi-user",
        })
        resource_id = created["body"]["id"]
        patched = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "displayName", "value": "Patched User"},
                {"op": "replace", "path": "active", "value": False},
            ],
        })
        self.assertEqual(patched["status"], 200)
        self.assertEqual(patched["body"]["displayName"], "Patched User")
        self.assertFalse(patched["body"]["active"])

    def test_user_patch_remove_display_name_without_value(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "patch-remove", "userName": "patch-remove-user",
            "displayName": "Custom Name",
        })
        patched = self.request("PATCH", path="/scim/v2/Users/" + created["body"]["id"], body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": "displayName"}],
        })
        self.assertEqual(patched["status"], 200)
        self.assertEqual(patched["body"]["displayName"], "patch-remove-user")

    def test_user_patch_validation_is_atomic(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "patch-atomic", "userName": "patch-atomic-user",
        })
        resource_id = created["body"]["id"]
        patched = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "displayName", "value": "Should Not Persist"},
                {"op": "replace", "path": "roles", "value": ["admin"]},
            ],
        })
        self.assertEqual(patched["status"], 400)
        fetched = self.request("GET", path="/scim/v2/Users/" + resource_id)
        self.assertEqual(fetched["body"]["displayName"], "patch-atomic-user")

    def test_existing_scim_database_migrates_profile_columns(self):
        legacy_path = Path(self.temp.name) / "legacy-scim.sqlite3"
        db = sqlite3.connect(legacy_path)
        db.execute("""
            CREATE TABLE scim_users (
                resource_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                external_id TEXT NOT NULL, user_name TEXT NOT NULL,
                display_name TEXT NOT NULL, active INTEGER NOT NULL,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
            )
        """)
        db.execute(
            "INSERT INTO scim_users VALUES (?,?,?,?,?,?,?,?)",
            ("12345678-1234-1234-1234-123456789abc", "tenant-a", "legacy-ext",
             "legacy-user", "Legacy User", 1, 100, 100),
        )
        db.commit()
        db.close()
        os.chmod(legacy_path, 0o600)
        migrated = SCIMCredentialStore(legacy_path, clock=self.clock)
        row = migrated.get_user("tenant-a", "12345678-1234-1234-1234-123456789abc")
        self.assertEqual(row["name_json"], "{}")
        self.assertEqual(row["emails_json"], "[]")

    def test_user_name_and_emails_round_trip(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "okta-profile-001", "userName": "okta.profile.001",
            "displayName": "Okta Profile User",
            "name": {"givenName": "Profile", "familyName": "User"},
            "emails": [
                {"value": "profile.user@example.test", "type": "work", "primary": True},
                {"value": "profile.personal@example.test", "type": "home", "primary": False},
            ],
        })
        self.assertEqual(created["status"], 201)
        resource_id = created["body"]["id"]
        self.assertEqual(created["body"]["name"]["givenName"], "Profile")
        self.assertEqual(created["body"]["name"]["familyName"], "User")
        self.assertEqual(created["body"]["emails"][0]["value"], "profile.user@example.test")
        fetched = self.request("GET", path="/scim/v2/Users/" + resource_id)
        self.assertEqual(fetched["body"]["name"], created["body"]["name"])
        self.assertEqual(fetched["body"]["emails"], created["body"]["emails"])
        listed = self.request("GET")
        self.assertEqual(listed["body"]["Resources"][0]["emails"], created["body"]["emails"])

    def test_user_profile_patch_updates_name_and_emails(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "okta-patch-001", "userName": "okta.patch.001",
            "name": {"givenName": "Before", "familyName": "User"},
            "emails": [{"value": "before@example.test", "type": "work"}],
        })
        resource_id = created["body"]["id"]
        patched = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "name.givenName", "value": "After"},
                {"op": "replace", "path": "name.familyName", "value": "Updated"},
                {"op": "replace", "path": "emails", "value": [
                    {"value": "after@example.test", "type": "work", "primary": True}
                ]},
            ],
        })
        self.assertEqual(patched["status"], 200)
        self.assertEqual(patched["body"]["name"]["givenName"], "After")
        self.assertEqual(patched["body"]["name"]["familyName"], "Updated")
        self.assertEqual(patched["body"]["emails"], [
            {"value": "after@example.test", "type": "work", "primary": True}
        ])
        appended = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "add", "path": "name", "value": {"formatted": "After Updated"}},
                {"op": "add", "path": "emails", "value": {"value": "second@example.test", "type": "home"}},
            ],
        })
        self.assertEqual(appended["status"], 200)
        self.assertEqual(appended["body"]["name"]["givenName"], "After")
        self.assertEqual(appended["body"]["name"]["formatted"], "After Updated")
        self.assertEqual(len(appended["body"]["emails"]), 2)
        removed = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": "emails"}],
        })
        self.assertEqual(removed["status"], 200)
        self.assertEqual(removed["body"]["emails"], [])

    def test_user_profile_validation_is_bounded_and_atomic(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "okta-invalid-001", "userName": "okta.invalid.001",
            "name": {"givenName": "Stable", "familyName": "Profile"},
            "emails": [{"value": "stable@example.test", "type": "work"}],
        })
        resource_id = created["body"]["id"]
        invalid = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "name.givenName", "value": "Must Not Persist"},
                {"op": "replace", "path": "emails", "value": [{"value": "not-an-email"}]},
            ],
        })
        self.assertEqual(invalid["status"], 400)
        fetched = self.request("GET", path="/scim/v2/Users/" + resource_id)
        self.assertEqual(fetched["body"]["name"]["givenName"], "Stable")
        self.assertEqual(fetched["body"]["emails"][0]["value"], "stable@example.test")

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


class SCIMGroupAPITests(SCIMUserAPITests):
    def setUp(self):
        super().setUp()
        self.identity.create_role(
            self._admin_context(), "engineering", "Engineering"
        )
        self.groups = SCIMGroupAPI(
            self.credentials, self.identity,
            role_mappings={"engineering": "engineering"},
        )

    def _admin_context(self):
        from agent_os_access.identity import AdminContext
        return AdminContext("scim-provisioner", "tenant-a", int(self.clock()))

    def group_request(self, method, path="/scim/v2/Groups", body=None, token=None, query=""):
        raw = b"" if body is None else json.dumps(body).encode()
        environ = {
            "REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
            "CONTENT_LENGTH": str(len(raw)) if method in ("POST", "PUT", "PATCH") else "",
            "wsgi.input": io.BytesIO(raw),
            "HTTP_AUTHORIZATION": "Bearer " + (self.token if token is None else token),
        }
        result = {}
        def start_response(status, headers):
            result["status"] = int(status.split()[0])
        payload = b"".join(self.groups(environ, start_response))
        result["body"] = json.loads(payload) if payload else None
        return result

    def _create_user(self, external, username):
        result = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": external, "userName": username,
        })
        self.assertEqual(result["status"], 201)
        return result["body"]["id"]

    def test_group_membership_applies_only_trusted_role_mapping(self):
        user_id = self._create_user("ext-eng", "engineer-one")
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "entra-engineering", "displayName": "engineering",
            "members": [{"value": user_id}],
        })
        self.assertEqual(created["status"], 201)
        decision = self.identity.authorize(
            tenant_id="tenant-a", principal_id="engineer-one", permission="engineering.build"
        )
        self.assertEqual(decision.reason, "permission_not_granted")
        self.identity.grant_permission(self._admin_context(), "engineering", "engineering.build")
        decision = self.identity.authorize(
            tenant_id="tenant-a", principal_id="engineer-one", permission="engineering.build"
        )
        self.assertTrue(decision.allowed)

    def test_unmapped_group_does_not_grant_any_role(self):
        user_id = self._create_user("ext-ops", "ops-user")
        result = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "entra-ops", "displayName": "operations",
            "members": [{"value": user_id}],
        })
        self.assertEqual(result["status"], 201)
        self.assertEqual(self.identity.authorize(
            tenant_id="tenant-a", principal_id="ops-user", permission="engineering.build"
        ).reason, "permission_not_granted")

    def test_group_members_are_tenant_scoped(self):
        user_id = self._create_user("ext-a", "tenant-a-user")
        tenant_b = self.credentials.issue("tenant-b")
        result = self.group_request("POST", token=tenant_b, body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "group-b", "displayName": "engineering",
            "members": [{"value": user_id}],
        })
        self.assertEqual(result["status"], 400)

    def test_invalid_group_member_does_not_leave_orphan_group(self):
        user_id = self._create_user("ext-atomic", "tenant-a-user")
        tenant_b = self.credentials.issue("tenant-b")
        result = self.group_request("POST", token=tenant_b, body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "invalid-member-group", "displayName": "engineering",
            "members": [{"value": user_id}],
        })
        self.assertEqual(result["status"], 400)
        listed = self.group_request("GET", token=tenant_b)
        self.assertEqual(listed["body"]["totalResults"], 0)

    def test_group_filter_and_pagination_are_bounded(self):
        for external_id, display_name in (("filter-eng", "engineering"), ("filter-ops", "operations")):
            created = self.group_request("POST", body={
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "externalId": external_id, "displayName": display_name,
            })
            self.assertEqual(created["status"], 201)
        filtered = self.group_request(
            "GET", query='filter=displayName%20eq%20%22engineering%22&startIndex=1&count=1'
        )
        self.assertEqual(filtered["status"], 200)
        self.assertEqual(filtered["body"]["totalResults"], 1)
        self.assertEqual(filtered["body"]["Resources"][0]["displayName"], "engineering")
        invalid = self.group_request("GET", query="startIndex=not-a-number")
        self.assertEqual(invalid["status"], 400)

    def test_group_display_name_accepts_unicode_and_spaces_on_create_patch_and_put(self):
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "display-name-test", "displayName": "Engineering Team",
        })
        self.assertEqual(created["status"], 201)
        group_path = "/scim/v2/Groups/" + created["body"]["id"]
        renamed = self.group_request("PATCH", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName", "value": "Équipe d’ingénierie 東京"}],
        })
        self.assertEqual(renamed["status"], 200)
        self.assertEqual(renamed["body"]["displayName"], "Équipe d’ingénierie 東京")
        replaced = self.group_request("PUT", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "display-name-test", "displayName": "Platform & Security",
        })
        self.assertEqual(replaced["status"], 200)
        self.assertEqual(replaced["body"]["displayName"], "Platform & Security")

    def test_group_display_name_rejects_blank_and_control_characters(self):
        for name in ("   ", "engineering\nteam", "x" * 257):
            result = self.group_request("POST", body={
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "externalId": "invalid-name-" + str(len(name)),
                "displayName": name,
            })
            self.assertEqual(result["status"], 400)

    def test_group_patch_adds_and_removes_members_with_role_reconciliation(self):
        first = self._create_user("patch-group-a", "patch-group-user-a")
        second = self._create_user("patch-group-b", "patch-group-user-b")
        self.identity.grant_permission(self._admin_context(), "engineering", "engineering.build")
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "patch-group", "displayName": "engineering",
            "members": [{"value": first}],
        })
        self.assertEqual(created["status"], 201)
        group_path = "/scim/v2/Groups/" + created["body"]["id"]
        added = self.group_request("PATCH", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "add", "path": "members", "value": [{"value": second}]}],
        })
        self.assertEqual(added["status"], 200)
        self.assertEqual(len(added["body"]["members"]), 2)
        self.assertTrue(self.identity.authorize(
            tenant_id="tenant-a", principal_id="patch-group-user-b", permission="engineering.build"
        ).allowed)
        removed = self.group_request("PATCH", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": 'members[value eq "' + first + '"]'}],
        })
        self.assertEqual(removed["status"], 200)
        self.assertEqual([m["value"] for m in removed["body"]["members"]], [second])
        self.assertEqual(self.identity.authorize(
            tenant_id="tenant-a", principal_id="patch-group-user-a", permission="engineering.build"
        ).reason, "permission_not_granted")

    def test_group_patch_rejects_noncanonical_member_uuid_filter(self):
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "invalid-member-filter", "displayName": "Engineering Team",
        })
        group_path = "/scim/v2/Groups/" + created["body"]["id"]
        result = self.group_request("PATCH", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": 'members[value eq "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"]'}],
        })
        self.assertEqual(result["status"], 400)

    def test_group_patch_renames_and_reconciles_old_mapping(self):
        user_id = self._create_user("patch-rename", "patch-rename-user")
        self.identity.grant_permission(self._admin_context(), "engineering", "engineering.build")
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "patch-rename-group", "displayName": "engineering",
            "members": [{"value": user_id}],
        })
        group_path = "/scim/v2/Groups/" + created["body"]["id"]
        self.assertTrue(self.identity.authorize(
            tenant_id="tenant-a", principal_id="patch-rename-user", permission="engineering.build"
        ).allowed)
        renamed = self.group_request("PATCH", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName", "value": "operations"}],
        })
        self.assertEqual(renamed["status"], 200)
        self.assertEqual(renamed["body"]["displayName"], "operations")
        self.assertEqual(self.identity.authorize(
            tenant_id="tenant-a", principal_id="patch-rename-user", permission="engineering.build"
        ).reason, "permission_not_granted")

    def test_group_delete_revokes_mapped_role(self):
        user_id = self._create_user("ext-delete", "delete-user")
        self.identity.grant_permission(self._admin_context(), "engineering", "engineering.build")
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "delete-group", "displayName": "engineering",
            "members": [{"value": user_id}],
        })
        self.assertEqual(created["status"], 201)
        self.assertTrue(self.identity.authorize(
            tenant_id="tenant-a", principal_id="delete-user", permission="engineering.build"
        ).allowed)
        deleted = self.group_request("DELETE", path="/scim/v2/Groups/" + created["body"]["id"])
        self.assertEqual(deleted["status"], 204)
        self.assertEqual(self.identity.authorize(
            tenant_id="tenant-a", principal_id="delete-user", permission="engineering.build"
        ).reason, "permission_not_granted")



class SCIMDiscoveryFilterTests(SCIMUserAPITests):
    def test_user_equality_filter_is_tenant_scoped(self):
        for external, username in (("filter-a", "alice"), ("filter-b", "bob")):
            response = self.request("POST", body={
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "externalId": external, "userName": username,
            })
            self.assertEqual(response["status"], 201)
        response = self.request("GET", query='filter=userName%20eq%20%22alice%22')
        self.assertEqual(response["body"]["totalResults"], 1)
        self.assertEqual(response["body"]["Resources"][0]["userName"], "alice")

    def test_unsupported_filter_returns_scim_invalid_filter(self):
        response = self.request("GET", query='filter=userName%20co%20%22ali%22')
        self.assertEqual(response["status"], 400)
        self.assertEqual(response["body"]["scimType"], "invalidFilter")

    def test_discovery_endpoints_describe_supported_resources(self):
        from agent_os_access.scim import SCIMDiscoveryAPI
        api = SCIMDiscoveryAPI()
        for path, expected in (
            ("/scim/v2/ServiceProviderConfig", "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"),
            ("/scim/v2/Schemas", "urn:ietf:params:scim:api:messages:2.0:ListResponse"),
            ("/scim/v2/ResourceTypes", "urn:ietf:params:scim:api:messages:2.0:ListResponse"),
        ):
            environ = {"REQUEST_METHOD": "GET", "PATH_INFO": path}
            result = {}
            def start_response(status, headers):
                result["status"] = int(status.split()[0])
            payload = b"".join(api(environ, start_response))
            self.assertEqual(result["status"], 200)
            self.assertEqual(json.loads(payload)["schemas"][0], expected)

    def test_discovery_advertises_okta_profile_attributes(self):
        from agent_os_access.scim import SCIMDiscoveryAPI
        result = {}
        def start_response(status, headers):
            result["status"] = int(status.split()[0])
        environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/scim/v2/Schemas"}
        payload = b"".join(SCIMDiscoveryAPI()(environ, start_response))
        schemas = json.loads(payload)["Resources"]
        user = next(item for item in schemas if item["name"] == "User")
        attributes = {item["name"]: item for item in user["attributes"]}
        self.assertEqual(attributes["name"]["type"], "complex")
        self.assertEqual(attributes["emails"]["type"], "complex")
        self.assertTrue(attributes["emails"]["multiValued"])
        name_subattributes = {item["name"] for item in attributes["name"]["subAttributes"]}
        email_subattributes = {item["name"] for item in attributes["emails"]["subAttributes"]}
        self.assertTrue({"givenName", "familyName"}.issubset(name_subattributes))
        self.assertTrue({"value", "type", "primary"}.issubset(email_subattributes))

    def test_discovery_rejects_non_get(self):
        from agent_os_access.scim import SCIMDiscoveryAPI
        result = {}
        def start_response(status, headers):
            result["status"] = int(status.split()[0])
        SCIMDiscoveryAPI()({"REQUEST_METHOD": "POST", "PATH_INFO": "/scim/v2/Schemas"}, start_response)
        self.assertEqual(result["status"], 405)


class SCIMFilteredEmailPatchTests(SCIMUserAPITests):
    def test_filtered_email_value_patch_add_replace_and_remove(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "filtered-email-001", "userName": "filtered.email.001",
            "emails": [
                {"value": "old-work@example.test", "type": "work", "primary": True},
                {"value": "home@example.test", "type": "home"},
            ],
        })
        self.assertEqual(created["status"], 201)
        path = "/scim/v2/Users/" + created["body"]["id"]

        replaced = self.request("PATCH", path=path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "replace", "path": 'emails[type eq "work"].value',
                "value": "new-work@example.test",
            }],
        })
        self.assertEqual(replaced["status"], 200)
        self.assertEqual(replaced["body"]["emails"][0]["value"], "new-work@example.test")
        self.assertEqual(len(replaced["body"]["emails"]), 2)

        added = self.request("PATCH", path=path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "add", "path": 'emails[type eq "other"].value',
                "value": "other@example.test",
            }],
        })
        self.assertEqual(added["status"], 200)
        self.assertEqual(
            [(item["type"], item["value"]) for item in added["body"]["emails"]],
            [("work", "new-work@example.test"), ("home", "home@example.test"),
             ("other", "other@example.test")],
        )

        removed = self.request("PATCH", path=path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "remove", "path": 'emails[type eq "home"].value',
            }],
        })
        self.assertEqual(removed["status"], 200)
        self.assertEqual(
            [(item["type"], item["value"]) for item in removed["body"]["emails"]],
            [("work", "new-work@example.test"), ("other", "other@example.test")],
        )

    def test_filtered_email_patch_rejects_missing_target_and_bad_values(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "filtered-email-002", "userName": "filtered.email.002",
            "emails": [{"value": "work@example.test", "type": "work"}],
        })
        path = "/scim/v2/Users/" + created["body"]["id"]
        missing = self.request("PATCH", path=path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "replace", "path": 'emails[type eq "home"].value',
                "value": "home@example.test",
            }],
        })
        self.assertEqual(missing["status"], 400)
        invalid = self.request("PATCH", path=path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "replace", "path": 'emails[type eq "work"].value',
                "value": "bad\nemail@example.test",
            }],
        })
        self.assertEqual(invalid["status"], 400)
        fetched = self.request("GET", path=path)
        self.assertEqual(fetched["body"]["emails"][0]["value"], "work@example.test")



class SCIMTransactionalAuditTests(SCIMUserAPITests):
    def test_successful_user_mutations_create_pii_minimizing_events(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "audit-external-secret", "userName": "audit.user",
            "displayName": "Private Example",
            "emails": [{"value": "private@example.test", "type": "work"}],
        })
        self.assertEqual(created["status"], 201)
        resource_id = created["body"]["id"]
        patched = self.request("PATCH", path="/scim/v2/Users/" + resource_id, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName", "value": "Changed Private"}],
        })
        self.assertEqual(patched["status"], 200)
        events, total = self.credentials.list_audit_events("tenant-a")
        self.assertEqual(total, 2)
        self.assertEqual(sorted(event["operation"] for event in events), ["create", "patch"])
        self.assertTrue(all(event["outcome"] == "success" for event in events))
        self.assertTrue(all(event["resource_type"] == "User" for event in events))
        self.assertTrue(all(event["credential_id"] for event in events))
        serialized = json.dumps(events)
        for sensitive in ("private@example.test", "Private Example", "Changed Private",
                          "audit-external-secret", self.token):
            self.assertNotIn(sensitive, serialized)
        other, other_total = self.credentials.list_audit_events("tenant-b")
        self.assertEqual(other, ())
        self.assertEqual(other_total, 0)

    def test_audit_insert_failure_rolls_back_resource_update(self):
        created = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "audit-rollback", "userName": "audit.rollback",
        })
        resource_id = created["body"]["id"]
        original = self.credentials.get_user("tenant-a", resource_id)
        credential_id = self.credentials.authenticate_with_id(self.token, "scim.write")[1]
        db = sqlite3.connect(self.credentials.database)
        db.execute("""
            CREATE TRIGGER reject_scim_audit BEFORE INSERT ON scim_audit_events
            BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END
        """)
        db.commit()
        db.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.credentials.update_user(
                "tenant-a", resource_id, original["user_name"], "Must Roll Back",
                True, {}, [], audit={
                    "credential_id": credential_id,
                    "correlation_id": "12345678-1234-4234-8234-123456789abc",
                    "operation": "replace",
                },
            )
        after = self.credentials.get_user("tenant-a", resource_id)
        self.assertEqual(after["display_name"], original["display_name"])
        events, total = self.credentials.list_audit_events("tenant-a")
        self.assertEqual(total, 1)
        self.assertEqual(events[0]["operation"], "create")


class SCIMGroupTransactionalAuditTests(SCIMGroupAPITests):
    def test_group_create_patch_delete_are_audited_transactionally(self):
        user_id = self._create_user("group-audit-external", "group.audit.user")
        created = self.group_request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "group-audit-external", "displayName": "engineering",
            "members": [{"value": user_id}],
        })
        self.assertEqual(created["status"], 201)
        group_path = "/scim/v2/Groups/" + created["body"]["id"]
        patched = self.group_request("PATCH", path=group_path, body={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName", "value": "engineering"}],
        })
        self.assertEqual(patched["status"], 200)
        deleted = self.group_request("DELETE", path=group_path)
        self.assertEqual(deleted["status"], 204)
        events, total = self.credentials.list_audit_events("tenant-a")
        group_events = [event for event in events if event["resource_type"] == "Group"]
        self.assertEqual(total, 4)  # User create plus Group create, patch and delete.
        self.assertEqual(sorted(event["operation"] for event in group_events),
                         ["create", "delete", "patch"])
        self.assertTrue(all(event["outcome"] == "success" for event in group_events))


class SCIMFailureAuditTests(SCIMUserAPITests):
    def test_invalid_authenticated_mutation_is_audited_and_correlated(self):
        result = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "failure-audit", "userName": "invalid user",
        })
        self.assertEqual(result["status"], 400)
        correlation_id = result["headers"].get("X-Correlation-ID")
        self.assertRegex(correlation_id or "", r"^[0-9a-f-]{36}$")
        events, total = self.credentials.list_audit_events("tenant-a")
        self.assertEqual(total, 1)
        event = events[0]
        self.assertEqual(event["operation"], "create")
        self.assertEqual(event["outcome"], "invalid")
        self.assertEqual(event["http_status"], 400)
        self.assertEqual(event["correlation_id"], correlation_id)
        self.assertIsNone(event["resource_id"])

    def test_failed_audit_write_fails_closed_for_invalid_mutation(self):
        db = sqlite3.connect(self.credentials.database)
        db.execute("""
            CREATE TRIGGER reject_failed_scim_audit BEFORE INSERT ON scim_audit_events
            BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END
        """)
        db.commit()
        db.close()
        result = self.request("POST", body={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "failure-audit-2", "userName": "invalid user",
        })
        self.assertEqual(result["status"], 503)
        users, total = self.credentials.list_users("tenant-a", 1, 100)
        self.assertEqual(total, 0)
