import unittest

from scim_provider_smoke import SCIMProbe, ProbeError, run_probe, validate_base_url, validate_token


class SCIMProviderSmokeUnitTests(unittest.TestCase):
    def test_requires_https_and_scim_v2_path(self):
        self.assertEqual(
            validate_base_url("https://identity.example.test/scim/v2/"),
            "https://identity.example.test/scim/v2",
        )
        self.assertEqual(
            validate_base_url("http://127.0.0.1:8080/scim/v2"),
            "http://127.0.0.1:8080/scim/v2",
        )
        for value in (
            "http://identity.example.test/scim/v2",
            "https://identity.example.test/",
            "https://user:pass@identity.example.test/scim/v2",
            "https://identity.example.test/scim/v2?tenant=x",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_base_url(value)

    def test_token_format_is_checked_without_exposing_secret(self):
        token = "sos_scim_" + "A" * 43
        self.assertEqual(validate_token(token), token)
        with self.assertRaises(ValueError):
            validate_token("not-a-token")

    def test_resource_id_must_be_a_canonical_uuid(self):
        from scim_provider_smoke import _resource_id
        self.assertEqual(_resource_id({"id": "12345678-1234-1234-1234-123456789abc"}),
                         "12345678-1234-1234-1234-123456789abc")
        for value in ("../../Users", "not-a-uuid", "12345678-1234-1234-1234-123456789abz"):
            with self.subTest(value=value):
                self.assertIsNone(_resource_id({"id": value}))

    def test_probe_exercises_deactivation_group_membership_and_cleanup(self):
        class FakeProbe:
            def __init__(self):
                self.calls = []
            def expect(self, method, resource, expected, body=None):
                self.calls.append((method, resource, expected, body))
                user_id = "12345678-1234-1234-1234-123456789abc"
                group_id = "abcdefab-cdef-abcd-efab-cdefabcdefab"
                if method == "POST" and resource == "/Users":
                    return {"id": user_id}
                if method == "GET" and resource == "/Users/" + user_id:
                    return {"userName": next(
                        call[3]["userName"] for call in self.calls
                        if call[0] == "POST" and call[1] == "/Users"
                    )}
                if method == "PATCH" and resource == "/Users/" + user_id:
                    operation = body["Operations"][0]
                    if operation["path"] == "active":
                        return {"active": operation["value"]}
                    return {"displayName": operation["value"]}
                if method == "POST" and resource == "/Groups":
                    return {"id": group_id, "members": body["members"]}
                if method == "GET" and resource == "/Groups/" + group_id:
                    return {"members": [{"value": user_id}]}
                if method == "PATCH" and resource == "/Groups/" + group_id:
                    operation = body["Operations"][0]
                    return {"members": [] if operation["op"] == "remove" else operation["value"]}
                return None

        fake = FakeProbe()
        run_probe(fake, "entra")
        methods = [(method, resource) for method, resource, _, _ in fake.calls]
        self.assertIn(("PATCH", "/Users/12345678-1234-1234-1234-123456789abc"), methods)
        self.assertIn(("PATCH", "/Groups/abcdefab-cdef-abcd-efab-cdefabcdefab"), methods)
        self.assertIn(("DELETE", "/Groups/abcdefab-cdef-abcd-efab-cdefabcdefab"), methods)
        self.assertIn(("DELETE", "/Users/12345678-1234-1234-1234-123456789abc"), methods)
        self.assertEqual(methods[-2:], [
            ("DELETE", "/Groups/abcdefab-cdef-abcd-efab-cdefabcdefab"),
            ("DELETE", "/Users/12345678-1234-1234-1234-123456789abc"),
        ])

    def test_probe_cleans_up_user_when_group_creation_fails(self):
        class FailingProbe:
            def __init__(self):
                self.calls = []
                self.user_name = None
            def expect(self, method, resource, expected, body=None):
                self.calls.append((method, resource))
                if method == "POST" and resource == "/Users":
                    self.user_name = body["userName"]
                    return {"id": "12345678-1234-1234-1234-123456789abc"}
                if method == "GET" and resource.startswith("/Users/"):
                    return {"userName": self.user_name}
                if method == "POST" and resource == "/Groups":
                    raise ProbeError("simulated group failure")
                if method == "DELETE":
                    return None
                if method == "PATCH" and resource.startswith("/Users/"):
                    operation = body["Operations"][0]
                    if operation["path"] == "active":
                        return {"active": operation["value"]}
                    return {"displayName": operation["value"]}
                return None

        fake = FailingProbe()
        with self.assertRaises(ProbeError):
            run_probe(fake, "entra")
        self.assertIn(("DELETE", "/Users/12345678-1234-1234-1234-123456789abc"), fake.calls)

    def test_probe_rejects_invalid_timeout(self):
        with self.assertRaises(ValueError):
            SCIMProbe("https://identity.example.test/scim/v2", "sos_scim_" + "B" * 43, 0.5)

    def test_cli_is_opt_in_before_network_activity(self):
        from scim_provider_smoke import main
        with self.assertRaises(SystemExit) as error:
            main(["--profile", "entra"])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
