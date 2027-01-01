import unittest

from scim_provider_smoke import SCIMProbe, ProbeError, validate_base_url, validate_token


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
