import json
import unittest
from pathlib import Path


class DeviceMTLSDeploymentConfigTests(unittest.TestCase):
    def test_example_gateway_config_has_explicit_optional_ca_path(self):
        config = json.loads(Path("packaging/config/smithos-identity-gateway.example.json").read_text())
        self.assertEqual(config["fleet"]["enabled"], False)
        self.assertEqual(
            config["fleet"]["certificate_authority_certificate"],
            "/etc/smithos-identity/device-ca.pem",
        )

    def test_dedicated_server_requires_client_certificate_and_overwrites_headers(self):
        config = Path("packaging/nginx/smithos-device-mtls-ingest.conf.example").read_text()
        self.assertIn("server_name fleet-ingest.example.com;", config)
        self.assertIn("ssl_verify_client on;", config)
        self.assertIn("ssl_client_certificate /etc/smithos-identity/device-issuer-bundle.pem;", config)
        self.assertIn("active and retiring issuer roots", config)
        self.assertIn("proxy_set_header X-SmithOS-Client-Verify $ssl_client_verify;", config)
        self.assertIn("proxy_set_header X-SmithOS-Client-Cert $ssl_client_escaped_cert;", config)
        self.assertIn("location = /fleet-mtls/v1/inventory", config)
        self.assertIn("/fleet-mtls/v1/issuer-bundle-rollouts/", config)
        self.assertIn("/bundle$", config)
        self.assertIn("location = /fleet-mtls/v1/issuer-bundle-rollouts/pending", config)

    def test_normal_identity_host_denies_mtls_inventory_path(self):
        config = Path("packaging/nginx/smithos-identity-gateway.conf").read_text()
        self.assertIn("location ^~ /fleet-mtls/ {\n    return 404;", config)


if __name__ == "__main__":
    unittest.main()
