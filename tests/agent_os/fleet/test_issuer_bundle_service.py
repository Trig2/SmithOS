import json
import os
from pathlib import Path
import tempfile
import unittest

from agent_os_fleet.issuer_bundle_service import _load_config


class IssuerBundleServiceConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/"agent.json"
        os.chmod(self.temp.name,0o700)

    def tearDown(self):
        self.temp.cleanup()

    def test_accepts_exact_root_owned_config_schema(self):
        self.path.write_text(json.dumps({
            "origin":"https://gateway.example",
            "openssl":"/usr/bin/openssl",
            "provider_path":"/usr/lib/ossl-modules",
            "openssl_config":"/etc/ssl/openssl.cnf",
            "key_uri":"pkcs11:token=SmithOS;object=device-auth;type=private",
            "certificate_path":"/etc/smithos-device-agent/device.pem",
            "trusted_ca_file":"/etc/smithos-device-agent/server-ca.pem",
        }))
        self.path.chmod(0o600)
        if os.geteuid()!=0:
            self.skipTest("config owner must be root")
        self.assertEqual(_load_config(self.path)["origin"],"https://gateway.example")

    def test_rejects_extra_config_fields(self):
        self.path.write_text('{"unexpected":true}')
        self.path.chmod(0o600)
        with self.assertRaises(ValueError):
            _load_config(self.path)


if __name__=="__main__":
    unittest.main()
