import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agent_os_fleet import agent_service


class AgentServiceTests(unittest.TestCase):
    def test_config_requires_exact_fields_and_linux_platform(self):
        valid = {
            "enrollment_origin": "https://identity.example",
            "platform": "smithos-linux",
            "agent_version": "0.1.0",
            "device_label": "endpoint-a",
            "trusted_issuer_certificate": "/etc/smithos-device-agent/device-ca.pem",
            "key_provider": "smithos_device_keystore_tpm2",
        }
        with patch.object(agent_service, "_trusted_file",
                          return_value=json.dumps(valid).encode()):
            self.assertEqual(agent_service.load_config()["platform"], "smithos-linux")
        invalid = dict(valid, platform="windows")
        with patch.object(agent_service, "_trusted_file",
                          return_value=json.dumps(invalid).encode()):
            with self.assertRaises(agent_service.AgentConfigurationError):
                agent_service.load_config()
        invalid = dict(valid, unexpected=True)
        with patch.object(agent_service, "_trusted_file",
                          return_value=json.dumps(invalid).encode()):
            with self.assertRaises(agent_service.AgentConfigurationError):
                agent_service.load_config()

    def test_config_rejects_untrusted_provider_module_names(self):
        config = {
            "enrollment_origin": "https://identity.example",
            "platform": "smithos-linux",
            "agent_version": "0.1.0",
            "device_label": "endpoint-a",
            "trusted_issuer_certificate": "/etc/smithos-device-agent/device-ca.pem",
            "key_provider": "attacker_plugin",
        }
        with patch.object(agent_service, "_trusted_file",
                          return_value=json.dumps(config).encode()):
            with self.assertRaises(agent_service.AgentConfigurationError):
                agent_service.load_config()

    def test_grant_is_read_only_from_systemd_credentials_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            grant_path = Path(directory) / "enrollment-grant"
            grant_path.write_text("sos_enroll_" + "A" * 32)
            grant_path.chmod(0o600)
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": directory}):
                self.assertEqual(agent_service.load_grant(), "sos_enroll_" + "A" * 32)
                grant_path.unlink()
                grant_path.symlink_to(Path(directory) / "missing")
                with self.assertRaises(agent_service.AgentConfigurationError):
                    agent_service.load_grant()

    def test_provider_loader_rejects_non_allowlisted_module(self):
        with self.assertRaises(agent_service.AgentConfigurationError):
            agent_service.load_provider("os")

    def test_systemd_unit_is_unprivileged_and_uses_encrypted_credential(self):
        unit = Path("packaging/systemd/smithos-device-agent-enroll.service").read_text()
        self.assertIn("User=smithos-device-agent", unit)
        self.assertIn("NoNewPrivileges=true", unit)
        self.assertIn("PrivateDevices=true", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("CapabilityBoundingSet=", unit)
        self.assertIn("LoadCredentialEncrypted=enrollment-grant:", unit)
        self.assertNotIn("ExecStartPre=+", unit)


if __name__ == "__main__":
    unittest.main()
