import json
import os
import stat
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest import mock

from agent_os_access import pkcs11_issuer_factory as factory


class PKCS11IssuerFactoryTests(unittest.TestCase):
    def _read_config_as_root(self, path):
        real_fstat = os.fstat
        def root_fstat(fd):
            info = real_fstat(fd)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_size=info.st_size)
        with mock.patch.object(factory.os, "fstat", side_effect=root_fstat):
            return factory._read_config(path)

    def test_reads_root_owned_config_from_validated_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "issuer.json"
            expected = {
                "openssl": "/usr/bin/openssl",
                "provider_path": "/usr/lib/ossl-modules",
                "openssl_config": "/etc/ssl/openssl.cnf",
                "key_uri": "pkcs11:token=Issuer;object=ca;type=private",
            }
            path.write_text(json.dumps(expected), encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(self._read_config_as_root(path), expected)

    def test_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "issuer.json"
            path.write_text('{"openssl":"/usr/bin/openssl","openssl":"/tmp/evil","provider_path":"/usr/lib/ossl-modules","openssl_config":"/etc/ssl/openssl.cnf","key_uri":"pkcs11:token=Issuer;object=ca;type=private"}', encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaisesRegex(factory.PKCS11IssuerConfigurationError, "pkcs11_issuer_configuration_invalid"):
                self._read_config_as_root(path)

    def test_rejects_symlinked_configuration_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "real.json"
            target.write_text("{}", encoding="utf-8")
            target.chmod(0o600)
            link = root / "issuer.json"
            link.symlink_to(target)
            with self.assertRaisesRegex(factory.PKCS11IssuerConfigurationError, "pkcs11_issuer_configuration_invalid"):
                self._read_config_as_root(link)

    def test_rejects_group_or_world_writable_config_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "issuer.json"
            path.write_text("{}", encoding="utf-8")
            path.chmod(0o600)
            real_fstat = os.fstat
            def writable_fstat(fd):
                info = real_fstat(fd)
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o620, st_uid=0, st_size=info.st_size)
            with mock.patch.object(factory.os, "fstat", side_effect=writable_fstat):
                with self.assertRaisesRegex(factory.PKCS11IssuerConfigurationError, "pkcs11_issuer_configuration_invalid"):
                    factory._read_config(path)

    def test_builds_signer_from_protected_config_and_systemd_credential(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "state"
            issuer = object()
            config = {
                "openssl": "/usr/bin/openssl",
                "provider_path": "/usr/lib/ossl-modules",
                "openssl_config": "/etc/ssl/openssl.cnf",
                "key_uri": "pkcs11:token=SmithOS-Issuer;object=device-ca;type=private",
            }
            captured = {}

            class Provider:
                def __init__(self, **kwargs):
                    captured["provider"] = kwargs

            class Adapter:
                def __init__(self, certificate, provider):
                    captured["issuer"] = certificate
                    captured["provider_instance"] = provider

            with (
                mock.patch.object(factory, "_read_config", return_value=config),
                mock.patch.object(factory.pkcs11, "PKCS11DeviceKeyProvider", Provider),
                mock.patch.object(factory, "PKCS11CertificateSigningAdapter", Adapter),
            ):
                result = factory.create_pkcs11_issuer_signer(
                    config_path=root / "issuer.json",
                    pin_path=root / "credentials" / "pkcs11-issuer-pin",
                    state_directory=state,
                    issuer_certificate=issuer,
                )

            self.assertIsInstance(result, Adapter)
            self.assertIs(captured["issuer"], issuer)
            self.assertEqual(
                captured["provider"]["key_uri"],
                "pkcs11:token=SmithOS-Issuer;object=device-ca;type=private",
            )
            self.assertEqual(
                captured["provider"]["pin_path"],
                root / "credentials" / "pkcs11-issuer-pin",
            )
            self.assertEqual(
                captured["provider"]["certificate_path"],
                state / "unused-issuer-cache.pem",
            )
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)

    def test_wraps_invalid_configuration_without_exposing_details(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(
                factory, "_read_config",
                side_effect=factory.PKCS11IssuerConfigurationError(
                    "pkcs11_issuer_configuration_invalid"
                ),
            ):
                with self.assertRaisesRegex(
                    factory.PKCS11IssuerConfigurationError,
                    "pkcs11_issuer_configuration_invalid",
                ):
                    factory.create_pkcs11_issuer_signer(
                        config_path=Path(temporary) / "issuer.json",
                        pin_path=Path(temporary) / "pin",
                        state_directory=Path(temporary) / "state",
                        issuer_certificate=object(),
                    )

    def test_rejects_group_or_world_accessible_state_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            state.mkdir(mode=0o755)
            with mock.patch.object(factory, "_read_config", return_value={
                "openssl": "/usr/bin/openssl",
                "provider_path": "/usr/lib/ossl-modules",
                "openssl_config": "/etc/ssl/openssl.cnf",
                "key_uri": "pkcs11:token=SmithOS-Issuer;object=device-ca;type=private",
            }):
                with self.assertRaisesRegex(
                    factory.PKCS11IssuerConfigurationError,
                    "pkcs11_issuer_initialization_failed",
                ):
                    factory.create_pkcs11_issuer_signer(
                        config_path=Path(temporary) / "issuer.json",
                        pin_path=Path(temporary) / "pin",
                        state_directory=state,
                        issuer_certificate=object(),
                    )


if __name__ == "__main__":
    unittest.main()
