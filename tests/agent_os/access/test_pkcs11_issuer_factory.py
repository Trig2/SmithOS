import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_os.access.agent_os_access import pkcs11_issuer_factory as factory


class PKCS11IssuerFactoryTests(unittest.TestCase):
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
