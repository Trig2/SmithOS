import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import smithos_device_keystore_pkcs11 as provider_module


class PKCS11ProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.pin = self.root / "pkcs11-pin"
        self.pin.write_text("token-pin-not-for-argv")
        self.pin.chmod(0o600)
        self.cert_path = self.root / "device.crt"
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public_der = self.key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with patch.object(provider_module.PKCS11DeviceKeyProvider, "_validate_paths"):
            self.provider = provider_module.PKCS11DeviceKeyProvider(
                openssl=Path("/usr/bin/openssl"),
                provider_path=Path("/usr/lib/ossl-modules"),
                openssl_config=Path("/etc/ssl/openssl.cnf"),
                key_uri="pkcs11:token=SmithOS;object=smithos-device;type=private",
                certificate_path=self.cert_path,
                pin_path=self.pin,
                runner=self.fake_runner,
            )

    def tearDown(self):
        self.temp.cleanup()

    def fake_runner(self, argv, **kwargs):
        command_index = next(i for i, value in enumerate(argv) if value in {"pkey", "req", "dgst"})\n        command = argv[command_index:]
        if command[0] == "pkey":
            return SimpleNamespace(returncode=0, stdout=self.public_der)
        if command[0] == "req":
            output = Path(command[command.index("-out") + 1])
            csr = (x509.CertificateSigningRequestBuilder()
                   .subject_name(x509.Name([
                       x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Device test")
                   ])).sign(self.key, hashes.SHA256()))
            output.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
            return SimpleNamespace(returncode=0, stdout=b"")
        if command[0] == "dgst":
            return SimpleNamespace(returncode=0, stdout=b"S" * 64)
        raise AssertionError("unexpected OpenSSL command")

    def certificate(self, key=None):
        key = key or self.key
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS test")])
        return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(__import__("datetime").datetime(2026, 1, 1))
                .not_valid_after(__import__("datetime").datetime(2030, 1, 1))
                .sign(key, hashes.SHA256()))

    def test_private_key_operations_use_uri_and_never_pass_pin_in_argv_or_env(self):
        captured = {}
        def runner(argv, **kwargs):
            captured["argv"] = argv
            captured["env"] = kwargs["env"]
            return SimpleNamespace(returncode=0, stdout=b"S" * 64)
        self.provider._runner = runner
        signature = self.provider.sign(b"challenge")
        self.assertEqual(len(signature), 64)
        self.assertTrue(any("pkcs11:" in arg and "pin-source=file://" in arg
                            for arg in captured["argv"]))
        self.assertNotIn("token-pin-not-for-argv", " ".join(captured["argv"]))
        self.assertNotIn("token-pin-not-for-argv", str(captured["env"]))
        self.assertNotIn("PKCS11_PIN", captured["env"])

    def test_csr_is_signed_by_token_key_and_public_key_thumbprint_matches(self):
        pem = self.provider.create_csr(device_label="endpoint-01")
        csr = x509.load_pem_x509_csr(pem.encode("ascii"))
        self.assertTrue(csr.is_signature_valid)
        self.assertEqual(
            provider_module._public_thumbprint(csr.public_key()),
            self.provider.public_key_thumbprint(),
        )

    def test_certificate_install_is_atomic_and_bound_to_token_public_key(self):
        cert = self.certificate()
        pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        self.provider.install_certificate(pem)
        self.assertEqual(self.provider.certificate_pem(), pem)
        self.assertEqual(self.cert_path.stat().st_mode & 0o777, 0o600)
        other = ec.generate_private_key(ec.SECP256R1())
        bad = self.certificate(other).public_bytes(serialization.Encoding.PEM).decode("ascii")
        with self.assertRaises(provider_module.PKCS11ProviderError):
            self.provider.install_certificate(bad)

    def test_provider_rejects_label_injection_and_invalid_uri(self):
        with self.assertRaises(provider_module.PKCS11ProviderError):
            self.provider.create_csr(device_label="../../attacker")
        with patch.object(provider_module.PKCS11DeviceKeyProvider, "_validate_paths"):
            invalid = provider_module.PKCS11DeviceKeyProvider(
                openssl=Path("/usr/bin/openssl"),
                provider_path=Path("/usr/lib/ossl-modules"),
                openssl_config=Path("/etc/ssl/openssl.cnf"),
                key_uri="pkcs11:token=SmithOS;pin-value=secret",
                certificate_path=self.cert_path,
                pin_path=self.pin,
                runner=self.fake_runner,
            )
        with self.assertRaises(provider_module.PKCS11ProviderError):
            invalid._validate_paths()

    def test_certificate_path_symlink_is_rejected(self):
        target = self.root / "target.crt"
        target.write_text("do not overwrite")
        self.cert_path.symlink_to(target)
        with self.assertRaises(provider_module.PKCS11ProviderError):
            self.provider.install_certificate(
                self.certificate().public_bytes(serialization.Encoding.PEM).decode("ascii")
            )


if __name__ == "__main__":
    unittest.main()
