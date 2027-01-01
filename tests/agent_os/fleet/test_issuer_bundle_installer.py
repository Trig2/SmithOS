"""Tests for atomic issuer bundle installation and Nginx activation."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from agent_os_fleet.issuer_bundle_installer import (
    IssuerBundleInstallError, NginxIssuerBundleInstaller,
)


def make_root():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS test issuer")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
        .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


class FakeRunner:
    def __init__(self, results=None):
        self.calls = []
        self.results = list(results or [0, 0])

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.results.pop(0) if self.results else 0)


class IssuerBundleInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.destination = self.root / "issuer-bundle.pem"
        self.nginx = self.root / "nginx"
        self.systemctl = self.root / "systemctl"
        for path in (self.nginx, self.systemctl):
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o700)
        self.runner = FakeRunner()
        self.installer = NginxIssuerBundleInstaller(
            self.destination, nginx=self.nginx, systemctl=self.systemctl,
            runner=self.runner)

    def tearDown(self):
        self.temp.cleanup()

    def test_installs_bundle_tests_and_reloads_with_fixed_commands(self):
        pem = make_root()
        result = self.installer.install(pem)
        self.assertEqual(result["state"], "reloaded")
        self.assertEqual(self.destination.read_bytes(), pem)
        self.assertEqual(self.runner.calls, [
            [str(self.nginx), "-t"], [str(self.systemctl), "reload", "nginx"]])

    def test_rejects_non_certificate_input_before_touching_file(self):
        with self.assertRaisesRegex(IssuerBundleInstallError, "pem_invalid"):
            self.installer.install(b"not a certificate")
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.runner.calls, [])

    def test_nginx_test_failure_removes_new_bundle(self):
        self.runner.results = [1]
        with self.assertRaisesRegex(IssuerBundleInstallError, "configuration_test_failed"):
            self.installer.install(make_root())
        self.assertFalse(self.destination.exists())

    def test_reload_failure_restores_previous_bundle(self):
        previous = make_root()
        self.destination.write_bytes(previous)
        self.destination.chmod(0o600)
        self.runner.results = [0, 1, 0, 0]
        with self.assertRaisesRegex(IssuerBundleInstallError, "reload_failed"):
            self.installer.install(make_root())
        self.assertEqual(self.destination.read_bytes(), previous)

    def test_rejects_destination_symlink(self):
        target = self.root / "target.pem"
        target.write_bytes(b"")
        self.destination.symlink_to(target)
        with self.assertRaisesRegex(IssuerBundleInstallError, "symlink"):
            NginxIssuerBundleInstaller(self.destination, nginx=self.nginx,
                systemctl=self.systemctl, runner=self.runner)


if __name__ == "__main__":
    unittest.main()
