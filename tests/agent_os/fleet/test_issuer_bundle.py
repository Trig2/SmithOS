"""Tests for atomic publication of public issuer trust bundles."""
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.issuer_trust import IssuerTrustStore, issuer_fingerprint

SCRIPT = Path("scripts/publish-issuer-bundle.py")
SPEC = importlib.util.spec_from_file_location("publish_issuer_bundle", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class IssuerBundlePublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = self.root / "issuer.sqlite3"
        self.output = self.root / "nginx" / "device-issuer-bundle.pem"
        (self.root / "nginx").mkdir(mode=0o700)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.first = self.make_root("SmithOS Root A")
        self.second = self.make_root("SmithOS Root B")
        self.store = IssuerTrustStore(
            self.database, initial_issuer=self.first, clock=lambda: self.now
        )

    def tearDown(self):
        self.temp.cleanup()

    def make_root(self, common_name):
        key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        return (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((self.now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((self.now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(key, algorithm=None)
        )

    def test_publish_includes_active_and_retiring_roots_in_deterministic_bundle(self):
        second_fp = self.store.stage(
            self.second, actor="security-admin", reason="rotation"
        )
        self.store.activate(second_fp, actor="security-admin", reason="open overlap")
        digest = MODULE.publish_issuer_bundle(
            self.database, self.output, now=self.now
        )
        data = self.output.read_bytes()
        certs = []
        for block in data.split(b"-----END CERTIFICATE-----"):
            if b"-----BEGIN CERTIFICATE-----" in block:
                certs.append(x509.load_pem_x509_certificate(
                    block + b"-----END CERTIFICATE-----\\n"
                ))
        self.assertEqual(
            {issuer_fingerprint(cert) for cert in certs},
            {issuer_fingerprint(self.first), issuer_fingerprint(self.second)},
        )
        self.assertEqual(len(digest), 64)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o644)
        self.assertEqual(
            MODULE.build_issuer_bundle(self.database, now=self.now), data
        )

    def test_compromised_and_staged_roots_are_never_published(self):
        staged_fp = self.store.stage(
            self.second, actor="security-admin", reason="future issuer"
        )
        self.store.compromise(
            issuer_fingerprint(self.first), actor="incident-commander",
            reason="root key compromised",
        )
        with self.assertRaisesRegex(ValueError, "no_trusted_issuers"):
            MODULE.build_issuer_bundle(self.database, now=self.now)
        self.assertEqual(self.store.get(staged_fp)["state"], "staged")

    def test_publication_refuses_symlink_destination(self):
        outside = self.root / "outside.pem"
        outside.write_text("do not overwrite")
        self.output.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "must_not_be_symlink"):
            MODULE.publish_issuer_bundle(self.database, self.output, now=self.now)
        self.assertEqual(outside.read_text(), "do not overwrite")

    def test_database_symlink_is_rejected(self):
        alias = self.root / "alias.sqlite3"
        alias.symlink_to(self.database)
        with self.assertRaisesRegex(ValueError, "must_be_private"):
            MODULE.build_issuer_bundle(alias, now=self.now)


if __name__ == "__main__":
    unittest.main()
