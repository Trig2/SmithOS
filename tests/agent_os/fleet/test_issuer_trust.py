"""Tests for the persistent CA issuer trust lifecycle."""
from datetime import datetime, timedelta, timezone
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.certificates import CertificateDenied, CertificateInvalid
from agent_os_fleet.issuer_trust import IssuerTrustStore, issuer_fingerprint


class IssuerTrustStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = Path(self.temp.name) / "issuer.sqlite3"
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.root_a = self.make_root("SmithOS Test Root")
        self.root_b = self.make_root("SmithOS Test Root")
        self.store = IssuerTrustStore(
            self.database, initial_issuer=self.root_a, clock=lambda: self.now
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

    def test_legacy_single_root_is_seeded_idempotently(self):
        fingerprint = issuer_fingerprint(self.root_a)
        self.assertEqual(self.store.active_issuer()["fingerprint"], fingerprint)
        second = IssuerTrustStore(
            self.database, initial_issuer=self.root_a, clock=lambda: self.now
        )
        self.assertEqual(second.active_issuer()["fingerprint"], fingerprint)
        events = second.events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["reason"], "migrate configured legacy issuer")

    def test_stage_activate_overlap_and_retire(self):
        old_fp = issuer_fingerprint(self.root_a)
        new_fp = self.store.stage(
            self.root_b, actor="security-admin", reason="planned root rotation"
        )
        self.assertNotEqual(old_fp, new_fp)
        self.assertEqual(self.store.get(new_fp)["state"], "staged")
        self.store.activate(new_fp, actor="security-admin", reason="rotation window opened")
        self.assertEqual(self.store.active_issuer()["fingerprint"], new_fp)
        trusted = {row["fingerprint"]: row["state"] for row in self.store.trusted_issuers()}
        self.assertEqual(trusted, {old_fp: "retiring", new_fp: "active"})
        self.store.retire(old_fp, actor="security-admin", reason="overlap complete")
        self.assertEqual(self.store.get(old_fp)["state"], "retired")
        self.assertEqual(
            [row["fingerprint"] for row in self.store.trusted_issuers()], [new_fp]
        )

    def test_compromise_immediately_removes_issuer_from_trust_without_fallback(self):
        old_fp = issuer_fingerprint(self.root_a)
        self.store.compromise(
            old_fp, actor="incident-commander", reason="issuer private key compromised"
        )
        self.assertEqual(self.store.get(old_fp)["state"], "compromised")
        self.assertEqual(self.store.trusted_issuers(), [])
        with self.assertRaises(CertificateDenied):
            self.store.active_issuer()

    def test_same_subject_roots_have_distinct_fingerprint_identity(self):
        self.assertEqual(self.root_a.subject, self.root_b.subject)
        first = issuer_fingerprint(self.root_a)
        second = self.store.stage(
            self.root_b, actor="security-admin", reason="same subject test"
        )
        self.assertNotEqual(first, second)
        self.assertEqual({row["fingerprint"] for row in self.store.trusted_issuers()}, {first})

    def test_retired_state_is_terminal(self):
        new_fp = self.store.stage(
            self.root_b, actor="security-admin", reason="planned rotation"
        )
        self.store.activate(new_fp, actor="security-admin", reason="activate replacement")
        old_fp = issuer_fingerprint(self.root_a)
        self.store.retire(old_fp, actor="security-admin", reason="old root retired")
        with self.assertRaises(CertificateDenied):
            self.store.compromise(old_fp, actor="security-admin", reason="late compromise")
        with self.assertRaises(CertificateDenied):
            self.store.activate(old_fp, actor="security-admin", reason="attempt reactivation")

    def test_audit_events_are_append_only_and_pageable(self):
        self.store.stage(self.root_b, actor="security-admin", reason="rotation")
        first_page = self.store.events(limit=1)
        self.assertEqual(len(first_page), 1)
        second_page = self.store.events(after_sequence=first_page[0]["sequence"])
        self.assertEqual(len(second_page), 1)
        self.assertGreater(second_page[0]["sequence"], first_page[0]["sequence"])
        self.assertEqual(self.store.events(after_sequence=second_page[0]["sequence"]), [])
        with self.assertRaises(sqlite3.IntegrityError):
            with sqlite3.connect(self.database) as db:
                db.execute("UPDATE ca_issuer_events SET reason='tampered' WHERE sequence=1")
        with self.assertRaises(sqlite3.IntegrityError):
            with sqlite3.connect(self.database) as db:
                db.execute("DELETE FROM ca_issuer_events WHERE sequence=1")

    def test_invalid_audit_metadata_and_cursor_are_rejected(self):
        with self.assertRaises(CertificateInvalid):
            self.store.stage(self.root_b, actor="bad actor", reason="test")
        with self.assertRaises(CertificateInvalid):
            self.store.events(after_sequence=True)
        with self.assertRaises(CertificateInvalid):
            self.store.events(limit=501)

    def test_only_one_active_issuer_and_activation_is_atomic(self):
        new_fp = self.store.stage(
            self.root_b, actor="security-admin", reason="rotation"
        )
        self.store.activate(new_fp, actor="security-admin", reason="activate replacement")
        with sqlite3.connect(self.database) as db:
            count = db.execute(
                "SELECT COUNT(*) FROM ca_issuers WHERE state='active'"
            ).fetchone()[0]
        self.assertEqual(count, 1)
        with self.assertRaises(CertificateDenied):
            self.store.activate(issuer_fingerprint(self.root_a),
                                actor="security-admin", reason="cannot reactivate retiring root")


if __name__ == "__main__":
    unittest.main()
