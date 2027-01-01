import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from agent_os_fleet.certificates import (
    CertificateDenied, CertificateInvalid, DeviceCertificateAuthority,
    DeviceCertificateVerifier,
)
from agent_os_fleet.service import DeviceFleetService, FleetAdminContext
from agent_os_fleet.pkcs11_ca_signer import PKCS11CertificateSigningAdapter
from agent_os_fleet.issuer_trust import IssuerTrustStore, issuer_fingerprint


class TestSigner:
    def __init__(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Test Root")])
        self._certificate = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=3650)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(self.key, algorithm=None)
        )

    @property
    def issuer_certificate(self):
        return self._certificate

    def sign(self, builder):
        return builder.sign(self.key, algorithm=None)


class DeviceCertificateAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
        root = Path(self.temp.name)
        self.fleet = DeviceFleetService(root / "fleet.sqlite3", clock=lambda: self.now)
        self.admin = FleetAdminContext("admin:alice", "tenant-a", True, True)
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
        ).sign(self.key, algorithm=None).public_bytes(serialization.Encoding.PEM).decode()
        token = self.fleet.create_enrollment_grant(self.admin, platform="smithos-linux")
        challenge = self.fleet.begin_enrollment(
            token, platform="smithos-linux", csr_pem=self.csr, agent_version="0.1.0"
        )
        import base64, hashlib
        message = ("SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
                   + hashlib.sha256(base64.urlsafe_b64decode(
                       challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
                   )).hexdigest() + ":" + challenge["csr_thumbprint"]).encode()
        signature = base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        self.device = self.fleet.complete_enrollment(
            token, challenge_id=challenge["challenge_id"], signature=signature
        )
        self.signer = TestSigner()
        self.ca = DeviceCertificateAuthority(
            root / "certificates.sqlite3", self.fleet, self.signer,
            clock=lambda: self.now,
        )

    def test_immutable_pkcs11_signing_path_issues_full_profile_and_failed_renewal_is_atomic(self):
        issuer_key = ec.generate_private_key(ec.SECP256R1())
        issuer_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS P-256 Integration Root")
        ])
        issuer = (
            x509.CertificateBuilder().subject_name(issuer_name).issuer_name(issuer_name)
            .public_key(issuer_key.public_key()).serial_number(9001)
            .not_valid_before((self.now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((self.now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True).sign(issuer_key, hashes.SHA256())
        )

        class OpaqueSigner:
            def __init__(self):
                self.fail = False

            def public_key_thumbprint(self):
                import hashlib
                spki = issuer_key.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                return hashlib.sha256(spki).hexdigest()

            def sign(self, message):
                if self.fail:
                    raise RuntimeError("simulated_token_failure")
                return issuer_key.sign(message, ec.ECDSA(hashes.SHA256()))

        opaque = OpaqueSigner()
        adapter = PKCS11CertificateSigningAdapter(issuer, opaque)

        class ImmutableSigner:
            issuer_certificate = issuer

            def sign_request(self, request):
                return adapter.sign_request(request)

        signer = ImmutableSigner()
        authority = DeviceCertificateAuthority(
            Path(self.temp.name) / "immutable-ca.sqlite3", self.fleet,
            signer, clock=lambda: self.now,
        )
        issued = authority.issue(self.device["device_id"])
        certificate = x509.load_pem_x509_certificate(issued.certificate_pem.encode("ascii"))
        self.assertEqual(len(certificate.extensions), 7)
        self.fleet.certificate_database = authority.database
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        self.assertEqual(
            authority.authenticate(issued.certificate_pem).device_id,
            self.device["device_id"],
        )

        opaque.fail = True
        with self.assertRaises(CertificateDenied):
            authority.renew(self.device["device_id"], issued.fingerprint_sha256)
        import sqlite3
        with sqlite3.connect(authority.database) as db:
            rows = db.execute(
                "SELECT fingerprint,status FROM device_certificates WHERE device_id=?",
                (self.device["device_id"],),
            ).fetchall()
        self.assertEqual(rows, [(issued.fingerprint_sha256, "active")])

    def tearDown(self):
        self.temp.cleanup()

    def test_multi_issuer_rotation_issues_with_active_and_authenticates_overlap(self):
        old = self.ca.issue(self.device["device_id"])
        old_fp = issuer_fingerprint(self.signer.issuer_certificate)
        replacement = TestSigner()
        replacement_fp = issuer_fingerprint(replacement.issuer_certificate)
        trust = IssuerTrustStore(
            Path(self.temp.name) / "issuer-trust.sqlite3",
            initial_issuer=self.signer.issuer_certificate,
            clock=lambda: self.now,
        )
        staged_fp = trust.stage(
            replacement.issuer_certificate, actor="security-admin",
            reason="planned CA rotation",
        )
        self.assertEqual(staged_fp, replacement_fp)
        trust.activate(
            replacement_fp, actor="security-admin",
            reason="activate replacement issuer",
        )
        rotated_authority = DeviceCertificateAuthority(
            self.ca.database, self.fleet, self.signer,
            clock=lambda: self.now, issuer_trust_store=trust,
            issuer_signers={old_fp: self.signer, replacement_fp: replacement},
        )
        # Enroll a second device so the old device certificate remains active
        # throughout the issuer overlap window (renewal supersedes its predecessor).
        import base64, hashlib
        second_key = ed25519.Ed25519PrivateKey.generate()
        second_csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "second-device")])
        ).sign(second_key, algorithm=None).public_bytes(
            serialization.Encoding.PEM
        ).decode()
        grant = self.fleet.create_enrollment_grant(self.admin, platform="smithos-linux")
        challenge = self.fleet.begin_enrollment(
            grant, platform="smithos-linux", csr_pem=second_csr, agent_version="0.1.0"
        )
        proof_message = (
            "SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
            + hashlib.sha256(base64.urlsafe_b64decode(
                challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
            )).hexdigest() + ":" + challenge["csr_thumbprint"]
        ).encode()
        proof = base64.urlsafe_b64encode(second_key.sign(proof_message)).rstrip(b"=").decode()
        second_device = self.fleet.complete_enrollment(
            grant, challenge_id=challenge["challenge_id"], signature=proof
        )
        new = rotated_authority.issue(second_device["device_id"])
        self.assertEqual(
            x509.load_pem_x509_certificate(new.certificate_pem.encode()).issuer,
            replacement.issuer_certificate.subject,
        )
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        self.fleet.transition_device(self.admin, second_device["device_id"], "active")
        self.assertEqual(
            rotated_authority.authenticate(old.certificate_pem).device_id,
            self.device["device_id"],
        )
        self.assertEqual(
            rotated_authority.authenticate(new.certificate_pem).device_id,
            second_device["device_id"],
        )
        # The ingress verifier has no signer and opens certificate state read-only.
        verifier = DeviceCertificateVerifier(
            self.ca.database, self.fleet,
            issuer_trust_store=trust, clock=lambda: self.now,
        )
        self.assertEqual(
            verifier.authenticate(old.certificate_pem).device_id,
            self.device["device_id"],
        )
        self.assertEqual(
            verifier.authenticate(new.certificate_pem).device_id,
            second_device["device_id"],
        )
        import sqlite3
        with verifier._connect_readonly() as readonly_db:
            with self.assertRaises(sqlite3.OperationalError):
                readonly_db.execute(
                    "UPDATE device_certificates SET status='revoked' WHERE fingerprint=?",
                    (old.fingerprint_sha256,),
                )
        trust.compromise(
            old_fp, actor="incident-commander",
            reason="old issuer key compromised",
        )
        with self.assertRaises(CertificateDenied):
            rotated_authority.authenticate(old.certificate_pem)
        with self.assertRaises(CertificateDenied):
            verifier.authenticate(old.certificate_pem)
        self.assertEqual(
            rotated_authority.authenticate(new.certificate_pem).device_id,
            second_device["device_id"],
        )
        self.assertEqual(
            verifier.authenticate(new.certificate_pem).device_id,
            second_device["device_id"],
        )

    def test_issue_pending_device_then_authenticate_only_when_active(self):
        cert = self.ca.issue(self.device["device_id"])
        with self.assertRaises(CertificateDenied):
            self.ca.authenticate(cert.certificate_pem)
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        context = self.ca.authenticate(cert.certificate_pem)
        self.assertEqual(context.device_id, self.device["device_id"])
        self.assertEqual(context.tenant_id, "tenant-a")
        self.assertTrue(context.certificate_valid)

    def test_authentication_accepts_legacy_raw_ascii_device_identity_extension(self):
        issued = self.ca.issue(self.device["device_id"])
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        original = x509.load_pem_x509_certificate(issued.certificate_pem.encode("ascii"))
        device_id = self.device["device_id"]
        device_oid = ObjectIdentifier("1.3.6.1.4.1.55555.1.1")
        builder = (
            x509.CertificateBuilder()
            .subject_name(original.subject)
            .issuer_name(original.issuer)
            .public_key(original.public_key())
            .serial_number(original.serial_number)
            .not_valid_before(original.not_valid_before)
            .not_valid_after(original.not_valid_after)
        )
        for extension in original.extensions:
            if extension.oid == device_oid:
                builder = builder.add_extension(
                    x509.UnrecognizedExtension(device_oid, device_id.encode("ascii")),
                    critical=False,
                )
            else:
                builder = builder.add_extension(extension.value, critical=extension.critical)
        legacy = builder.sign(self.signer.key, algorithm=None)
        legacy_pem = legacy.public_bytes(serialization.Encoding.PEM).decode("ascii")
        legacy_fingerprint = legacy.fingerprint(hashes.SHA256()).hex()
        import sqlite3
        with sqlite3.connect(self.ca.database) as db:
            db.execute(
                "UPDATE device_certificates SET fingerprint=?,certificate_pem=? WHERE fingerprint=?",
                (legacy_fingerprint, legacy_pem, issued.fingerprint_sha256),
            )
        context = self.ca.authenticate(legacy_pem)
        self.assertEqual(context.device_id, device_id)
        self.assertEqual(context.tenant_id, "tenant-a")

    def test_authentication_rejects_ca_capable_certificate_in_registry(self):
        issued = self.ca.issue(self.device["device_id"])
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        original = x509.load_pem_x509_certificate(issued.certificate_pem.encode("ascii"))
        device_id = self.device["device_id"]
        issuer = self.signer.issuer_certificate
        malformed = (
            x509.CertificateBuilder()
            .subject_name(original.subject).issuer_name(issuer.subject)
            .public_key(original.public_key()).serial_number(original.serial_number)
            .not_valid_before(original.not_valid_before)
            .not_valid_after(original.not_valid_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([
                x509.UniformResourceIdentifier("urn:smithos:device:" + device_id)
            ]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(original.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
            .add_extension(x509.UnrecognizedExtension(
                ObjectIdentifier("1.3.6.1.4.1.55555.1.1"), device_id.encode("ascii")
            ), critical=False)
            .sign(self.signer.key, algorithm=None)
        )
        pem = malformed.public_bytes(serialization.Encoding.PEM).decode("ascii")
        fingerprint = malformed.fingerprint(hashes.SHA256()).hex()
        import sqlite3
        with sqlite3.connect(self.ca.database) as db:
            db.execute(
                "UPDATE device_certificates SET fingerprint=?,certificate_pem=? WHERE fingerprint=?",
                (fingerprint, pem, issued.fingerprint_sha256),
            )
        with self.assertRaises(CertificateDenied):
            self.ca.authenticate(pem)

    def test_constructor_rejects_expired_ca_certificate(self):
        expired_key = ed25519.Ed25519PrivateKey.generate()
        expired_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Expired SmithOS Root")
        ])
        expired_root = (
            x509.CertificateBuilder().subject_name(expired_name).issuer_name(expired_name)
            .public_key(expired_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((self.now - timedelta(days=20)).replace(tzinfo=None))
            .not_valid_after((self.now - timedelta(days=1)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(expired_key, algorithm=None)
        )

        class ExpiredSigner:
            issuer_certificate = expired_root

            def sign(self, _builder):
                raise AssertionError("expired issuer must be rejected before signing")

        with self.assertRaises(CertificateInvalid):
            DeviceCertificateAuthority(
                Path(self.temp.name) / "expired-ca.sqlite3", self.fleet,
                ExpiredSigner(), clock=lambda: self.now,
            )

    def test_constructor_rejects_overbroad_root_ca_profiles(self):
        def make_root(*, path_length=0, key_encipherment=False, extra_extension=False):
            key = ed25519.Ed25519PrivateKey.generate()
            name = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "Strict Profile Test Root")
            ])
            builder = (
                x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before((self.now - timedelta(days=1)).replace(tzinfo=None))
                .not_valid_after((self.now + timedelta(days=365)).replace(tzinfo=None))
                .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=key_encipherment, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=None, decipher_only=None,
                ), critical=True)
            )
            if extra_extension:
                builder = builder.add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                    critical=False,
                )
            return builder.sign(key, algorithm=None)

        for label, root in (
            ("path-length", make_root(path_length=1)),
            ("extra-key-usage", make_root(key_encipherment=True)),
            ("unexpected-extension", make_root(extra_extension=True)),
        ):
            class CandidateSigner:
                issuer_certificate = root

                def sign(self, _builder):
                    raise AssertionError("invalid root profile must be rejected before signing")

            with self.subTest(profile=label):
                with self.assertRaises(CertificateInvalid):
                    DeviceCertificateAuthority(
                        Path(self.temp.name) / (label + ".sqlite3"),
                        self.fleet, CandidateSigner(), clock=lambda: self.now,
                    )

    def test_issue_rechecks_issuer_expiry_after_authority_construction(self):
        expired_key = ed25519.Ed25519PrivateKey.generate()
        expired_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Expired SmithOS Root")
        ])
        expired_root = (
            x509.CertificateBuilder().subject_name(expired_name).issuer_name(expired_name)
            .public_key(expired_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((self.now - timedelta(days=20)).replace(tzinfo=None))
            .not_valid_after((self.now + timedelta(seconds=1)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(expired_key, algorithm=None)
        )
        class RotatingSigner:
            def __init__(self, initial):
                self.current = initial
            @property
            def issuer_certificate(self):
                return self.current
            def sign(self, _builder):
                raise AssertionError("expired issuer must be rejected before signing")
        signer = RotatingSigner(self.signer.issuer_certificate)
        rotating = DeviceCertificateAuthority(
            Path(self.temp.name) / "rotating-ca.sqlite3", self.fleet,
            signer, clock=lambda: self.now,
        )
        signer.current = expired_root
        self.now += timedelta(seconds=2)
        with self.assertRaises(CertificateInvalid):
            rotating.issue(self.device["device_id"])

    def test_rejects_signer_returning_ca_certificate_before_persisting(self):
        root_signer = self.signer
        device_id = self.device["device_id"]
        device_public_key = self.key.public_key()
        now = self.now

        class MalformedSigner:
            issuer_certificate = root_signer.issuer_certificate

            def sign(self, _builder):
                subject = x509.Name([
                    x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Device " + device_id)
                ])
                malformed = (
                    x509.CertificateBuilder().subject_name(subject)
                    .issuer_name(self.issuer_certificate.subject)
                    .public_key(device_public_key)
                    .serial_number(x509.random_serial_number())
                    .not_valid_before((now - timedelta(seconds=30)).replace(tzinfo=None))
                    .not_valid_after((now + timedelta(days=7)).replace(tzinfo=None))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                    .add_extension(x509.KeyUsage(
                        digital_signature=True, content_commitment=False,
                        key_encipherment=False, data_encipherment=False,
                        key_agreement=False, key_cert_sign=True, crl_sign=True,
                        encipher_only=None, decipher_only=None,
                    ), critical=True)
                    .add_extension(x509.ExtendedKeyUsage([__import__(
                        "cryptography.x509.oid", fromlist=["ExtendedKeyUsageOID"]
                    ).ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                    .add_extension(x509.SubjectAlternativeName([
                        x509.UniformResourceIdentifier("urn:smithos:device:" + device_id)
                    ]), critical=False)
                    .sign(root_signer.key, algorithm=None)
                )
                return malformed

        bad_ca = DeviceCertificateAuthority(
            Path(self.temp.name) / "malformed-certificates.sqlite3",
            self.fleet, MalformedSigner(), clock=lambda: self.now,
        )
        with self.assertRaises(CertificateDenied):
            bad_ca.issue(device_id)
        self.assertEqual(bad_ca.list_status(device_id), [])

    def test_renewal_supersedes_old_certificate(self):
        first = self.ca.issue(self.device["device_id"])
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        second = self.ca.renew(self.device["device_id"], first.fingerprint_sha256)
        with self.assertRaises(CertificateDenied):
            self.ca.authenticate(first.certificate_pem)
        self.assertEqual(self.ca.authenticate(second.certificate_pem).device_id,
                         self.device["device_id"])
        statuses = self.ca.list_status(self.device["device_id"])
        self.assertEqual({row["status"] for row in statuses}, {"active", "superseded"})

    def test_revocation_blocks_authentication(self):
        cert = self.ca.issue(self.device["device_id"])
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")
        self.ca.revoke(cert.fingerprint_sha256, reason="key_compromise")
        with self.assertRaises(CertificateDenied):
            self.ca.authenticate(cert.certificate_pem)

    def test_revocation_journal_is_atomic_immutable_and_cursor_paged(self):
        import sqlite3

        first = self.ca.issue(self.device["device_id"])
        self.ca.revoke(first.fingerprint_sha256, reason="key_compromise")
        events = self.ca.revocation_events()
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["fingerprint"], first.fingerprint_sha256)
        self.assertEqual(event["serial_number"], first.serial_number)
        self.assertEqual(event["device_id"], self.device["device_id"])
        self.assertEqual(event["reason"], "key_compromise")
        self.assertGreater(event["sequence"], 0)
        self.assertEqual(self.ca.revocation_events(after_sequence=event["sequence"]), [])

        with self.assertRaises(sqlite3.IntegrityError):
            with sqlite3.connect(self.ca.database) as db:
                db.execute(
                    "UPDATE certificate_revocation_events SET reason='unspecified' "
                    "WHERE sequence=?",
                    (event["sequence"],),
                )
        with self.assertRaises(sqlite3.IntegrityError):
            with sqlite3.connect(self.ca.database) as db:
                db.execute(
                    "DELETE FROM certificate_revocation_events WHERE sequence=?",
                    (event["sequence"],),
                )
        with self.assertRaises(CertificateDenied):
            self.ca.revoke(first.fingerprint_sha256, reason="key_compromise")
        self.assertEqual(len(self.ca.revocation_events()), 1)

    def test_revocation_feed_rejects_invalid_cursor_and_page_size(self):
        with self.assertRaises(CertificateInvalid):
            self.ca.revocation_events(after_sequence=-1)
        with self.assertRaises(CertificateInvalid):
            self.ca.revocation_events(after_sequence=True)
        with self.assertRaises(CertificateInvalid):
            self.ca.revocation_events(limit=0)
        with self.assertRaises(CertificateInvalid):
            self.ca.revocation_events(limit=501)

    def test_issued_certificate_persists_issuer_fingerprint(self):
        issued = self.ca.issue(self.device["device_id"])
        import sqlite3
        with sqlite3.connect(self.ca.database) as db:
            row = db.execute(
                "SELECT issuer_fingerprint FROM device_certificates WHERE fingerprint=?",
                (issued.fingerprint_sha256,),
            ).fetchone()
        expected = self.signer.issuer_certificate.fingerprint(hashes.SHA256()).hex()
        self.assertEqual(row[0], expected)

    def test_legacy_certificate_rows_are_backfilled_only_after_signature_verification(self):
        import os
        import sqlite3

        issued = self.ca.issue(self.device["device_id"])
        with sqlite3.connect(self.ca.database) as source:
            row = source.execute(
                "SELECT fingerprint,serial_number,device_id,key_thumbprint,certificate_pem,"
                "status,issued_at,not_after,revoked_at,revocation_reason "
                "FROM device_certificates WHERE fingerprint=?",
                (issued.fingerprint_sha256,),
            ).fetchone()

        legacy_database = Path(self.temp.name) / "legacy-certificates.sqlite3"
        with sqlite3.connect(legacy_database) as db:
            db.execute("""
                CREATE TABLE device_certificates (
                    fingerprint TEXT PRIMARY KEY,
                    serial_number TEXT NOT NULL UNIQUE,
                    device_id TEXT NOT NULL,
                    key_thumbprint TEXT NOT NULL,
                    certificate_pem TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('active','revoked','superseded')),
                    issued_at TEXT NOT NULL,
                    not_after TEXT NOT NULL,
                    revoked_at TEXT,
                    revocation_reason TEXT
                )
            """)
            db.execute("INSERT INTO device_certificates VALUES (?,?,?,?,?,?,?,?,?,?)", row)
        os.chmod(legacy_database, 0o600)

        migrated = DeviceCertificateAuthority(
            legacy_database, self.fleet, self.signer, clock=lambda: self.now
        )
        with sqlite3.connect(migrated.database) as db:
            columns = {item[1] for item in db.execute("PRAGMA table_info(device_certificates)")}
            issuer_fp = db.execute(
                "SELECT issuer_fingerprint FROM device_certificates WHERE fingerprint=?",
                (issued.fingerprint_sha256,),
            ).fetchone()[0]
        self.assertIn("issuer_fingerprint", columns)
        self.assertEqual(
            issuer_fp, self.signer.issuer_certificate.fingerprint(hashes.SHA256()).hex()
        )

    def test_rejects_unbounded_ttl(self):
        with self.assertRaises(CertificateInvalid):
            self.ca.issue(self.device["device_id"], ttl=timedelta(days=31))

    def test_second_initial_certificate_is_rejected(self):
        self.ca.issue(self.device["device_id"])
        with self.assertRaises(CertificateDenied):
            self.ca.issue(self.device["device_id"])


    def test_certificate_delivery_requires_fresh_key_proof_and_is_single_use(self):
        issued = self.ca.issue(self.device["device_id"])
        challenge = self.ca.begin_certificate_delivery(self.device["device_id"])
        import base64, hashlib
        challenge_bytes = base64.urlsafe_b64decode(
            challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
        )
        message = (
            "SmithOS-Device-Cert-Delivery-v1:" + challenge["challenge_id"] + ":"
            + hashlib.sha256(challenge_bytes).hexdigest() + ":"
            + self.device["device_id"] + ":" + issued.fingerprint_sha256 + ":"
            + self.device["key_thumbprint"]
        ).encode("ascii")
        signature = base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        delivered = self.ca.complete_certificate_delivery(
            self.device["device_id"], challenge_id=challenge["challenge_id"],
            signature=signature,
        )
        self.assertEqual(delivered.certificate_pem, issued.certificate_pem)
        import sqlite3
        with sqlite3.connect(self.ca.database) as db:
            events = [row[0] for row in db.execute(
                "SELECT event_type FROM certificate_delivery_events WHERE device_id=? ORDER BY occurred_at",
                (self.device["device_id"],),
            )]
        self.assertEqual(events, ["challenge_created", "certificate_delivered"])
        with self.assertRaises(CertificateDenied):
            self.ca.complete_certificate_delivery(
                self.device["device_id"], challenge_id=challenge["challenge_id"],
                signature=signature,
            )

    def test_certificate_delivery_rejects_invalid_proof_and_expired_challenge(self):
        self.ca.issue(self.device["device_id"])
        challenge = self.ca.begin_certificate_delivery(self.device["device_id"])
        import base64
        bad_signature = base64.urlsafe_b64encode(b"x" * 64).rstrip(b"=").decode()
        with self.assertRaises(CertificateDenied):
            self.ca.complete_certificate_delivery(
                self.device["device_id"], challenge_id=challenge["challenge_id"],
                signature=bad_signature,
            )
        self.now += timedelta(minutes=3)
        with self.assertRaises(CertificateDenied):
            self.ca.complete_certificate_delivery(
                self.device["device_id"], challenge_id=challenge["challenge_id"],
                signature=bad_signature,
            )

    def test_certificate_delivery_burns_challenge_after_three_invalid_proofs(self):
        self.ca.issue(self.device["device_id"])
        challenge = self.ca.begin_certificate_delivery(self.device["device_id"])
        import base64
        bad_signature = base64.urlsafe_b64encode(b"x" * 64).rstrip(b"=").decode()
        for _ in range(3):
            with self.assertRaises(CertificateDenied):
                self.ca.complete_certificate_delivery(
                    self.device["device_id"], challenge_id=challenge["challenge_id"],
                    signature=bad_signature,
                )
        import hashlib
        nonce = base64.urlsafe_b64decode(
            challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
        )
        message = (
            "SmithOS-Device-Cert-Delivery-v1:" + challenge["challenge_id"] + ":"
            + hashlib.sha256(nonce).hexdigest() + ":" + self.device["device_id"] + ":"
            + challenge["certificate_fingerprint"] + ":" + self.device["key_thumbprint"]
        ).encode("ascii")
        valid_signature = base64.urlsafe_b64encode(
            self.key.sign(message)
        ).rstrip(b"=").decode()
        with self.assertRaises(CertificateDenied):
            self.ca.complete_certificate_delivery(
                self.device["device_id"], challenge_id=challenge["challenge_id"],
                signature=valid_signature,
            )
        import sqlite3
        with sqlite3.connect(self.ca.database) as db:
            events = [row[0] for row in db.execute(
                "SELECT event_type FROM certificate_delivery_events "
                "WHERE challenge_id=? ORDER BY occurred_at",
                (challenge["challenge_id"],),
            )]
        self.assertEqual(
            events, ["challenge_created", "proof_rejected", "proof_rejected", "challenge_exhausted"]
        )

    def test_certificate_delivery_rejects_revoked_certificate(self):
        issued = self.ca.issue(self.device["device_id"])
        challenge = self.ca.begin_certificate_delivery(self.device["device_id"])
        self.ca.revoke(issued.fingerprint_sha256, reason="key_compromise")
        import base64
        signature = base64.urlsafe_b64encode(self.key.sign(b"irrelevant")).rstrip(b"=").decode()
        with self.assertRaises(CertificateDenied):
            self.ca.complete_certificate_delivery(
                self.device["device_id"], challenge_id=challenge["challenge_id"],
                signature=signature,
            )


    def test_certificate_delivery_bounds_outstanding_challenges(self):
        self.ca.issue(self.device["device_id"])
        for _ in range(5):
            self.ca.begin_certificate_delivery(self.device["device_id"])
        with self.assertRaises(CertificateDenied):
            self.ca.begin_certificate_delivery(self.device["device_id"])


if __name__ == "__main__":
    unittest.main()
