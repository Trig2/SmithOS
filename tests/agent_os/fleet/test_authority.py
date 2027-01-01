import base64
import hashlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.authority import DeviceCertificateAuthority
from agent_os_fleet.service import DeviceFleetService, FleetAdminContext, FleetDenied


class DeviceCertificateAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.now = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
        self.password = b"test-only-password-012345"
        self.ca_key = ed25519.Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Test Fleet CA")])
        self.ca_cert = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(self.ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(self.now - timedelta(days=1))
            .not_valid_after(self.now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=None, decipher_only=None,
            ), critical=True).sign(self.ca_key, algorithm=None)
        )
        (self.root / "ca.pem").write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        (self.root / "ca-key.pem").write_bytes(self.ca_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self.password),
        ))
        (self.root / "ca.pem").chmod(0o600)
        (self.root / "ca-key.pem").chmod(0o600)
        self.admin = FleetAdminContext("admin:alice", "tenant-a", True, True)
        self.fleet = DeviceFleetService(self.root / "fleet.sqlite3", clock=lambda: self.now)
        self.ca = DeviceCertificateAuthority(
            ca_certificate=self.root / "ca.pem",
            encrypted_ca_private_key=self.root / "ca-key.pem",
            private_key_password=self.password,
            database=self.root / "ca.sqlite3",
            clock=lambda: self.now,
        )
        self.device_key = ed25519.Ed25519PrivateKey.generate()
        csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
        ).sign(self.device_key, algorithm=None).public_bytes(serialization.Encoding.PEM).decode()
        grant = self.fleet.create_enrollment_grant(self.admin, platform="smithos-linux")
        challenge = self.fleet.begin_enrollment(
            grant, platform="smithos-linux", csr_pem=csr, agent_version="1.0"
        )
        challenge_bytes = base64.urlsafe_b64decode(
            challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
        )
        message = ("SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
                   + hashlib.sha256(challenge_bytes).hexdigest() + ":"
                   + challenge["csr_thumbprint"]).encode()
        proof = base64.urlsafe_b64encode(self.device_key.sign(message)).rstrip(b"=").decode()
        self.device = self.fleet.complete_enrollment(
            grant, challenge_id=challenge["challenge_id"], signature=proof
        )
        self.fleet.transition_device(self.admin, self.device["device_id"], "active")

    def tearDown(self):
        self.temp.cleanup()

    def test_issues_and_verifies_client_certificate(self):
        issued = self.ca.issue_for_active_device(self.admin, self.fleet, self.device["device_id"])
        auth = self.ca.verify_device_certificate(issued["certificate_pem"], self.fleet)
        self.assertEqual(auth.device_id, self.device["device_id"])
        self.assertEqual(auth.tenant_id, "tenant-a")
        self.assertTrue(auth.certificate_valid)

    def test_pending_device_cannot_receive_certificate(self):
        other_admin = FleetAdminContext("admin:alice", "tenant-a", True, True)
        grant = self.fleet.create_enrollment_grant(other_admin, platform="smithos-linux")
        csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pending")])
        ).sign(self.device_key, algorithm=None).public_bytes(serialization.Encoding.PEM).decode()
        challenge = self.fleet.begin_enrollment(
            grant, platform="smithos-linux", csr_pem=csr, agent_version="1.0"
        )
        challenge_bytes = base64.urlsafe_b64decode(
            challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
        )
        message = ("SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
                   + hashlib.sha256(challenge_bytes).hexdigest() + ":"
                   + challenge["csr_thumbprint"]).encode()
        proof = base64.urlsafe_b64encode(self.device_key.sign(message)).rstrip(b"=").decode()
        pending = self.fleet.complete_enrollment(grant, challenge_id=challenge["challenge_id"], signature=proof)
        with self.assertRaises(FleetDenied):
            self.ca.issue_for_active_device(self.admin, self.fleet, pending["device_id"])

    def test_revoked_certificate_is_rejected(self):
        issued = self.ca.issue_for_active_device(self.admin, self.fleet, self.device["device_id"])
        self.assertEqual(self.ca.revoke_device(
            self.admin, self.fleet, self.device["device_id"], reason="key_compromise"
        ), 1)
        with self.assertRaises(FleetDenied):
            self.ca.verify_device_certificate(issued["certificate_pem"], self.fleet)

    def test_suspended_device_certificate_is_rejected(self):
        issued = self.ca.issue_for_active_device(self.admin, self.fleet, self.device["device_id"])
        self.fleet.transition_device(self.admin, self.device["device_id"], "suspended")
        with self.assertRaises(FleetDenied):
            self.ca.verify_device_certificate(issued["certificate_pem"], self.fleet)

    def test_cross_tenant_admin_cannot_issue_certificate(self):
        other = FleetAdminContext("admin:bob", "tenant-b", True, True)
        with self.assertRaises(FleetDenied):
            self.ca.issue_for_active_device(other, self.fleet, self.device["device_id"])


    def test_rotation_revokes_old_certificate_atomically(self):
        old = self.ca.issue_for_active_device(self.admin, self.fleet, self.device["device_id"])
        new = self.ca.rotate_for_active_device(
            self.admin, self.fleet, self.device["device_id"],
            supersedes_serial=old["serial_number"],
        )
        self.assertEqual(new["supersedes_serial"], old["serial_number"])
        with self.assertRaises(FleetDenied):
            self.ca.verify_device_certificate(old["certificate_pem"], self.fleet)
        self.assertEqual(
            self.ca.verify_device_certificate(new["certificate_pem"], self.fleet).device_id,
            self.device["device_id"],
        )

    def test_rotation_cannot_revoke_another_devices_certificate(self):
        with self.assertRaises(FleetDenied):
            self.ca.rotate_for_active_device(
                self.admin, self.fleet, self.device["device_id"],
                supersedes_serial="deadbeef",
            )

    def test_wrong_ca_password_fails_closed(self):
        with self.assertRaises(Exception):
            DeviceCertificateAuthority(
                ca_certificate=self.root / "ca.pem",
                encrypted_ca_private_key=self.root / "ca-key.pem",
                private_key_password=b"wrong-password-12345",
                database=self.root / "wrong.sqlite3",
                clock=lambda: self.now,
            )


if __name__ == "__main__":
    unittest.main()
