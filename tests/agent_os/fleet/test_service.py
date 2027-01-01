import base64
import hashlib
import tempfile
import unittest
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.service import (
    DeviceAuthContext, DeviceFleetService, FleetAdminContext, FleetDenied, FleetInvalid,
)


class DeviceFleetServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
        self.service = DeviceFleetService(
            Path(self.temp.name) / "fleet.sqlite3",
            clock=lambda: self.now,
        )
        self.admin = FleetAdminContext("admin:alice", "tenant-a", True, True)
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fleet-test-device")])
        ).sign(self.key, algorithm=None).public_bytes(
            serialization.Encoding.PEM
        ).decode("ascii")

    def tearDown(self):
        self.temp.cleanup()

    def enrollment(self, *, approval=True, platform="smithos-linux"):
        token = self.service.create_enrollment_grant(
            self.admin, platform=platform, require_approval=approval
        )
        challenge = self.service.begin_enrollment(
            token, platform=platform, csr_pem=self.csr,
            agent_version="0.1.0", device_label="test-node",
        )
        challenge_bytes = base64.urlsafe_b64decode(
            challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
        )
        digest = hashlib.sha256(challenge_bytes).hexdigest()
        message = (
            "SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
            + digest + ":" + challenge["csr_thumbprint"]
        ).encode()
        signature = base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        result = self.service.complete_enrollment(
            token, challenge_id=challenge["challenge_id"], signature=signature
        )
        return token, challenge, result

    def test_grant_requires_authorized_admin(self):
        with self.assertRaises(FleetDenied):
            self.service.create_enrollment_grant(
                FleetAdminContext("user:x", "tenant-a", True, False),
                platform="smithos-linux",
            )

    def test_enrollment_proof_creates_pending_device(self):
        _, _, device = self.enrollment()
        self.assertEqual(device["lifecycle_state"], "pending")
        self.assertEqual(device["tenant_id"], "tenant-a")
        self.assertEqual(self.service.get_device(self.admin, device["device_id"])["platform"],
                         "smithos-linux")

    def test_grant_is_single_use(self):
        token, challenge, result = self.enrollment()
        with self.assertRaises(FleetDenied):
            self.service.complete_enrollment(
                token, challenge_id=challenge["challenge_id"],
                signature=base64.urlsafe_b64encode(self.key.sign(b"wrong")).rstrip(b"=").decode(),
            )

    def test_invalid_proof_does_not_consume_grant(self):
        token = self.service.create_enrollment_grant(
            self.admin, platform="smithos-linux"
        )
        challenge = self.service.begin_enrollment(
            token, platform="smithos-linux", csr_pem=self.csr, agent_version="0.1.0"
        )
        with self.assertRaises(FleetDenied):
            self.service.complete_enrollment(
                token, challenge_id=challenge["challenge_id"],
                signature=base64.urlsafe_b64encode(b"x" * 64).rstrip(b"=").decode(),
            )
        challenge_bytes = base64.urlsafe_b64decode(
            challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4)
        )
        message = ("SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
                   + hashlib.sha256(challenge_bytes).hexdigest() + ":"
                   + challenge["csr_thumbprint"]).encode()
        signature = base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        device = self.service.complete_enrollment(
            token, challenge_id=challenge["challenge_id"], signature=signature
        )
        self.assertEqual(device["lifecycle_state"], "pending")

    def test_expired_challenge_rejected(self):
        token = self.service.create_enrollment_grant(self.admin, platform="smithos-linux")
        challenge = self.service.begin_enrollment(
            token, platform="smithos-linux", csr_pem=self.csr, agent_version="0.1.0"
        )
        self.now += timedelta(minutes=6)
        with self.assertRaises(FleetDenied):
            self.service.complete_enrollment(
                token, challenge_id=challenge["challenge_id"], signature="A" * 86
            )

    def test_lifecycle_transitions_and_terminal_revocation(self):
        _, _, device = self.enrollment()
        device_id = device["device_id"]
        with self.assertRaises(FleetDenied):
            self.service.transition_device(self.admin, device_id, "active")
        certificate_db = Path(self.temp.name) / "certificates.sqlite3"
        with sqlite3.connect(certificate_db) as db:
            db.execute("CREATE TABLE device_certificates (device_id TEXT, status TEXT, not_after TEXT)")
            db.execute("INSERT INTO device_certificates VALUES (?,?,?)",
                       (device_id, "active", "2027-01-08T12:00:00Z"))
        certificate_db.chmod(0o600)
        self.service.transition_device(self.admin, device_id, "active")
        self.service.transition_device(self.admin, device_id, "suspended")
        self.service.transition_device(self.admin, device_id, "active")
        self.service.transition_device(self.admin, device_id, "revoked")
        with self.assertRaises(FleetDenied):
            self.service.transition_device(self.admin, device_id, "active")

    def test_tenant_isolation(self):
        _, _, device = self.enrollment()
        other = FleetAdminContext("admin:bob", "tenant-b", True, True)
        with self.assertRaises(FleetDenied):
            self.service.get_device(other, device["device_id"])

    def test_inventory_activation_is_denied_without_certificate(self):
        _, _, device = self.enrollment(approval=False)
        self.assertEqual(device["lifecycle_state"], "pending")
        with self.assertRaises(FleetDenied):
            self.service.transition_device(self.admin, device["device_id"], "active")
        auth = DeviceAuthContext(
            device["device_id"], "tenant-a", device["key_thumbprint"], True
        )
        snapshot = {
            "schema_version": "1.0", "device_id": device["device_id"],
            "sequence": 1, "collected_at": "2027-01-01T12:00:00Z",
            "agent_version": "0.1.0", "platform": "smithos-linux",
            "hardware": {"architecture": "x86_64", "logical_cpu_count": 8},
            "software": {"os_release": "SmithOS"},
        }
        with self.assertRaises(FleetDenied):
            self.service.ingest_inventory(auth, snapshot)

    def test_inventory_rejects_secret_fields(self):
        _, _, device = self.enrollment(approval=False)
        certificate_db = Path(self.temp.name) / "certificates.sqlite3"
        with sqlite3.connect(certificate_db) as db:
            db.execute("CREATE TABLE device_certificates (device_id TEXT, status TEXT, not_after TEXT)")
            db.execute("INSERT INTO device_certificates VALUES (?,?,?)",
                       (device["device_id"], "active", "2027-01-08T12:00:00Z"))
        certificate_db.chmod(0o600)
        self.service.transition_device(self.admin, device["device_id"], "active")
        auth = DeviceAuthContext(
            device["device_id"], "tenant-a", device["key_thumbprint"], True
        )
        snapshot = {
            "schema_version": "1.0", "device_id": device["device_id"],
            "sequence": 1, "collected_at": "2027-01-01T12:00:00Z",
            "agent_version": "0.1.0", "platform": "smithos-linux",
            "hardware": {}, "software": {"password": "should-not-be-here"},
        }
        with self.assertRaises(FleetInvalid):
            self.service.ingest_inventory(auth, snapshot)


if __name__ == "__main__":
    unittest.main()
