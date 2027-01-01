import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.certificates import DeviceCertificateAuthority
from agent_os_fleet.certificate_delivery_api import DeviceCertificateDeliveryAPI
from agent_os_fleet.service import DeviceFleetService, FleetAdminContext


class Signer:
    def __init__(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS API Test CA")])
        self.certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
            .sign(self.key, algorithm=None))

    @property
    def issuer_certificate(self):
        return self.certificate

    def sign(self, builder):
        return builder.sign(self.key, algorithm=None)


class CertificateDeliveryAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
        root = Path(self.temp.name)
        self.fleet = DeviceFleetService(root / "fleet.sqlite3", clock=lambda: self.now)
        self.admin = FleetAdminContext("admin:alice", "tenant-a", True, True)
        self.key = ed25519.Ed25519PrivateKey.generate()
        csr = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
        ).sign(self.key, algorithm=None).public_bytes(serialization.Encoding.PEM).decode()
        grant = self.fleet.create_enrollment_grant(self.admin, platform="smithos-linux")
        challenge = self.fleet.begin_enrollment(
            grant, platform="smithos-linux", csr_pem=csr, agent_version="0.1.0"
        )
        import base64, hashlib
        nonce = base64.urlsafe_b64decode(challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4))
        message = ("SmithOS-Device-Enroll-v1:" + challenge["challenge_id"] + ":"
            + hashlib.sha256(nonce).hexdigest() + ":" + challenge["csr_thumbprint"]).encode()
        proof = base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        self.device = self.fleet.complete_enrollment(
            grant, challenge_id=challenge["challenge_id"], signature=proof
        )
        self.signer = Signer()
        self.authority = DeviceCertificateAuthority(
            root / "certificates.sqlite3", self.fleet, self.signer,
            clock=lambda: self.now,
        )
        self.issued = self.authority.issue(self.device["device_id"])
        self.api = DeviceCertificateDeliveryAPI(self.authority)

    def tearDown(self):
        self.temp.cleanup()

    def request(self, method, path, body=None):
        raw = b"" if body is None else json.dumps(body).encode()
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path,
                   "CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(raw)}
        result = {}
        def start_response(status, headers):
            result["status"] = int(status.split()[0])
            result["headers"] = dict(headers)
        result["body"] = b"".join(self.api(environ, start_response))
        return result

    def test_challenge_and_proof_complete_delivers_certificate(self):
        challenge_response = self.request("POST", self.api.CHALLENGE_PATH,
                                          {"device_id": self.device["device_id"]})
        self.assertEqual(challenge_response["status"], 200)
        challenge = json.loads(challenge_response["body"])
        import base64, hashlib
        nonce = base64.urlsafe_b64decode(challenge["challenge"] + "=" * (-len(challenge["challenge"]) % 4))
        message = ("SmithOS-Device-Cert-Delivery-v1:" + challenge["challenge_id"] + ":"
            + hashlib.sha256(nonce).hexdigest() + ":" + self.device["device_id"] + ":"
            + self.issued.fingerprint_sha256 + ":" + self.device["key_thumbprint"]).encode()
        signature = base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        complete = self.request("POST", self.api.COMPLETE_PATH, {
            "device_id": self.device["device_id"], "challenge_id": challenge["challenge_id"],
            "signature": signature,
        })
        self.assertEqual(complete["status"], 200)
        self.assertEqual(json.loads(complete["body"])["fingerprint_sha256"],
                         self.issued.fingerprint_sha256)
        self.assertEqual(complete["headers"]["Cache-Control"], "no-store")

    def test_invalid_proof_is_denied(self):
        challenge = self.request("POST", self.api.CHALLENGE_PATH,
                                 {"device_id": self.device["device_id"]})
        payload = json.loads(challenge["body"])
        denied = self.request("POST", self.api.COMPLETE_PATH, {
            "device_id": self.device["device_id"], "challenge_id": payload["challenge_id"],
            "signature": "A" * 86,
        })
        self.assertEqual(denied["status"], 403)

    def test_rejects_missing_or_non_json_content_type_and_non_decimal_length(self):
        raw = json.dumps({"device_id": self.device["device_id"]}).encode()
        for content_type, length in (("", str(len(raw))),
                                     ("text/plain", str(len(raw))),
                                     ("application/json", "+" + str(len(raw)))):
            environ = {"REQUEST_METHOD": "POST", "PATH_INFO": self.api.CHALLENGE_PATH,
                       "CONTENT_LENGTH": length, "CONTENT_TYPE": content_type,
                       "wsgi.input": io.BytesIO(raw)}
            response = {}
            def start_response(status, headers):
                response["status"] = int(status.split()[0])
            b"".join(self.api(environ, start_response))
            self.assertEqual(response["status"], 400)

    def test_duplicate_json_keys_and_wrong_method_rejected(self):
        raw = b'{"device_id":"a","device_id":"b"}'
        environ = {"REQUEST_METHOD": "POST", "PATH_INFO": self.api.CHALLENGE_PATH,
                   "CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(raw)}
        response = {}
        def start_response(status, headers):
            response["status"] = int(status.split()[0])
        b"".join(self.api(environ, start_response))
        self.assertEqual(response["status"], 400)
        self.assertEqual(self.request("GET", self.api.CHALLENGE_PATH)["status"], 405)


if __name__ == "__main__":
    unittest.main()
