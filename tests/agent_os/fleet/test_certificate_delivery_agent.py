import base64
from datetime import datetime, timedelta, timezone
import hashlib
import unittest
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agent_os_fleet.agent import EnrollmentProtocolError
from agent_os_fleet.certificate_delivery import DeviceCertificateDeliveryAgent
from agent_os_fleet.certificates import DEVICE_URI_PREFIX, _spki_thumbprint


class KeyProvider:
    def __init__(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.installed = None

    def sign(self, message):
        return self.key.sign(message)

    def public_key_thumbprint(self):
        return _spki_thumbprint(self.key.public_key())

    def install_certificate(self, pem):
        self.installed = pem

    def certificate_pem(self):
        return self.installed


class DeliveryTransport:
    def __init__(self, provider, issuer, issuer_key, device_id):
        self.provider, self.issuer, self.issuer_key = provider, issuer, issuer_key
        self.device_id = device_id
        self.challenge_id = str(uuid.uuid4())
        self.nonce = b"n" * 32
        self.fingerprint = None
        self.calls = []

    def post(self, path, payload):
        self.calls.append((path, payload))
        if path.endswith("/challenge"):
            now = datetime.now(timezone.utc)
            leaf = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Device")]))
                .issuer_name(self.issuer.subject).public_key(self.provider.key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before((now - timedelta(minutes=1)).replace(tzinfo=None))
                .not_valid_after((now + timedelta(days=7)).replace(tzinfo=None))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False, key_agreement=False,
                    key_cert_sign=False, crl_sign=False, encipher_only=None, decipher_only=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([
                    x509.UniformResourceIdentifier(DEVICE_URI_PREFIX + self.device_id)
                ]), critical=False).sign(self.issuer_key, algorithm=None))
            self.pem = leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")
            self.fingerprint = leaf.fingerprint(hashes.SHA256()).hex()
            return {
                "schema_version": "1.0", "challenge_id": self.challenge_id,
                "challenge": base64.urlsafe_b64encode(self.nonce).rstrip(b"=").decode(),
                "device_id": self.device_id, "certificate_fingerprint": self.fingerprint,
                "key_thumbprint": self.provider.public_key_thumbprint(),
                "expires_at": (now + timedelta(minutes=2)).isoformat(),
            }
        signed = self.provider.key.public_key()
        proof = base64.urlsafe_b64decode(payload["signature"] + "=" * (-len(payload["signature"]) % 4))
        nonce_digest = hashlib.sha256(self.nonce).hexdigest()
        message = ("SmithOS-Device-Cert-Delivery-v1:" + self.challenge_id + ":"
            + nonce_digest + ":" + self.device_id + ":" + self.fingerprint + ":"
            + self.provider.public_key_thumbprint()).encode("ascii")
        try:
            signed.verify(proof, message)
        except InvalidSignature as exc:
            raise EnrollmentProtocolError("certificate_delivery_proof_rejected") from exc
        return {
            "certificate_pem": self.pem, "fingerprint_sha256": self.fingerprint,
            "serial_number": format(x509.load_pem_x509_certificate(self.pem.encode()).serial_number, "x"),
            "not_before": "metadata", "not_after": "metadata",
        }


class CertificateDeliveryAgentTests(unittest.TestCase):
    def setUp(self):
        self.provider = KeyProvider()
        ca_key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Test CA")])
        now = datetime.now(timezone.utc)
        self.issuer = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
            .sign(ca_key, algorithm=None))
        self.device_id = str(uuid.uuid4())
        self.transport = DeliveryTransport(self.provider, self.issuer, ca_key, self.device_id)
        self.agent = DeviceCertificateDeliveryAgent(
            self.provider, self.transport, trusted_issuer=self.issuer
        )

    def test_retrieval_proves_possession_and_installs_validated_certificate(self):
        fingerprint = self.agent.retrieve_and_install(self.device_id)
        self.assertEqual(fingerprint, self.transport.fingerprint)
        self.assertEqual(self.provider.installed, self.transport.pem)
        self.assertEqual(len(self.transport.calls), 2)

    def test_mismatched_device_is_rejected(self):
        with self.assertRaises(EnrollmentProtocolError):
            self.agent.retrieve_and_install(str(uuid.uuid4()))
        self.assertEqual(len(self.transport.calls), 1)

    def test_untrusted_response_is_not_installed(self):
        class BadTransport(DeliveryTransport):
            def post(self, path, payload):
                result = super().post(path, payload)
                if path.endswith("/complete"):
                    result["fingerprint_sha256"] = "0" * 64
                return result
        transport = BadTransport(self.provider, self.issuer,
                                 self.transport.issuer_key, self.device_id)
        agent = DeviceCertificateDeliveryAgent(self.provider, transport, trusted_issuer=self.issuer)
        with self.assertRaises(EnrollmentProtocolError):
            agent.retrieve_and_install(self.device_id)
        self.assertIsNone(self.provider.installed)

    def test_certificate_must_match_fingerprint_bound_into_challenge(self):
        class SubstitutedCertificateTransport(DeliveryTransport):
            def post(self, path, payload):
                result = super().post(path, payload)
                if path.endswith("/challenge"):
                    result["certificate_fingerprint"] = "0" * 64
                return result
        transport = SubstitutedCertificateTransport(
            self.provider, self.issuer, self.transport.issuer_key, self.device_id
        )
        agent = DeviceCertificateDeliveryAgent(
            self.provider, transport, trusted_issuer=self.issuer
        )
        with self.assertRaises(EnrollmentProtocolError):
            agent.retrieve_and_install(self.device_id)
        self.assertIsNone(self.provider.installed)


if __name__ == "__main__":
    unittest.main()
