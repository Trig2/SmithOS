import hashlib
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from agent_os_fleet.pkcs11_ca_signer import (
    PKCS11CertificateSigningAdapter, PKCS11CertificateSigningError,
)
from agent_os_fleet.signing import CertificateExtensionSpec, CertificateSigningRequest


def thumbprint(key):
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


class FakeOpaqueSigner:
    def __init__(self, key):
        self.key = key

    def public_key_thumbprint(self):
        return thumbprint(self.key.public_key())

    def sign(self, message):
        return self.key.sign(message, ec.ECDSA(hashes.SHA256()))


class PKCS11CertificateSigningAdapterTests(unittest.TestCase):
    def setUp(self):
        self.issuer_key = ec.generate_private_key(ec.SECP256R1())
        self.issuer_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Test Device Issuer")
        ])
        now = datetime.now(timezone.utc)
        self.issuer = (
            x509.CertificateBuilder().subject_name(self.issuer_name)
            .issuer_name(self.issuer_name).public_key(self.issuer_key.public_key())
            .serial_number(1001)
            .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=30)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True).sign(self.issuer_key, hashes.SHA256())
        )
        self.device_key = ec.generate_private_key(ec.SECP256R1())
        self.device_id = str(uuid.uuid4())
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.request = CertificateSigningRequest(
            issuer_certificate_der=self.issuer.public_bytes(serialization.Encoding.DER),
            device_public_key_spki_der=self.device_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
            device_id=self.device_id,
            subject_rfc4514=f"CN=SmithOS Device {self.device_id}",
            serial_number=321,
            not_before=self.now,
            not_after=self.now + timedelta(days=7),
            extensions=(
                CertificateExtensionSpec("2.5.29.19", True, bytes.fromhex("3000")),
                CertificateExtensionSpec("2.5.29.15", True, bytes.fromhex("03020780")),
                CertificateExtensionSpec("2.5.29.37", False, bytes.fromhex("300a06082b06010505070302")),
            ),
        )

    def test_signs_complete_certificate_using_opaque_signer(self):
        adapter = PKCS11CertificateSigningAdapter(
            self.issuer, FakeOpaqueSigner(self.issuer_key)
        )
        der = adapter.sign(self.request)
        certificate = x509.load_der_x509_certificate(der)
        self.assertEqual(certificate.serial_number, 321)
        self.assertEqual(certificate.issuer, self.issuer.subject)
        self.assertEqual(certificate.subject.get_attributes_for_oid(
            NameOID.COMMON_NAME)[0].value, f"SmithOS Device {self.device_id}")
        self.assertEqual(certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ), self.request.device_public_key_spki_der)
        self.issuer_key.public_key().verify(
            certificate.signature, certificate.tbs_certificate_bytes,
            ec.ECDSA(certificate.signature_hash_algorithm),
        )

    def test_rejects_pkcs11_key_that_does_not_match_issuer(self):
        other_key = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaisesRegex(ValueError, "does_not_match_issuer"):
            PKCS11CertificateSigningAdapter(self.issuer, FakeOpaqueSigner(other_key))

    def test_rejects_request_for_different_issuer(self):
        other_key = ec.generate_private_key(ec.SECP256R1())
        other_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Other Issuer")
        ])
        now = datetime.now(timezone.utc)
        other_issuer = (
            x509.CertificateBuilder().subject_name(other_name)
            .issuer_name(other_name).public_key(other_key.public_key())
            .serial_number(1002)
            .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=30)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(other_key, hashes.SHA256())
        )
        adapter = PKCS11CertificateSigningAdapter(
            self.issuer, FakeOpaqueSigner(self.issuer_key)
        )
        request = CertificateSigningRequest(
            issuer_certificate_der=other_issuer.public_bytes(serialization.Encoding.DER),
            device_public_key_spki_der=self.request.device_public_key_spki_der,
            device_id=self.device_id,
            subject_rfc4514=self.request.subject_rfc4514,
            serial_number=322, not_before=self.now,
            not_after=self.now + timedelta(days=7),
            extensions=self.request.extensions,
        )
        with self.assertRaisesRegex(PKCS11CertificateSigningError, "issuer_certificate_mismatch"):
            adapter.sign(request)


if __name__ == "__main__":
    unittest.main()
