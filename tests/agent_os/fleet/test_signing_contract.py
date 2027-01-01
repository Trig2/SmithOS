import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import uuid

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from agent_os_fleet.signing import (
    CertificateExtensionSpec, CertificateSigningRequest,
)


class CertificateSigningRequestTests(unittest.TestCase):
    def setUp(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Test Root")])
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        self.issuer = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now + timedelta(days=365)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True)
            .sign(self.key, algorithm=None)
        )
        self.device_key = ed25519.Ed25519PrivateKey.generate()
        self.device_id = str(uuid.uuid4())
        self.now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        self.extension = CertificateExtensionSpec("1.2.3.4", False, b"\x04\x01x")

    def request(self, **changes):
        values = dict(
            issuer_certificate_der=self.issuer.public_bytes(Encoding.DER),
            device_public_key_spki_der=self.device_key.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo,
            ),
            device_id=self.device_id,
            subject_rfc4514="CN=SmithOS Device " + self.device_id,
            serial_number=17,
            not_before=self.now,
            not_after=self.now + timedelta(days=7),
            extensions=(self.extension,),
        )
        values.update(changes)
        return CertificateSigningRequest(**values)

    def test_accepts_valid_public_only_request(self):
        request = self.request()
        self.assertEqual(request.device_id, self.device_id)
        self.assertEqual(request.serial_number, 17)
        self.assertEqual(request.extensions, (self.extension,))

    def test_request_is_immutable(self):
        request = self.request()
        with self.assertRaises(FrozenInstanceError):
            request.serial_number = 18

    def test_rejects_noncanonical_device_uuid(self):
        with self.assertRaisesRegex(ValueError, "canonical_uuid"):
            self.request(device_id=self.device_id.upper())

    def test_rejects_invalid_serial_number(self):
        for serial in (0, -1, 1 << 159, True):
            with self.subTest(serial=serial):
                with self.assertRaises(ValueError):
                    self.request(serial_number=serial)

    def test_rejects_naive_or_non_utc_validity(self):
        with self.assertRaisesRegex(ValueError, "timezone_aware"):
            self.request(not_before=datetime(2027, 1, 1))
        with self.assertRaisesRegex(ValueError, "must_be_utc"):
            self.request(not_before=self.now.astimezone(timezone(timedelta(hours=1))))

    def test_rejects_duplicate_extension_oids(self):
        duplicate = CertificateExtensionSpec("1.2.3.4", True, b"\x05\x00")
        with self.assertRaisesRegex(ValueError, "duplicate_certificate_extension_oid"):
            self.request(extensions=(self.extension, duplicate))

    def test_rejects_subject_not_bound_to_device_identity(self):
        with self.assertRaisesRegex(ValueError, "subject_must_match_device_identity"):
            self.request(subject_rfc4514="CN=SmithOS Device another-device")

    def test_rejects_self_issued_but_not_self_signed_issuer(self):
        name = self.issuer.subject
        other_key = ed25519.Ed25519PrivateKey.generate()
        now = datetime(2027, 1, 1)
        impostor = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(29)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True).sign(other_key, algorithm=None)
        )
        with self.assertRaisesRegex(ValueError, "issuer_certificate_must_be_self_signed"):
            self.request(issuer_certificate_der=impostor.public_bytes(Encoding.DER))

    def test_rejects_malformed_public_key_der(self):
        with self.assertRaisesRegex(ValueError, "invalid_public_certificate_input"):
            self.request(device_public_key_spki_der=b"not-der")

    def test_rejects_invalid_extension_spec(self):
        with self.assertRaisesRegex(ValueError, "invalid_extension_oid"):
            CertificateExtensionSpec("not-an-oid", False, b"\x05\x00")

    def test_rejects_trailing_or_noncanonical_extension_der(self):
        for value in (b"\x05\x00\x05\x00", b"\x04\x81\x01x", b"\x04\x80"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "canonical_der_value"):
                    CertificateExtensionSpec("1.2.3.5", False, value)


if __name__ == "__main__":
    unittest.main()
