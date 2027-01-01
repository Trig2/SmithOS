import unittest
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agent_os_fleet.signing import CertificateExtensionSpec
from agent_os_fleet.x509_der import (
    DEREncodingError, encode_bit_string, encode_integer, encode_length,
    encode_oid, encode_sequence, encode_tbs_certificate,
)


class X509DEREncodingTests(unittest.TestCase):
    def setUp(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        self.spki = self.key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo,
        )
        self.name = bytes.fromhex("300c310a300806035504030c0178")
        self.algorithm = bytes.fromhex("300506032b6570")
        self.now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        self.extension = CertificateExtensionSpec("1.2.3.4", False, b"\\x04\\x01x")

    def test_der_length_boundaries(self):
        self.assertEqual(encode_length(127), b"\\x7f")
        self.assertEqual(encode_length(128), b"\\x81\\x80")
        self.assertEqual(encode_length(256), b"\\x82\\x01\\x00")

    def test_integer_is_positive_and_minimal(self):
        self.assertEqual(encode_integer(127), b"\\x02\\x01\\x7f")
        self.assertEqual(encode_integer(128), b"\\x02\\x02\\x00\\x80")
        with self.assertRaises(DEREncodingError):
            encode_integer(-1)

    def test_oid_encoding(self):
        self.assertEqual(encode_oid("1.2.840.113549.1.1.11"),
                         bytes.fromhex("06092a864886f70d01010b"))
        with self.assertRaises(DEREncodingError):
            encode_oid("1.02.3")

    def test_bit_string_unused_bits_are_zero(self):
        self.assertEqual(encode_bit_string(b"\\x80", unused_bits=7),
                         b"\\x03\\x02\\x07\\x80")
        with self.assertRaises(DEREncodingError):
            encode_bit_string(b"\\x81", unused_bits=7)

    def test_tbs_certificate_is_parseable_and_preserves_exact_tbs_bytes(self):
        not_after = datetime(2027, 1, 8, tzinfo=timezone.utc)
        tbs = encode_tbs_certificate(
            serial_number=17,
            signature_algorithm_der=self.algorithm,
            issuer_name_der=self.name,
            not_before=self.now,
            not_after=not_after,
            subject_name_der=self.name,
            subject_public_key_info_der=self.spki,
            extensions=(self.extension,),
        )
        certificate_der = encode_sequence(
            tbs, self.algorithm, encode_bit_string(b"\\x00" * 64),
        )
        certificate = x509.load_der_x509_certificate(certificate_der)
        self.assertEqual(certificate.tbs_certificate_bytes, tbs)
        self.assertEqual(certificate.serial_number, 17)
        self.assertEqual(certificate.subject, certificate.issuer)
        self.assertEqual(certificate.not_valid_before.replace(tzinfo=timezone.utc), self.now)

    def test_rejects_non_sequence_algorithm_and_name_inputs(self):
        with self.assertRaisesRegex(DEREncodingError, "signature_algorithm_must_be_der_sequence"):
            encode_tbs_certificate(
                serial_number=1, signature_algorithm_der=b"\\x05\\x00",
                issuer_name_der=self.name, not_before=self.now,
                not_after=datetime(2027, 1, 2, tzinfo=timezone.utc),
                subject_name_der=self.name, subject_public_key_info_der=self.spki,
                extensions=(self.extension,),
            )

    def test_rejects_invalid_serial_and_time(self):
        common = dict(
            signature_algorithm_der=self.algorithm, issuer_name_der=self.name,
            not_before=self.now, not_after=datetime(2027, 1, 2, tzinfo=timezone.utc),
            subject_name_der=self.name, subject_public_key_info_der=self.spki,
            extensions=(self.extension,),
        )
        with self.assertRaisesRegex(DEREncodingError, "serial_out_of_bounds"):
            encode_tbs_certificate(serial_number=1 << 159, **common)
        with self.assertRaisesRegex(DEREncodingError, "timezone_aware"):
            encode_tbs_certificate(serial_number=1, **{**common, "not_before": datetime(2027, 1, 1)})


if __name__ == "__main__":
    unittest.main()
