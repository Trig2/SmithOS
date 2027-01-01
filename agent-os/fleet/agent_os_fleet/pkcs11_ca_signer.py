"""OpenSSL 3 / PKCS#11 adapter for SmithOS device certificate issuance.

The adapter accepts public certificate inputs and delegates SHA-256 signing to
an existing opaque-key provider. It supports P-256 ECDSA issuer keys only.
No private key bytes are loaded, copied, or exported by this module.
"""
from __future__ import annotations

import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from .signing import CertificateSigningRequest
from .x509_der import encode_bit_string, encode_sequence, encode_tbs_certificate


# ecdsa-with-SHA256: AlgorithmIdentifier { OID 1.2.840.10045.4.3.2 }
_ECDSA_SHA256_ALGORITHM_DER = bytes.fromhex("300a06082a8648ce3d040302")


class PKCS11CertificateSigningError(RuntimeError):
    """The configured opaque-key issuer cannot safely sign this request."""


class OpaqueSHA256Signer:
    """Minimal interface implemented by the OpenSSL PKCS#11 key provider."""

    def public_key_thumbprint(self) -> str: ...

    def sign(self, message: bytes) -> bytes: ...


def _thumbprint(public_key) -> str:
    spki = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


class PKCS11CertificateSigningAdapter:
    """Build and sign complete X.509 certificates with an opaque P-256 key.

    The provider must be configured with a PKCS#11 URI and protected PIN
    credential. Its sign() operation must hash the input with SHA-256 and
    produce a DER-encoded ECDSA signature (as OpenSSL dgst -sha256 does).
    """

    def __init__(self, issuer_certificate: x509.Certificate,
                 signer: OpaqueSHA256Signer):
        if not isinstance(issuer_certificate, x509.Certificate):
            raise ValueError("issuer_certificate_required")
        issuer_key = issuer_certificate.public_key()
        if not isinstance(issuer_key, ec.EllipticCurvePublicKey):
            raise ValueError("issuer_must_use_elliptic_curve_key")
        if not isinstance(issuer_key.curve, ec.SECP256R1):
            raise ValueError("issuer_must_use_p256")
        if signer.public_key_thumbprint() != _thumbprint(issuer_key):
            raise ValueError("pkcs11_key_does_not_match_issuer_certificate")
        self.issuer_certificate = issuer_certificate
        self.signer = signer
        self._issuer_name_der = issuer_certificate.subject.public_bytes()

    def sign_request(self, request: CertificateSigningRequest) -> bytes:
        """Explicit immutable-contract entry point used by DeviceCertificateAuthority."""
        return self.sign(request)

    def sign(self, request: CertificateSigningRequest) -> bytes:
        if not isinstance(request, CertificateSigningRequest):
            raise PKCS11CertificateSigningError("certificate_signing_request_required")
        try:
            requested_issuer = x509.load_der_x509_certificate(request.issuer_certificate_der)
            if requested_issuer.fingerprint(hashes.SHA256()) != self.issuer_certificate.fingerprint(hashes.SHA256()):
                raise PKCS11CertificateSigningError("issuer_certificate_mismatch")
            device_key = serialization.load_der_public_key(
                request.device_public_key_spki_der
            )
            subject = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME,
                                   f"SmithOS Device {request.device_id}")
            ])
            subject_der = subject.public_bytes()
            tbs = encode_tbs_certificate(
                serial_number=request.serial_number,
                signature_algorithm_der=_ECDSA_SHA256_ALGORITHM_DER,
                issuer_name_der=self._issuer_name_der,
                not_before=request.not_before,
                not_after=request.not_after,
                subject_name_der=subject_der,
                subject_public_key_info_der=request.device_public_key_spki_der,
                extensions=request.extensions,
            )
            signature = self.signer.sign(tbs)
            certificate_der = encode_sequence(
                tbs, _ECDSA_SHA256_ALGORITHM_DER, encode_bit_string(signature),
            )
            certificate = x509.load_der_x509_certificate(certificate_der)
            if certificate.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ) != device_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ):
                raise PKCS11CertificateSigningError("issued_subject_key_mismatch")
            self.issuer_certificate.public_key().verify(
                certificate.signature, certificate.tbs_certificate_bytes,
                ec.ECDSA(certificate.signature_hash_algorithm),
            )
            if certificate.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256:
                raise PKCS11CertificateSigningError("issued_signature_algorithm_mismatch")
            return certificate_der
        except PKCS11CertificateSigningError:
            raise
        except Exception as exc:
            raise PKCS11CertificateSigningError("pkcs11_certificate_signing_failed") from exc
