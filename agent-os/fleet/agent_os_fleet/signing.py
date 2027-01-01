"""Immutable input contract for opaque device-CA signing adapters.

The request contains public certificate inputs only. Implementations must sign
the deterministic DER TBSCertificate represented by these fields using the
configured issuer key; they must never receive or export issuer private bytes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import uuid
from typing import Protocol


def _is_single_der_value(value: bytes) -> bool:
    """Check one minimally encoded, definite-length DER TLV without trailing bytes."""
    if len(value) < 2 or value[0] in (0x00, 0xff) or value[0] & 0x1f == 0x1f:
        return False
    first_length = value[1]
    if first_length < 0x80:
        header_length, content_length = 2, first_length
    else:
        count = first_length & 0x7f
        if count == 0 or count > 4 or len(value) < 2 + count or value[2] == 0:
            return False
        content_length = int.from_bytes(value[2:2 + count], "big")
        if content_length < 0x80 or content_length.bit_length() <= 8 * (count - 1):
            return False
        header_length = 2 + count
    return header_length + content_length == len(value)

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ObjectIdentifier


@dataclass(frozen=True)
class CertificateExtensionSpec:
    """One X.509 extension, with extnValue content encoded as DER."""

    oid: str
    critical: bool
    value_der: bytes

    def __post_init__(self) -> None:
        try:
            parsed_oid = ObjectIdentifier(self.oid)
            if parsed_oid.dotted_string != self.oid:
                raise ValueError("noncanonical_oid")
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid_extension_oid") from exc
        if not isinstance(self.critical, bool):
            raise ValueError("extension_critical_flag_must_be_boolean")
        if not isinstance(self.value_der, bytes) or not 1 <= len(self.value_der) <= 16384:
            raise ValueError("extension_der_value_out_of_bounds")
        if not _is_single_der_value(self.value_der):
            raise ValueError("extension_value_must_be_canonical_der_value")


@dataclass(frozen=True)
class CertificateSigningRequest:
    """Canonical, immutable certificate template for an external signer.

    The issuer certificate and device SPKI are DER public data. The signer
    returns a complete DER certificate; the authority remains responsible for
    parsing it, matching every field and verifying its signature.
    """

    issuer_certificate_der: bytes
    device_public_key_spki_der: bytes
    device_id: str
    subject_rfc4514: str
    serial_number: int
    not_before: datetime
    not_after: datetime
    extensions: tuple[CertificateExtensionSpec, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.issuer_certificate_der, bytes) or not 1 <= len(self.issuer_certificate_der) <= 65536:
            raise ValueError("issuer_certificate_der_out_of_bounds")
        if not isinstance(self.device_public_key_spki_der, bytes) or not 1 <= len(self.device_public_key_spki_der) <= 16384:
            raise ValueError("device_public_key_spki_der_out_of_bounds")
        try:
            issuer = x509.load_der_x509_certificate(self.issuer_certificate_der)
            serialization.load_der_public_key(self.device_public_key_spki_der)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise ValueError("invalid_public_certificate_input") from exc
        if not isinstance(self.device_id, str):
            raise ValueError("invalid_device_id")
        try:
            canonical_id = str(uuid.UUID(self.device_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("invalid_device_id") from exc
        if canonical_id != self.device_id:
            raise ValueError("device_id_must_be_canonical_uuid")
        expected_subject = f"CN=SmithOS Device {canonical_id}"
        if self.subject_rfc4514 != expected_subject:
            raise ValueError("certificate_subject_must_match_device_identity")
        if (not isinstance(self.serial_number, int) or isinstance(self.serial_number, bool)
                or self.serial_number <= 0 or self.serial_number.bit_length() > 159):
            raise ValueError("certificate_serial_out_of_bounds")
        for value in (self.not_before, self.not_after):
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("timezone_aware_validity_required")
            if value.utcoffset().total_seconds() != 0 or value.microsecond:
                raise ValueError("validity_must_be_utc_second_precision")
        if self.not_after <= self.not_before:
            raise ValueError("invalid_certificate_validity_interval")
        if not isinstance(self.extensions, tuple) or not 1 <= len(self.extensions) <= 32:
            raise ValueError("certificate_extension_count_out_of_bounds")
        if any(not isinstance(item, CertificateExtensionSpec) for item in self.extensions):
            raise ValueError("invalid_certificate_extension_spec")
        oids = [item.oid for item in self.extensions]
        if len(oids) != len(set(oids)):
            raise ValueError("duplicate_certificate_extension_oid")
        if issuer.subject != issuer.issuer:
            raise ValueError("issuer_certificate_must_be_self_issued")
        issuer_key = issuer.public_key()
        try:
            if isinstance(issuer_key, rsa.RSAPublicKey):
                issuer_key.verify(issuer.signature, issuer.tbs_certificate_bytes,
                                  padding.PKCS1v15(), issuer.signature_hash_algorithm)
            elif isinstance(issuer_key, ec.EllipticCurvePublicKey):
                issuer_key.verify(issuer.signature, issuer.tbs_certificate_bytes,
                                  ec.ECDSA(issuer.signature_hash_algorithm))
            elif isinstance(issuer_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                issuer_key.verify(issuer.signature, issuer.tbs_certificate_bytes)
            else:
                raise ValueError("unsupported_issuer_signature_key")
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("issuer_certificate_must_be_self_signed") from exc


class CertificateSigningAdapter(Protocol):
    """Opaque-key signer contract; implementations return a complete DER cert."""

    def sign(self, request: CertificateSigningRequest) -> bytes:
        """Sign the exact requested TBSCertificate without exposing issuer key bytes."""
        ...
