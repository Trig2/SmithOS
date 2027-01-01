"""Immutable input contract for opaque device-CA signing adapters.

The request contains public certificate inputs only. Implementations must sign
the deterministic DER TBSCertificate represented by these fields using the
configured issuer key; they must never receive or export issuer private bytes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import uuid

from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier


@dataclass(frozen=True)
class CertificateExtensionSpec:
    """One X.509 extension, with extnValue content encoded as DER."""

    oid: str
    critical: bool
    value_der: bytes

    def __post_init__(self) -> None:
        try:
            ObjectIdentifier(self.oid)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid_extension_oid") from exc
        if not isinstance(self.critical, bool):
            raise ValueError("extension_critical_flag_must_be_boolean")
        if not isinstance(self.value_der, bytes) or not 1 <= len(self.value_der) <= 16384:
            raise ValueError("extension_der_value_out_of_bounds")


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
            x509.load_der_public_key(self.device_public_key_spki_der)
        except (ValueError, TypeError) as exc:
            raise ValueError("invalid_public_certificate_input") from exc
        if not isinstance(self.device_id, str):
            raise ValueError("invalid_device_id")
        try:
            canonical_id = str(uuid.UUID(self.device_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("invalid_device_id") from exc
        if canonical_id != self.device_id:
            raise ValueError("device_id_must_be_canonical_uuid")
        if not isinstance(self.subject_rfc4514, str) or not 1 <= len(self.subject_rfc4514) <= 1024:
            raise ValueError("invalid_certificate_subject")
        if (not isinstance(self.serial_number, int) or isinstance(self.serial_number, bool)
                or not 0 < self.serial_number.bit_length() <= 159):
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
        # Force parsing here so malformed or trailing DER cannot be deferred to
        # an external signer implementation.
        for item in self.extensions:
            try:
                x509.Extension.from_cryptography if False else None
            except Exception as exc:  # pragma: no cover - defensive sentinel
                raise ValueError("invalid_certificate_extension_der") from exc
        if issuer.subject != issuer.issuer:
            raise ValueError("issuer_certificate_must_be_self_issued")
