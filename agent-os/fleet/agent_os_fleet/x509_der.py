"""Deterministic DER construction primitives for X.509 TBSCertificate values.

This module builds public certificate data only. It never handles private keys
or performs signing; an opaque-key adapter signs the returned TBS bytes.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from cryptography.x509.oid import ObjectIdentifier

from .signing import CertificateExtensionSpec


class DEREncodingError(ValueError):
    """Input cannot be represented as the required canonical DER value."""


def encode_length(length: int) -> bytes:
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise DEREncodingError("invalid_der_length")
    if length < 128:
        return bytes((length,))
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(raw),)) + raw


def encode_tlv(tag: int, value: bytes) -> bytes:
    if not isinstance(tag, int) or isinstance(tag, bool) or not 0 <= tag <= 255:
        raise DEREncodingError("invalid_der_tag")
    if not isinstance(value, bytes):
        raise DEREncodingError("der_value_must_be_bytes")
    return bytes((tag,)) + encode_length(len(value)) + value


def encode_sequence(*values: bytes) -> bytes:
    if any(not isinstance(value, bytes) for value in values):
        raise DEREncodingError("der_sequence_items_must_be_bytes")
    return encode_tlv(0x30, b"".join(values))


def encode_integer(value: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise DEREncodingError("invalid_der_integer")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return encode_tlv(0x02, raw)


def _base128(value: int) -> bytes:
    if value < 0:
        raise DEREncodingError("invalid_oid_arc")
    parts = [value & 0x7f]
    value >>= 7
    while value:
        parts.append(0x80 | (value & 0x7f))
        value >>= 7
    return bytes(reversed(parts))


def encode_oid(dotted: str) -> bytes:
    try:
        oid = ObjectIdentifier(dotted)
        if oid.dotted_string != dotted:
            raise ValueError("noncanonical_oid")
        arcs = [int(part) for part in dotted.split(".")]
        if len(arcs) < 2 or arcs[0] not in (0, 1, 2):
            raise ValueError("invalid_oid")
        if arcs[0] < 2 and arcs[1] > 39:
            raise ValueError("invalid_oid")
        encoded = _base128(40 * arcs[0] + arcs[1])
        encoded += b"".join(_base128(arc) for arc in arcs[2:])
        return encode_tlv(0x06, encoded)
    except (TypeError, ValueError) as exc:
        raise DEREncodingError("invalid_der_oid") from exc


def encode_bit_string(value: bytes, *, unused_bits: int = 0) -> bytes:
    if not isinstance(value, bytes) or not isinstance(unused_bits, int) or not 0 <= unused_bits <= 7:
        raise DEREncodingError("invalid_der_bit_string")
    if not value and unused_bits:
        raise DEREncodingError("empty_bit_string_has_unused_bits")
    if value and unused_bits and value[-1] & ((1 << unused_bits) - 1):
        raise DEREncodingError("nonzero_unused_bit_string_bits")
    return encode_tlv(0x03, bytes((unused_bits,)) + value)


def _validate_sequence(value: bytes, label: str) -> None:
    if not isinstance(value, bytes) or len(value) < 2 or value[0] != 0x30:
        raise DEREncodingError(label + "_must_be_der_sequence")
    first = value[1]
    if first < 0x80:
        header, size = 2, first
    else:
        count = first & 0x7f
        if count == 0 or count > 4 or len(value) < 2 + count or value[2] == 0:
            raise DEREncodingError(label + "_invalid_der_length")
        size = int.from_bytes(value[2:2 + count], "big")
        if size < 128 or size.bit_length() <= 8 * (count - 1):
            raise DEREncodingError(label + "_nonminimal_der_length")
        header = 2 + count
    if header + size != len(value):
        raise DEREncodingError(label + "_trailing_or_truncated_der")


def _encode_time(value: datetime) -> bytes:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise DEREncodingError("timezone_aware_validity_required")
    if value.utcoffset().total_seconds() != 0 or value.microsecond:
        raise DEREncodingError("validity_must_be_utc_second_precision")
    value = value.astimezone(timezone.utc)
    if 1950 <= value.year <= 2049:
        text = value.strftime("%y%m%d%H%M%SZ").encode("ascii")
        return encode_tlv(0x17, text)
    text = value.strftime("%Y%m%d%H%M%SZ").encode("ascii")
    return encode_tlv(0x18, text)


def encode_extensions(extensions: Iterable[CertificateExtensionSpec]) -> bytes:
    items = tuple(extensions)
    if not 1 <= len(items) <= 32:
        raise DEREncodingError("certificate_extension_count_out_of_bounds")
    seen = set()
    encoded = []
    for item in items:
        if not isinstance(item, CertificateExtensionSpec):
            raise DEREncodingError("invalid_certificate_extension_spec")
        if item.oid in seen:
            raise DEREncodingError("duplicate_certificate_extension_oid")
        seen.add(item.oid)
        fields = [encode_oid(item.oid)]
        if item.critical:
            fields.append(encode_tlv(0x01, b"\xff"))
        fields.append(encode_tlv(0x04, item.value_der))
        encoded.append(encode_sequence(*fields))
    return encode_sequence(*encoded)


def encode_tbs_certificate(*, serial_number: int, signature_algorithm_der: bytes,
                           issuer_name_der: bytes, not_before: datetime,
                           not_after: datetime, subject_name_der: bytes,
                           subject_public_key_info_der: bytes,
                           extensions: Iterable[CertificateExtensionSpec]) -> bytes:
    """Encode a v3 TBSCertificate; signature_algorithm_der is an AlgorithmIdentifier."""
    if not isinstance(serial_number, int) or isinstance(serial_number, bool) or not 0 < serial_number.bit_length() <= 159:
        raise DEREncodingError("certificate_serial_out_of_bounds")
    for value, label in (
        (signature_algorithm_der, "signature_algorithm"),
        (issuer_name_der, "issuer_name"),
        (subject_name_der, "subject_name"),
        (subject_public_key_info_der, "subject_public_key_info"),
    ):
        _validate_sequence(value, label)
    not_before_der = _encode_time(not_before)
    not_after_der = _encode_time(not_after)
    if not_before.astimezone(timezone.utc) >= not_after.astimezone(timezone.utc):
        raise DEREncodingError("invalid_certificate_validity_interval")
    validity = encode_sequence(not_before_der, not_after_der)
    version_v3 = encode_tlv(0xa0, encode_integer(2))
    extension_field = encode_tlv(0xa3, encode_extensions(extensions))
    return encode_sequence(
        version_v3, encode_integer(serial_number), signature_algorithm_der,
        issuer_name_der, validity, subject_name_der,
        subject_public_key_info_der, extension_field,
    )
