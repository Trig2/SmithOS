"""Platform-neutral enrollment client core for SmithOS endpoint agents.

Private-key operations are delegated to a platform keystore provider. This
module intentionally contains no file-based private-key storage or default
software keystore implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import base64
import hashlib
import re
from typing import Protocol
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from .certificates import DEVICE_URI_PREFIX, _spki_thumbprint, _verify_signature


class EnrollmentAgentError(Exception):
    """Safe enrollment client error."""


class EnrollmentProtocolError(EnrollmentAgentError):
    """Server response violated the enrollment contract."""


class DeviceKeyProvider(Protocol):
    """OS keystore/HSM adapter; private key material must never leave the provider."""

    def create_csr(self, *, device_label: str) -> str: ...
    def sign(self, message: bytes) -> bytes: ...
    def public_key_thumbprint(self) -> str: ...
    def install_certificate(self, certificate_pem: str) -> None: ...
    def certificate_pem(self) -> str | None: ...


class EnrollmentTransport(Protocol):
    """Pinned/validated HTTPS transport adapter."""

    def post(self, path: str, payload: dict) -> dict: ...


@dataclass(frozen=True)
class EnrollmentResult:
    device_id: str
    lifecycle_state: str
    key_thumbprint: str


class DeviceEnrollmentAgent:
    CHALLENGE_PATH = "/fleet/v1/enrollment/challenge"
    COMPLETE_PATH = "/fleet/v1/enrollment/complete"

    def __init__(self, key_provider: DeviceKeyProvider,
                 transport: EnrollmentTransport, *, platform: str,
                 agent_version: str, trusted_issuer: x509.Certificate | None = None):
        if platform not in {"smithos-linux", "windows", "macos", "android"}:
            raise ValueError("unsupported SmithOS device platform")
        if not isinstance(agent_version, str) or not 1 <= len(agent_version) <= 64:
            raise ValueError("invalid agent version")
        self.key_provider = key_provider
        self.transport = transport
        self.platform = platform
        self.agent_version = agent_version
        self.trusted_issuer = trusted_issuer

    @staticmethod
    def _challenge(response: dict) -> tuple[str, bytes, str]:
        if not isinstance(response, dict) or set(response) != {
            "schema_version", "challenge_id", "challenge", "csr_thumbprint", "expires_at"
        }:
            raise EnrollmentProtocolError("invalid_challenge_response")
        if response["schema_version"] != "1.0":
            raise EnrollmentProtocolError("unsupported_challenge_version")
        try:
            challenge_id = str(uuid.UUID(response["challenge_id"]))
            encoded = response["challenge"]
            if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", encoded):
                raise ValueError("invalid challenge encoding")
            raw = base64.urlsafe_b64decode(encoded + "=")
            if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != encoded:
                raise ValueError("invalid challenge bytes")
            expires = datetime.fromisoformat(response["expires_at"].replace("Z", "+00:00"))
            if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
                raise ValueError("challenge expired")
            thumbprint = response["csr_thumbprint"]
            if not isinstance(thumbprint, str) or not re.fullmatch(r"[0-9a-f]{64}", thumbprint):
                raise ValueError("invalid key thumbprint")
            return challenge_id, raw, thumbprint
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise EnrollmentProtocolError("invalid_challenge_response") from exc

    def enroll(self, enrollment_grant: str, *, device_label: str) -> EnrollmentResult:
        if not isinstance(enrollment_grant, str) or not re.fullmatch(
            r"sos_enroll_[A-Za-z0-9_-]{32,128}", enrollment_grant
        ):
            raise ValueError("invalid enrollment grant")
        if not isinstance(device_label, str) or not 1 <= len(device_label.strip()) <= 128:
            raise ValueError("invalid device label")
        csr_pem = self.key_provider.create_csr(device_label=device_label.strip())
        if not isinstance(csr_pem, str) or not 64 <= len(csr_pem) <= 16384:
            raise EnrollmentProtocolError("keystore_returned_invalid_csr")
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        except (ValueError, UnicodeError) as exc:
            raise EnrollmentProtocolError("keystore_returned_invalid_csr") from exc
        if not csr.is_signature_valid:
            raise EnrollmentProtocolError("keystore_returned_invalid_csr")
        thumbprint = _spki_thumbprint(csr.public_key())
        if thumbprint != self.key_provider.public_key_thumbprint():
            raise EnrollmentProtocolError("keystore_csr_key_mismatch")
        challenge_response = self.transport.post(self.CHALLENGE_PATH, {
            "enrollment_grant": enrollment_grant,
            "platform": self.platform,
            "device_key_csr": csr_pem,
            "agent_version": self.agent_version,
            "device_label": device_label.strip(),
        })
        challenge_id, challenge_bytes, server_thumbprint = self._challenge(challenge_response)
        if server_thumbprint != thumbprint:
            raise EnrollmentProtocolError("server_key_thumbprint_mismatch")
        message = ("SmithOS-Device-Enroll-v1:" + challenge_id + ":"
                   + hashlib.sha256(challenge_bytes).hexdigest() + ":"
                   + thumbprint).encode("ascii")
        signature = base64.urlsafe_b64encode(
            self.key_provider.sign(message)
        ).rstrip(b"=").decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9_-]{86,1366}", signature):
            raise EnrollmentProtocolError("keystore_returned_invalid_signature")
        completion = self.transport.post(self.COMPLETE_PATH, {
            "enrollment_grant": enrollment_grant,
            "challenge_id": challenge_id,
            "signature": signature,
        })
        if not isinstance(completion, dict) or set(completion) != {
            "device_id", "tenant_id", "lifecycle_state", "key_thumbprint",
            "certificate_issuance"
        }:
            raise EnrollmentProtocolError("invalid_enrollment_completion")
        try:
            device_id = str(uuid.UUID(completion["device_id"]))
        except (ValueError, TypeError, AttributeError) as exc:
            raise EnrollmentProtocolError("invalid_enrollment_completion") from exc
        if (completion["lifecycle_state"] != "pending"
                or completion["key_thumbprint"] != thumbprint
                or completion["certificate_issuance"] != "not_configured"):
            raise EnrollmentProtocolError("unexpected_enrollment_state")
        return EnrollmentResult(device_id, "pending", thumbprint)

    def install_certificate(self, certificate_pem: str, *, device_id: str,
                            clock=lambda: datetime.now(timezone.utc)) -> None:
        """Validate server-delivered certificate binding before keystore install."""
        try:
            device_uuid = str(uuid.UUID(device_id))
            if not isinstance(certificate_pem, str) or not 1 <= len(certificate_pem) <= 32768:
                raise ValueError("invalid certificate size")
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
            constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            now = clock().astimezone(timezone.utc)
            if self.trusted_issuer is None:
                raise ValueError("trusted issuer certificate is not configured")
            issuer_constraints = self.trusted_issuer.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            issuer_usage = self.trusted_issuer.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value
            if (not issuer_constraints.ca or not issuer_usage.key_cert_sign
                    or self.trusted_issuer.not_valid_before.replace(tzinfo=timezone.utc) > now
                    or self.trusted_issuer.not_valid_after.replace(tzinfo=timezone.utc) <= now):
                raise ValueError("trusted issuer profile or validity invalid")
            if (certificate.issuer != self.trusted_issuer.subject
                    or constraints.ca or not usage.digital_signature or usage.key_cert_sign
                    or ExtendedKeyUsageOID.CLIENT_AUTH not in eku
                    or DEVICE_URI_PREFIX + device_uuid not in
                       sans.get_values_for_type(x509.UniformResourceIdentifier)
                    or _spki_thumbprint(certificate.public_key()) !=
                       self.key_provider.public_key_thumbprint()
                    or certificate.not_valid_before.replace(tzinfo=timezone.utc) > now
                    or certificate.not_valid_after.replace(tzinfo=timezone.utc) <= now):
                raise ValueError("certificate binding invalid")
            _verify_signature(certificate, self.trusted_issuer.public_key())
        except (ValueError, TypeError, UnicodeError, x509.ExtensionNotFound) as exc:
            raise EnrollmentProtocolError("device_certificate_binding_invalid") from exc
        self.key_provider.install_certificate(certificate_pem)
