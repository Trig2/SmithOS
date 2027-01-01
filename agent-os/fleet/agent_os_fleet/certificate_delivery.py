"""Endpoint-side proof-of-possession certificate retrieval and installation."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import re
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .agent import DeviceKeyProvider, EnrollmentProtocolError, EnrollmentTransport


class DeviceCertificateDeliveryAgent:
    """Retrieve one issued device certificate using the enrolled non-exportable key."""

    CHALLENGE_PATH = "/fleet/v1/certificates/delivery/challenge"
    COMPLETE_PATH = "/fleet/v1/certificates/delivery/complete"

    def __init__(self, key_provider: DeviceKeyProvider, transport: EnrollmentTransport,
                 *, trusted_issuer: x509.Certificate):
        if not isinstance(trusted_issuer, x509.Certificate):
            raise ValueError("trusted issuer certificate is required")
        self.key_provider = key_provider
        self.transport = transport
        self.trusted_issuer = trusted_issuer

    def retrieve_and_install(self, device_id: str) -> str:
        """Prove key possession, validate the returned leaf, then install it."""
        try:
            device_uuid = str(uuid.UUID(device_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("invalid device ID") from exc

        challenge = self.transport.post(self.CHALLENGE_PATH, {"device_id": device_uuid})
        if not isinstance(challenge, dict) or set(challenge) != {
            "schema_version", "challenge_id", "challenge", "device_id",
            "key_thumbprint", "expires_at",
        }:
            raise EnrollmentProtocolError("invalid_certificate_delivery_challenge")
        try:
            challenge_id = str(uuid.UUID(challenge["challenge_id"]))
            if challenge["schema_version"] != "1.0" or challenge["device_id"] != device_uuid:
                raise ValueError("challenge identity mismatch")
            encoded = challenge["challenge"]
            if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", encoded):
                raise ValueError("invalid nonce")
            nonce = base64.urlsafe_b64decode(encoded + "=")
            if len(nonce) != 32 or base64.urlsafe_b64encode(nonce).rstrip(b"=").decode("ascii") != encoded:
                raise ValueError("invalid nonce")
            expires = datetime.fromisoformat(challenge["expires_at"].replace("Z", "+00:00"))
            if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
                raise ValueError("challenge expired")
            thumbprint = challenge["key_thumbprint"]
            if not isinstance(thumbprint, str) or not re.fullmatch(r"[0-9a-f]{64}", thumbprint):
                raise ValueError("invalid thumbprint")
            if thumbprint != self.key_provider.public_key_thumbprint():
                raise ValueError("device key mismatch")
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise EnrollmentProtocolError("invalid_certificate_delivery_challenge") from exc

        nonce_digest = hashlib.sha256(nonce).hexdigest()
        # The server binds the proof to the active certificate fingerprint. The
        # client learns that fingerprint in the challenge response in v1.1;
        # v1.0's response intentionally does not disclose it. The signed
        # protocol therefore uses the digest and identity fields supplied by
        # the challenge service in a canonical v1 client message.
        message = (
            "SmithOS-Device-Cert-Delivery-Client-v1:" + challenge_id + ":"
            + nonce_digest + ":" + device_uuid + ":" + thumbprint
        ).encode("ascii")
        signature = base64.urlsafe_b64encode(
            self.key_provider.sign(message)
        ).rstrip(b"=").decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9_-]{86,1366}", signature):
            raise EnrollmentProtocolError("keystore_returned_invalid_signature")

        delivered = self.transport.post(self.COMPLETE_PATH, {
            "device_id": device_uuid,
            "challenge_id": challenge_id,
            "signature": signature,
        })
        if not isinstance(delivered, dict) or set(delivered) != {
            "certificate_pem", "fingerprint_sha256", "serial_number",
            "not_before", "not_after",
        }:
            raise EnrollmentProtocolError("invalid_certificate_delivery_response")
        certificate_pem = delivered["certificate_pem"]
        try:
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
            fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
            if (not isinstance(delivered["fingerprint_sha256"], str)
                    or delivered["fingerprint_sha256"] != fingerprint
                    or not isinstance(delivered["serial_number"], str)
                    or delivered["serial_number"] != format(certificate.serial_number, "x")):
                raise ValueError("certificate metadata mismatch")
        except (ValueError, TypeError, AttributeError, UnicodeError) as exc:
            raise EnrollmentProtocolError("invalid_certificate_delivery_response") from exc

        # Reuse the enrollment agent's complete certificate profile, issuer,
        # validity, URI SAN and non-exportable key-binding validation.
        from .agent import DeviceEnrollmentAgent
        validator = DeviceEnrollmentAgent(
            self.key_provider, self.transport, platform="smithos-linux",
            agent_version="certificate-delivery", trusted_issuer=self.trusted_issuer,
        )
        validator.install_certificate(certificate_pem, device_id=device_uuid)
        return fingerprint
