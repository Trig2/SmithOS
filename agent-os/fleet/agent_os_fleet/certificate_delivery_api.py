"""Proof-of-possession API for retrieving an issued device certificate."""
from __future__ import annotations

import json
import re
from http import HTTPStatus

from .certificates import (
    CertificateDenied, CertificateInvalid, DeviceCertificateAuthority,
)


class DeviceCertificateDeliveryAPI:
    """Public enrollment-adjacent routes; possession proof gates certificate release.

    This API must only be mounted when a real, approved CertificateSigner is
    configured. It intentionally has no session-cookie or tenant-admin bypass.
    """

    CHALLENGE_PATH = "/fleet/v1/certificates/delivery/challenge"
    COMPLETE_PATH = "/fleet/v1/certificates/delivery/complete"

    def __init__(self, authority: DeviceCertificateAuthority):
        if not isinstance(authority, DeviceCertificateAuthority):
            raise ValueError("a signing certificate authority is required")
        self.authority = authority

    @staticmethod
    def _respond(start_response, status, payload):
        body = b"" if payload is None else json.dumps(
            payload, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        start_response(f"{int(status)} {HTTPStatus(status).phrase}", [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
        ])
        return [body] if body else []

    @staticmethod
    def _body(environ):
        content_type = environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ValueError("json_content_type_required")
        raw_length = environ.get("CONTENT_LENGTH", "")
        if not isinstance(raw_length, str) or not re.fullmatch(r"[0-9]{1,5}", raw_length):
            raise ValueError("invalid_content_length")
        length = int(raw_length)
        if length < 1 or length > 4096:
            raise ValueError("request_body_size_invalid")
        stream = environ.get("wsgi.input")
        if stream is None or not hasattr(stream, "read"):
            raise ValueError("request_body_unavailable")
        raw = stream.read(length)
        if len(raw) != length:
            raise ValueError("truncated_request_body")

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate_json_key")
                result[key] = value
            return result

        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("invalid_json") from exc
        if not isinstance(value, dict):
            raise ValueError("json_object_required")
        return value

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path not in {self.CHALLENGE_PATH, self.COMPLETE_PATH}:
            return self._respond(start_response, 404, {"error": "not_found"})
        if environ.get("REQUEST_METHOD") != "POST":
            return self._respond(start_response, 405, {"error": "method_not_allowed"})
        try:
            body = self._body(environ)
            if path == self.CHALLENGE_PATH:
                if set(body) != {"device_id"}:
                    raise ValueError("certificate_delivery_challenge_fields_invalid")
                result = self.authority.begin_certificate_delivery(body["device_id"])
                return self._respond(start_response, 200, result)
            if set(body) != {"device_id", "challenge_id", "signature"}:
                raise ValueError("certificate_delivery_proof_fields_invalid")
            result = self.authority.complete_certificate_delivery(
                body["device_id"], challenge_id=body["challenge_id"],
                signature=body["signature"],
            )
            return self._respond(start_response, 200, {
                "certificate_pem": result.certificate_pem,
                "fingerprint_sha256": result.fingerprint_sha256,
                "serial_number": result.serial_number,
                "not_before": result.not_before,
                "not_after": result.not_after,
            })
        except (ValueError, TypeError, CertificateInvalid):
            return self._respond(start_response, 400, {"error": "invalid_certificate_delivery_request"})
        except CertificateDenied:
            return self._respond(start_response, 403, {"error": "certificate_delivery_denied"})
        except Exception:
            return self._respond(start_response, 503, {"error": "certificate_delivery_unavailable"})
