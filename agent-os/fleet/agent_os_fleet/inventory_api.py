"""Inventory ingestion API for a dedicated mutual-TLS listener."""
from __future__ import annotations

import json
from http import HTTPStatus
from urllib.parse import unquote

from .service import DeviceFleetService, FleetDenied, FleetInvalid
from .certificates import CertificateDenied, CertificateInvalid, DeviceCertificateVerifier


class FleetInventoryAPI:
    """Accept inventory only when the TLS proxy reports verified mTLS and the
    local certificate registry independently authenticates the presented leaf.
    This route must be mounted only on the dedicated mTLS virtual host.
    """

    PATH = "/fleet-mtls/v1/inventory"

    def __init__(self, service: DeviceFleetService, verifier: DeviceCertificateVerifier):
        if not isinstance(service, DeviceFleetService) or not isinstance(verifier, DeviceCertificateVerifier):
            raise ValueError("fleet service and certificate verifier are required")
        self.service = service
        self.verifier = verifier

    @staticmethod
    def _respond(start_response, status, payload=None):
        body = b"" if payload is None else json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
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
        try:
            length = int(environ.get("CONTENT_LENGTH", ""))
        except (TypeError, ValueError) as exc:
            raise FleetInvalid("invalid_content_length") from exc
        if length < 1 or length > 256 * 1024:
            raise FleetInvalid("inventory_body_size_invalid")
        raw = environ["wsgi.input"].read(length)
        if len(raw) != length:
            raise FleetInvalid("truncated_request_body")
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
            raise FleetInvalid("invalid_json") from exc
        if not isinstance(value, dict):
            raise FleetInvalid("inventory_object_required")
        return value

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") != self.PATH:
            return self._respond(start_response, 404, {"error": "not_found"})
        if environ.get("REQUEST_METHOD") != "POST":
            return self._respond(start_response, 405, {"error": "method_not_allowed"})
        # These values must be overwritten by Nginx on the dedicated mTLS vhost.
        # The normal identity Gateway listener must never route this endpoint.
        if environ.get("HTTP_X_SMITHOS_CLIENT_VERIFY") != "SUCCESS":
            return self._respond(start_response, 403, {"error": "device_authentication_required"})
        encoded_certificate = environ.get("HTTP_X_SMITHOS_CLIENT_CERT")
        if not isinstance(encoded_certificate, str) or not encoded_certificate:
            return self._respond(start_response, 403, {"error": "device_authentication_required"})
        try:
            certificate_pem = unquote(encoded_certificate, errors="strict")
            device = self.verifier.authenticate(certificate_pem)
            snapshot = self._body(environ)
            self.service.ingest_inventory(device, snapshot)
            return self._respond(start_response, 204)
        except (FleetInvalid, CertificateInvalid, ValueError, TypeError):
            return self._respond(start_response, 400, {"error": "invalid_inventory_request"})
        except (FleetDenied, CertificateDenied):
            return self._respond(start_response, 403, {"error": "device_authentication_denied"})
        except Exception:
            return self._respond(start_response, 503, {"error": "inventory_service_unavailable"})
