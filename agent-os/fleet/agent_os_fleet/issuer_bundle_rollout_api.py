"""Authenticated mTLS acknowledgement API for issuer-bundle rollouts.

The gateway identity is derived exclusively from a certificate independently
verified against the local fleet and issuer registries. Request bodies cannot
select or override a gateway identity.
"""
from __future__ import annotations

import json
import re
from http import HTTPStatus
from uuid import UUID

from .certificates import CertificateDenied, CertificateInvalid, DeviceCertificateVerifier
from .issuer_bundle_rollout import IssuerBundleRolloutError, IssuerBundleRolloutStore


class IssuerBundleRolloutAPI:
    """Accept installation/reload acknowledgements from enrolled gateways."""

    PREFIX = "/fleet-mtls/v1/issuer-bundle-rollouts/"

    def __init__(self, store: IssuerBundleRolloutStore, verifier: DeviceCertificateVerifier):
        if not isinstance(store, IssuerBundleRolloutStore) or not isinstance(verifier, DeviceCertificateVerifier):
            raise ValueError("rollout store and certificate verifier are required")
        self.store = store
        self.verifier = verifier

    @staticmethod
    def _respond(start_response, status, payload=None):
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
        try:
            length = int(environ.get("CONTENT_LENGTH", ""))
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid_content_length") from exc
        if length < 1 or length > 4096:
            raise ValueError("rollout_report_size_invalid")
        raw = environ["wsgi.input"].read(length)
        if len(raw) != length:
            raise ValueError("truncated_request_body")

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate_json_key")
                result[key] = value
            return result

        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        if not isinstance(value, dict):
            raise ValueError("rollout_report_object_required")
        return value

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path == self.PREFIX + "pending":
            if environ.get("REQUEST_METHOD") != "GET":
                return self._respond(start_response, 405, {"error": "method_not_allowed"})
            if environ.get("HTTP_X_SMITHOS_CLIENT_VERIFY") != "SUCCESS":
                return self._respond(start_response, 403, {"error": "gateway_authentication_required"})
            encoded = environ.get("HTTP_X_SMITHOS_CLIENT_CERT")
            if not isinstance(encoded, str) or not encoded:
                return self._respond(start_response, 403, {"error": "gateway_authentication_required"})
            try:
                from urllib.parse import unquote
                certificate_pem = unquote(encoded, errors="strict")
                gateway = self.verifier.authenticate(certificate_pem)
                assignments = self.store.list_pending_targets(gateway.device_id, limit=20)
                return self._respond(start_response, 200, {"assignments": assignments})
            except (ValueError, TypeError, UnicodeError):
                return self._respond(start_response, 400, {"error": "invalid_gateway_request"})
            except (CertificateDenied, CertificateInvalid, IssuerBundleRolloutError):
                return self._respond(start_response, 403, {"error": "rollout_query_denied"})
            except Exception:
                return self._respond(start_response, 503, {"error": "rollout_service_unavailable"})
        match = re.fullmatch(
            re.escape(self.PREFIX) + r"([0-9a-fA-F-]{36})/report", path
        )
        if not match:
            return self._respond(start_response, 404, {"error": "not_found"})
        if environ.get("REQUEST_METHOD") != "POST":
            return self._respond(start_response, 405, {"error": "method_not_allowed"})
        # Nginx must overwrite these headers on the dedicated mTLS-only vhost.
        if environ.get("HTTP_X_SMITHOS_CLIENT_VERIFY") != "SUCCESS":
            return self._respond(start_response, 403, {"error": "gateway_authentication_required"})
        encoded_certificate = environ.get("HTTP_X_SMITHOS_CLIENT_CERT")
        if not isinstance(encoded_certificate, str) or not encoded_certificate:
            return self._respond(start_response, 403, {"error": "gateway_authentication_required"})
        try:
            rollout_id = str(UUID(match.group(1)))
            from urllib.parse import unquote
            certificate_pem = unquote(encoded_certificate, errors="strict")
            gateway = self.verifier.authenticate(certificate_pem)
            body = self._body(environ)
            if set(body) - {"observed_sha256", "nginx_reloaded", "error_code"}:
                raise ValueError("rollout_report_fields_invalid")
            if not {"observed_sha256", "nginx_reloaded"}.issubset(body):
                raise ValueError("rollout_report_fields_missing")
            result = self.store.report(
                rollout_id,
                gateway_identity=gateway.device_id,
                observed_sha256=body["observed_sha256"],
                nginx_reloaded=body["nginx_reloaded"],
                error_code=body.get("error_code"),
            )
            return self._respond(start_response, 200, {
                "rollout_id": rollout_id,
                "gateway_identity": gateway.device_id,
                "state": result["state"],
                "observed_sha256": result["observed_sha256"],
            })
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            return self._respond(start_response, 400, {"error": "invalid_rollout_report"})
        except (CertificateDenied, CertificateInvalid, IssuerBundleRolloutError):
            return self._respond(start_response, 403, {"error": "rollout_report_denied"})
        except Exception:
            return self._respond(start_response, 503, {"error": "rollout_service_unavailable"})
