"""WSGI API for tenant-authorized device fleet administration and enrollment."""
from __future__ import annotations

from http import HTTPStatus
import json
from urllib.parse import parse_qs

from .authorization import IdentityAuthorizationMiddleware
from .sessions import SessionError
from agent_os_fleet.service import (
    DeviceFleetService, FleetAdminContext, FleetDenied, FleetInvalid,
)


class FleetAdminAPI:
    """Expose bounded fleet APIs; admin routes must be wrapped by identity RBAC.

    Public enrollment endpoints require possession of a one-time opaque grant.
    Admin endpoints require the trusted session and authorization decision
    injected by IdentityAuthorizationMiddleware. Device certificate-bound
    inventory endpoints are deliberately not exposed until a verifier exists.
    """

    CHALLENGE_PATH = "/fleet/v1/enrollment/challenge"
    COMPLETE_PATH = "/fleet/v1/enrollment/complete"
    DEVICES_PATH = "/api/admin/fleet/devices"
    DEVICE_PATH = "/api/admin/fleet/device"
    GRANTS_PATH = "/api/admin/fleet/enrollment-grants"
    LIFECYCLE_PATH = "/api/admin/fleet/device-lifecycle"
    ADMIN_PERMISSIONS = {
        ("GET", DEVICES_PATH): "fleet.devices.read",
        ("GET", DEVICE_PATH): "fleet.devices.read",
        ("POST", GRANTS_PATH): "fleet.devices.enroll",
        ("POST", LIFECYCLE_PATH): "fleet.devices.manage",
    }

    def __init__(self, service: DeviceFleetService, *, sessions, public_origin: str):
        if not isinstance(service, DeviceFleetService):
            raise ValueError("DeviceFleetService is required")
        if not isinstance(public_origin, str) or not public_origin.startswith("https://"):
            raise ValueError("an HTTPS public_origin is required")
        self.service = service
        self.sessions = sessions
        self.public_origin = public_origin.rstrip("/")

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
    def _body(environ, *, maximum=24 * 1024):
        raw_length = environ.get("CONTENT_LENGTH", "")
        try:
            length = int(raw_length)
        except (TypeError, ValueError) as exc:
            raise FleetInvalid("invalid_content_length") from exc
        if length < 1 or length > maximum:
            raise FleetInvalid("request_body_size_invalid")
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
            raise FleetInvalid("json_object_required")
        return value

    def _admin_context(self, environ, *, require_csrf=False):
        session = environ.get(IdentityAuthorizationMiddleware.SESSION_ENV)
        decision = environ.get(IdentityAuthorizationMiddleware.DECISION_ENV)
        if (session is None or decision is None or getattr(decision, "allowed", False) is not True
                or not getattr(session, "principal_id", None)
                or not getattr(session, "tenant_id", None)):
            raise FleetDenied("trusted_admin_context_required")
        if require_csrf:
            origin = environ.get("HTTP_ORIGIN")
            token = environ.get(IdentityAuthorizationMiddleware.SESSION_TOKEN_ENV)
            csrf = environ.get("HTTP_X_CSRF_TOKEN")
            if origin != self.public_origin or not isinstance(token, str):
                raise FleetDenied("csrf_validation_failed")
            try:
                self.sessions.verify_csrf(token, csrf)
            except SessionError as exc:
                raise FleetDenied("csrf_validation_failed") from exc
        return FleetAdminContext(
            principal_id=session.principal_id,
            tenant_id=session.tenant_id,
            authenticated=True,
            can_manage_devices=True,
        )

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        path = environ.get("PATH_INFO", "")
        try:
            if path == self.CHALLENGE_PATH and method == "POST":
                body = self._body(environ)
                if set(body) != {"enrollment_grant", "platform", "device_key_csr", "agent_version", "device_label"}:
                    raise FleetInvalid("enrollment_request_fields_invalid")
                result = self.service.begin_enrollment(
                    body["enrollment_grant"], platform=body["platform"],
                    csr_pem=body["device_key_csr"], agent_version=body["agent_version"],
                    device_label=body["device_label"],
                )
                return self._respond(start_response, 200, result)
            if path == self.COMPLETE_PATH and method == "POST":
                body = self._body(environ)
                if set(body) != {"enrollment_grant", "challenge_id", "signature"}:
                    raise FleetInvalid("enrollment_proof_fields_invalid")
                result = self.service.complete_enrollment(
                    body["enrollment_grant"], challenge_id=body["challenge_id"],
                    signature=body["signature"],
                )
                return self._respond(start_response, 201, result)
            if path not in {
                self.DEVICES_PATH, self.DEVICE_PATH, self.GRANTS_PATH, self.LIFECYCLE_PATH
            }:
                return self._respond(start_response, 404, {"error": "not_found"})
            admin = self._admin_context(environ, require_csrf=method in {"POST", "PUT", "PATCH", "DELETE"})
            if path == self.DEVICES_PATH and method == "GET":
                query = parse_qs(environ.get("QUERY_STRING", ""), strict_parsing=True)
                if set(query) - {"limit"} or any(len(values) != 1 for values in query.values()):
                    raise FleetInvalid("invalid_query")
                limit = int(query.get("limit", ["100"])[0])
                return self._respond(start_response, 200, {"devices": self.service.list_devices(admin, limit=limit)})
            if path == self.DEVICE_PATH and method == "GET":
                query = parse_qs(environ.get("QUERY_STRING", ""), strict_parsing=True)
                if set(query) != {"device_id"} or len(query["device_id"]) != 1:
                    raise FleetInvalid("device_id_required")
                return self._respond(start_response, 200, self.service.get_device(admin, query["device_id"][0]))
            if path == self.GRANTS_PATH and method == "POST":
                body = self._body(environ, maximum=4096)
                if set(body) - {"platform", "require_approval"} or "platform" not in body:
                    raise FleetInvalid("enrollment_grant_fields_invalid")
                token = self.service.create_enrollment_grant(
                    admin, platform=body["platform"],
                    require_approval=body.get("require_approval", True),
                )
                return self._respond(start_response, 201, {
                    "enrollment_grant": token, "secret_display": "shown_once"
                })
            if path == self.LIFECYCLE_PATH and method == "POST":
                body = self._body(environ, maximum=4096)
                if set(body) != {"device_id", "target_state"}:
                    raise FleetInvalid("device_lifecycle_fields_invalid")
                self.service.transition_device(admin, body["device_id"], body["target_state"])
                return self._respond(start_response, 200, {"updated": True})
            return self._respond(start_response, 405, {"error": "method_not_allowed"})
        except (FleetInvalid, ValueError, TypeError):
            return self._respond(start_response, 400, {"error": "invalid_request"})
        except FleetDenied:
            return self._respond(start_response, 403, {"error": "authorization_denied"})
        except Exception:
            return self._respond(start_response, 503, {"error": "fleet_service_unavailable"})
