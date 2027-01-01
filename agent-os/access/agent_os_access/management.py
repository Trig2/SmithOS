"""Session-authenticated, tenant-scoped enterprise identity management API.

This WSGI adapter exposes a deliberately small JSON management surface. It
constructs AdminContext only from the server-side session and delegates every
operation to IdentityAuthorizationService's trusted admin_authorizer.
"""
from __future__ import annotations

from http import HTTPStatus
from http.cookies import SimpleCookie, CookieError
import json
import re
from typing import Callable

from .gateway import SESSION_COOKIE
from .identity import AdminContext, IdentityAuthorizationError, IdentityAuthorizationService
from .lifecycle import IdentityLifecycleService
from .sessions import SessionError, SessionService

_MAX_BODY = 16 * 1024
_PERMISSION = re.compile(r"^[a-z][a-z0-9_.:-]{1,127}$")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


class IdentityManagementAPI:
    """Expose explicit administrator operations under /admin/identity/v1."""

    def __init__(
        self,
        sessions: SessionService,
        identity: IdentityAuthorizationService,
        lifecycle: IdentityLifecycleService,
        *,
        public_origin: str,
    ):
        if not isinstance(sessions, SessionService) or not isinstance(identity, IdentityAuthorizationService):
            raise ValueError("session and identity services are required")
        if not isinstance(lifecycle, IdentityLifecycleService):
            raise ValueError("identity lifecycle service is required")
        if not isinstance(public_origin, str) or not public_origin.startswith("https://") or public_origin.endswith("/"):
            raise ValueError("public_origin must be an HTTPS origin without trailing slash")
        self.sessions = sessions
        self.identity = identity
        self.lifecycle = lifecycle
        self.public_origin = public_origin

    @staticmethod
    def _response(start_response, status, body):
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        start_response(f"{status.value} {status.phrase}", [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Length", str(len(payload))),
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
        ])
        return [payload]

    @staticmethod
    def _body(environ):
        raw_length = environ.get("CONTENT_LENGTH", "")
        if not raw_length or not raw_length.isdigit():
            raise ValueError("invalid_content_length")
        length = int(raw_length)
        if length > _MAX_BODY:
            raise OverflowError("request_too_large")
        stream = environ.get("wsgi.input")
        raw = stream.read(length)
        if len(raw) != length:
            raise ValueError("incomplete_request_body")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(value, dict):
            raise ValueError("json_object_required")
        return value

    @staticmethod
    def _token(environ):
        raw = environ.get("HTTP_COOKIE", "")
        if not isinstance(raw, str) or len(raw) > 8192:
            raise SessionError("invalid_session")
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except CookieError as exc:
            raise SessionError("invalid_session") from exc
        morsel = jar.get(SESSION_COOKIE)
        if morsel is None:
            raise SessionError("invalid_session")
        return morsel.value

    def _context(self, environ):
        session = self.sessions.authenticate(self._token(environ))
        context = AdminContext(
            principal_id=session.principal_id,
            tenant_id=session.tenant_id,
            authenticated_at=session.authenticated_at,
        )
        return context

    @staticmethod
    def _required(body, fields):
        if set(body) != set(fields):
            raise ValueError("invalid_request_fields")
        return body

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO", "") != "/admin/identity/v1":
            return self._response(start_response, HTTPStatus.NOT_FOUND, {"error": "not_found"})
        method = environ.get("REQUEST_METHOD", "")
        if method not in ("GET", "POST"):
            return self._response(start_response, HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})
        try:
            context = self._context(environ)
            if method == "GET":
                query = environ.get("QUERY_STRING", "")
                if query == "resource=principals":
                    result = self.identity.list_principals(context)
                elif query == "resource=roles":
                    result = self.identity.list_role_definitions(context)
                elif query == "resource=audit":
                    result = self.identity.audit_events(context)
                else:
                    return self._response(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_resource"})
                return self._response(start_response, HTTPStatus.OK, {"items": result})

            if environ.get("HTTP_ORIGIN") != self.public_origin:
                return self._response(start_response, HTTPStatus.FORBIDDEN, {"error": "origin_check_failed"})
            session_token = self._token(environ)
            session = self.sessions.verify_csrf(
                session_token, environ.get("HTTP_X_CSRF_TOKEN", ""),
            )
            context = AdminContext(session.principal_id, session.tenant_id, session.authenticated_at)
            body = self._body(environ)
            action = body.get("action")
            if action == "principal.register":
                self._required(body, ("action", "principal_id"))
                self.identity.register_principal(context, body["principal_id"])
                result = {"registered": True}
            elif action == "principal.status":
                self._required(body, ("action", "principal_id", "status"))
                revoked = self.lifecycle.set_principal_status(context, body["principal_id"], body["status"])
                result = {"status": body["status"], "revoked_sessions": revoked}
            elif action == "role.create":
                self._required(body, ("action", "role_id", "display_name", "description"))
                self.identity.create_role(context, body["role_id"], body["display_name"], body["description"])
                result = {"created": True}
            elif action == "role.permission.grant":
                self._required(body, ("action", "role_id", "permission"))
                self.identity.grant_permission(context, body["role_id"], body["permission"])
                result = {"granted": True}
            elif action == "role.permission.revoke":
                self._required(body, ("action", "role_id", "permission"))
                self.identity.revoke_permission(context, body["role_id"], body["permission"])
                result = {"revoked": True}
            elif action == "role.assign":
                self._required(body, ("action", "principal_id", "role_id", "expires_at"))
                expiry = body["expires_at"]
                if expiry is not None and type(expiry) is not int:
                    raise ValueError("invalid_expiry")
                self.identity.assign_role(context, body["principal_id"], body["role_id"], expires_at=expiry)
                result = {"assigned": True}
            elif action == "role.revoke":
                self._required(body, ("action", "principal_id", "role_id"))
                self.identity.revoke_role(context, body["principal_id"], body["role_id"])
                result = {"revoked": True}
            else:
                return self._response(start_response, HTTPStatus.BAD_REQUEST, {"error": "unknown_action"})
            return self._response(start_response, HTTPStatus.OK, result)
        except SessionError as exc:
            if str(exc) == "csrf_validation_failed":
                return self._response(start_response, HTTPStatus.FORBIDDEN, {"error": "csrf_validation_failed"})
            return self._response(start_response, HTTPStatus.UNAUTHORIZED, {"error": "authentication_required"})
        except IdentityAuthorizationError:
            return self._response(start_response, HTTPStatus.FORBIDDEN, {"error": "identity_operation_denied"})
        except OverflowError:
            return self._response(start_response, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request_too_large"})
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
            return self._response(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
        except Exception:
            return self._response(start_response, HTTPStatus.SERVICE_UNAVAILABLE, {"error": "identity_service_unavailable"})
