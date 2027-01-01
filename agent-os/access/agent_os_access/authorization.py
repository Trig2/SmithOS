"""Fail-closed WSGI enforcement adapter for SmithOS tenant RBAC.

The middleware is deliberately separate from the browser BFF. Deploy it around
resource APIs and configure exact method/path-to-permission mappings. Identity
and tenant context come only from the server-side opaque session store.
"""
from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from http.cookies import SimpleCookie, CookieError
import json
from typing import Callable, Mapping

from .gateway import SESSION_COOKIE
from .identity import IdentityAuthorizationService, AuthorizationDecision
from .sessions import SessionError, SessionService


@dataclass(frozen=True)
class ProtectedRoute:
    method: str
    path: str
    permission: str


class IdentityAuthorizationMiddleware:
    """Enforce exact SmithOS permissions before invoking a WSGI resource app.

    All paths under api_prefix are protected. A path/method not explicitly
    present in routes is denied. The downstream app receives trusted objects
    in private WSGI environ keys; it must still enforce resource-level policy.
    """

    SESSION_ENV = "smithos.identity.session"
    DECISION_ENV = "smithos.identity.authorization"
    SESSION_TOKEN_ENV = "smithos.identity.session_token"

    def __init__(
        self,
        app: Callable,
        sessions: SessionService,
        identity: IdentityAuthorizationService,
        routes: Mapping[tuple[str, str], str],
        *,
        api_prefix: str = "/api/",
    ):
        if not callable(app):
            raise ValueError("a WSGI application is required")
        if not isinstance(api_prefix, str) or not api_prefix.startswith("/") or not api_prefix.endswith("/"):
            raise ValueError("api_prefix must be an absolute path prefix ending in '/'")
        if not isinstance(routes, Mapping) or not routes:
            raise ValueError("an explicit protected route map is required")
        normalized = {}
        for key, permission in routes.items():
            if (not isinstance(key, tuple) or len(key) != 2
                    or not all(isinstance(part, str) for part in key)):
                raise ValueError("route keys must be (method, path) tuples")
            method, path = key
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                raise ValueError("unsupported protected route method")
            if not path.startswith(api_prefix) or "?" in path or "#" in path or "//" in path:
                raise ValueError("protected route path must be within api_prefix")
            if not isinstance(permission, str) or not permission:
                raise ValueError("every protected route requires a permission")
            normalized[(method, path)] = permission
        self.app = app
        self.sessions = sessions
        self.identity = identity
        self.routes = normalized
        self.api_prefix = api_prefix

    @staticmethod
    def _respond(start_response, status, error):
        body = json.dumps({"error": error}, separators=(",", ":")).encode("utf-8")
        start_response(
            f"{status.value} {status.phrase}",
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
                ("X-Content-Type-Options", "nosniff"),
            ],
        )
        return [body]

    @staticmethod
    def _session_token(environ):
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

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if not isinstance(path, str) or not path.startswith(self.api_prefix):
            return self.app(environ, start_response)
        method = environ.get("REQUEST_METHOD", "")
        permission = self.routes.get((method, path))
        if permission is None:
            return self._respond(start_response, HTTPStatus.FORBIDDEN, "authorization_denied")
        try:
            session = self.sessions.authenticate(self._session_token(environ))
            decision = self.identity.authorize(
                tenant_id=session.tenant_id,
                principal_id=session.principal_id,
                permission=permission,
            )
        except (SessionError, ValueError, TypeError):
            return self._respond(start_response, HTTPStatus.UNAUTHORIZED, "authentication_required")
        except Exception:
            # Authorization storage or policy failure must never become an allow.
            return self._respond(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "authorization_unavailable")
        if not isinstance(decision, AuthorizationDecision) or decision.allowed is not True:
            return self._respond(start_response, HTTPStatus.FORBIDDEN, "authorization_denied")
        environ[self.SESSION_ENV] = session
        environ[self.SESSION_TOKEN_ENV] = self._session_token(environ)
        environ[self.DECISION_ENV] = decision
        return self.app(environ, start_response)
