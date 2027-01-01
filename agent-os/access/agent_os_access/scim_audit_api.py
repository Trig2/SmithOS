"""RBAC-protected read-only API for the SCIM audit journal."""

from __future__ import annotations

from http import HTTPStatus
import json
from urllib.parse import parse_qs


class SCIMAuditAPI:
    """Expose only the authenticated session tenant's bounded audit records."""

    SESSION_ENV = "smithos.identity.session"
    PATH = "/api/admin/scim/audit"

    def __init__(self, store):
        self.store = store

    @staticmethod
    def _respond(start_response, status, body):
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        start_response(
            f"{status.value} {status.phrase}",
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(payload))),
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
                ("X-Content-Type-Options", "nosniff"),
            ],
        )
        return [payload]

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") != self.PATH:
            return self._respond(start_response, HTTPStatus.NOT_FOUND, {"error": "not_found"})
        if environ.get("REQUEST_METHOD") != "GET":
            return self._respond(start_response, HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})
        session = environ.get(self.SESSION_ENV)
        tenant_id = getattr(session, "tenant_id", None)
        if not isinstance(tenant_id, str) or not tenant_id:
            return self._respond(start_response, HTTPStatus.UNAUTHORIZED, {"error": "authentication_required"})

        raw_query = environ.get("QUERY_STRING", "")
        if not isinstance(raw_query, str) or len(raw_query) > 1024:
            return self._respond(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_query"})
        try:
            params = parse_qs(raw_query, keep_blank_values=True, strict_parsing=True) if raw_query else {}
            if set(params) - {"start", "count"} or any(len(values) != 1 for values in params.values()):
                raise ValueError("invalid_query")
            start = int(params.get("start", ["1"])[0])
            count = int(params.get("count", ["100"])[0])
            events, total = self.store.list_audit_events(tenant_id, start=start, count=count)
        except (ValueError, TypeError):
            return self._respond(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_query"})
        return self._respond(start_response, HTTPStatus.OK, {
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": len(events),
            "Resources": list(events),
        })
