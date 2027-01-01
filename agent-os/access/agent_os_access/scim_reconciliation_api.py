"""RBAC-protected operational API for SCIM role reconciliation."""

from __future__ import annotations

from http import HTTPStatus
import json
import re
from urllib.parse import parse_qs


class SCIMReconciliationAPI:
    """Expose tenant-only backlog metadata and a tightly bounded manual requeue."""

    SESSION_ENV = "smithos.identity.session"
    SESSION_TOKEN_ENV = "smithos.identity.session_token"
    PATH = "/api/admin/scim/reconciliation"
    METRICS_PATH = "/api/admin/scim/reconciliation/metrics"
    _EVENT_ID = re.compile(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    )

    def __init__(self, store, sessions, *, public_origin):
        self.store = store
        self.sessions = sessions
        self.public_origin = public_origin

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
        path = environ.get("PATH_INFO")
        if path not in {self.PATH, self.METRICS_PATH}:
            return self._respond(start_response, HTTPStatus.NOT_FOUND, {"error": "not_found"})
        session = environ.get(self.SESSION_ENV)
        tenant_id = getattr(session, "tenant_id", None)
        if not isinstance(tenant_id, str) or not tenant_id:
            return self._respond(start_response, HTTPStatus.UNAUTHORIZED, {"error": "authentication_required"})

        method = environ.get("REQUEST_METHOD", "")
        if method == "GET" and path == self.METRICS_PATH:
            if environ.get("QUERY_STRING", ""):
                return self._respond(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_query"})
            try:
                metrics = self.store.role_reconciliation_observability(tenant_id)
                last_run = metrics["last_worker_run"]
                if last_run is None:
                    health = "unknown"
                elif (metrics["worker_heartbeat_age_seconds"] > 120 or last_run["failed_count"]
                      or metrics["stale_processing"] > 0
                      or metrics["oldest_pending_age_seconds"] > 300):
                    health = "degraded"
                else:
                    health = "healthy"
                return self._respond(start_response, HTTPStatus.OK, {
                    "health": health,
                    "metrics": metrics,
                })
            except Exception:
                return self._respond(start_response, HTTPStatus.SERVICE_UNAVAILABLE, {"error": "reconciliation_unavailable"})

        if method == "GET" and path == self.PATH:
            raw_query = environ.get("QUERY_STRING", "")
            try:
                if not isinstance(raw_query, str) or len(raw_query) > 256:
                    raise ValueError("invalid_query")
                params = parse_qs(raw_query, keep_blank_values=True, strict_parsing=True) if raw_query else {}
                if set(params) - {"count"} or any(len(values) != 1 for values in params.values()):
                    raise ValueError("invalid_query")
                count = int(params.get("count", ["50"])[0])
                if not 1 <= count <= 200:
                    raise ValueError("invalid_query")
                summary = self.store.role_reconciliation_summary(tenant_id)
                events = self.store.role_reconciliation_status(tenant_id, limit=count)
                observability = self.store.role_reconciliation_observability(tenant_id)
            except (ValueError, TypeError):
                return self._respond(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_query"})
            except Exception:
                return self._respond(start_response, HTTPStatus.SERVICE_UNAVAILABLE, {"error": "reconciliation_unavailable"})
            return self._respond(start_response, HTTPStatus.OK, {
                "summary": summary,
                "observability": observability,
                "itemsPerPage": len(events),
                "Resources": list(events),
            })

        if method == "POST" and path == self.PATH:
            if environ.get("HTTP_ORIGIN") != self.public_origin:
                return self._respond(start_response, HTTPStatus.FORBIDDEN, {"error": "origin_check_failed"})
            try:
                self.sessions.verify_csrf(
                    environ.get(self.SESSION_TOKEN_ENV, ""),
                    environ.get("HTTP_X_CSRF_TOKEN", ""),
                )
            except Exception:
                return self._respond(start_response, HTTPStatus.FORBIDDEN, {"error": "csrf_validation_failed"})
            if environ.get("QUERY_STRING", ""):
                return self._respond(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
            try:
                length = int(environ.get("CONTENT_LENGTH") or "0")
                if not 1 <= length <= 1024:
                    raise ValueError("invalid_body")
                raw = environ["wsgi.input"].read(length)
                if len(raw) != length:
                    raise ValueError("invalid_body")
                payload = json.loads(raw.decode("utf-8"), object_pairs_hook=self._unique_object)
                if not isinstance(payload, dict) or set(payload) != {"event_id"}:
                    raise ValueError("invalid_body")
                event_id = payload["event_id"]
                if not isinstance(event_id, str) or not self._EVENT_ID.fullmatch(event_id):
                    raise ValueError("invalid_event_id")
            except (ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError):
                return self._respond(start_response, HTTPStatus.BAD_REQUEST, {"error": "invalid_body"})
            try:
                changed = self.store.requeue_role_reconciliation(tenant_id, event_id, session.principal_id)
            except Exception:
                return self._respond(start_response, HTTPStatus.SERVICE_UNAVAILABLE, {"error": "reconciliation_unavailable"})
            if not changed:
                return self._respond(start_response, HTTPStatus.CONFLICT, {"error": "event_not_requeueable"})
            return self._respond(start_response, HTTPStatus.ACCEPTED, {
                "event_id": event_id, "status": "pending",
            })

        return self._respond(start_response, HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

    @staticmethod
    def _unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result
