"""Bearer-authenticated Prometheus exporter for SCIM reconciliation."""
from __future__ import annotations

import hmac
from http import HTTPStatus
import re


class SCIMPrometheusMetricsAPI:
    """Expose low-cardinality, PII-free metrics for one configured SCIM tenant."""

    PATH = "/metrics/scim-reconciliation"
    _TOKEN = re.compile(r"^sos_metrics_[A-Za-z0-9_-]{32,128}$")

    def __init__(self, store, tenant_id: str, token: str):
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("invalid_metrics_tenant")
        if not isinstance(token, str) or not self._TOKEN.fullmatch(token):
            raise ValueError("invalid_metrics_token")
        self.store = store
        self.tenant_id = tenant_id
        self.token = token

    @staticmethod
    def _respond(start_response, status, body, content_type="text/plain; version=0.0.4; charset=utf-8"):
        payload = body.encode("utf-8")
        start_response(
            f"{status.value} {status.phrase}",
            [
                ("Content-Type", content_type),
                ("Content-Length", str(len(payload))),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
        )
        return [payload]

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") != self.PATH:
            return self._respond(start_response, HTTPStatus.NOT_FOUND, "not found\n")
        if environ.get("REQUEST_METHOD") != "GET" or environ.get("QUERY_STRING", ""):
            return self._respond(start_response, HTTPStatus.METHOD_NOT_ALLOWED, "method not allowed\n")
        authorization = environ.get("HTTP_AUTHORIZATION", "")
        scheme, separator, supplied = authorization.partition(" ")
        if (
            not separator or scheme.lower() != "bearer"
            or not self._TOKEN.fullmatch(supplied)
            or not hmac.compare_digest(supplied.encode("ascii"), self.token.encode("ascii"))
        ):
            return self._respond(start_response, HTTPStatus.UNAUTHORIZED, "unauthorized\n")

        try:
            metrics = self.store.role_reconciliation_observability(self.tenant_id)
        except Exception:
            return self._respond(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "metrics unavailable\n")

        run = metrics["last_worker_run"]
        if run is None:
            worker_up = 0
            heartbeat = -1
            last_run_timestamp = -1
            duration = -1
        else:
            heartbeat = metrics["worker_heartbeat_age_seconds"]
            last_run_timestamp = run["finished_at"]
            duration = metrics["last_run_duration_seconds"]
            worker_up = int(
                heartbeat <= 120
                and run["failed_count"] == 0
                and metrics["stale_processing"] == 0
                and metrics["oldest_pending_age_seconds"] <= 300
            )

        lines = [
            "# HELP smithos_scim_reconciliation_events Current outbox events by state.",
            "# TYPE smithos_scim_reconciliation_events gauge",
        ]
        for state in ("pending", "processing", "completed"):
            lines.append(
                f'smithos_scim_reconciliation_events{{state="{state}"}} {metrics[state]}'
            )
        lines.extend([
            "# HELP smithos_scim_reconciliation_retrying_events Pending events with prior failures.",
            "# TYPE smithos_scim_reconciliation_retrying_events gauge",
            f"smithos_scim_reconciliation_retrying_events {metrics['retrying']}",
            "# HELP smithos_scim_reconciliation_stale_processing_events Processing events with expired leases.",
            "# TYPE smithos_scim_reconciliation_stale_processing_events gauge",
            f"smithos_scim_reconciliation_stale_processing_events {metrics['stale_processing']}",
            "# HELP smithos_scim_reconciliation_oldest_pending_age_seconds Age of oldest pending event.",
            "# TYPE smithos_scim_reconciliation_oldest_pending_age_seconds gauge",
            f"smithos_scim_reconciliation_oldest_pending_age_seconds {metrics['oldest_pending_age_seconds']}",
            "# HELP smithos_scim_reconciliation_worker_heartbeat_age_seconds Age of latest worker run; -1 means never run.",
            "# TYPE smithos_scim_reconciliation_worker_heartbeat_age_seconds gauge",
            f"smithos_scim_reconciliation_worker_heartbeat_age_seconds {heartbeat}",
            "# HELP smithos_scim_reconciliation_worker_last_run_timestamp_seconds Unix timestamp of latest worker run; -1 means never run.",
            "# TYPE smithos_scim_reconciliation_worker_last_run_timestamp_seconds gauge",
            f"smithos_scim_reconciliation_worker_last_run_timestamp_seconds {last_run_timestamp}",
            "# HELP smithos_scim_reconciliation_worker_last_run_duration_seconds Duration of latest worker run; -1 means never run.",
            "# TYPE smithos_scim_reconciliation_worker_last_run_duration_seconds gauge",
            f"smithos_scim_reconciliation_worker_last_run_duration_seconds {duration}",
            "# HELP smithos_scim_reconciliation_worker_up Whether the reconciliation worker is healthy.",
            "# TYPE smithos_scim_reconciliation_worker_up gauge",
            f"smithos_scim_reconciliation_worker_up {worker_up}",
        ])
        for result, key in (
            ("attempted", "worker_events_attempted_total"),
            ("succeeded", "worker_events_succeeded_total"),
            ("failed", "worker_events_failed_total"),
        ):
            if key.endswith("_total"):
                pass
            lines.extend([
                f"# HELP smithos_scim_reconciliation_worker_events_total Cumulative worker event results.",
                f"# TYPE smithos_scim_reconciliation_worker_events_total counter",
                f'smithos_scim_reconciliation_worker_events_total{{result="{result}"}} {metrics[key]}',
            ])
        return self._respond(start_response, HTTPStatus.OK, "\n".join(lines) + "\n")
