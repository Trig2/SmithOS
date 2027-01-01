import io
import json
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from agent_os_access.authorization import IdentityAuthorizationMiddleware
from agent_os_access.identity import AdminContext, IdentityAuthorizationService
from agent_os_access.oidc import HumanIdentity
from agent_os_access.scim import SCIMCredentialStore
from agent_os_access.scim_reconciliation_api import SCIMReconciliationAPI
from agent_os_access.sessions import SessionService


class SCIMReconciliationAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.sessions = SessionService(root / "sessions" / "sessions.sqlite3")
        self.store = SCIMCredentialStore(root / "scim" / "scim.sqlite3")
        self.identity = IdentityAuthorizationService(
            root / "identity" / "identity.sqlite3",
            admin_authorizer=lambda context, permission: True,
        )
        self.public_origin = "https://smithos.example"
        self.api = SCIMReconciliationAPI(
            self.store, self.sessions, public_origin=self.public_origin,
        )
        routes = {
            ("GET", SCIMReconciliationAPI.PATH): "scim.reconciliation.read",
            ("GET", SCIMReconciliationAPI.METRICS_PATH): "scim.reconciliation.read",
            ("POST", SCIMReconciliationAPI.PATH): "scim.reconciliation.manage",
        }
        self.app = IdentityAuthorizationMiddleware(
            self.api, self.sessions, self.identity, routes,
        )
        self.credentials = {}
        for tenant, principal in (("tenant-a", "admin-a"), ("tenant-b", "admin-b")):
            context = AdminContext(principal, tenant, int(time.time()))
            self.identity.register_principal(context, principal)
            self.identity.create_role(context, "ops-reader", "Operations reader")
            self.identity.grant_permission(context, "ops-reader", "scim.reconciliation.read")
            self.identity.grant_permission(context, "ops-reader", "scim.reconciliation.manage")
            self.identity.assign_role(context, principal, "ops-reader")
            human = HumanIdentity(
                issuer="https://issuer.example", subject=principal,
                principal_id=principal, tenant_id=tenant,
                authenticated_at=int(time.time()), claims={},
            )
            self.credentials[tenant] = self.sessions.create(human)
        self.event_a = self._enqueue("tenant-a")
        self.event_b = self._enqueue("tenant-b")
        self.event_b2 = self._enqueue("tenant-b")

    def tearDown(self):
        self.tmp.cleanup()

    def _enqueue(self, tenant):
        event_id = str(uuid.uuid4())
        with self.store._connect() as db:
            db.execute(
                """INSERT INTO scim_role_outbox
                (event_id,tenant_id,group_id,actions_json,status,attempts,
                 available_at,lease_until,created_at,completed_at,last_error_code)
                VALUES (?,?,?,?, 'pending',0,?,NULL,?,NULL,NULL)""",
                (event_id, tenant, "group-safe", "[]", int(time.time()), int(time.time())),
            )
        return event_id

    def _request(self, tenant, method="GET", body=None, csrf=True, origin=True, path=None):
        credentials = self.credentials[tenant]
        raw = b"" if body is None else json.dumps(body).encode("utf-8")
        environ = {
            "PATH_INFO": path or SCIMReconciliationAPI.PATH,
            "REQUEST_METHOD": method,
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(len(raw)),
            "wsgi.input": io.BytesIO(raw),
            "HTTP_COOKIE": "__Host-smithos_session=" + credentials.session_token,
            "HTTP_X_CSRF_TOKEN": credentials.csrf_token if csrf else "",
            "HTTP_ORIGIN": self.public_origin if origin else "https://attacker.example",
        }
        captured = {}
        def start_response(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = headers
        response = b"".join(self.app(environ, start_response))
        return captured, json.loads(response)

    def test_get_exposes_only_tenant_summary_and_safe_metadata(self):
        response, body = self._request("tenant-a")
        self.assertEqual(response["status"], 200)
        self.assertEqual(body["summary"]["pending"], 1)
        self.assertEqual(len(body["Resources"]), 1)
        self.assertEqual(body["Resources"][0]["event_id"], self.event_a)
        self.assertNotIn("actions_json", body["Resources"][0])

    def test_metrics_endpoint_is_tenant_scoped_and_reports_unknown_until_worker_runs(self):
        response, body = self._request(
            "tenant-a", path=SCIMReconciliationAPI.METRICS_PATH,
        )
        self.assertEqual(response["status"], 200)
        self.assertEqual(body["health"], "unknown")
        self.assertEqual(body["metrics"]["pending"], 1)
        self.assertIsNone(body["metrics"]["last_worker_run"])
        response_b, body_b = self._request(
            "tenant-b", path=SCIMReconciliationAPI.METRICS_PATH,
        )
        self.assertEqual(response_b["status"], 200)
        self.assertEqual(body_b["metrics"]["pending"], 2)
        self.assertNotEqual(body["metrics"], body_b["metrics"])

    def test_metrics_health_degrades_for_expired_processing_lease(self):
        now = int(time.time())
        with self.store._connect() as db:
            db.execute(
                "UPDATE scim_role_outbox SET status='processing',lease_until=? WHERE event_id=?",
                (now - 1, self.event_a),
            )
        self.store.record_reconciliation_worker_run(
            "tenant-a", started_at=now - 1, finished_at=now,
            attempted_count=0, succeeded_count=0, failed_count=0,
        )
        response, body = self._request(
            "tenant-a", path=SCIMReconciliationAPI.METRICS_PATH,
        )
        self.assertEqual(response["status"], 200)
        self.assertEqual(body["health"], "degraded")
        self.assertEqual(body["metrics"]["stale_processing"], 1)

    def test_other_tenant_cannot_observe_or_requeue_event(self):
        response, body = self._request("tenant-b", "POST", {"event_id": self.event_a})
        self.assertEqual(response["status"], 409)
        self.assertEqual(body["error"], "event_not_requeueable")

    def test_authorized_manual_requeue_is_accepted(self):
        with self.store._connect() as db:
            db.execute(
                "UPDATE scim_role_outbox SET status='processing',lease_until=? WHERE event_id=?",
                (int(time.time()) - 1, self.event_a),
            )
        response, body = self._request("tenant-a", "POST", {"event_id": self.event_a})
        self.assertEqual(response["status"], 202)
        self.assertEqual(body["status"], "pending")
        row = self.store.role_reconciliation_status("tenant-a")[0]
        self.assertEqual(row["status"], "pending")
        with self.store._connect() as db:
            audit = db.execute(
                """SELECT tenant_id,actor_id,event_id,operation,outcome
                FROM scim_reconciliation_admin_audit WHERE event_id=?""",
                (self.event_a,),
            ).fetchone()
        self.assertEqual(tuple(audit), (
            "tenant-a", "admin-a", self.event_a, "requeue", "accepted",
        ))

    def test_repair_requires_csrf_and_same_origin(self):
        for kwargs in ({"csrf": False}, {"origin": False}):
            response, body = self._request("tenant-a", "POST", {"event_id": self.event_a}, **kwargs)
            self.assertEqual(response["status"], 403)
            self.assertIn(body["error"], {"csrf_validation_failed", "origin_check_failed"})

    def test_completed_events_cannot_be_requeued(self):
        with self.store._connect() as db:
            db.execute(
                "UPDATE scim_role_outbox SET status='completed',completed_at=? WHERE event_id=?",
                (int(time.time()), self.event_a),
            )
        response, body = self._request("tenant-a", "POST", {"event_id": self.event_a})
        self.assertEqual(response["status"], 409)
        self.assertEqual(body["error"], "event_not_requeueable")

    def test_invalid_and_duplicate_json_fields_are_rejected(self):
        credentials = self.credentials["tenant-a"]
        for raw in (
            b'{"event_id":"bad","event_id":"duplicate"}',
            b'{"event_id":"bad","tenant_id":"tenant-b"}',
        ):
            environ = {
                "PATH_INFO": SCIMReconciliationAPI.PATH,
                "REQUEST_METHOD": "POST",
                "QUERY_STRING": "",
                "CONTENT_LENGTH": str(len(raw)),
                "wsgi.input": io.BytesIO(raw),
                "HTTP_COOKIE": "__Host-smithos_session=" + credentials.session_token,
                "HTTP_X_CSRF_TOKEN": credentials.csrf_token,
                "HTTP_ORIGIN": self.public_origin,
            }
            captured = {}
            def start_response(status, headers):
                captured["status"] = int(status.split()[0])
            body = b"".join(self.app(environ, start_response))
            self.assertEqual(captured["status"], 400)
            self.assertEqual(json.loads(body)["error"], "invalid_body")


if __name__ == "__main__":
    unittest.main()
