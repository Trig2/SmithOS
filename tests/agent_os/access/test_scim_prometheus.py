import tempfile
import time
import unittest
from pathlib import Path

from agent_os_access.scim import SCIMCredentialStore
from agent_os_access.scim_prometheus import SCIMPrometheusMetricsAPI


class SCIMPrometheusMetricsAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = SCIMCredentialStore(Path(self.tmp.name) / "scim" / "scim.sqlite3")
        self.token = "sos_metrics_" + "A" * 40
        self.api = SCIMPrometheusMetricsAPI(self.store, "tenant-a", self.token)

    def tearDown(self):
        self.tmp.cleanup()

    def _request(self, authorization=None, method="GET", query=""):
        environ = {
            "PATH_INFO": SCIMPrometheusMetricsAPI.PATH,
            "REQUEST_METHOD": method,
            "QUERY_STRING": query,
        }
        if authorization is not None:
            environ["HTTP_AUTHORIZATION"] = authorization
        captured = {}
        def start_response(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = dict(headers)
        body = b"".join(self.api(environ, start_response)).decode("utf-8")
        return captured, body

    def test_requires_bearer_credential(self):
        response, body = self._request()
        self.assertEqual(response["status"], 401)
        self.assertEqual(body, "unauthorized\n")
        response, body = self._request("Bearer sos_metrics_" + "B" * 40)
        self.assertEqual(response["status"], 401)

    def test_exports_low_cardinality_prometheus_metrics(self):
        now = int(time.time())
        self.store.record_reconciliation_worker_run(
            "tenant-a", started_at=now - 2, finished_at=now,
            attempted_count=3, succeeded_count=2, failed_count=1,
        )
        response, body = self._request("Bearer " + self.token)
        self.assertEqual(response["status"], 200)
        self.assertIn("text/plain; version=0.0.4", response["headers"]["Content-Type"])
        self.assertIn('smithos_scim_reconciliation_worker_events_total{result="attempted"} 3', body)
        self.assertIn('smithos_scim_reconciliation_worker_events_total{result="succeeded"} 2', body)
        self.assertIn('smithos_scim_reconciliation_worker_events_total{result="failed"} 1', body)
        self.assertIn("smithos_scim_reconciliation_worker_up 0", body)
        self.assertNotIn("tenant-a", body)
        self.assertNotIn(self.token, body)

    def test_rejects_non_get_and_query_parameters(self):
        response, _ = self._request("Bearer " + self.token, method="POST")
        self.assertEqual(response["status"], 405)
        response, _ = self._request("Bearer " + self.token, query="tenant_id=tenant-b")
        self.assertEqual(response["status"], 405)


if __name__ == "__main__":
    unittest.main()
