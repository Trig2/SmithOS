import unittest

from agent_os_access.scim_operations_console import SCIMOperationsConsole


class SCIMOperationsConsoleTests(unittest.TestCase):
    def setUp(self):
        self.app = SCIMOperationsConsole()

    def _request(self, path=SCIMOperationsConsole.PATH, method="GET"):
        captured = {}
        def start_response(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = dict(headers)
        body = b"".join(self.app(
            {"PATH_INFO": path, "REQUEST_METHOD": method}, start_response,
        ))
        return captured, body.decode("utf-8")

    def test_serves_static_shell_without_embedded_tenant_data(self):
        response, body = self._request()
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["headers"]["Cache-Control"], "no-store")
        self.assertIn("Content-Security-Policy", response["headers"])
        csp = response["headers"]["Content-Security-Policy"]
        self.assertIn("nonce-", csp)
        nonce = csp.split("script-src 'nonce-", 1)[1].split("'", 1)[0]
        self.assertIn('script nonce="' + nonce + '"', body)
        self.assertIn("/api/admin/scim/reconciliation/metrics", body)
        self.assertIn("/api/admin/scim/audit", body)
        self.assertIn("X-CSRF-Token", body)
        self.assertIn("textContent", body)
        self.assertNotIn("innerHTML=", body)
        self.assertNotIn("tenant-a", body)
        self.assertNotIn("sos_metrics_", body)
        self.assertNotIn("__NONCE__", body)

    def test_rejects_unknown_path_and_non_get(self):
        response, _ = self._request("/admin/identity/other")
        self.assertEqual(response["status"], 404)
        response, _ = self._request(method="POST")
        self.assertEqual(response["status"], 405)


if __name__ == "__main__":
    unittest.main()
