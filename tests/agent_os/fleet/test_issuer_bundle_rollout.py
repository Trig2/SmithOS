"""Tests for authenticated issuer bundle rollout state tracking."""
from datetime import datetime, timezone
import tempfile
import unittest
from pathlib import Path
from agent_os_fleet.issuer_bundle_rollout import IssuerBundleRolloutError, IssuerBundleRolloutStore


class IssuerBundleRolloutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = IssuerBundleRolloutStore(
            Path(self.temp.name) / "rollouts.sqlite3",
            clock=lambda: datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc))
        self.digest = "a" * 64
        self.rollout = self.store.create(self.digest, ["gateway-a", "gateway-b"], actor="security-admin")

    def tearDown(self):
        self.temp.cleanup()

    def test_requires_digest_then_reload_for_convergence(self):
        self.assertFalse(self.store.get_rollout(self.rollout)["summary"]["converged"])
        result = self.store.report(self.rollout, gateway_identity="gateway-a",
                                   observed_sha256=self.digest, nginx_reloaded=False)
        self.assertEqual(result["state"], "installed")
        self.assertFalse(self.store.get_rollout(self.rollout)["summary"]["converged"])
        result = self.store.report(self.rollout, gateway_identity="gateway-a",
                                   observed_sha256=self.digest, nginx_reloaded=True)
        self.assertEqual(result["state"], "reloaded")

    def test_digest_mismatch_fails_closed_and_is_terminal(self):
        result = self.store.report(self.rollout, gateway_identity="gateway-a",
                                   observed_sha256="b" * 64, nginx_reloaded=True)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error_code"], "bundle_digest_mismatch")
        with self.assertRaisesRegex(IssuerBundleRolloutError, "terminal"):
            self.store.report(self.rollout, gateway_identity="gateway-a",
                              observed_sha256=self.digest, nginx_reloaded=True)

    def test_unassigned_gateway_cannot_acknowledge(self):
        with self.assertRaisesRegex(IssuerBundleRolloutError, "not_in_rollout"):
            self.store.report(self.rollout, gateway_identity="outsider",
                              observed_sha256=self.digest, nginx_reloaded=True)

    def test_rejects_duplicate_targets_and_bad_digest(self):
        with self.assertRaisesRegex(IssuerBundleRolloutError, "duplicate"):
            self.store.create(self.digest, ["gateway-a", "gateway-a"], actor="admin")
        with self.assertRaisesRegex(IssuerBundleRolloutError, "digest"):
            self.store.create("bad", ["gateway-c"], actor="admin")

    def test_pending_assignments_are_scoped_and_terminal_targets_are_excluded(self):
        first = self.store.list_pending_targets("gateway-a")
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["rollout_id"], self.rollout)
        self.store.report(self.rollout, gateway_identity="gateway-a",
                          observed_sha256=self.digest, nginx_reloaded=True)
        self.assertEqual(self.store.list_pending_targets("gateway-a"), [])
        self.assertEqual(len(self.store.list_pending_targets("gateway-b")), 1)

    def test_pending_assignment_limit_is_bounded(self):
        with self.assertRaisesRegex(IssuerBundleRolloutError, "limit"):
            self.store.list_pending_targets("gateway-a", limit=0)

    def test_convergence_requires_every_gateway_reload(self):
        for gateway in ("gateway-a", "gateway-b"):
            self.store.report(self.rollout, gateway_identity=gateway,
                              observed_sha256=self.digest, nginx_reloaded=True)
        self.assertTrue(self.store.get_rollout(self.rollout)["summary"]["converged"])


if __name__ == "__main__":
    unittest.main()
