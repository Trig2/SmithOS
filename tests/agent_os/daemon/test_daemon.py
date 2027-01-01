import json
import os
import socket
import stat
from types import SimpleNamespace
from unittest.mock import patch
import tempfile
import threading
import unittest
from pathlib import Path

from agent_os_access import (
    AccessDenied, AccessService, AuthenticatedUser, Operation, ProvisioningContext, WorkloadIdentity,
)
from agent_os_access.daemon import _load_config
from agent_os_access.ipc import UnixAccessServer


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux required")
class DaemonActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def load_config_as_root(self, path):
        fake = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o640)
        with patch.object(Path, "stat", return_value=fake):
            return _load_config(path)

    def test_inherited_listener_serves_authorized_request_and_preserves_socket(self):
        path = self.root / "activation.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        listener.listen(8)
        identity = WorkloadIdentity("workload:daemon-test", "tenant-test",
                                    "tool_runner", "runtime-test")
        database = self.root / "access.db"
        service = AccessService(database, lambda *args: True)
        service.register_workload(
            ProvisioningContext("admin:test", "tenant-test", True, True), identity)
        grant = service.issue_delegation(
            AuthenticatedUser("user:test", "tenant-test", True), identity,
            task_id="task-test", audience="daemon-test",
            operations=[Operation("files.read", "file", "file-test")],
            policy_version="test-policy")
        server = UnixAccessServer(
            path, service, lambda pid, uid, gid: identity if uid == os.geteuid() else None,
            inherited_socket=listener)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.connect(str(path))
                request = {
                    "version": 1, "request_id": "daemon-request-1",
                    "delegation_id": grant, "audience": "daemon-test",
                    "operation": {"action": "files.read",
                                  "resource": {"type": "file", "id": "file-test"}},
                }
                client.sendall(json.dumps(request).encode() + b"\n")
                response = json.loads(client.makefile("rb").readline())
            self.assertTrue(response["allowed"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertTrue(path.exists(), "systemd-owned socket path must not be unlinked")
        path.unlink()

        # Reopening the SQLite store preserves replay protection across daemon restarts.
        restarted = AccessService(database, lambda *args: True)
        with self.assertRaises(AccessDenied):
            restarted.authorize_execution(
                identity, delegation_id=grant, audience="daemon-test",
                request_id="daemon-request-1",
                operation=Operation("files.read", "file", "file-test"))

    def test_config_requires_root_owned_file(self):
        path = self.root / "config.json"
        path.write_text(json.dumps({"peers": [], "policy": []}))
        if os.geteuid() != 0:
            with self.assertRaises(PermissionError):
                _load_config(path)
        else:
            self.assertEqual(_load_config(path)["peers"], {})

    def test_duplicate_peer_uids_rejected(self):
        path = self.root / "config.json"
        path.write_text(json.dumps({"peers": [
            {"uid": 1001, "gid": 1001, "subject": "workload:a", "tenant_id": "tenant-a",
             "workload_type": "tool_runner", "runtime_instance_id": "runtime-a"},
            {"uid": 1001, "gid": 1002, "subject": "workload:b", "tenant_id": "tenant-a",
             "workload_type": "tool_runner", "runtime_instance_id": "runtime-b"}
        ], "policy": []}))
        with self.assertRaises(ValueError):
            self.load_config_as_root(path)

    def test_unknown_peer_uid_is_not_mapped(self):
        path = self.root / "config.json"
        path.write_text(json.dumps({"peers": [], "policy": []}))
        config = self.load_config_as_root(path)
        self.assertIsNone(config["peers"].get((123456, 123456)))


if __name__ == "__main__":
    unittest.main()
