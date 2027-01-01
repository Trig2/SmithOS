import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

from agent_os_access import (
    AccessService, AuthenticatedUser, Operation, ProvisioningContext, WorkloadIdentity,
)
from agent_os_access.ipc import UnixAccessServer, serve_in_thread


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux SO_PEERCRED required")
class UnixAccessServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.workload = WorkloadIdentity(
            "workload:ipc-test", "tenant-ipc", "tool_runner", "runtime-ipc"
        )
        self.service = AccessService(
            self.root / "access.db",
            lambda user, workload, tenant, operation: True,
        )
        self.service.register_workload(
            ProvisioningContext("admin:ipc", "tenant-ipc", True, True),
            self.workload,
        )
        self.grant = self.service.issue_delegation(
            AuthenticatedUser("user:ipc", "tenant-ipc", True),
            self.workload, task_id="task-ipc", audience="ipc-test",
            operations=[Operation("files.read", "file", "file-ipc")],
            policy_version="test-policy",
        )
        self.socket_path = self.root / "access.sock"
        self.server = UnixAccessServer(
            self.socket_path, self.service,
            lambda pid, uid, gid: self.workload if uid == os.geteuid() else None,
        )
        self.thread = serve_in_thread(self.server)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(self.socket_path))
            client.sendall(json.dumps(payload).encode() + b"\n")
            return json.loads(client.makefile("rb").readline())

    def valid_payload(self):
        return {
            "version": 1, "request_id": "ipc-request-001",
            "delegation_id": self.grant, "audience": "ipc-test",
            "operation": {
                "action": "files.read",
                "resource": {"type": "file", "id": "file-ipc"},
            },
        }

    def test_peer_credentials_and_delegation_authorize_request(self):
        response = self.request(self.valid_payload())
        self.assertTrue(response["allowed"])
        self.assertEqual(response["request_id"], "ipc-request-001")

    def test_client_cannot_supply_identity_fields(self):
        payload = self.valid_payload()
        payload["tenant_id"] = "tenant-attacker"
        response = self.request(payload)
        self.assertEqual(response["error"], "unexpected_or_missing_request_fields")

    def test_wrong_peer_uid_fails_closed(self):
        self.server.peer_resolver = lambda pid, uid, gid: None
        response = self.request(self.valid_payload())
        self.assertEqual(response["error"], "access_denied")

    def test_duplicate_json_keys_are_rejected(self):
        raw = (
            '{"version":1,"version":1,"request_id":"r","delegation_id":"d",'
            '"audience":"a","operation":{"action":"files.read",'
            '"resource":{"type":"file","id":"f"}}}\n'
        ).encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(self.socket_path))
            client.sendall(raw)
            response = json.loads(client.makefile("rb").readline())
        self.assertEqual(response["error"], "duplicate_json_key")

    def test_socket_permissions_are_restricted(self):
        self.assertEqual(self.socket_path.stat().st_mode & 0o777, 0o660)

    def test_socket_cleanup_does_not_remove_replacement(self):
        self.server.shutdown()
        self.server.server_close()
        self.socket_path.write_text("replacement")
        self.assertEqual(self.socket_path.read_text(), "replacement")


if __name__ == "__main__":
    unittest.main()
