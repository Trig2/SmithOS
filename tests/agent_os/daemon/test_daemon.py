import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

from agent_os_access.daemon import _load_config, _systemd_listener
from agent_os_access import AccessService, WorkloadIdentity
from agent_os_access.ipc import UnixAccessServer


@unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux required")
class DaemonActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_systemd_listener_adoption_does_not_unlink_socket(self):
        path = self.root / "activation.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        listener.listen(8)
        service = AccessService(self.root / "access.db", lambda *args: False)
        adopted = UnixAccessServer(path, service, lambda *args: None,
                                   inherited_socket=listener)
        adopted.server_close()
        self.assertTrue(path.exists())
        path.unlink()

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
            _load_config(path)

    def test_unknown_peer_uid_is_not_mapped(self):
        path = self.root / "config.json"
        path.write_text(json.dumps({"peers": [], "policy": []}))
        config = _load_config(path)
        self.assertIsNone(config["peers"].get(123456))


if __name__ == "__main__":
    unittest.main()
