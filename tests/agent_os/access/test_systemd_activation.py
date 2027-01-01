import socket
import tempfile
import unittest
from pathlib import Path

from agent_os_access import AccessService, WorkloadIdentity
from agent_os_access.ipc import UnixAccessServer


class SystemdActivationTests(unittest.TestCase):
    def test_uses_inherited_listener_without_rebinding_or_unlinking(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(8)
            original = path.stat()
            service = AccessService(
                Path(directory) / "state.db",
                lambda principal, workload, tenant, operation: False,
            )
            identity = WorkloadIdentity("workload:test", "tenant-test", "agent", "runtime-test")
            server = UnixAccessServer(
                path, service, lambda pid, uid, gid: identity,
                listening_socket=listener,
            )
            self.assertEqual(server.socket.fileno(), listener.fileno())
            server.server_close()
            current = path.stat()
            self.assertEqual((current.st_dev, current.st_ino), (original.st_dev, original.st_ino))
            self.assertTrue(path.exists())
            listener.close()
            path.unlink()


if __name__ == "__main__":
    unittest.main()
