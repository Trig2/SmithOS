import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from agent_os_access.admin_ipc import UnixAdminServer
from agent_os_access import AccessService


class AdminIPCTests(unittest.TestCase):
    def test_admin_socket_rejects_non_root_peer(self):
        if os.geteuid() != 0:
            self.skipTest("SO_PEERCRED uid switching requires root")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "admin.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(4)
            service = AccessService(Path(directory) / "state.db", lambda *args: False)
            server = UnixAdminServer(listener, service)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.connect(str(path))
            client.sendall(b'{"version":1,"request_id":"r1","command":"list-audit","tenant_id":"tenant-a","limit":10}\n')
            response = json.loads(client.makefile("rb").readline())
            self.assertEqual(response["error"], "access_denied")
            client.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
