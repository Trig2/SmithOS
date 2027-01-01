"""systemd entry point for the Agent OS Access Service."""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import stat
import sys
from pathlib import Path

from .ipc import UnixAccessServer
from .service import AccessService, WorkloadIdentity

LOG = logging.getLogger("agent_os.accessd")
DEFAULT_SOCKET = "/run/agent-os/access.sock"
DEFAULT_DATABASE = "/var/lib/agent-os-access/access.db"
DEFAULT_CONFIG = "/etc/agent-os/access-daemon.json"


def _load_config(path: Path) -> dict:
    info = path.stat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError("daemon config must be a root-owned regular file not writable by group/other")
    data = json.loads(path.read_text(encoding="utf-8"))
    if set(data) != {"peers", "policy"} or not isinstance(data["peers"], list) or not isinstance(data["policy"], list):
        raise ValueError("config must contain exactly peers and policy arrays")
    peers, seen_uids = {}, set()
    for item in data["peers"]:
        if set(item) != {"uid", "gid", "subject", "tenant_id", "workload_type", "runtime_instance_id"}:
            raise ValueError("invalid peer mapping fields")
        uid, gid = item["uid"], item["gid"]
        if type(uid) is not int or type(gid) is not int or uid < 0 or gid < 0 or uid in seen_uids:
            raise ValueError("peer uid/gid must be non-negative integers and UIDs unique")
        seen_uids.add(uid)
        peers[(uid, gid)] = WorkloadIdentity(item["subject"], item["tenant_id"],
                                       item["workload_type"], item["runtime_instance_id"])
    policy = set()
    for item in data["policy"]:
        if set(item) != {"principal_id", "workload_subject", "tenant_id", "action", "resource_type", "resource_id"}:
            raise ValueError("invalid policy rule fields")
        if not all(isinstance(v, str) and v for v in item.values()):
            raise ValueError("policy rule values must be non-empty strings")
        policy.add(tuple(item[k] for k in ("principal_id", "workload_subject", "tenant_id", "action", "resource_type", "resource_id")))
    return {"peers": peers, "policy": policy}


def _systemd_listener(expected_path: str) -> socket.socket:
    listen_pid = int(os.environ.get("LISTEN_PID", "0"))
    listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    if listen_pid != os.getpid() or listen_fds != 1:
        raise RuntimeError("expected exactly one systemd-activated listening socket")
    listener = socket.socket(fileno=3)
    if str(listener.getsockname()) != expected_path:
        listener.close()
        raise RuntimeError("systemd socket path does not match configured path")
    os.environ.pop("LISTEN_PID", None)
    os.environ.pop("LISTEN_FDS", None)
    os.environ.pop("LISTEN_FDNAME", None)
    return listener


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    socket_path = os.environ.get("AGENT_OS_ACCESS_SOCKET", DEFAULT_SOCKET)
    database = Path(os.environ.get("AGENT_OS_ACCESS_DATABASE", DEFAULT_DATABASE))
    config_path = Path(os.environ.get("AGENT_OS_ACCESS_CONFIG", DEFAULT_CONFIG))
    try:
        config = _load_config(config_path)
        database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(database.parent, 0o700)
        service = AccessService(database, lambda principal, workload, tenant, op:
            (principal, workload, tenant, op.action, op.resource_type, op.resource_id) in config["policy"])
        listener = _systemd_listener(socket_path)
        resolver = lambda pid, uid, gid: config["peers"].get((uid, gid))
        server = UnixAccessServer(socket_path, service, resolver, inherited_socket=listener)
    except Exception:
        LOG.exception("Agent OS Access daemon initialization failed")
        return 1

    def stop(_signum, _frame):
        server.shutdown()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    LOG.info("Agent OS Access daemon listening on %s", socket_path)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
