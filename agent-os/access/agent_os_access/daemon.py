"""systemd socket-activated entry point for the Agent OS Access Service.

Provisioning and policy configuration are deliberately root-managed. The daemon
never accepts a caller identity or policy decision from an IPC request.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import socket
import stat
import sys

from .ipc import UnixAccessServer
from .admin_ipc import UnixAdminServer
from .service import AccessService, WorkloadIdentity

LOG = logging.getLogger("agent-os-access")


def _trusted_json(path: Path) -> dict:
    if path.is_symlink():
        raise PermissionError(f"refusing symlink configuration: {path}")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0:
        raise PermissionError(f"configuration must be a root-owned regular file: {path}")
    if metadata.st_mode & 0o022:
        raise PermissionError(f"configuration must not be group/world writable: {path}")
    with path.open("r", encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"configuration must be a JSON object: {path}")
    return value


def _peer_resolver(path: Path):
    config = _trusted_json(path)
    entries = config.get("peers")
    if not isinstance(entries, dict):
        raise ValueError("peer map must contain a peers object")
    peers = {}
    for uid_text, value in entries.items():
        uid = int(uid_text)
        if uid < 1 or not isinstance(value, dict):
            raise ValueError("invalid peer mapping")
        required = {"subject", "tenant_id", "workload_type", "runtime_instance_id"}
        if set(value) != required:
            raise ValueError("peer mapping has unexpected or missing fields")
        peers[uid] = WorkloadIdentity(**value)

    def resolve(_pid: int, uid: int, _gid: int) -> WorkloadIdentity:
        identity = peers.get(uid)
        if identity is None:
            raise PermissionError("unregistered local peer")
        return identity

    return resolve


def _policy_evaluator(path: Path):
    config = _trusted_json(path)
    entries = config.get("allow")
    if not isinstance(entries, list):
        raise ValueError("policy must contain an allow array")
    allowed = set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"principal", "workload", "tenant", "action", "resource_type", "resource_id"}:
            raise ValueError("policy entries must specify exact principal/workload/tenant/action/resource scope")
        allowed.add(tuple(item[key] for key in ("principal", "workload", "tenant", "action", "resource_type", "resource_id")))

    def evaluate(principal: str, workload: str, tenant: str, operation) -> bool:
        return (principal, workload, tenant, operation.action, operation.resource_type, operation.resource_id) in allowed

    return evaluate


def _systemd_listeners() -> tuple[socket.socket, socket.socket]:
    try:
        listen_pid = int(os.environ["LISTEN_PID"])
        listen_fds = int(os.environ["LISTEN_FDS"])
        names = os.environ.get("LISTEN_FDNAMES", "").split(":")
    except (KeyError, ValueError) as exc:
        raise RuntimeError("must be started by systemd socket activation") from exc
    if listen_pid != os.getpid() or listen_fds != 2 or set(names) != {"access", "admin"}:
        raise RuntimeError("expected named access and admin socket descriptors from systemd")
    descriptors = {}
    for offset, name in enumerate(names):
        listener = socket.fromfd(3 + offset, socket.AF_UNIX, socket.SOCK_STREAM)
        if listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
            listener.close()
            raise RuntimeError(f"{name} descriptor is not a listening socket")
        descriptors[name] = listener
        os.set_inheritable(3 + offset, False)
    return descriptors["access"], descriptors["admin"]


def main() -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)s %(message)s")
    state_dir = Path(os.environ.get("SMITHOS_ACCESS_STATE", "/var/lib/agent-os/access"))
    peer_map = Path(os.environ.get("SMITHOS_ACCESS_PEERS", "/etc/agent-os/access-peers.json"))
    policy_file = Path(os.environ.get("SMITHOS_ACCESS_POLICY", "/etc/agent-os/access-policy.json"))
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    database = state_dir / "access.db"
    service = AccessService(database, _policy_evaluator(policy_file))
    access_listener, admin_listener = _systemd_listeners()
    server = UnixAccessServer(
        "/run/agent-os/access.sock", service, _peer_resolver(peer_map),
        listening_socket=access_listener,
    )
    admin_server = UnixAdminServer(admin_listener, service)
    import threading
    admin_thread = threading.Thread(
        target=admin_server.serve_forever, kwargs={"poll_interval": 0.5},
        name="agent-os-admin-ipc", daemon=True,
    )
    admin_thread.start()
    LOG.info("Agent OS Access and administrative IPC services started")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        admin_server.shutdown()
        admin_server.server_close()
        admin_thread.join(timeout=5)
        server.server_close()
        LOG.info("Agent OS Access services stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
