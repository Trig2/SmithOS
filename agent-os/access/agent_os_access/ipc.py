"""Linux Unix-domain IPC server authenticated with SO_PEERCRED.

The protocol deliberately contains no caller identity fields. The kernel supplies
peer PID/UID/GID; a trusted resolver maps the peer UID to a registered workload.
"""
from __future__ import annotations

import json
import os
import socket
import socketserver
import stat
import struct
import threading
from pathlib import Path
from typing import Callable

from .service import AccessDenied, AccessService, Operation, WorkloadIdentity

MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 4096
SO_PEERCRED = getattr(socket, "SO_PEERCRED", None)

PeerResolver = Callable[[int, int, int], WorkloadIdentity]


class IPCProtocolError(Exception):
    """Malformed or unsupported IPC request."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise IPCProtocolError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise IPCProtocolError("non_finite_json_number")


def _strict_request(raw: bytes) -> dict:
    if not raw or len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
        raise IPCProtocolError("invalid_request_frame")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IPCProtocolError("invalid_json") from exc
    if not isinstance(value, dict):
        raise IPCProtocolError("request_must_be_object")
    expected = {"version", "request_id", "delegation_id", "audience", "operation"}
    if set(value) != expected:
        raise IPCProtocolError("unexpected_or_missing_request_fields")
    if value["version"] != 1:
        raise IPCProtocolError("unsupported_protocol_version")
    if not isinstance(value["request_id"], str) or not 1 <= len(value["request_id"]) <= 128:
        raise IPCProtocolError("invalid_request_id")
    if not isinstance(value["delegation_id"], str) or not 1 <= len(value["delegation_id"]) <= 256:
        raise IPCProtocolError("invalid_delegation_id")
    if not isinstance(value["audience"], str) or not 1 <= len(value["audience"]) <= 256:
        raise IPCProtocolError("invalid_audience")
    operation = value["operation"]
    if not isinstance(operation, dict) or set(operation) != {"action", "resource"}:
        raise IPCProtocolError("invalid_operation")
    resource = operation["resource"]
    if not isinstance(resource, dict) or set(resource) != {"type", "id"}:
        raise IPCProtocolError("invalid_resource")
    if not all(isinstance(item, str) for item in (
        operation["action"], resource["type"], resource["id"]
    )):
        raise IPCProtocolError("operation_fields_must_be_strings")
    return value


class _RequestHandler(socketserver.StreamRequestHandler):
    server: "UnixAccessServer"

    def handle(self) -> None:
        self.request.settimeout(5.0)
        try:
            raw = self.rfile.readline(MAX_REQUEST_BYTES + 1)
            if len(raw) > MAX_REQUEST_BYTES:
                raise IPCProtocolError("request_too_large")
            request = _strict_request(raw)
            peer = self.request.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", peer)
            workload = self.server.peer_resolver(pid, uid, gid)
            if not isinstance(workload, WorkloadIdentity):
                raise AccessDenied("peer_identity_unresolved")
            operation_data = request["operation"]
            resource = operation_data["resource"]
            decision = self.server.access_service.authorize_execution(
                workload,
                delegation_id=request["delegation_id"],
                audience=request["audience"],
                request_id=request["request_id"],
                operation=Operation(
                    operation_data["action"], resource["type"], resource["id"]
                ),
            )
            response = {
                "version": 1, "request_id": request["request_id"],
                "allowed": decision.allowed, "reason": decision.reason,
            }
        except IPCProtocolError as exc:
            response = {"version": 1, "error": str(exc)}
        except AccessDenied:
            # Do not disclose whether a grant, workload, or resource exists.
            response = {"version": 1, "error": "access_denied"}
        except Exception:
            # Fail closed; implementation details stay in service logs, not on IPC.
            response = {"version": 1, "error": "internal_error"}
        encoded = (json.dumps(response, separators=(",", ":"), sort_keys=True) + "\n").encode()
        if len(encoded) <= MAX_RESPONSE_BYTES:
            self.wfile.write(encoded)
            self.wfile.flush()


class UnixAccessServer(socketserver.ThreadingUnixStreamServer):
    """Threaded Linux-only IPC endpoint with kernel-authenticated peers."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        socket_path: str | Path,
        access_service: AccessService,
        peer_resolver: PeerResolver,
        *,
        socket_mode: int = 0o660,
        listening_socket: socket.socket | None = None,
    ) -> None:
        if not hasattr(socket, "SO_PEERCRED") or SO_PEERCRED is None:
            raise RuntimeError("Linux SO_PEERCRED is required")
        if not callable(peer_resolver):
            raise ValueError("peer_resolver is required")
        path = Path(socket_path)
        if len(os.fsencode(path)) >= 104:
            raise ValueError("Unix socket path is too long")
        parent = path.parent
        if listening_socket is None:
            parent_stat = parent.stat()
            if not stat.S_ISDIR(parent_stat.st_mode) or parent.is_symlink():
                raise ValueError("socket parent must be a real directory")
            if parent_stat.st_uid != os.geteuid():
                raise PermissionError("socket parent must be owned by the service user")
            if parent_stat.st_mode & 0o022:
                raise PermissionError("socket parent must not be group- or world-writable")
            if path.exists() or path.is_symlink():
                raise FileExistsError("refusing to replace an existing socket path")
        self.socket_path = path
        self.access_service = access_service
        self.peer_resolver = peer_resolver
        self.socket_mode = socket_mode
        self._socket_identity = None
        if listening_socket is None:
            super().__init__(str(path), _RequestHandler, bind_and_activate=True)
            os.chmod(path, socket_mode)
            current = path.stat()
            self._socket_identity = (current.st_dev, current.st_ino)
        else:
            # systemd owns and creates the listening socket; never bind, chmod,
            # or unlink its pathname from the service process.
            super().__init__(str(path), _RequestHandler, bind_and_activate=False)
            self.socket.close()
            if listening_socket.family != socket.AF_UNIX or listening_socket.type & socket.SOCK_STREAM != socket.SOCK_STREAM:
                raise ValueError("systemd socket must be an AF_UNIX stream socket")
            if listening_socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
                raise ValueError("systemd socket is not listening")
            self.socket = listening_socket
            self.server_address = listening_socket.getsockname()
            self._socket_identity = None

    def server_close(self) -> None:
        super().server_close()
        try:
            current = self.socket_path.lstat()
            if self._socket_identity is not None and self._socket_identity == (current.st_dev, current.st_ino) and stat.S_ISSOCK(current.st_mode):
                self.socket_path.unlink()
        except FileNotFoundError:
            pass


def serve_in_thread(server: UnixAccessServer) -> threading.Thread:
    """Start a server in a daemon thread; useful for embedding and integration tests."""
    thread = threading.Thread(target=server.serve_forever, name="agent-os-access-ipc", daemon=True)
    thread.start()
    return thread
