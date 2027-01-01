"""Root-peer-authenticated administrative IPC endpoint (Linux only)."""
from __future__ import annotations

import json
import socket
import socketserver
import struct

from .service import AccessDenied, AccessService

MAX_FRAME = 16 * 1024


class AdminProtocolError(Exception):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AdminProtocolError("duplicate_json_key")
        result[key] = value
    return result


class _Handler(socketserver.StreamRequestHandler):
    server: "UnixAdminServer"

    def handle(self):
        self.request.settimeout(5.0)
        response = {"version": 1, "error": "access_denied"}
        try:
            raw = self.rfile.readline(MAX_FRAME + 1)
            if not raw or len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                raise AdminProtocolError("invalid_frame")
            request = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
            if not isinstance(request, dict):
                raise AdminProtocolError("request_must_be_object")
            peer = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", peer)
            if uid != 0:
                raise AccessDenied("administrator_peer_required")
            command = request.get("command")
            if command == "revoke-delegation" and set(request) == {"version", "request_id", "command", "delegation_id", "tenant_id"}:
                if request["version"] != 1:
                    raise AdminProtocolError("unsupported_version")
                if not all(isinstance(request[k], str) and request[k] for k in ("request_id", "delegation_id", "tenant_id")):
                    raise AdminProtocolError("invalid_fields")
                self.server.access_service.revoke_delegation(
                    delegation_id=request["delegation_id"],
                    actor_id="admin:local-root",
                    tenant_id=request["tenant_id"],
                    is_administrator=True,
                )
                response = {"version": 1, "request_id": request["request_id"], "revoked": True}
            elif command == "list-audit" and set(request) == {"version", "request_id", "command", "tenant_id", "limit"}:
                if request["version"] != 1 or not isinstance(request["tenant_id"], str):
                    raise AdminProtocolError("invalid_fields")
                limit = request["limit"]
                if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
                    raise AdminProtocolError("invalid_limit")
                events = self.server.access_service.list_audit_events(tenant_id=request["tenant_id"], limit=limit)
                response = {"version": 1, "request_id": request["request_id"], "events": events}
            else:
                raise AdminProtocolError("unsupported_command_or_fields")
        except (AdminProtocolError, UnicodeDecodeError, json.JSONDecodeError):
            response = {"version": 1, "error": "invalid_request"}
        except AccessDenied:
            response = {"version": 1, "error": "access_denied"}
        except Exception:
            response = {"version": 1, "error": "internal_error"}
        payload = (json.dumps(response, separators=(",", ":"), sort_keys=True, default=str) + "\n").encode()
        self.wfile.write(payload)
        self.wfile.flush()


class UnixAdminServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, listener: socket.socket, access_service: AccessService):
        if listener.family != socket.AF_UNIX or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
            raise ValueError("admin listener must be a listening AF_UNIX stream socket")
        self.access_service = access_service
        super().__init__("/run/agent-os/access-admin.sock", _Handler, bind_and_activate=False)
        self.socket.close()
        self.socket = listener
        self.server_address = listener.getsockname()
