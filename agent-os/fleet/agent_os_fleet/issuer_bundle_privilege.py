"""Privilege-separated, narrowly scoped issuer-bundle installation helper.

Only the dedicated gateway-agent UID may submit a bounded public CA bundle.
The root helper independently checks that the exact issuer set is currently
active/retiring in the root-owned trust registry before touching Nginx.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import pwd
import socket
import sqlite3
import stat
import struct
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .issuer_bundle_installer import NginxIssuerBundleInstaller, IssuerBundleInstallError

MAX_BUNDLE = 1024 * 1024
MAX_MESSAGE = MAX_BUNDLE + 4


class IssuerBundlePrivilegeError(Exception):
    """Safe privilege-helper protocol or authorization failure."""


def _read_exact(stream: socket.socket, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.recv(remaining)
        if not chunk:
            raise IssuerBundlePrivilegeError("privileged_helper_connection_truncated")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _send_frame(stream: socket.socket, payload: bytes) -> None:
    stream.sendall(struct.pack("!I", len(payload)) + payload)


def _trusted_config(path: Path) -> dict:
    resolved = path.resolve(strict=True)
    if path.absolute() != resolved:
        raise IssuerBundlePrivilegeError("privileged_helper_config_symlink")
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise IssuerBundlePrivilegeError("privileged_helper_config_permissions")
    raw = resolved.read_bytes()
    if not 1 <= len(raw) <= 8192:
        raise IssuerBundlePrivilegeError("privileged_helper_config_size")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise IssuerBundlePrivilegeError("privileged_helper_config_invalid") from exc
    required = {"allowed_user", "trust_database", "destination", "nginx", "systemctl"}
    if not isinstance(value, dict) or set(value) != required:
        raise IssuerBundlePrivilegeError("privileged_helper_config_fields")
    if not isinstance(value["allowed_user"], str) or value["allowed_user"] != "smithos-device-agent":
        raise IssuerBundlePrivilegeError("privileged_helper_user_invalid")
    for key in ("trust_database", "destination", "nginx", "systemctl"):
        if not isinstance(value[key], str) or not value[key].startswith("/"):
            raise IssuerBundlePrivilegeError("privileged_helper_path_invalid")
    return value


def _trusted_fingerprints(database: str) -> set[str]:
    path = Path(database)
    resolved = path.resolve(strict=True)
    if path.absolute() != resolved:
        raise IssuerBundlePrivilegeError("issuer_database_symlink")
    info = resolved.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022):
        raise IssuerBundlePrivilegeError("issuer_database_permissions")
    uri = resolved.as_uri() + "?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True, timeout=5) as db:
            rows = db.execute(
                "SELECT fingerprint,certificate_pem FROM ca_issuers "
                "WHERE state IN ('active','retiring') ORDER BY fingerprint"
            ).fetchall()
            metadata = dict(db.execute(
                "SELECT key,value FROM snapshot_metadata"
            ).fetchall())
        generated = datetime.fromisoformat(metadata["generated_at"].replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        if generated.tzinfo is None or generated.utcoffset() is None:
            raise IssuerBundlePrivilegeError("issuer_snapshot_timestamp_invalid")
        age = (now - generated.astimezone(timezone.utc)).total_seconds()
        if age < -60 or age > 900:
            raise IssuerBundlePrivilegeError("issuer_snapshot_stale")
        trusted = set()
        for fingerprint, pem in rows:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
            observed = cert.fingerprint(hashes.SHA256()).hex()
            if observed != fingerprint:
                raise IssuerBundlePrivilegeError("issuer_registry_fingerprint_mismatch")
            trusted.add(observed)
        if not trusted:
            raise IssuerBundlePrivilegeError("issuer_registry_empty")
        return trusted
    except IssuerBundlePrivilegeError:
        raise
    except (sqlite3.Error, ValueError, UnicodeError, KeyError) as exc:
        raise IssuerBundlePrivilegeError("issuer_registry_unavailable") from exc


def validate_bundle_against_registry(bundle: bytes, database: str) -> str:
    digest, canonical = NginxIssuerBundleInstaller._validate_bundle(bundle)
    supplied = set()
    for block in canonical.split(b"-----END CERTIFICATE-----\n"):
        if not block.strip():
            continue
        cert = x509.load_pem_x509_certificate(
            block + b"-----END CERTIFICATE-----\n"
        )
        supplied.add(cert.fingerprint(hashes.SHA256()).hex())
    if supplied != _trusted_fingerprints(database):
        raise IssuerBundlePrivilegeError("issuer_bundle_not_equal_to_trusted_registry")
    return digest


def _handle(stream: socket.socket, config: dict, installer=None) -> None:
    try:
        peer = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", peer)
        allowed_uid = pwd.getpwnam(config["allowed_user"]).pw_uid
        if uid != allowed_uid:
            raise IssuerBundlePrivilegeError("privileged_helper_peer_denied")
        header = _read_exact(stream, 4)
        length = struct.unpack("!I", header)[0]
        if not 1 <= length <= MAX_BUNDLE:
            raise IssuerBundlePrivilegeError("privileged_helper_bundle_size")
        bundle = _read_exact(stream, length)
        digest = validate_bundle_against_registry(bundle, config["trust_database"])
        if installer is None:
            installer = NginxIssuerBundleInstaller(
                config["destination"], nginx=config["nginx"],
                systemctl=config["systemctl"],
            )
        result = installer.install(bundle)
        if result.get("sha256") != digest or result.get("state") != "reloaded":
            raise IssuerBundlePrivilegeError("privileged_helper_install_result_invalid")
        response = {"state": "reloaded", "sha256": digest}
    except (IssuerBundlePrivilegeError, IssuerBundleInstallError) as exc:
        code = exc.args[0] if exc.args else "privileged_helper_failed"
        response = {"state": "failed", "error_code": code}
    except Exception:
        response = {"state": "failed", "error_code": "privileged_helper_failed"}
    _send_frame(stream, json.dumps(response, separators=(",", ":"), sort_keys=True).encode())


class UnixSocketIssuerBundleInstaller:
    """Unprivileged RPC client implementing the install(bundle) contract."""

    def __init__(self, socket_path: str | Path = "/run/smithos-issuer-bundle-installer.sock",
                 *, timeout: float = 45.0):
        self.socket_path = Path(socket_path)
        self.timeout = timeout

    def install(self, bundle: bytes) -> dict:
        if not isinstance(bundle, bytes) or not 1 <= len(bundle) <= MAX_BUNDLE:
            raise IssuerBundleInstallError("issuer_bundle_size_invalid")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                stream.settimeout(self.timeout)
                stream.connect(str(self.socket_path))
                stream.sendall(struct.pack("!I", len(bundle)) + bundle)
                length = struct.unpack("!I", _read_exact(stream, 4))[0]
                if not 1 <= length <= 4096:
                    raise IssuerBundleInstallError("privileged_helper_response_invalid")
                response = json.loads(_read_exact(stream, length).decode("utf-8"))
        except (OSError, ValueError, UnicodeError, struct.error) as exc:
            raise IssuerBundleInstallError("privileged_helper_unavailable") from exc
        if not isinstance(response, dict):
            raise IssuerBundleInstallError("privileged_helper_response_invalid")
        if response.get("state") != "reloaded":
            code = response.get("error_code", "privileged_helper_failed")
            if not isinstance(code, str) or len(code) > 64:
                code = "privileged_helper_failed"
            raise IssuerBundleInstallError(code)
        digest = response.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            raise IssuerBundleInstallError("privileged_helper_response_invalid")
        return {"state": "reloaded", "sha256": digest}


def serve(config_path: Path = Path("/etc/smithos-device-agent/issuer-installer.json")) -> None:
    if os.geteuid() != 0:
        raise SystemExit("issuer bundle helper must run as root")
    config = _trusted_config(config_path)
    listener = socket.socket(fileno=3)  # systemd socket activation
    while True:
        connection, _ = listener.accept()
        with connection:
            _handle(connection, config)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path,
                        default=Path("/etc/smithos-device-agent/issuer-installer.json"))
    args = parser.parse_args()
    serve(args.config)


if __name__ == "__main__":
    main()
