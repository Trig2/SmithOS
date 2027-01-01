"""Publish a root-owned, atomic issuer trust snapshot for the Nginx helper."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .certificates import DeviceCertificateAuthority


class IssuerTrustSnapshotError(Exception):
    """Safe issuer snapshot publication failure."""


def _utc_stamp(now):
    if now.tzinfo is None or now.utcoffset() is None:
        raise IssuerTrustSnapshotError("timezone_aware_clock_required")
    return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _source_rows(database: Path, now: datetime):
    resolved = database.resolve(strict=True)
    if database.absolute() != resolved:
        raise IssuerTrustSnapshotError("issuer_source_symlink")
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
        raise IssuerTrustSnapshotError("issuer_source_permissions")
    uri = resolved.as_uri() + "?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True, timeout=5) as db:
            rows = db.execute(
                "SELECT fingerprint,certificate_pem,subject_rfc4514,state,staged_at,"
                "activated_at,retired_at,compromised_at,updated_at "
                "FROM ca_issuers ORDER BY fingerprint"
            ).fetchall()
    except sqlite3.Error as exc:
        raise IssuerTrustSnapshotError("issuer_source_unavailable") from exc
    validated = []
    for row in rows:
        fingerprint, pem, subject, state, staged, activated, retired, compromised, updated = row
        if state not in {"staged", "active", "retiring", "retired", "compromised"}:
            raise IssuerTrustSnapshotError("issuer_source_state_invalid")
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
            observed = cert.fingerprint(hashes.SHA256()).hex()
            if observed != fingerprint:
                raise IssuerTrustSnapshotError("issuer_source_fingerprint_mismatch")
            if state in {"active", "retiring"}:
                DeviceCertificateAuthority._validate_root(cert, now=now)
            validated.append((fingerprint, pem, subject, state, staged,
                              activated, retired, compromised, updated))
        except (ValueError, UnicodeError) as exc:
            raise IssuerTrustSnapshotError("issuer_source_certificate_invalid") from exc
    trusted = [row for row in validated if row[3] in {"active", "retiring"}]
    if not trusted or sum(row[3] == "active" for row in trusted) != 1:
        raise IssuerTrustSnapshotError("issuer_source_trust_state_invalid")
    return trusted


def publish_snapshot(source: str | Path, destination: str | Path, *,
                     now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    stamp = _utc_stamp(now)
    source, destination = Path(source), Path(destination)
    parent = destination.parent.resolve(strict=True)
    if destination.parent.absolute() != parent:
        raise IssuerTrustSnapshotError("snapshot_directory_symlink")
    parent_info = parent.stat()
    if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
        raise IssuerTrustSnapshotError("snapshot_directory_permissions")
    if destination.is_symlink():
        raise IssuerTrustSnapshotError("snapshot_destination_symlink")
    rows = _source_rows(source, now)
    fd, temporary = tempfile.mkstemp(prefix=".issuer-trust-", suffix=".sqlite3", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        os.close(fd)
        with sqlite3.connect(temporary) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE ca_issuers (fingerprint TEXT PRIMARY KEY, certificate_pem TEXT NOT NULL, subject_rfc4514 TEXT NOT NULL, state TEXT NOT NULL)")
            db.execute("CREATE TABLE snapshot_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.executemany("INSERT INTO ca_issuers VALUES (?,?,?,?)",
                           [(r[0], r[1], r[2], r[3]) for r in rows])
            db.executemany("INSERT INTO snapshot_metadata VALUES (?,?)",
                           [("generated_at", stamp), ("source_sha256", hashlib.sha256(
                               "\n".join(r[0] + ":" + r[3] for r in rows).encode()).hexdigest())])
            db.commit()
        file_fd = os.open(temporary, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(file_fd)
        finally:
            os.close(file_fd)
        os.replace(temporary, destination)
        dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return hashlib.sha256(destination.read_bytes()).hexdigest()
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _source_from_gateway_config(config_path: Path) -> Path:
    resolved = config_path.resolve(strict=True)
    if config_path.absolute() != resolved:
        raise IssuerTrustSnapshotError("gateway_config_symlink")
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise IssuerTrustSnapshotError("gateway_config_permissions")
    raw = resolved.read_bytes()
    if not 1 <= len(raw) <= 65536:
        raise IssuerTrustSnapshotError("gateway_config_size")
    try:
        config = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise IssuerTrustSnapshotError("gateway_config_invalid") from exc
    state_directory = config.get("state_directory") if isinstance(config, dict) else None
    if not isinstance(state_directory, str) or not state_directory.startswith("/"):
        raise IssuerTrustSnapshotError("gateway_state_directory_invalid")
    return Path(state_directory) / "issuer-trust.sqlite3"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gateway-config", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    source = _source_from_gateway_config(Path(args.gateway_config))
    print(publish_snapshot(source, args.destination))


if __name__ == "__main__":
    main()
