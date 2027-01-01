#!/usr/bin/env python3
"""Atomically publish active and retiring public device CA roots for Nginx."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from agent_os_fleet.certificates import DeviceCertificateAuthority


def _private_regular_file(path: Path, error: str) -> os.stat_result:
    if path.is_symlink() or not path.is_file():
        raise ValueError(error)
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ValueError(error)
    return info


def build_issuer_bundle(database: str | Path, *, now=None) -> bytes:
    """Read trusted public roots and return a deterministic PEM bundle."""
    source = Path(database)
    _private_regular_file(source, "issuer_database_must_be_private")
    try:
        with sqlite3.connect(
            f"file:{source.resolve()}?mode=ro", uri=True, timeout=5
        ) as db:
            rows = db.execute(
                "SELECT fingerprint,certificate_pem,state FROM ca_issuers "
                "WHERE state IN ('active','retiring') ORDER BY fingerprint"
            ).fetchall()
    except sqlite3.Error as exc:
        raise ValueError("issuer_database_unavailable") from exc
    if not rows:
        raise ValueError("no_trusted_issuers")
    timestamp = now or datetime.now(timezone.utc)
    certificates = []
    seen = set()
    for fingerprint, pem, state in rows:
        if state not in {"active", "retiring"} or not re.fullmatch(r"[0-9a-f]{64}", fingerprint or ""):
            raise ValueError("issuer_registry_record_invalid")
        try:
            certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
            DeviceCertificateAuthority._validate_root(certificate, now=timestamp)
        except Exception as exc:
            raise ValueError("issuer_certificate_invalid") from exc
        actual = certificate.fingerprint(hashes.SHA256()).hex()
        if actual != fingerprint or actual in seen:
            raise ValueError("issuer_fingerprint_mismatch")
        seen.add(actual)
        certificates.append(certificate.public_bytes(serialization.Encoding.PEM))
    return b"".join(cert if cert.endswith(b"\\n") else cert + b"\\n"
                    for cert in certificates)


def publish_issuer_bundle(database: str | Path, destination: str | Path, *, now=None) -> str:
    """Atomically replace the public PEM bundle and return its SHA-256 digest."""
    payload = build_issuer_bundle(database, now=now)
    target = Path(destination)
    parent = target.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("issuer_bundle_directory_invalid")
    directory = parent.stat()
    if directory.st_uid != os.geteuid() or directory.st_mode & 0o022:
        raise ValueError("issuer_bundle_directory_must_be_protected")
    if target.is_symlink():
        raise ValueError("issuer_bundle_must_not_be_symlink")
    if target.exists():
        existing = target.stat()
        if not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.geteuid():
            raise ValueError("issuer_bundle_target_invalid")
    fd, temporary = tempfile.mkstemp(prefix=".issuer-bundle-", dir=str(parent))
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    import hashlib
    return hashlib.sha256(payload).hexdigest()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, help="private issuer trust SQLite database")
    parser.add_argument("--output", required=True, help="public PEM bundle destination")
    args = parser.parse_args(argv)
    try:
        digest = publish_issuer_bundle(args.database, args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
