"""Gateway-side signed issuer-bundle installer with rollback on Nginx failure."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .certificates import DeviceCertificateAuthority

from .issuer_deployment import canonical_json, DeploymentError


class IssuerBundleAgent:
    def __init__(self, *, controller_public_key: Ed25519PublicKey,
                 bundle_path, state_database, nginx_binary="/usr/sbin/nginx",
                 reload_command=("/bin/systemctl", "reload", "nginx"),
                 clock=lambda: int(time.time())):
        if not isinstance(controller_public_key, Ed25519PublicKey):
            raise ValueError("pinned Ed25519 controller public key required")
        self.public_key = controller_public_key
        self.bundle_path = Path(bundle_path)
        self.database = Path(state_database)
        self.nginx_binary = nginx_binary
        self.reload_command = tuple(reload_command)
        self.clock = clock
        self.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.database.is_symlink() or self.database.parent.stat().st_mode & 0o077:
            raise DeploymentError("agent_state_path_unsafe")
        existed = self.database.exists()
        if existed:
            info = self.database.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise DeploymentError("agent_state_database_unsafe")
        with sqlite3.connect(self.database) as db:
            db.execute("CREATE TABLE IF NOT EXISTS applied(generation INTEGER PRIMARY KEY, rollout_id TEXT UNIQUE, bundle_sha256 TEXT NOT NULL, applied_at INTEGER NOT NULL)")
        if not existed:
            os.chmod(self.database, 0o600)

    def _atomic_write(self, payload):
        parent = self.bundle_path.parent
        if parent.is_symlink() or not parent.is_dir() or parent.stat().st_mode & 0o022:
            raise DeploymentError("bundle_directory_unsafe")
        if self.bundle_path.is_symlink():
            raise DeploymentError("bundle_target_symlink")
        if self.bundle_path.exists():
            info = self.bundle_path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise DeploymentError("bundle_target_unsafe")
        fd, name = tempfile.mkstemp(prefix=".issuer-bundle-", dir=str(parent))
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload); stream.flush(); os.fsync(stream.fileno())
            os.replace(name, self.bundle_path)
            dfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try: os.fsync(dfd)
            finally: os.close(dfd)
        except Exception:
            try: os.unlink(name)
            except FileNotFoundError: pass
            raise

    def apply(self, manifest_bytes, signature, bundle):
        if not isinstance(manifest_bytes, bytes) or len(manifest_bytes) > 4096:
            raise DeploymentError("manifest_invalid")
        try:
            self.public_key.verify(signature, manifest_bytes)
            manifest = json.loads(manifest_bytes)
            if canonical_json(manifest) != manifest_bytes:
                raise ValueError("noncanonical")
        except Exception as exc:
            raise DeploymentError("manifest_signature_invalid") from exc
        required = {"schema","rollout_id","generation","bundle_sha256","bundle_size","created_at","expires_at"}
        if set(manifest) != required or manifest["schema"] != 1:
            raise DeploymentError("manifest_schema_invalid")
        if (not isinstance(manifest["rollout_id"], str) or
                not re.fullmatch(r"[0-9a-f-]{36}", manifest["rollout_id"]) or
                not isinstance(manifest["generation"], int) or manifest["generation"] < 1 or
                not isinstance(manifest["bundle_sha256"], str) or
                not re.fullmatch(r"[0-9a-f]{64}", manifest["bundle_sha256"]) or
                not isinstance(manifest["bundle_size"], int) or
                not isinstance(manifest["created_at"], int) or
                not isinstance(manifest["expires_at"], int)):
            raise DeploymentError("manifest_fields_invalid")
        now = self.clock()
        if manifest["created_at"] > now + 60 or manifest["expires_at"] <= now or manifest["expires_at"] - manifest["created_at"] > 3600:
            raise DeploymentError("manifest_expired_or_invalid")
        if len(bundle) != manifest["bundle_size"] or hashlib.sha256(bundle).hexdigest() != manifest["bundle_sha256"]:
            raise DeploymentError("bundle_digest_mismatch")
        if not 1 <= len(bundle) <= 1024 * 1024:
            raise DeploymentError("bundle_format_invalid")
        blocks = re.findall(
            rb"-----BEGIN CERTIFICATE-----\\s+.*?-----END CERTIFICATE-----",
            bundle, flags=re.DOTALL,
        )
        if not blocks or b"".join(block + b"\\n" for block in blocks) != bundle:
            raise DeploymentError("bundle_format_invalid")
        fingerprints = set()
        for block in blocks:
            try:
                certificate = x509.load_pem_x509_certificate(block + b"\\n")
                DeviceCertificateAuthority._validate_root(certificate)
                fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
                if fingerprint in fingerprints:
                    raise ValueError("duplicate issuer")
                fingerprints.add(fingerprint)
            except Exception as exc:
                raise DeploymentError("bundle_issuer_invalid") from exc
        with sqlite3.connect(self.database) as db:
            row = db.execute("SELECT MAX(generation) FROM applied").fetchone()
            current = row[0] or 0
            if manifest["generation"] <= current:
                existing = db.execute("SELECT bundle_sha256 FROM applied WHERE rollout_id=?",
                                       (manifest["rollout_id"],)).fetchone()
                if existing and existing[0] == manifest["bundle_sha256"]:
                    return {"rollout_id": manifest["rollout_id"], "generation": manifest["generation"],
                            "bundle_sha256": manifest["bundle_sha256"], "status": "installed"}
                raise DeploymentError("stale_rollout_generation")
        old = self.bundle_path.read_bytes() if self.bundle_path.exists() and not self.bundle_path.is_symlink() else None
        self._atomic_write(bundle)
        try:
            subprocess.run([self.nginx_binary, "-t"], check=True, capture_output=True, timeout=15)
            subprocess.run(list(self.reload_command), check=True, capture_output=True, timeout=15)
        except Exception as exc:
            if old is None:
                try: self.bundle_path.unlink()
                except FileNotFoundError: pass
            else:
                self._atomic_write(old)
                try:
                    subprocess.run([self.nginx_binary, "-t"], check=True, capture_output=True, timeout=15)
                    subprocess.run(list(self.reload_command), check=True, capture_output=True, timeout=15)
                except Exception:
                    pass
            raise DeploymentError("nginx_validation_or_reload_failed") from exc
        with sqlite3.connect(self.database) as db:
            db.execute("INSERT INTO applied VALUES(?,?,?,?)",
                       (manifest["generation"], manifest["rollout_id"], manifest["bundle_sha256"], now))
        return {"rollout_id": manifest["rollout_id"], "generation": manifest["generation"],
                "bundle_sha256": manifest["bundle_sha256"], "status": "installed"}
