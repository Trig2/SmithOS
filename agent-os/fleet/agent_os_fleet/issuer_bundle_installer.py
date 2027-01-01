"""Fail-closed local installer for an authenticated issuer bundle.

The caller is responsible for authenticating the delivery channel and target
gateway. This component validates the complete public CA bundle, atomically
installs it, tests Nginx, and requests a fixed systemd reload; it never runs a
shell command or accepts command paths from the bundle.
"""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .certificates import DeviceCertificateAuthority


class IssuerBundleInstallError(Exception):
    """Safe local installation failure."""


class NginxIssuerBundleInstaller:
    def __init__(self, destination: str | Path, *,
                 nginx: str | Path = "/usr/sbin/nginx",
                 systemctl: str | Path = "/usr/bin/systemctl",
                 runner=subprocess.run):
        self.destination = Path(destination)
        self.nginx = Path(nginx)
        self.systemctl = Path(systemctl)
        self.runner = runner
        if self.destination.is_symlink():
            raise IssuerBundleInstallError("bundle_destination_symlink")
        parent = self.destination.parent
        if not parent.exists() or parent.is_symlink():
            raise IssuerBundleInstallError("bundle_destination_directory_invalid")
        info = parent.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise IssuerBundleInstallError("bundle_destination_directory_permissions_invalid")
        for executable in (self.nginx, self.systemctl):
            if executable.is_symlink() or not executable.is_file() or not os.access(executable, os.X_OK):
                raise IssuerBundleInstallError("gateway_command_unavailable")

    @staticmethod
    def _validate_bundle(bundle: bytes) -> tuple[str, bytes]:
        if not isinstance(bundle, bytes) or not 1 <= len(bundle) <= 1024 * 1024:
            raise IssuerBundleInstallError("issuer_bundle_size_invalid")
        pattern = re.compile(
            rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----\r?\n?"
        )
        matches = list(pattern.finditer(bundle))
        if not matches or b"".join(match.group(0) for match in matches) != bundle:
            raise IssuerBundleInstallError("issuer_bundle_pem_invalid")
        fingerprints = set()
        normalized = []
        now = datetime.now(timezone.utc)
        for match in matches:
            try:
                cert = x509.load_pem_x509_certificate(match.group(0))
                DeviceCertificateAuthority._validate_root(cert, now=now)
                fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            except Exception as exc:
                raise IssuerBundleInstallError("issuer_bundle_certificate_invalid") from exc
            if fingerprint in fingerprints:
                raise IssuerBundleInstallError("issuer_bundle_duplicate_certificate")
            fingerprints.add(fingerprint)
            normalized.append(cert.public_bytes(__import__(
                "cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]
            ).Encoding.PEM))
        canonical = b"".join(normalized)
        return hashlib.sha256(canonical).hexdigest(), canonical

    def _atomic_write(self, content: bytes) -> None:
        fd, name = tempfile.mkstemp(prefix=".issuer-bundle-", dir=self.destination.parent)
        temporary = Path(name)
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.destination)
            directory_fd = os.open(self.destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except Exception:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def install(self, bundle: bytes) -> dict:
        digest, canonical = self._validate_bundle(bundle)
        if self.destination.is_symlink():
            raise IssuerBundleInstallError("bundle_destination_symlink")
        previous = None
        if self.destination.exists():
            info = self.destination.stat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022):
                raise IssuerBundleInstallError("existing_bundle_file_invalid")
            previous = self.destination.read_bytes()
        try:
            self._atomic_write(canonical)
            test = self.runner([str(self.nginx), "-t"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30, check=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
            if test.returncode != 0:
                raise IssuerBundleInstallError("nginx_configuration_test_failed")
            reload = self.runner([str(self.systemctl), "reload", "nginx"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=30, check=False,
                                 env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
            if reload.returncode != 0:
                raise IssuerBundleInstallError("nginx_reload_failed")
        except (OSError, subprocess.TimeoutExpired, IssuerBundleInstallError) as exc:
            try:
                if previous is None:
                    self.destination.unlink(missing_ok=True)
                else:
                    self._atomic_write(previous)
                rollback_test = self.runner(
                    [str(self.nginx), "-t"], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=30, check=False,
                    env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
                if rollback_test.returncode == 0 and previous is not None:
                    self.runner([str(self.systemctl), "reload", "nginx"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30, check=False,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
            except Exception:
                raise IssuerBundleInstallError("issuer_bundle_rollback_failed") from exc
            if isinstance(exc, IssuerBundleInstallError):
                raise
            raise IssuerBundleInstallError("issuer_bundle_install_failed") from exc
        return {"sha256": digest, "state": "reloaded"}
