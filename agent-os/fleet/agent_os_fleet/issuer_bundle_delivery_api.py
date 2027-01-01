"""Authenticated, read-only delivery of a rollout's pinned issuer bundle."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
from http import HTTPStatus
from uuid import UUID

from .certificates import CertificateDenied, CertificateInvalid, DeviceCertificateVerifier
from .issuer_bundle_rollout import IssuerBundleRolloutError, IssuerBundleRolloutStore


class IssuerBundleDeliveryAPI:
    """Serve only the digest-pinned bundle assigned to the verified mTLS device."""

    PREFIX = "/fleet-mtls/v1/issuer-bundle-rollouts/"

    def __init__(self, store: IssuerBundleRolloutStore,
                 verifier: DeviceCertificateVerifier, bundle_directory: str | Path):
        if not isinstance(store, IssuerBundleRolloutStore) or not isinstance(verifier, DeviceCertificateVerifier):
            raise ValueError("rollout store and certificate verifier are required")
        self.store, self.verifier = store, verifier
        self.bundle_directory = Path(bundle_directory)
        self._validate_directory()

    def _validate_directory(self):
        directory = self.bundle_directory
        if directory.is_symlink():
            raise IssuerBundleRolloutError("bundle_directory_must_not_be_symlink")
        info = directory.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise IssuerBundleRolloutError("bundle_directory_permissions_invalid")

    @staticmethod
    def _respond(start_response, status, body=b"", content_type="application/json; charset=utf-8"):
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
        ]
        start_response(f"{int(status)} {HTTPStatus(status).phrase}", headers)
        return [body] if body else []

    def __call__(self, environ, start_response):
        match = re.fullmatch(
            re.escape(self.PREFIX) + r"([0-9a-fA-F-]{36})/bundle",
            environ.get("PATH_INFO", ""),
        )
        if not match:
            return self._respond(start_response, 404)
        if environ.get("REQUEST_METHOD") != "GET":
            return self._respond(start_response, 405)
        if environ.get("HTTP_X_SMITHOS_CLIENT_VERIFY") != "SUCCESS":
            return self._respond(start_response, 403)
        encoded = environ.get("HTTP_X_SMITHOS_CLIENT_CERT")
        if not isinstance(encoded, str) or not encoded:
            return self._respond(start_response, 403)
        try:
            rollout_id = str(UUID(match.group(1)))
            from urllib.parse import unquote
            certificate_pem = unquote(encoded, errors="strict")
            gateway = self.verifier.authenticate(certificate_pem)
            target = self.store.get_target(rollout_id, gateway.device_id)
            digest = target["bundle_sha256"]
            self._validate_directory()
            bundle_path = self.bundle_directory / (digest + ".pem")
            if bundle_path.is_symlink():
                raise IssuerBundleRolloutError("bundle_file_must_not_be_symlink")
            info = bundle_path.stat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022 or info.st_size < 1
                    or info.st_size > 1024 * 1024):
                raise IssuerBundleRolloutError("bundle_file_permissions_invalid")
            data = bundle_path.read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise IssuerBundleRolloutError("bundle_digest_verification_failed")
            return self._respond(start_response, 200, data, "application/x-pem-file")
        except (ValueError, TypeError, UnicodeError):
            return self._respond(start_response, 400)
        except (CertificateDenied, CertificateInvalid, IssuerBundleRolloutError, FileNotFoundError):
            return self._respond(start_response, 403)
        except Exception:
            return self._respond(start_response, 503)
