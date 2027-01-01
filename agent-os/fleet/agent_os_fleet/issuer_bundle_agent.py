"""Gateway client for authenticated issuer-bundle delivery and installation."""
from __future__ import annotations

import re
import uuid

from .issuer_bundle_installer import IssuerBundleInstallError, NginxIssuerBundleInstaller
from .mtls_transport import MTLSJSONTransportError


class IssuerBundleDeliveryAgent:
    """Fetch the assigned bundle over mTLS, install it, and report its result."""

    def __init__(self, transport, installer: NginxIssuerBundleInstaller):
        if not callable(getattr(transport, "get_bytes", None)) or not callable(getattr(transport, "post", None)):
            raise ValueError("binary mTLS transport is required")
        if not isinstance(installer, NginxIssuerBundleInstaller):
            raise ValueError("issuer bundle installer is required")
        self.transport = transport
        self.installer = installer

    @staticmethod
    def _rollout_id(value):
        try:
            return str(uuid.UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("invalid rollout ID") from exc

    def run_pending(self, *, limit=20) -> list[dict]:
        """Poll this certificate's assigned rollouts and process each once."""
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("invalid pending rollout limit")
        pending = self.transport.get_json(
            "/fleet-mtls/v1/issuer-bundle-rollouts/pending"
        )
        assignments = pending.get("assignments") if isinstance(pending, dict) else None
        if not isinstance(assignments, list) or len(assignments) > limit:
            raise MTLSJSONTransportError("issuer_bundle_assignment_response_invalid")
        results = []
        seen = set()
        for assignment in assignments:
            if not isinstance(assignment, dict) or set(assignment) != {
                "rollout_id", "bundle_sha256", "state"
            }:
                raise MTLSJSONTransportError("issuer_bundle_assignment_invalid")
            rollout_id = self._rollout_id(assignment["rollout_id"])
            if rollout_id in seen or assignment["state"] not in {"pending", "installed"}:
                raise MTLSJSONTransportError("issuer_bundle_assignment_invalid")
            if (not isinstance(assignment["bundle_sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", assignment["bundle_sha256"])):
                raise MTLSJSONTransportError("issuer_bundle_assignment_invalid")
            seen.add(rollout_id)
            results.append(self.apply(rollout_id, expected_sha256=assignment["bundle_sha256"]))
        return results

    def apply(self, rollout_id: str, *, expected_sha256: str | None = None) -> dict:
        rollout_id = self._rollout_id(rollout_id)
        prefix = "/fleet-mtls/v1/issuer-bundle-rollouts/" + rollout_id
        bundle = self.transport.get_bytes(prefix + "/bundle", maximum_bytes=1024 * 1024)
        if expected_sha256 is not None:
            if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                raise ValueError("invalid expected bundle digest")
            try:
                fetched_digest, _ = self.installer._validate_bundle(bundle)
            except IssuerBundleInstallError as exc:
                fetched_digest = None
                validation_error = exc
            else:
                validation_error = None
            if fetched_digest != expected_sha256:
                code = "bundle_digest_mismatch" if validation_error is None else "issuer_bundle_certificate_invalid"
                report = self.transport.post(prefix + "/report", {
                    "observed_sha256": fetched_digest,
                    "nginx_reloaded": False,
                    "error_code": code,
                })
                if not isinstance(report, dict) or report.get("state") != "failed":
                    raise MTLSJSONTransportError("issuer_bundle_failure_report_invalid")
                return {"rollout_id": rollout_id, "state": "failed", "error_code": code}
        try:
            installed = self.installer.install(bundle)
        except IssuerBundleInstallError as exc:
            code = exc.args[0] if exc.args else "installation_failed"
            if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
                code = "installation_failed"
            report = self.transport.post(prefix + "/report", {
                "observed_sha256": None,
                "nginx_reloaded": False,
                "error_code": code,
            })
            if not isinstance(report, dict) or report.get("state") != "failed":
                raise MTLSJSONTransportError("issuer_bundle_failure_report_invalid")
            return {"rollout_id": rollout_id, "state": "failed", "error_code": code}
        digest = installed.get("sha256") if isinstance(installed, dict) else None
        if (not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or installed.get("state") != "reloaded"):
            raise IssuerBundleInstallError("installer_result_invalid")
        report = self.transport.post(prefix + "/report", {
            "observed_sha256": digest,
            "nginx_reloaded": True,
        })
        if (not isinstance(report, dict) or report.get("state") != "reloaded"
                or report.get("observed_sha256") != digest):
            raise MTLSJSONTransportError("issuer_bundle_reload_report_invalid")
        return {"rollout_id": rollout_id, "state": "reloaded", "sha256": digest}
