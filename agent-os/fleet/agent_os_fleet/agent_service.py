"""Hardened one-shot runner for the SmithOS Linux enrollment agent.

The platform keystore provider is an installed, separately reviewed plugin.
This runner never reads or serializes private key material.
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

from cryptography import x509

from .agent import DeviceEnrollmentAgent, EnrollmentAgentError
from .transport import HTTPSJSONTransport, EnrollmentTransportError


CONFIG_PATH = Path("/etc/smithos-device-agent/agent.json")
PROVIDER_PREFIX = "smithos_device_keystore_"
PROVIDER_ROOTS = (Path("/usr/lib/agent-os/fleet"),\n                  Path("/usr/lib/python3/dist-packages"),
                  Path("/usr/local/lib/python3/dist-packages"))
GRANT_PATTERN = re.compile(r"sos_enroll_[A-Za-z0-9_-]{32,128}")


class AgentConfigurationError(Exception):
    """Unsafe or invalid local agent configuration."""


def _trusted_file(path: Path, *, maximum: int) -> bytes:
    try:
        resolved = path.resolve(strict=True)
        if path.absolute() != resolved:
            raise AgentConfigurationError("trusted_file_must_not_be_symlink")
        for parent in (resolved.parent, *resolved.parents):
            parent_info = parent.stat()
            if parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
                raise AgentConfigurationError("trusted_path_parent_permissions_invalid")
        info = resolved.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or info.st_size < 1
                or info.st_size > maximum):
            raise AgentConfigurationError("trusted_file_permissions_invalid")
        return path.read_bytes()
    except OSError as exc:
        raise AgentConfigurationError("trusted_file_unavailable") from exc


def load_config(path: Path = CONFIG_PATH) -> dict:
    raw = _trusted_file(path, maximum=16384)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result
    try:
        config = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise AgentConfigurationError("agent_config_invalid") from exc
    required = {"enrollment_origin", "platform", "agent_version",
                "device_label", "trusted_issuer_certificate", "key_provider"}
    if not isinstance(config, dict) or set(config) != required:
        raise AgentConfigurationError("agent_config_fields_invalid")
    if config["platform"] != "smithos-linux":
        raise AgentConfigurationError("linux_agent_platform_required")
    if not isinstance(config["enrollment_origin"], str):
        raise AgentConfigurationError("enrollment_origin_invalid")
    if (not isinstance(config["key_provider"], str)
            or not re.fullmatch(r"smithos_device_keystore_[a-z0-9_]{1,48}", config["key_provider"])):
        raise AgentConfigurationError("keystore_provider_not_allowlisted")
    if (not isinstance(config["agent_version"], str)
            or not 1 <= len(config["agent_version"]) <= 64
            or not isinstance(config["device_label"], str)
            or not 1 <= len(config["device_label"].strip()) <= 128):
        raise AgentConfigurationError("agent_identity_invalid")
    if not isinstance(config["trusted_issuer_certificate"], str):
        raise AgentConfigurationError("trusted_issuer_path_invalid")
    return config


def load_provider(module_name: str):
    if not module_name.startswith(PROVIDER_PREFIX):
        raise AgentConfigurationError("keystore_provider_not_allowlisted")
    try:
        spec = importlib.util.find_spec(module_name)
        if spec is None or not spec.origin:
            raise AgentConfigurationError("keystore_provider_unavailable")
        module_path = Path(spec.origin).resolve(strict=True)
        trusted_roots = tuple(root.resolve() for root in PROVIDER_ROOTS)
        trusted_root = next((root for root in trusted_roots
                             if module_path.is_relative_to(root)), None)
        if trusted_root is None:
            raise AgentConfigurationError("keystore_provider_outside_system_paths")
        for parent in (module_path.parent, *module_path.parents):
            if parent == trusted_root.parent:
                break
            parent_info = parent.stat()
            if parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
                raise AgentConfigurationError("keystore_provider_path_permissions_invalid")
        info = module_path.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022):
            raise AgentConfigurationError("keystore_provider_permissions_invalid")
        module = importlib.import_module(module_name)
        if Path(module.__file__).resolve(strict=True) != module_path:
            raise AgentConfigurationError("keystore_provider_module_origin_mismatch")
        factory = getattr(module, "create_provider", None)
        if not callable(factory):
            raise AgentConfigurationError("keystore_provider_factory_missing")
        provider = factory()
        for method in ("create_csr", "sign", "public_key_thumbprint",
                       "install_certificate", "certificate_pem"):
            if not callable(getattr(provider, method, None)):
                raise AgentConfigurationError("keystore_provider_contract_invalid")
        return provider
    except AgentConfigurationError:
        raise
    except Exception as exc:
        raise AgentConfigurationError("keystore_provider_initialization_failed") from exc


def load_grant() -> str:
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if not directory:
        raise AgentConfigurationError("systemd_credential_directory_required")
    path = Path(directory) / "enrollment-grant"
    try:
        if path.is_symlink():
            raise AgentConfigurationError("enrollment_credential_invalid")
        info = path.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > 256):
            raise AgentConfigurationError("enrollment_credential_permissions_invalid")
        grant = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise AgentConfigurationError("enrollment_credential_unavailable") from exc
    if not GRANT_PATTERN.fullmatch(grant):
        raise AgentConfigurationError("enrollment_credential_invalid")
    return grant


def run(config_path: Path = CONFIG_PATH) -> int:
    try:
        config = load_config(config_path)
        issuer_pem = _trusted_file(Path(config["trusted_issuer_certificate"]), maximum=65536)
        try:
            issuer = x509.load_pem_x509_certificate(issuer_pem)
        except ValueError as exc:
            raise AgentConfigurationError("trusted_issuer_certificate_invalid") from exc
        provider = load_provider(config["key_provider"])
        transport = HTTPSJSONTransport(config["enrollment_origin"])
        agent = DeviceEnrollmentAgent(
            provider, transport, platform=config["platform"],
            agent_version=config["agent_version"], trusted_issuer=issuer,
        )
        result = agent.enroll(load_grant(), device_label=config["device_label"])
        # Enrollment completion currently leaves devices pending and the server
        # has no certificate-delivery endpoint. Never report activation here.
        sys.stdout.write(json.dumps({
            "device_id": result.device_id,
            "lifecycle_state": result.lifecycle_state,
            "key_thumbprint": result.key_thumbprint,
        }, sort_keys=True) + "\\n")
        return 0
    except (AgentConfigurationError, EnrollmentAgentError,
            EnrollmentTransportError, ValueError, OSError):
        # No exception detail is written to the journal.
        sys.stderr.write("smithos-device-agent: enrollment failed; inspect service status and local policy logs\\n")
        return 1
    except Exception:
        # Deliberately do not print exception details: they may originate in
        # platform plugins or transport layers and could contain credentials.
        sys.stderr.write("smithos-device-agent: enrollment failed; inspect service status and local policy logs\\n")
        return 1


def main() -> None:
    parser = argparse.ArgumentParser(prog="smithos-device-agent")
    parser.add_argument("command", choices=("enroll",))
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    args = parser.parse_args()
    raise SystemExit(run(args.config))


if __name__ == "__main__":
    main()
