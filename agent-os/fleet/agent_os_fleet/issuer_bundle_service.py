"""One-shot, unprivileged gateway issuer-bundle polling service."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys

from .issuer_bundle_agent import IssuerBundleDeliveryAgent
from .issuer_bundle_privilege import UnixSocketIssuerBundleInstaller
from .mtls_transport import OpenSSLMTLSJSONTransport


CONFIG = Path("/etc/smithos-device-agent/issuer-bundle-agent.json")


def _load_config(path: Path) -> dict:
    resolved = path.resolve(strict=True)
    if path.absolute() != resolved:
        raise ValueError("agent_config_symlink")
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("agent_config_permissions")
    raw = resolved.read_bytes()
    if not 1 <= len(raw) <= 8192:
        raise ValueError("agent_config_size")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("agent_config_duplicate_key")
            result[key] = value
        return result
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    required = {"origin", "openssl", "provider_path", "openssl_config",
                "key_uri", "certificate_path", "trusted_ca_file"}
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("agent_config_fields")
    for key in required - {"origin", "key_uri"}:
        if not isinstance(value[key], str) or not value[key].startswith("/"):
            raise ValueError("agent_config_path_invalid")
    if not isinstance(value["origin"], str) or not isinstance(value["key_uri"], str):
        raise ValueError("agent_config_transport_invalid")
    return value


def run(config_path: Path = CONFIG) -> int:
    try:
        config = _load_config(config_path)
        credentials = os.environ.get("CREDENTIALS_DIRECTORY")
        if not credentials:
            raise ValueError("systemd_credentials_required")
        pin = Path(credentials) / "pkcs11-pin"
        transport = OpenSSLMTLSJSONTransport(
            config["origin"], openssl=Path(config["openssl"]),
            provider_path=Path(config["provider_path"]),
            openssl_config=Path(config["openssl_config"]),
            key_uri=config["key_uri"], pin_path=pin,
            certificate_path=Path(config["certificate_path"]),
            trusted_ca_file=Path(config["trusted_ca_file"]),
        )
        agent = IssuerBundleDeliveryAgent(
            transport, UnixSocketIssuerBundleInstaller()
        )
        results = agent.run_pending()
        sys.stdout.write(json.dumps({
            "processed": len(results),
            "reloaded": sum(item.get("state") == "reloaded" for item in results),
            "failed": sum(item.get("state") == "failed" for item in results),
        }, sort_keys=True) + "\n")
        return 0 if all(item.get("state") == "reloaded" for item in results) else 1
    except Exception:
        sys.stderr.write("smithos-issuer-bundle-agent: rollout poll failed; inspect policy and service status\n")
        return 1


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=CONFIG)
    args = parser.parse_args()
    raise SystemExit(run(args.config))


if __name__ == "__main__":
    main()
