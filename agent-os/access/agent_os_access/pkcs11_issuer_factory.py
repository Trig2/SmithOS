"""Protected production factory for the gateway's PKCS#11 device-CA signer.

The configuration contains paths and a PKCS#11 URI only. The PIN is supplied
exclusively through a systemd credential. The issuer key remains opaque.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

from agent_os_fleet.pkcs11_ca_signer import PKCS11CertificateSigningAdapter
from agent_os_fleet import smithos_device_keystore_pkcs11 as pkcs11


class PKCS11IssuerConfigurationError(RuntimeError):
    """The issuer signer cannot be initialized from trusted configuration."""


def _read_config(path: Path) -> dict:
    try:
        if path.is_symlink():
            raise ValueError("symlink")
        resolved = path.resolve(strict=True)
        info = resolved.stat()
        if (path.absolute() != resolved or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or info.st_mode & 0o022
                or not 1 <= info.st_size <= 8192):
            raise ValueError("permissions")
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate key")
                value[key] = item
            return value
        config = json.loads(resolved.read_text(encoding="utf-8"),
                            object_pairs_hook=unique)
        required = {"openssl", "provider_path", "openssl_config", "key_uri"}
        if (not isinstance(config, dict) or set(config) != required
                or any(not isinstance(config[key], str) or not config[key]
                       for key in required)):
            raise ValueError("schema")
        return config
    except (OSError, UnicodeError, ValueError) as exc:
        raise PKCS11IssuerConfigurationError(
            "pkcs11_issuer_configuration_invalid"
        ) from exc


def create_pkcs11_issuer_signer(*, config_path: Path, pin_path: Path,
                                state_directory: Path, issuer_certificate):
    """Return an issuer adapter after verifying the token key matches its CA cert."""
    try:
        config = _read_config(config_path)
        state_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = state_directory.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ValueError("issuer provider state directory is not private")
        # The provider requires a private state directory for its optional
        # installed-certificate cache. This CA signer never writes that cache.
        provider = pkcs11.PKCS11DeviceKeyProvider(
            openssl=Path(config["openssl"]),
            provider_path=Path(config["provider_path"]),
            openssl_config=Path(config["openssl_config"]),
            key_uri=config["key_uri"],
            certificate_path=state_directory / "unused-issuer-cache.pem",
            pin_path=pin_path,
        )
        return PKCS11CertificateSigningAdapter(issuer_certificate, provider)
    except PKCS11IssuerConfigurationError:
        raise
    except Exception as exc:
        raise PKCS11IssuerConfigurationError(
            "pkcs11_issuer_initialization_failed"
        ) from exc
