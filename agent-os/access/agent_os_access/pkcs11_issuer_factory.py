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
import smithos_device_keystore_pkcs11 as pkcs11


class PKCS11IssuerConfigurationError(RuntimeError):
    """The issuer signer cannot be initialized from trusted configuration."""


def _read_config(path: Path) -> dict:
    try:
        if path.is_symlink():
            raise ValueError("symlink")
        resolved = path.resolve(strict=True)
        if path.absolute() != resolved:
            raise ValueError("symlink path component")
        # Open without following a final-component symlink, then validate and
        # read the same file descriptor. This avoids a stat/read path swap.
        descriptor = os.open(resolved, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or not 1 <= info.st_size <= 8192):
                raise ValueError("permissions")
            chunks = []
            remaining = 8193
            while remaining:
                chunk = os.read(descriptor, min(remaining, 4096))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) != info.st_size or len(raw) > 8192:
                raise ValueError("configuration changed or exceeded size limit")
        finally:
            os.close(descriptor)
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate key")
                value[key] = item
            return value
        config = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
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
        resolved_state = state_directory.resolve(strict=True)
        info = resolved_state.stat()
        if (state_directory.absolute() != resolved_state
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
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
