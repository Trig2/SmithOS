"""Production WSGI application factory for the SmithOS Identity Gateway.

All configuration and secret material is read at process startup. Tenant mapping
is an explicit local enrollment map, never a role/group/tenant claim from an IdP.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

from .gateway import IdentityGateway, OIDCTransactionStore
from .oidc import OIDCClient, OIDCConfig
from .sessions import SessionService


def _read_root_config(path: Path) -> dict:
    if path.is_symlink():
        raise RuntimeError("identity configuration must not be a symlink")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("identity configuration must be a root-owned regular file and not group/world writable")
    with path.open("r", encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise RuntimeError("identity configuration must be a JSON object")
    return value


def _read_credential(name: str, *, required: bool = True) -> bytes | None:
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if not directory:
        if required:
            raise RuntimeError("systemd credentials directory is unavailable")
        return None
    path = Path(directory) / name
    if not path.is_file() or path.is_symlink():
        if required:
            raise RuntimeError(f"required systemd credential is unavailable: {name}")
        return None
    data = path.read_bytes().strip()
    if required and not data:
        raise RuntimeError(f"systemd credential is empty: {name}")
    return data or None


def create_application():
    config_path = Path(os.environ.get("SMITHOS_IDENTITY_CONFIG", "/etc/smithos-identity/gateway.json"))
    config = _read_root_config(config_path)
    required = {
        "issuer", "client_id", "redirect_uri", "public_origin",
        "post_login_path", "state_directory", "tenant_map",
    }
    if set(config) != required:
        raise RuntimeError("identity configuration has missing or unknown fields")

    state_dir = Path(config["state_directory"])
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_info = state_dir.stat()
    if state_info.st_uid != os.geteuid() or state_info.st_mode & 0o077:
        raise RuntimeError("identity state directory must be owned by the service account and mode 0700")

    tenant_path = Path(config["tenant_map"])
    tenant_map = _read_root_config(tenant_path)
    if any(not isinstance(k, str) or not k or not isinstance(v, str) or not v for k, v in tenant_map.items()):
        raise RuntimeError("tenant map must map non-empty principal IDs to tenant IDs")

    issuer = config["issuer"].rstrip("/")
    def resolve_tenant(claims):
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise RuntimeError("validated OIDC subject is missing")
        return tenant_map.get(issuer + "|" + subject, "")

    client_secret = _read_credential("oidc-client-secret", required=False)
    fernet_key = _read_credential("transaction-fernet-key", required=True)
    oidc = OIDCClient(
        OIDCConfig(
            issuer=issuer,
            client_id=config["client_id"],
            redirect_uri=config["redirect_uri"],
            client_secret=client_secret.decode("utf-8") if client_secret else None,
            allowed_algorithms=("RS256", "ES256", "PS256"),
        ),
        resolve_tenant,
    )
    sessions = SessionService(state_dir / "sessions.sqlite3")
    transactions = OIDCTransactionStore(state_dir / "transactions.sqlite3", fernet_key)
    return IdentityGateway(
        oidc, sessions, transactions,
        public_origin=config["public_origin"],
        post_login_path=config["post_login_path"],
    )


application = create_application()
