"""Production WSGI application factory for the SmithOS Identity Gateway.

All configuration and secret material is read at process startup. Tenant mapping
is an explicit local enrollment map, never a role/group/tenant claim from an IdP.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .authorization import IdentityAuthorizationMiddleware
from .gateway import IdentityGateway, OIDCTransactionStore
from .identity import IdentityAuthorizationService
from .lifecycle import IdentityLifecycleService
from .oidc import OIDCClient, OIDCConfig
from .scim import SCIMCredentialStore, SCIMDiscoveryAPI, SCIMGroupAPI, SCIMUserAPI
from .scim_audit_api import SCIMAuditAPI
from .scim_reconciliation_api import SCIMReconciliationAPI
from .scim_prometheus import SCIMPrometheusMetricsAPI
from .scim_operations_console import SCIMOperationsConsole
from .sessions import SessionService
from .scim_gateway import SCIMMountedApplication
from .fleet_api import FleetAdminAPI
from agent_os_fleet.service import DeviceFleetService
from agent_os_fleet.certificates import DeviceCertificateAuthority, DeviceCertificateVerifier
from agent_os_fleet.certificate_delivery_api import DeviceCertificateDeliveryAPI
from agent_os_fleet.inventory_api import FleetInventoryAPI
from agent_os_fleet.issuer_bundle_rollout import IssuerBundleRolloutStore
from agent_os_fleet.issuer_bundle_rollout_api import IssuerBundleRolloutAPI
from agent_os_fleet.issuer_bundle_delivery_api import IssuerBundleDeliveryAPI
from agent_os_fleet.issuer_trust import IssuerTrustStore
from .pkcs11_issuer_factory import create_pkcs11_issuer_signer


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



def _read_root_ca_certificate(path: Path) -> x509.Certificate:
    if path.is_symlink():
        raise RuntimeError("device CA certificate must not be a symlink")
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_mode & 0o022 or info.st_size < 1 or info.st_size > 65536):
        raise RuntimeError("device CA certificate must be a bounded root-owned regular file")
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except (ValueError, OSError) as exc:
        raise RuntimeError("device CA certificate is invalid") from exc


def create_application(*, certificate_signer=None):
    config_path = Path(os.environ.get("SMITHOS_IDENTITY_CONFIG", "/etc/smithos-identity/gateway.json"))
    config = _read_root_config(config_path)
    required = {
        "issuer", "client_id", "redirect_uri", "public_origin",
        "post_login_path", "state_directory", "tenant_map",
    }
    if not required.issubset(config) or set(config) - required - {"scim", "fleet"}:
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

    client_secret = _read_credential("oidc-client-secret", required=True)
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
    gateway = IdentityGateway(
        oidc, sessions, transactions,
        public_origin=config["public_origin"],
        post_login_path=config["post_login_path"],
    )
    scim_config = config.get("scim", {
        "enabled": False, "tenant_id": "disabled",
        "service_principal_id": "scim-provisioner", "role_mappings": {},
    })
    if not isinstance(scim_config, dict) or set(scim_config) != {
        "enabled", "tenant_id", "service_principal_id", "role_mappings"
    } or type(scim_config["enabled"]) is not bool:
        raise RuntimeError("SCIM configuration is invalid")
    scim_enabled = scim_config["enabled"]
    tenant_id = scim_config["tenant_id"]
    service_principal_id = scim_config["service_principal_id"]
    role_mappings = scim_config["role_mappings"]
    if scim_enabled:
        if (not isinstance(tenant_id, str) or not tenant_id
                or not isinstance(service_principal_id, str) or not service_principal_id):
            raise RuntimeError("SCIM tenant and service principal must be configured")
        if not isinstance(role_mappings, dict) or any(
            not isinstance(name, str) or not isinstance(role, str)
            for name, role in role_mappings.items()
        ):
            raise RuntimeError("SCIM role mappings must be a string-to-string object")

    fleet_config = config.get("fleet", {"enabled": False})
    if (not isinstance(fleet_config, dict)
            or set(fleet_config) - {"enabled", "certificate_authority_certificate", "issuer_bundle_directory", "pkcs11_issuer_config"}
            or "enabled" not in fleet_config or type(fleet_config["enabled"]) is not bool):
        raise RuntimeError("fleet configuration is invalid")
    fleet_enabled = fleet_config["enabled"]
    ca_certificate_path = fleet_config.get("certificate_authority_certificate")
    if ca_certificate_path is not None and (not isinstance(ca_certificate_path, str) or not ca_certificate_path):
        raise RuntimeError("fleet certificate_authority_certificate path is invalid")
    if not scim_enabled and not fleet_enabled:
        return gateway

    if scim_enabled:
        scim_secret = _read_credential("scim-bearer-token", required=True)
        scim_store = SCIMCredentialStore(state_dir / "scim.sqlite3")
        scim_store.provision(scim_secret.decode("ascii"), tenant_id)

        def authorize_scim_admin(context, permission):
            return (
                context.principal_id == service_principal_id
                and context.tenant_id == tenant_id
                and permission in {"identity.principals.manage", "identity.assignments.manage"}
            )
    else:
        def authorize_scim_admin(context, permission):
            return False

    identity = IdentityAuthorizationService(
        state_dir / "identity.sqlite3",
        admin_authorizer=authorize_scim_admin,
    )
    route_permissions = {}
    users = groups = discovery = audit_api = reconciliation_api = metrics_api = operations_console = None

    if scim_enabled:
        lifecycle = IdentityLifecycleService(identity, sessions)
        users = SCIMUserAPI(
            scim_store, identity, lifecycle,
            service_principal_id=service_principal_id,
        )
        groups = SCIMGroupAPI(
            scim_store, identity, role_mappings=role_mappings,
            service_principal_id=service_principal_id,
        )
        discovery = SCIMDiscoveryAPI()
        audit_api = SCIMAuditAPI(scim_store)
        reconciliation_api = SCIMReconciliationAPI(
            scim_store, sessions, public_origin=config["public_origin"],
        )
        metrics_secret = _read_credential("scim-metrics-token", required=False)
        metrics_api = (
            SCIMPrometheusMetricsAPI(scim_store, tenant_id, metrics_secret.decode("ascii"))
            if metrics_secret else None
        )
        operations_console = SCIMOperationsConsole()
        route_permissions.update({
            (method, SCIMAuditAPI.PATH): "scim.audit.read"
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE")
        })
        route_permissions.update({
            ("GET", SCIMReconciliationAPI.PATH): "scim.reconciliation.read",
            ("GET", SCIMReconciliationAPI.METRICS_PATH): "scim.reconciliation.read",
            ("POST", SCIMReconciliationAPI.PATH): "scim.reconciliation.manage",
        })

    fleet_api = None
    inventory_api = None
    issuer_rollout_api = None
    issuer_bundle_delivery_api = None
    certificate_delivery_api = None
    if fleet_enabled:
        fleet_service = DeviceFleetService(state_dir / "fleet.sqlite3")
        fleet_api = FleetAdminAPI(
            fleet_service, sessions=sessions, public_origin=config["public_origin"],
        )
        if ca_certificate_path is not None:
            ca_certificate = _read_root_ca_certificate(Path(ca_certificate_path))
            issuer_trust_store = IssuerTrustStore(
                state_dir / "issuer-trust.sqlite3",
                initial_issuer=ca_certificate,
            )
            pkcs11_issuer_config = fleet_config.get("pkcs11_issuer_config")
            if pkcs11_issuer_config is not None:
                if (not isinstance(pkcs11_issuer_config, str)
                        or not pkcs11_issuer_config.startswith("/etc/")):
                    raise RuntimeError("fleet pkcs11_issuer_config path is invalid")
                credentials_directory = os.environ.get("CREDENTIALS_DIRECTORY")
                if not credentials_directory:
                    raise RuntimeError("systemd issuer PIN credential is unavailable")
                configured_signer = create_pkcs11_issuer_signer(
                    config_path=Path(pkcs11_issuer_config),
                    pin_path=Path(credentials_directory) / "pkcs11-issuer-pin",
                    state_directory=state_dir / "pkcs11-issuer",
                    issuer_certificate=ca_certificate,
                )
                if certificate_signer is not None:
                    raise RuntimeError("certificate signer cannot be supplied alongside PKCS#11 issuer configuration")
                certificate_signer = configured_signer
            if certificate_signer is not None:
                signer_certificate = getattr(certificate_signer, "issuer_certificate", None)
                if (not isinstance(signer_certificate, x509.Certificate)
                        or signer_certificate.fingerprint(hashes.SHA256())
                        != ca_certificate.fingerprint(hashes.SHA256())):
                    raise RuntimeError("device CA signer does not match configured CA certificate")
                certificate_authority = DeviceCertificateAuthority(
                    state_dir / "certificates.sqlite3", fleet_service, certificate_signer,
                    issuer_trust_store=issuer_trust_store,
                )
                certificate_delivery_api = DeviceCertificateDeliveryAPI(certificate_authority)
            verifier = DeviceCertificateVerifier(
                state_dir / "certificates.sqlite3", fleet_service,
                issuer_trust_store=issuer_trust_store,
            )
            inventory_api = FleetInventoryAPI(fleet_service, verifier)
            rollout_store = IssuerBundleRolloutStore(state_dir / "issuer-bundle-rollouts.sqlite3")
            issuer_rollout_api = IssuerBundleRolloutAPI(rollout_store, verifier)
            bundle_directory = fleet_config.get("issuer_bundle_directory")
            if bundle_directory is not None:
                if not isinstance(bundle_directory, str) or not bundle_directory:
                    raise RuntimeError("fleet issuer_bundle_directory path is invalid")
                issuer_bundle_delivery_api = IssuerBundleDeliveryAPI(
                    rollout_store, verifier, Path(bundle_directory),
                )
        route_permissions.update(FleetAdminAPI.ADMIN_PERMISSIONS)

    mounted = SCIMMountedApplication(
        gateway, discovery, users, groups, audit_api,
        reconciliation_api, metrics_api, operations_console, fleet_api, inventory_api,
        issuer_rollout_api=issuer_rollout_api,
        certificate_delivery_api=certificate_delivery_api,
        issuer_bundle_delivery_api=issuer_bundle_delivery_api,
    )
    return IdentityAuthorizationMiddleware(
        mounted, sessions, identity, route_permissions,
    )


application = create_application()
