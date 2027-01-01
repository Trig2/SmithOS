"""WSGI routing composition for the SmithOS SCIM and browser identity services."""

class SCIMMountedApplication:
    """Route SCIM resources and the separate enterprise audit API."""

    def __init__(self, gateway, discovery, users, groups, audit_api=None, reconciliation_api=None, metrics_api=None, operations_console=None, fleet_api=None, inventory_api=None, certificate_delivery_api=None, issuer_rollout_api=None, issuer_bundle_delivery_api=None):
        self.gateway = gateway
        self.discovery = discovery
        self.users = users
        self.groups = groups
        self.audit_api = audit_api
        self.reconciliation_api = reconciliation_api
        self.metrics_api = metrics_api
        self.operations_console = operations_console
        self.fleet_api = fleet_api
        self.inventory_api = inventory_api
        self.certificate_delivery_api = certificate_delivery_api
        self.issuer_rollout_api = issuer_rollout_api
        self.issuer_bundle_delivery_api = issuer_bundle_delivery_api

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if self.inventory_api is not None and path == "/fleet-mtls/v1/inventory":
            return self.inventory_api(environ, start_response)
        if self.issuer_bundle_delivery_api is not None and path.startswith("/fleet-mtls/v1/issuer-bundle-rollouts/") and path.endswith("/bundle"):
            return self.issuer_bundle_delivery_api(environ, start_response)
        if self.issuer_rollout_api is not None and path.startswith("/fleet-mtls/v1/issuer-bundle-rollouts/"):
            return self.issuer_rollout_api(environ, start_response)
        if self.certificate_delivery_api is not None and path in {
            "/fleet/v1/certificates/delivery/challenge",
            "/fleet/v1/certificates/delivery/complete",
        }:
            return self.certificate_delivery_api(environ, start_response)
        if self.fleet_api is not None and path in {
            "/fleet/v1/enrollment/challenge", "/fleet/v1/enrollment/complete",
            "/api/admin/fleet/devices", "/api/admin/fleet/device",
            "/api/admin/fleet/enrollment-grants", "/api/admin/fleet/device-lifecycle",
        }:
            return self.fleet_api(environ, start_response)
        if self.operations_console is not None and path == "/admin/identity/operations":
            return self.operations_console(environ, start_response)
        if self.audit_api is not None and path == "/api/admin/scim/audit":
            return self.audit_api(environ, start_response)
        if self.reconciliation_api is not None and path in {"/api/admin/scim/reconciliation", "/api/admin/scim/reconciliation/metrics"}:
            return self.reconciliation_api(environ, start_response)
        if self.metrics_api is not None and path == "/metrics/scim-reconciliation":
            return self.metrics_api(environ, start_response)
        if self.discovery is not None and (path in (
            "/scim/v2/ServiceProviderConfig",
            "/scim/v2/Schemas",
            "/scim/v2/ResourceTypes",
        ) or path.startswith("/scim/v2/Schemas/") or path.startswith("/scim/v2/ResourceTypes/")):
            return self.discovery(environ, start_response)
        if self.users is not None and (path == "/scim/v2/Users" or path.startswith("/scim/v2/Users/")):
            return self.users(environ, start_response)
        if self.groups is not None and (path == "/scim/v2/Groups" or path.startswith("/scim/v2/Groups/")):
            return self.groups(environ, start_response)
        return self.gateway(environ, start_response)
