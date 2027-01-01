"""WSGI routing composition for the SmithOS SCIM and browser identity services."""

class SCIMMountedApplication:
    """Route SCIM resources to the SCIM adapters; keep browser BFF routes separate."""

    def __init__(self, gateway, discovery, users, groups):
        self.gateway = gateway
        self.discovery = discovery
        self.users = users
        self.groups = groups

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")
        if path in (
            "/scim/v2/ServiceProviderConfig",
            "/scim/v2/Schemas",
            "/scim/v2/ResourceTypes",
        ) or path.startswith("/scim/v2/Schemas/") or path.startswith("/scim/v2/ResourceTypes/"):
            return self.discovery(environ, start_response)
        if path == "/scim/v2/Users" or path.startswith("/scim/v2/Users/"):
            return self.users(environ, start_response)
        if path == "/scim/v2/Groups" or path.startswith("/scim/v2/Groups/"):
            return self.groups(environ, start_response)
        return self.gateway(environ, start_response)

