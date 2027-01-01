"""Trusted orchestration for principal status and global session revocation."""
from __future__ import annotations

from .identity import AdminContext, IdentityAuthorizationService, IdentityAuthorizationError
from .sessions import SessionService


class IdentityLifecycleService:
    """Coordinate tenant-local principal status with opaque human sessions.

    Disabling a principal first changes the RBAC principal state. Every
    protected resource request is then denied by RBAC even if session
    revocation encounters a storage failure. Session revocation is performed
    immediately afterward as defence in depth. Re-enabling never restores
    previously revoked role assignments or sessions.
    """

    def __init__(
        self,
        identity: IdentityAuthorizationService,
        sessions: SessionService,
    ):
        if not isinstance(identity, IdentityAuthorizationService):
            raise ValueError("identity authorization service is required")
        if not isinstance(sessions, SessionService):
            raise ValueError("session service is required")
        self.identity = identity
        self.sessions = sessions

    def set_principal_status(
        self,
        context: AdminContext,
        principal_id: str,
        status: str,
    ) -> int:
        if status not in ("active", "disabled"):
            raise IdentityAuthorizationError("invalid_principal_status")
        # This call performs the trusted admin authorization and tenant-scoped
        # audit inside the identity service before any session operation.
        self.identity.set_principal_status(context, principal_id, status)
        if status == "disabled":
            return self.sessions.revoke_principal(
                tenant_id=context.tenant_id,
                principal_id=principal_id,
            )
        return 0
