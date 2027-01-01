import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent_os_access.sessions import SessionError, SessionService


class SessionServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.now = 1_800_000_000
        self.service = SessionService(
            Path(self.tmp.name) / "sessions.sqlite3",
            ttl_seconds=600,
            clock=lambda: self.now,
        )
        self.identity = SimpleNamespace(
            principal_id="https://id.example|subject-1",
            tenant_id="tenant-a",
            issuer="https://id.example",
            subject="subject-1",
            authenticated_at=self.now - 30,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_and_authenticate_keeps_session_opaque(self):
        credentials = self.service.create(self.identity)
        session = self.service.authenticate(credentials.session_token)
        self.assertEqual(session.principal_id, self.identity.principal_id)
        self.assertEqual(session.tenant_id, "tenant-a")
        self.assertEqual(credentials.expires_at, self.now + 600)
        self.assertNotIn(credentials.session_token, repr(session))
        with self.assertRaises(SessionError):
            self.service.authenticate("not-a-session-token")

    def test_csrf_required_for_revoke(self):
        credentials = self.service.create(self.identity)
        with self.assertRaisesRegex(SessionError, "csrf_validation_failed"):
            self.service.revoke(credentials.session_token, csrf_token="x" * 40)
        self.service.revoke(credentials.session_token, csrf_token=credentials.csrf_token)
        with self.assertRaisesRegex(SessionError, "invalid_session"):
            self.service.authenticate(credentials.session_token)

    def test_rotation_revokes_old_token_and_preserves_identity(self):
        old = self.service.create(self.identity)
        new = self.service.rotate(old.session_token, csrf_token=old.csrf_token)
        with self.assertRaisesRegex(SessionError, "invalid_session"):
            self.service.authenticate(old.session_token)
        session = self.service.authenticate(new.session_token)
        self.assertEqual(session.principal_id, self.identity.principal_id)
        self.assertEqual(session.tenant_id, self.identity.tenant_id)
        self.assertNotEqual(old.session_token, new.session_token)
        with self.assertRaisesRegex(SessionError, "csrf_validation_failed"):
            self.service.rotate(new.session_token, csrf_token=old.csrf_token)

    def test_expired_session_is_rejected(self):
        credentials = self.service.create(self.identity)
        self.now += 601
        with self.assertRaisesRegex(SessionError, "invalid_session"):
            self.service.authenticate(credentials.session_token)

    def test_rejects_untrusted_shape(self):
        with self.assertRaisesRegex(SessionError, "invalid_authenticated_identity"):
            self.service.create({"principal_id": "caller-supplied"})


if __name__ == "__main__":
    unittest.main()
