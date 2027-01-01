"""Tests for signed issuer bundle deployment and gateway acknowledgements."""
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import io
import json
from pathlib import Path
from urllib.parse import quote
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.issuer_deployment import IssuerDeploymentController
from agent_os_fleet.issuer_bundle_agent import IssuerBundleAgent, IssuerBundleDeploymentAPI, DeploymentError


class LocalAuthenticatedTransport:
    """Test transport; production transport must enforce mutual TLS peer pins."""
    def __init__(self, node_id, agent, expected_fingerprint):
        self.node_id = node_id
        self.agent = agent
        self.expected_fingerprint = expected_fingerprint

    def deploy(self, *, endpoint, expected_peer_sha256, manifest, signature, bundle):
        if expected_peer_sha256 != self.expected_fingerprint or not endpoint.startswith("https://"):
            raise RuntimeError("peer authentication failed")
        result = self.agent.apply(manifest, signature, bundle)
        return {"peer_node_id": self.node_id, "node_id": self.node_id, **result}


class IssuerDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.now = int(datetime.now(timezone.utc).timestamp())
        self.signing_key = ed25519.Ed25519PrivateKey.generate()
        self.root_key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SmithOS Deployment Test Root")])
        self.root_certificate = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.root_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.fromtimestamp(self.now - 3600, timezone.utc).replace(tzinfo=None))
            .not_valid_after(datetime.fromtimestamp(self.now + 86400, timezone.utc).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=None, decipher_only=None,
            ), critical=True).sign(self.root_key, algorithm=None)
        )
        self.bundle = self.root_certificate.public_bytes(serialization.Encoding.PEM)
        self.bundle_path = self.root / "issuer-bundle.pem"
        self.bundle_path.write_bytes(self.bundle)
        self.bundle_path.chmod(0o644)
        self.controller = IssuerDeploymentController(
            self.root / "controller" / "deployment.sqlite3",
            self.signing_key, clock=lambda: datetime.fromtimestamp(self.now, timezone.utc),
        )
        self.node_cert_fp = "a" * 64
        self.controller.register_node("gateway-01", "https://gateway-01.example:9443",
                                       self.node_cert_fp)
        (self.root / "gateway-state").mkdir(mode=0o700)
        (self.root / "nginx").mkdir(mode=0o700)
        self.agent = IssuerBundleAgent(
            controller_public_key=self.signing_key.public_key(),
            bundle_path=self.root / "nginx" / "device-issuer-bundle.pem",
            state_database=self.root / "gateway-state" / "applied.sqlite3",
            clock=lambda: self.now,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_signed_rollout_installs_and_records_authenticated_ack(self):
        rollout = self.controller.create_rollout(self.bundle_path)
        rollout = self.controller.load_rollout(rollout["rollout_id"])
        transport = LocalAuthenticatedTransport("gateway-01", self.agent, self.node_cert_fp)
        with patch("agent_os_fleet.issuer_bundle_agent.subprocess.run") as run:
            result = self.controller.dispatch(rollout, transport)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["nodes"][0]["status"], "acknowledged")
        self.assertEqual(result["nodes"][0]["installed_sha256"], hashlib.sha256(self.bundle).hexdigest())
        self.assertEqual((self.root / "nginx" / "device-issuer-bundle.pem").read_bytes(), self.bundle)
        self.assertEqual(run.call_count, 2)

    def test_controller_refuses_modified_rollout_payload(self):
        rollout = self.controller.create_rollout(self.bundle_path)
        altered = dict(rollout)
        altered["bundle"] = b"attacker substituted bundle"
        transport = LocalAuthenticatedTransport("gateway-01", self.agent, self.node_cert_fp)
        with self.assertRaisesRegex(DeploymentError, "rollout_payload_mismatch"):
            self.controller.dispatch(altered, transport)

    def test_agent_rejects_tampered_signature_and_stale_generation(self):
        first = self.controller.create_rollout(self.bundle_path)
        bad_signature = bytes([first["signature"][0] ^ 1]) + first["signature"][1:]
        with self.assertRaisesRegex(DeploymentError, "manifest_signature_invalid"):
            self.agent.apply(first["manifest"], bad_signature, self.bundle)
        second = self.controller.create_rollout(self.bundle_path)
        with patch("agent_os_fleet.issuer_bundle_agent.subprocess.run"):
            self.agent.apply(second["manifest"], second["signature"], self.bundle)
        with self.assertRaisesRegex(DeploymentError, "stale_rollout_generation"):
            self.agent.apply(first["manifest"], first["signature"], self.bundle)

    def test_same_signed_generation_repairs_locally_altered_bundle(self):
        rollout = self.controller.create_rollout(self.bundle_path)
        target = self.root / "nginx" / "device-issuer-bundle.pem"
        with patch("agent_os_fleet.issuer_bundle_agent.subprocess.run"):
            self.agent.apply(rollout["manifest"], rollout["signature"], self.bundle)
            target.write_bytes(b"tampered local bundle")
            repaired = self.agent.apply(rollout["manifest"], rollout["signature"], self.bundle)
        self.assertEqual(repaired["status"], "installed")
        self.assertEqual(target.read_bytes(), self.bundle)

    def test_failed_reload_restores_previous_bundle_and_does_not_ack(self):
        old = b"previous trusted bundle"
        target = self.root / "nginx" / "device-issuer-bundle.pem"
        target.write_bytes(old)
        rollout = self.controller.create_rollout(self.bundle_path)
        with patch("agent_os_fleet.issuer_bundle_agent.subprocess.run", side_effect=RuntimeError("reload failed")):
            with self.assertRaisesRegex(DeploymentError, "nginx_validation_or_reload_failed"):
                self.agent.apply(rollout["manifest"], rollout["signature"], self.bundle)
        self.assertEqual(target.read_bytes(), old)
        result = self.controller.status(rollout["rollout_id"])
        self.assertEqual(result["nodes"][0]["status"], "pending")

    def test_mtls_gateway_api_requires_pinned_controller_certificate(self):
        controller_certificate = self.root_certificate
        api = IssuerBundleDeploymentAPI(
            self.agent,
            controller_certificate_sha256=controller_certificate.fingerprint(
                hashes.SHA256()
            ).hex(),
        )
        rollout = self.controller.create_rollout(self.bundle_path)
        body = json.dumps({
            "manifest": base64.b64encode(rollout["manifest"]).decode("ascii"),
            "signature": base64.b64encode(rollout["signature"]).decode("ascii"),
            "bundle": base64.b64encode(self.bundle).decode("ascii"),
        }).encode("utf-8")
        environ = {
            "REQUEST_METHOD": "POST", "PATH_INFO": api.PATH,
            "HTTP_X_SSL_CLIENT_VERIFY": "SUCCESS",
            "HTTP_X_SSL_CLIENT_CERT": quote(
                controller_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                safe="",
            ),
            "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
            "smithos.gateway_node_id": "gateway-01",
        }
        response = {}
        def start(status, headers):
            response["status"] = status
        with patch("agent_os_fleet.issuer_bundle_agent.subprocess.run"):
            result = api(environ, start)
        self.assertTrue(response["status"].startswith("200"))
        payload = json.loads(b"".join(result))
        self.assertEqual(payload["node_id"], "gateway-01")
        self.assertEqual(payload["status"], "installed")

    def test_controller_rejects_non_https_or_unpinned_nodes(self):
        with self.assertRaisesRegex(DeploymentError, "must_be_https"):
            self.controller.register_node("bad-node", "http://gateway.example", self.node_cert_fp)
        with self.assertRaisesRegex(DeploymentError, "fingerprint_invalid"):
            self.controller.register_node("bad-node", "https://gateway.example", "not-a-fingerprint")


if __name__ == "__main__":
    unittest.main()
