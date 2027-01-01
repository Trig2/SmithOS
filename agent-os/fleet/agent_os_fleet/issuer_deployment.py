"""Signed, durable issuer-bundle rollout coordinator and pinned mTLS transport."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import base64
import ssl
import re
import secrets
import sqlite3
import stat
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class DeploymentError(Exception):
    pass


class IssuerDeploymentController:
    def __init__(self, database, signing_key: Ed25519PrivateKey, *, clock=lambda: datetime.now(timezone.utc)):
        if not isinstance(signing_key, Ed25519PrivateKey):
            raise ValueError("Ed25519 deployment signing key required")
        self.database = str(database)
        self.signing_key = signing_key
        self.clock = clock
        path = Path(self.database)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink():
            raise DeploymentError("deployment_database_must_not_be_symlink")
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise DeploymentError("deployment_directory_must_be_private")
        if path.exists():
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise DeploymentError("deployment_database_must_be_private")
        existed = path.exists()
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS gateway_nodes(
                    node_id TEXT PRIMARY KEY,
                    endpoint TEXT NOT NULL,
                    certificate_sha256 TEXT NOT NULL,
                    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                    registered_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS issuer_rollouts(
                    rollout_id TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL UNIQUE,
                    bundle_sha256 TEXT NOT NULL,
                    manifest BLOB NOT NULL,
                    signature BLOB NOT NULL,
                    bundle BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS issuer_rollout_nodes(
                    rollout_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    acknowledged_at TEXT,
                    installed_sha256 TEXT,
                    error_code TEXT,
                    PRIMARY KEY(rollout_id,node_id),
                    FOREIGN KEY(rollout_id) REFERENCES issuer_rollouts(rollout_id),
                    FOREIGN KEY(node_id) REFERENCES gateway_nodes(node_id)
                );
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_rollout_nodes_status ON issuer_rollout_nodes(rollout_id,status)")
        if not existed:
            os.chmod(self.database, 0o600)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @staticmethod
    def _node_id(value):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
            raise DeploymentError("gateway_node_id_invalid")
        return value

    def register_node(self, node_id, endpoint, certificate_sha256):
        node_id = self._node_id(node_id)
        parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        if (parsed is None or parsed.scheme != "https" or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ("", "/") or len(endpoint) > 2048
                or any(c in endpoint for c in "\\r\\n")):
            raise DeploymentError("gateway_endpoint_must_be_https")
        if not isinstance(certificate_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", certificate_sha256):
            raise DeploymentError("gateway_certificate_fingerprint_invalid")
        now = self.clock().astimezone(timezone.utc).isoformat()
        with self._connect() as db:
            db.execute("""INSERT INTO gateway_nodes VALUES(?,?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET endpoint=excluded.endpoint,
                certificate_sha256=excluded.certificate_sha256,enabled=1""",
                (node_id, endpoint, certificate_sha256, 1, now))

    def disable_node(self, node_id):
        with self._connect() as db:
            db.execute("UPDATE gateway_nodes SET enabled=0 WHERE node_id=?", (self._node_id(node_id),))

    def create_rollout(self, bundle_path, *, ttl_seconds=900):
        if not 60 <= ttl_seconds <= 3600:
            raise DeploymentError("rollout_ttl_invalid")
        path = Path(bundle_path)
        if path.is_symlink() or not path.is_file():
            raise DeploymentError("issuer_bundle_unavailable")
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise DeploymentError("issuer_bundle_permissions_invalid")
        bundle = path.read_bytes()
        if not 1 <= len(bundle) <= 1024 * 1024 or b"-----BEGIN CERTIFICATE-----" not in bundle:
            raise DeploymentError("issuer_bundle_invalid")
        digest = hashlib.sha256(bundle).hexdigest()
        now = self.clock().astimezone(timezone.utc)
        expires = int(now.timestamp()) + ttl_seconds
        rollout_id = str(uuid.uuid4())
        with self._connect() as db:
            nodes = db.execute("SELECT node_id FROM gateway_nodes WHERE enabled=1 ORDER BY node_id").fetchall()
            if not nodes:
                raise DeploymentError("no_enabled_gateway_nodes")
            generation = db.execute("SELECT COALESCE(MAX(generation),0)+1 FROM issuer_rollouts").fetchone()[0]
            manifest_obj = {
                "schema": 1, "rollout_id": rollout_id, "generation": generation,
                "bundle_sha256": digest, "bundle_size": len(bundle),
                "created_at": int(now.timestamp()), "expires_at": expires,
            }
            manifest = canonical_json(manifest_obj)
            signature = self.signing_key.sign(manifest)
            db.execute("INSERT INTO issuer_rollouts VALUES(?,?,?,?,?,?,?,?)",
                (rollout_id, generation, digest, manifest, signature, bundle, now.isoformat(), "pending"))
            db.executemany("INSERT INTO issuer_rollout_nodes(rollout_id,node_id,status) VALUES(?,?,?)",
                [(rollout_id, row["node_id"], "pending") for row in nodes])
        return {"rollout_id": rollout_id, "generation": generation,
                "manifest": manifest, "signature": signature, "bundle": bundle}

    def load_rollout(self, rollout_id):
        """Recover a pending rollout and its signed payload after controller restart."""
        with self._connect() as db:
            row = db.execute(
                "SELECT manifest,signature,bundle FROM issuer_rollouts WHERE rollout_id=?",
                (rollout_id,),
            ).fetchone()
        if not row:
            raise DeploymentError("rollout_not_found")
        return {"rollout_id": rollout_id, "manifest": bytes(row["manifest"]),
                "signature": bytes(row["signature"]), "bundle": bytes(row["bundle"])}

    def dispatch(self, rollout, transport):
        """Dispatch to registered nodes; transport must provide authenticated mTLS."""
        try:
            manifest = json.loads(rollout["manifest"])
            rollout_id = manifest["rollout_id"]
            persisted = self.load_rollout(rollout_id)
            if (rollout["manifest"] != persisted["manifest"]
                    or rollout["signature"] != persisted["signature"]
                    or rollout["bundle"] != persisted["bundle"]
                    or hashlib.sha256(rollout["bundle"]).hexdigest() != manifest["bundle_sha256"]):
                raise DeploymentError("rollout_payload_mismatch")
        except DeploymentError:
            raise
        except Exception as exc:
            raise DeploymentError("rollout_manifest_invalid") from exc
        with self._connect() as db:
            targets = db.execute("""SELECT n.node_id,n.endpoint,n.certificate_sha256
                FROM issuer_rollout_nodes r JOIN gateway_nodes n USING(node_id)
                WHERE r.rollout_id=? AND r.status IN ('pending','failed') AND n.enabled=1
                ORDER BY n.node_id""", (rollout_id,)).fetchall()
        for node in targets:
            try:
                response = transport.deploy(
                    endpoint=node["endpoint"], expected_peer_sha256=node["certificate_sha256"],
                    manifest=rollout["manifest"], signature=rollout["signature"],
                    bundle=rollout["bundle"],
                )
                if (not isinstance(response, dict)
                        or response.get("peer_node_id") != node["node_id"]
                        or response.get("node_id") != node["node_id"]
                        or response.get("rollout_id") != rollout_id
                        or response.get("generation") != manifest["generation"]
                        or response.get("status") != "installed"
                        or response.get("bundle_sha256") != manifest["bundle_sha256"]):
                    raise DeploymentError("gateway_acknowledgement_invalid")
                with self._connect() as db:
                    db.execute("""UPDATE issuer_rollout_nodes SET status='acknowledged',
                        acknowledged_at=?,installed_sha256=?,error_code=NULL
                        WHERE rollout_id=? AND node_id=?""",
                        (self.clock().astimezone(timezone.utc).isoformat(),
                         response["bundle_sha256"], rollout_id, node["node_id"]))
            except Exception as exc:
                code = str(exc)[:128] if isinstance(exc, DeploymentError) else "transport_or_agent_failure"
                with self._connect() as db:
                    db.execute("""UPDATE issuer_rollout_nodes SET status='failed',error_code=?
                        WHERE rollout_id=? AND node_id=?""", (code, rollout_id, node["node_id"]))
        with self._connect() as db:
            counts = dict(db.execute("""SELECT status,COUNT(*) FROM issuer_rollout_nodes
                WHERE rollout_id=? GROUP BY status""", (rollout_id,)).fetchall())
            total = sum(counts.values())
            status = "complete" if counts.get("acknowledged", 0) == total else (
                "partial" if counts.get("acknowledged", 0) else "failed")
            db.execute("UPDATE issuer_rollouts SET status=? WHERE rollout_id=?", (status, rollout_id))
        return self.status(rollout_id)

    def status(self, rollout_id):
        with self._connect() as db:
            rollout = db.execute("SELECT generation,bundle_sha256,status FROM issuer_rollouts WHERE rollout_id=?",
                                 (rollout_id,)).fetchone()
            if not rollout:
                raise DeploymentError("rollout_not_found")
            nodes = db.execute("""SELECT node_id,status,acknowledged_at,installed_sha256,error_code
                FROM issuer_rollout_nodes WHERE rollout_id=? ORDER BY node_id""", (rollout_id,)).fetchall()
        return {"rollout_id": rollout_id, **dict(rollout),
                "nodes": [dict(row) for row in nodes]}


class HTTPSIssuerDeploymentTransport:
    """Pinned mutual-TLS transport to a Gateway deployment agent.

    The peer certificate SHA-256 is checked after TLS chain/hostname validation.
    Client certificate and key are provisioned separately by the deployment
    system; neither is stored in the rollout database.
    """
    def __init__(self, *, ca_file, client_certificate, client_private_key, timeout=15):
        self.context = ssl.create_default_context(cafile=str(ca_file))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(str(client_certificate), str(client_private_key))
        if not 2 <= timeout <= 60:
            raise ValueError("deployment transport timeout invalid")
        self.timeout = timeout

    def deploy(self, *, endpoint, expected_peer_sha256, manifest, signature, bundle):
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ("", "/")):
            raise DeploymentError("gateway_endpoint_invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_peer_sha256 or ""):
            raise DeploymentError("gateway_peer_pin_invalid")
        connection = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 443, context=self.context, timeout=self.timeout
        )
        try:
            connection.connect()
            peer = connection.sock.getpeercert(binary_form=True)
            actual = hashlib.sha256(peer).hexdigest()
            if not secrets.compare_digest(actual, expected_peer_sha256):
                raise DeploymentError("gateway_peer_fingerprint_mismatch")
            payload = canonical_json({
                "manifest": base64.b64encode(manifest).decode("ascii"),
                "signature": base64.b64encode(signature).decode("ascii"),
                "bundle": base64.b64encode(bundle).decode("ascii"),
            })
            connection.request("POST", "/internal/v1/issuer-bundle", body=payload,
                               headers={"Content-Type":"application/json",
                                        "Content-Length":str(len(payload)),
                                        "Connection":"close"})
            response = connection.getresponse()
            if response.status != 200:
                raise DeploymentError("gateway_deployment_rejected")
            raw = response.read(8193)
            if len(raw) > 8192:
                raise DeploymentError("gateway_acknowledgement_too_large")
            try:
                result = json.loads(raw)
            except (UnicodeError, ValueError) as exc:
                raise DeploymentError("gateway_acknowledgement_invalid") from exc
            if not isinstance(result, dict):
                raise DeploymentError("gateway_acknowledgement_invalid")
            # The peer identity is bound to the enrolled pin by the verified
            # TLS socket, not by a caller-controlled response field.
            result["peer_node_id"] = result.get("node_id")
            return result
        finally:
            connection.close()
