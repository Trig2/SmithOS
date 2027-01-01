import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from agent_os.fleet.agent_os_fleet.issuer_trust_snapshot import (
    IssuerTrustSnapshotError, publish_snapshot,
)


def make_root():
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Snapshot test CA")])
    now=datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,key_agreement=False,
            key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
        .sign(key,hashes.SHA256()))


class IssuerTrustSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.source=self.root/"source.sqlite3"
        cert=make_root()
        self.pem=cert.public_bytes(serialization.Encoding.PEM).decode()
        self.fp=cert.fingerprint(hashes.SHA256()).hex()
        with sqlite3.connect(self.source) as db:
            db.execute("""CREATE TABLE ca_issuers (
                fingerprint TEXT, certificate_pem TEXT, subject_rfc4514 TEXT,
                state TEXT, staged_at TEXT, activated_at TEXT, retired_at TEXT,
                compromised_at TEXT, updated_at TEXT)""")
            db.execute("INSERT INTO ca_issuers VALUES (?,?,?,?,?,?,?,?,?)",
                (self.fp,self.pem,cert.subject.rfc4514_string(),"active","now","now",None,None,"now"))
        self.source.chmod(0o600)
        self.destination=self.root/"snapshot.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_publishes_atomic_root_owned_snapshot_with_active_issuer(self):
        if os.geteuid()!=0:
            self.skipTest("publisher requires root-owned destination directory")
        digest=publish_snapshot(self.source,self.destination)
        self.assertEqual(len(digest),64)
        self.assertEqual(self.destination.stat().st_mode & 0o777,0o600)
        with sqlite3.connect(self.destination) as db:
            rows=db.execute("SELECT fingerprint,state FROM ca_issuers").fetchall()
            metadata=dict(db.execute("SELECT key,value FROM snapshot_metadata"))
        self.assertEqual(rows,[(self.fp,"active")])
        self.assertIn("generated_at",metadata)

    def test_refuses_source_symlink(self):
        link=self.root/"source-link.sqlite3"
        link.symlink_to(self.source)
        with self.assertRaisesRegex(IssuerTrustSnapshotError,"symlink"):
            publish_snapshot(link,self.destination)


if __name__=="__main__":
    unittest.main()
