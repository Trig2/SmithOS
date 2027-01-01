import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from agent_os_fleet.issuer_bundle_agent import IssuerBundleDeliveryAgent
from agent_os_fleet.issuer_bundle_installer import NginxIssuerBundleInstaller


def make_root():
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"SmithOS agent test issuer")])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
            key_encipherment=False,data_encipherment=False,key_agreement=False,
            key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
        .sign(key,hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


class FakeTransport:
    def __init__(self,bundle):
        self.bundle=bundle
        self.calls=[]
    def get_bytes(self,path,**kwargs):
        self.calls.append(("GET",path,kwargs))
        return self.bundle
    def get_json(self,path):
        self.calls.append(("GET_JSON",path,{}))
        return {"assignments": self.assignments if hasattr(self,"assignments") else []}
    def post(self,path,payload):
        self.calls.append(("POST",path,payload))
        return {"state":"failed" if payload.get("error_code") else "reloaded",
                "observed_sha256":payload.get("observed_sha256")}


class FakeRunner:
    def __init__(self):
        self.calls=[]
    def __call__(self,argv,**kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv,0)


class IssuerBundleDeliveryAgentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.nginx=self.root/"nginx"
        self.systemctl=self.root/"systemctl"
        for path in (self.nginx,self.systemctl):
            path.write_text("#!/bin/sh\\nexit 0\\n")
            path.chmod(0o700)
        self.runner=FakeRunner()
        self.installer=NginxIssuerBundleInstaller(
            self.root/"issuer-bundle.pem",nginx=self.nginx,
            systemctl=self.systemctl,runner=self.runner)

    def tearDown(self):
        self.temp.cleanup()

    def test_fetches_installs_and_reports_digest_after_reload(self):
        transport=FakeTransport(make_root())
        agent=IssuerBundleDeliveryAgent(transport,self.installer)
        rollout="00000000-0000-0000-0000-000000000001"
        result=agent.apply(rollout)
        self.assertEqual(result["state"],"reloaded")
        self.assertEqual(transport.calls[0][0],"GET")
        self.assertTrue(transport.calls[0][1].endswith("/bundle"))
        report=transport.calls[1]
        self.assertEqual(report[0],"POST")
        self.assertTrue(report[1].endswith("/report"))
        self.assertTrue(report[2]["nginx_reloaded"])
        self.assertEqual(report[2]["observed_sha256"],result["sha256"])
        self.assertEqual(len(self.runner.calls),2)

    def test_install_failure_is_reported_without_claiming_reload(self):
        transport=FakeTransport(b"invalid PEM")
        agent=IssuerBundleDeliveryAgent(transport,self.installer)
        result=agent.apply("00000000-0000-0000-0000-000000000002")
        self.assertEqual(result["state"],"failed")
        report=transport.calls[-1][2]
        self.assertFalse(report["nginx_reloaded"])
        self.assertIsNone(report["observed_sha256"])
        self.assertEqual(report["error_code"],"issuer_bundle_pem_invalid")
        self.assertEqual(self.runner.calls,[])

    def test_polls_and_processes_only_server_assigned_rollouts(self):
        bundle=make_root()
        transport=FakeTransport(bundle)
        digest,_=self.installer._validate_bundle(bundle)
        transport.assignments=[{
            "rollout_id":"00000000-0000-0000-0000-000000000003",
            "bundle_sha256":digest,"state":"pending"}]
        agent=IssuerBundleDeliveryAgent(transport,self.installer)
        results=agent.run_pending()
        self.assertEqual(len(results),1)
        self.assertEqual(results[0]["state"],"reloaded")
        self.assertEqual(transport.calls[0][0],"GET_JSON")
        self.assertEqual(transport.calls[1][0],"GET")

    def test_rejects_assignment_digest_mismatch_before_local_install(self):
        bundle=make_root()
        transport=FakeTransport(bundle)
        transport.assignments=[{
            "rollout_id":"00000000-0000-0000-0000-000000000004",
            "bundle_sha256":"0"*64,"state":"pending"}]
        agent=IssuerBundleDeliveryAgent(transport,self.installer)
        result=agent.run_pending()
        self.assertEqual(result[0]["state"],"failed")
        self.assertEqual(result[0]["error_code"],"bundle_digest_mismatch")
        self.assertEqual(self.runner.calls,[])
        self.assertEqual(transport.calls[-1][2]["error_code"],"bundle_digest_mismatch")

    def test_pinned_digest_works_with_privilege_separated_rpc_installer(self):
        # The production Unix-socket adapter intentionally exposes install()
        # only; certificate validation belongs to the root helper.
        bundle=b"opaque payload for privileged validation"
        digest=hashlib.sha256(bundle).hexdigest()
        transport=FakeTransport(bundle)
        transport.assignments=[{
            "rollout_id":"00000000-0000-0000-0000-000000000005",
            "bundle_sha256":digest,"state":"pending"}]

        class RPCInstaller:
            def install(self, value):
                self.received=value
                return {"state":"reloaded","sha256":hashlib.sha256(value).hexdigest()}

        installer=RPCInstaller()
        agent=IssuerBundleDeliveryAgent(transport,installer)
        result=agent.run_pending()
        self.assertEqual(result[0]["state"],"reloaded")
        self.assertEqual(installer.received,bundle)
        self.assertEqual(transport.calls[-1][2]["observed_sha256"],digest)

    def test_rejects_invalid_rollout_identifier_before_network(self):
        transport=FakeTransport(make_root())
        agent=IssuerBundleDeliveryAgent(transport,self.installer)
        with self.assertRaises(ValueError):
            agent.apply("../invalid")
        self.assertEqual(transport.calls,[])


if __name__=="__main__":
    unittest.main()
