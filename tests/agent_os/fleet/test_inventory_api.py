import base64
import hashlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from agent_os_fleet.certificates import DeviceCertificateAuthority, DeviceCertificateVerifier
from agent_os_fleet.issuer_trust import IssuerTrustStore
from agent_os_fleet.issuer_bundle_rollout import IssuerBundleRolloutStore
from agent_os_fleet.issuer_bundle_rollout_api import IssuerBundleRolloutAPI
from agent_os_fleet.issuer_bundle_delivery_api import IssuerBundleDeliveryAPI
from agent_os_fleet.inventory_api import FleetInventoryAPI
from agent_os_fleet.service import DeviceFleetService, FleetAdminContext


class TestSigner:
    def __init__(self):
        self.key = ed25519.Ed25519PrivateKey.generate()
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Inventory Test CA")])
        self._certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before((now-timedelta(days=1)).replace(tzinfo=None))
            .not_valid_after((now+timedelta(days=3650)).replace(tzinfo=None))
            .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,
                key_encipherment=False,data_encipherment=False,key_agreement=False,
                key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
            .sign(self.key,algorithm=None))

    @property
    def issuer_certificate(self):
        return self._certificate

    def sign(self,builder):
        return builder.sign(self.key,algorithm=None)


class FleetInventoryAPITests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.now=datetime(2027,1,1,12,tzinfo=timezone.utc)
        self.fleet=DeviceFleetService(self.root/"fleet.sqlite3",clock=lambda:self.now)
        self.admin=FleetAdminContext("admin:alice","tenant-a",True,True)
        self.key=ed25519.Ed25519PrivateKey.generate()
        self.csr=x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"inventory-device")])
        ).sign(self.key,algorithm=None).public_bytes(serialization.Encoding.PEM).decode()
        self.grant=self.fleet.create_enrollment_grant(self.admin,platform="smithos-linux")
        challenge=self.fleet.begin_enrollment(
            self.grant,platform="smithos-linux",csr_pem=self.csr,agent_version="0.1.0"
        )
        challenge_bytes=base64.urlsafe_b64decode(
            challenge["challenge"]+"="*(-len(challenge["challenge"])%4))
        message=("SmithOS-Device-Enroll-v1:"+challenge["challenge_id"]+":"
            +hashlib.sha256(challenge_bytes).hexdigest()+":"+challenge["csr_thumbprint"]).encode()
        signature=base64.urlsafe_b64encode(self.key.sign(message)).rstrip(b"=").decode()
        self.device=self.fleet.complete_enrollment(
            self.grant,challenge_id=challenge["challenge_id"],signature=signature)
        self.signer=TestSigner()
        self.ca=DeviceCertificateAuthority(
            self.root/"certificates.sqlite3",self.fleet,self.signer,clock=lambda:self.now)
        self.certificate=self.ca.issue(self.device["device_id"])
        self.fleet.transition_device(self.admin,self.device["device_id"],"active")
        self.api=FleetInventoryAPI(self.fleet, self._verifier())
        self.rollout_store=IssuerBundleRolloutStore(self.root/"rollouts.sqlite3",clock=lambda:self.now)
        self.rollout_api=IssuerBundleRolloutAPI(self.rollout_store,self._verifier())

    def _verifier(self):
        from agent_os_fleet.certificates import DeviceCertificateVerifier
        return DeviceCertificateVerifier(
            self.root/"certificates.sqlite3",self.fleet,self.signer.issuer_certificate,
            clock=lambda:self.now)

    def tearDown(self):
        self.temp.cleanup()

    def request(self,snapshot,*,verified="SUCCESS",certificate=None,method="POST"):
        raw=json.dumps(snapshot).encode()
        environ={"REQUEST_METHOD":method,"PATH_INFO":FleetInventoryAPI.PATH,
            "CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),
            "HTTP_X_SMITHOS_CLIENT_VERIFY":verified}
        if certificate is not None:
            environ["HTTP_X_SMITHOS_CLIENT_CERT"]=quote(certificate,safe="")
        response={}
        def start(status,headers):
            response["status"]=int(status.split()[0])
            response["headers"]=dict(headers)
        response["body"]=b"".join(self.api(environ,start))
        return response

    def snapshot(self,sequence=1):
        return {"schema_version":"1.0","device_id":self.device["device_id"],
            "sequence":sequence,"collected_at":"2027-01-01T12:00:00Z",
            "agent_version":"0.1.0","platform":"smithos-linux",
            "hardware":{"architecture":"x86_64","logical_cpu_count":8},
            "software":{"os_release":"SmithOS"}}

    def test_valid_mtls_certificate_ingests_inventory(self):
        response=self.request(self.snapshot(),certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],204)
        with self.fleet._connect() as db:
            row=db.execute("SELECT inventory_sequence FROM fleet_devices WHERE device_id=?",
                           (self.device["device_id"],)).fetchone()
        self.assertEqual(row["inventory_sequence"],1)

    def test_inventory_api_enforces_live_issuer_trust_store_state(self):
        trust = IssuerTrustStore(
            self.root / "issuer-trust.sqlite3",
            initial_issuer=self.signer.issuer_certificate,
            clock=lambda: self.now,
        )
        verifier = DeviceCertificateVerifier(
            self.root / "certificates.sqlite3", self.fleet,
            issuer_trust_store=trust, clock=lambda: self.now,
        )
        self.api = FleetInventoryAPI(self.fleet, verifier)
        accepted = self.request(
            self.snapshot(), certificate=self.certificate.certificate_pem
        )
        self.assertEqual(accepted["status"], 204)
        fingerprint = self.signer.issuer_certificate.fingerprint(hashes.SHA256()).hex()
        trust.compromise(
            fingerprint, actor="incident-commander",
            reason="issuer private key compromise",
        )
        denied = self.request(
            self.snapshot(sequence=2), certificate=self.certificate.certificate_pem
        )
        self.assertEqual(denied["status"], 403)

    def rollout_request(self, rollout_id, body, *, verified="SUCCESS", certificate=None, method="POST"):
        raw=json.dumps(body).encode()
        environ={"REQUEST_METHOD":method,
            "PATH_INFO":IssuerBundleRolloutAPI.PREFIX+rollout_id+"/report",
            "CONTENT_LENGTH":str(len(raw)),"wsgi.input":io.BytesIO(raw),
            "HTTP_X_SMITHOS_CLIENT_VERIFY":verified}
        if certificate is not None:
            environ["HTTP_X_SMITHOS_CLIENT_CERT"]=quote(certificate,safe="")
        response={}
        def start(status,headers):
            response["status"]=int(status.split()[0])
        response["body"]=b"".join(self.rollout_api(environ,start))
        return response

    def pending_request(self, *, verified="SUCCESS", certificate=None, method="GET"):
        environ={"REQUEST_METHOD":method,
            "PATH_INFO":IssuerBundleRolloutAPI.PREFIX+"pending",
            "HTTP_X_SMITHOS_CLIENT_VERIFY":verified}
        if certificate is not None:
            environ["HTTP_X_SMITHOS_CLIENT_CERT"]=quote(certificate,safe="")
        response={}
        def start(status,headers):
            response["status"]=int(status.split()[0])
            response["headers"]=dict(headers)
        response["body"]=b"".join(self.rollout_api(environ,start))
        return response

    def test_pending_rollout_list_is_mtls_authenticated_and_device_scoped(self):
        digest="d"*64
        rollout=self.rollout_store.create(digest,[self.device["device_id"],"another-device"],actor="security-admin")
        denied=self.pending_request(verified="NONE",certificate=self.certificate.certificate_pem)
        self.assertEqual(denied["status"],403)
        response=self.pending_request(certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],200)
        payload=json.loads(response["body"])
        self.assertEqual(len(payload["assignments"]),1)
        self.assertEqual(payload["assignments"][0]["rollout_id"],rollout)
        self.assertEqual(payload["assignments"][0]["bundle_sha256"],digest)

    def delivery_request(self, rollout_id, *, verified="SUCCESS", certificate=None, method="GET"):
        environ={"REQUEST_METHOD":method,
            "PATH_INFO":IssuerBundleRolloutAPI.PREFIX+rollout_id+"/bundle",
            "HTTP_X_SMITHOS_CLIENT_VERIFY":verified}
        if certificate is not None:
            environ["HTTP_X_SMITHOS_CLIENT_CERT"]=quote(certificate,safe="")
        response={}
        def start(status,headers):
            response["status"]=int(status.split()[0])
            response["headers"]=dict(headers)
        response["body"]=b"".join(self.delivery_api(environ,start))
        return response

    def test_bundle_delivery_is_mtls_authenticated_target_scoped_and_digest_pinned(self):
        bundle=self.signer.issuer_certificate.public_bytes(serialization.Encoding.PEM)
        digest=hashlib.sha256(bundle).hexdigest()
        directory=self.root/"issuer-bundles"
        directory.mkdir(mode=0o700)
        (directory/(digest+".pem")).write_bytes(bundle)
        self.delivery_api=IssuerBundleDeliveryAPI(self.rollout_store,self._verifier(),directory)
        rollout=self.rollout_store.create(digest,[self.device["device_id"]],actor="security-admin")
        denied=self.delivery_request(rollout,verified="NONE",certificate=self.certificate.certificate_pem)
        self.assertEqual(denied["status"],403)
        delivered=self.delivery_request(rollout,certificate=self.certificate.certificate_pem)
        self.assertEqual(delivered["status"],200)
        self.assertEqual(delivered["body"],bundle)
        self.assertEqual(delivered["headers"]["Cache-Control"],"no-store")

    def test_bundle_delivery_rejects_digest_tampering_and_unassigned_gateway(self):
        bundle=b"not-a-valid-issuer-bundle\n"
        digest=hashlib.sha256(bundle).hexdigest()
        directory=self.root/"issuer-bundles-tampered"
        directory.mkdir(mode=0o700)
        (directory/(digest+".pem")).write_bytes(bundle+b"tampered")
        self.delivery_api=IssuerBundleDeliveryAPI(self.rollout_store,self._verifier(),directory)
        rollout=self.rollout_store.create(digest,["other-gateway"],actor="security-admin")
        response=self.delivery_request(rollout,certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],403)
        rollout2=self.rollout_store.create(digest,[self.device["device_id"]],actor="security-admin")
        response=self.delivery_request(rollout2,certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],403)
    def test_rollout_report_identity_comes_from_verified_device_certificate(self):
        digest="a"*64
        rollout=self.rollout_store.create(digest,[self.device["device_id"]],actor="security-admin")
        response=self.rollout_request(rollout,{"observed_sha256":digest,"nginx_reloaded":True},certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],200)
        payload=json.loads(response["body"])
        self.assertEqual(payload["gateway_identity"],self.device["device_id"])
        self.assertEqual(payload["state"],"reloaded")
        self.assertTrue(self.rollout_store.get_rollout(rollout)["summary"]["converged"])

    def test_rollout_report_rejects_unverified_or_self_asserted_gateway_identity(self):
        digest="b"*64
        rollout=self.rollout_store.create(digest,[self.device["device_id"]],actor="security-admin")
        denied=self.rollout_request(rollout,{"observed_sha256":digest,"nginx_reloaded":True},verified="NONE",certificate=self.certificate.certificate_pem)
        self.assertEqual(denied["status"],403)
        forged=self.rollout_request(rollout,{"gateway_identity":self.device["device_id"],"observed_sha256":digest,"nginx_reloaded":True},certificate=self.certificate.certificate_pem)
        self.assertEqual(forged["status"],400)
        self.assertEqual(self.rollout_store.get_rollout(rollout)["summary"]["pending"],1)

    def test_rollout_report_rejects_unassigned_verified_gateway(self):
        rollout=self.rollout_store.create("c"*64,["another-gateway"],actor="security-admin")
        response=self.rollout_request(rollout,{"observed_sha256":"c"*64,"nginx_reloaded":True},certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],403)
    def test_client_certificate_header_without_tls_verification_is_rejected(self):
        response=self.request(self.snapshot(),verified="NONE",
                              certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],403)

    def test_missing_certificate_is_rejected(self):
        self.assertEqual(self.request(self.snapshot())["status"],403)

    def test_revoked_certificate_is_rejected(self):
        self.ca.revoke(self.certificate.fingerprint_sha256,reason="key_compromise")
        response=self.request(self.snapshot(),certificate=self.certificate.certificate_pem)
        self.assertEqual(response["status"],403)

    def test_inventory_sequence_replay_is_rejected(self):
        self.assertEqual(self.request(self.snapshot(),certificate=self.certificate.certificate_pem)["status"],204)
        self.assertEqual(self.request(self.snapshot(),certificate=self.certificate.certificate_pem)["status"],403)

    def test_method_is_restricted(self):
        self.assertEqual(self.request(self.snapshot(),method="GET")["status"],405)


if __name__=="__main__":
    unittest.main()
