"""Local-only synthetic chains. No Apple service, device identifier or persistent signing key."""
import datetime as dt
import io
import json
import os
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

import apple_evidence as apple
from service import Service


def key():
    return ec.generate_private_key(ec.SECP256R1())


def certificate(name, private, parent=None, issuer=None, ca=False, ext=None):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(parent.subject if parent else subject)
               .public_key(private.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    for suffix, data in (ext or {}).items():
        oid = x509.ObjectIdentifier("1.2.840.113635.100.8." + suffix)
        builder = builder.add_extension(x509.UnrecognizedExtension(oid, data), critical=False)
    return builder.sign(issuer or private, hashes.SHA256())


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


class TestService(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.signer, self.intermediate, self.device = key(), key(), key()
        self.root = certificate("Local test only", self.signer, ca=True)
        self.issuer = certificate("Fixture intermediate", self.intermediate, self.root, self.signer, True)
        self.policy = apple.Policy("ABCDEFGHIJ.com.example.fixture", "development", 3, "2")
        self.service = Service(self.folder / "verify.db", self.policy)
        self.raw = apple.point(self.device.public_key())
        self.key_id = apple.b64(apple.digest(self.raw))
        self.rp = apple.digest(self.policy.app_id.encode())
        self.extensions = cbor2.dumps({"apple_validation_category_01": 3, "apple_bundle_version_01": "2"})

    def fake_roots(self):
        for name in apple.FINGERPRINTS:
            f = self.folder / f"{name}.pem"
            f.write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        override = {name: self.root.fingerprint(hashes.SHA256()).hex() for name in apple.FINGERPRINTS}
        for ctx in (patch.object(apple, "ANCHORS", self.folder), patch.dict(apple.FINGERPRINTS, override)):
            ctx.start()
            self.addCleanup(ctx.stop)

    def receipt(self, certificate_bytes):
        signer = key()
        cert = certificate("Receipt", signer, self.issuer, self.intermediate)
        values = {2: self.policy.app_id.encode(), 3: certificate_bytes, 6: b"ATTEST",
                  12: dt.datetime.now(dt.timezone.utc).isoformat().encode()}
        payload = apple.Attributes([apple.Attribute({"type": n, "version": 1, "value": value})
                                    for n, value in values.items()]).dump()
        return (pkcs7.PKCS7SignatureBuilder().set_data(payload).add_signer(cert, signer, hashes.SHA256())
                .add_certificate(self.issuer).sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary]))

    def attestation(self, challenge):
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: self.raw[1:33], -3: self.raw[33:]})
        auth = (self.rp + b"\xc0" + bytes(4) + b"appattestdevelop" + b"\x00\x20" +
                apple.binary(self.key_id) + cose + self.extensions)
        nonce = apple.AppleNonce({"nonce": apple.digest(auth + apple.digest(challenge))}).dump()
        cert = certificate("Credential", self.device, self.issuer, self.intermediate, ext={"2": nonce})
        statement = {"x5c": [der(cert), der(self.issuer)], "receipt": self.receipt(der(cert))}
        return cbor2.dumps({"fmt": "apple-appattest", "attStmt": statement, "authData": auth})

    def signed(self, challenge, count, legacy=False):
        auth = self.rp + (b"\x00" if legacy else b"\x80") + count.to_bytes(4, "big")
        if not legacy:
            auth += self.extensions
        signature = self.device.sign(auth + apple.digest(challenge), ec.ECDSA(hashes.SHA256()))
        return cbor2.dumps({"authenticatorData": auth, "signature": signature})

    def challenge(self, purpose):
        request = {"requestID": str(uuid.uuid4()), "keyID": self.key_id}
        reply = self.service.process("challenge", request)
        self.assertEqual(reply["purpose"], purpose)
        return dict(request, challenge=reply["challenge"])

    def test_real_anchor_pins_and_untrusted_chain(self):
        for name in apple.FINGERPRINTS:
            apple.anchor(name)
        nonce = os.urandom(32)
        with self.assertRaises(apple.crypto.X509StoreContextError):
            apple.registration(self.policy, apple.binary(self.key_id), nonce, self.attestation(nonce), time.time())

    def test_registration_assertion_and_replay(self):
        self.fake_roots()
        request = self.challenge("register")
        request["proof"] = apple.b64(self.attestation(apple.binary(request["challenge"])))
        self.assertTrue(self.service.process("register", request)["verified"])
        with self.assertRaises(apple.InvalidEvidence):
            self.service.process("register", request)
        request = self.challenge("assert")
        request["proof"] = apple.b64(self.signed(apple.binary(request["challenge"]), 1))
        reply = self.service.process("assert", request)
        self.assertTrue(reply["verified"] and reply["extensions"] and reply["counter"] == 1)
        with self.assertRaises(apple.InvalidEvidence):
            self.service.process("assert", request)
        request = self.challenge("assert")
        request["proof"] = apple.b64(self.signed(apple.binary(request["challenge"]), 1))
        with self.assertRaisesRegex(apple.InvalidEvidence, "counter"):
            self.service.process("assert", request)

    def test_policy_expiry_and_mismatches(self):
        self.fake_roots()
        nonce = os.urandom(32)
        att = self.attestation(nonce)
        with self.assertRaisesRegex(apple.InvalidEvidence, "nonce"):
            apple.registration(self.policy, apple.binary(self.key_id), os.urandom(32), att, time.time())
        with self.assertRaisesRegex(apple.InvalidEvidence, "receipt time"):
            apple.registration(self.policy, apple.binary(self.key_id), nonce, att, time.time() + 400)
        with self.assertRaises(InvalidSignature):
            apple.assertion(self.policy, self.raw, 0, os.urandom(32), self.signed(nonce, 1))
        legacy = self.signed(nonce, 1, legacy=True)
        with self.assertRaises(apple.InvalidEvidence):
            apple.assertion(self.policy, self.raw, 0, nonce, legacy)
        allowed = apple.Policy(self.policy.app_id, "development", 3, "2", True)
        self.assertEqual(apple.assertion(allowed, self.raw, 0, nonce, legacy), (1, False))
        self.extensions = cbor2.dumps({"apple_validation_category_01": 3, "apple_bundle_version_01": "1"})
        with self.assertRaises(apple.InvalidEvidence):
            apple.assertion(allowed, self.raw, 0, nonce, self.signed(nonce, 2))
        request = self.challenge("register")
        request["proof"] = apple.b64(att)
        with patch("service.time.time", return_value=time.time() + 200), self.assertRaisesRegex(apple.InvalidEvidence, "expired"):
            self.service.process("register", request)

    def test_mdm_nonce_and_receipt(self):
        self.fake_roots()
        nonce = os.urandom(32)
        model = "iPad16,3"
        cert = certificate("Managed", self.device, self.issuer, self.intermediate,
                           ext={"11.1": nonce, "9.4": model.encode()})
        chain = [der(cert), der(self.issuer)]
        signer = key()
        result = apple.managed_receipt(chain, nonce, model, signer, int(time.time()))
        payload = apple.binary(result["EnvCheckReceipt"])
        signer.public_key().verify(apple.binary(result["EnvCheckSignature"]), payload, ec.ECDSA(hashes.SHA256()))
        self.assertEqual(json.loads(payload)["model"], model)
        with self.assertRaises(apple.InvalidEvidence):
            apple.managed_receipt(chain, os.urandom(32), model, signer, int(time.time()))
        with self.assertRaises(apple.InvalidEvidence):
            apple.managed_receipt(chain, nonce, "iPhone14,7", signer, int(time.time()))

    def test_transport_and_cbor(self):
        statuses = []
        body = json.dumps({"keyID": self.key_id, "requestID": str(uuid.uuid4())}).encode()
        for scheme in ["http", "https"]:
            environ = {"wsgi.url_scheme": scheme, "wsgi.input": io.BytesIO(body), "CONTENT_LENGTH": str(len(body)),
                       "CONTENT_TYPE": "application/json", "PATH_INFO": "/v1/challenge", "REQUEST_METHOD": "POST"}
            self.service(environ, lambda status, headers: statuses.append(status))
        self.assertEqual(statuses, ["400 Bad Request", "200 OK"])
        with self.assertRaises(apple.InvalidEvidence):
            apple.decode(cbor2.dumps({"ok": True}) + bytes(1))


if __name__ == "__main__":
    unittest.main()
