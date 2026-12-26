"""Offline verification helpers for App Attest and DeviceInformation attestations.

Inputs must come from an authenticated client or a management service. This module
does not query Apple, collect serial numbers or issue device management commands.
"""
import base64
import datetime as dt
import hashlib
import hmac
import io
import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import cbor2
from asn1crypto import core
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import crypto

ANCHORS = Path(__file__).resolve().parent / "anchors"
FINGERPRINTS = {
    "App": "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932",
    "Enterprise": "ccf59ef8fcb3017d97f8b5fa6fa90e7a3f9283f76b55ac6cf6eda8b8b949f05b",
    "Receipt": "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179",
}


class InvalidEvidence(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise InvalidEvidence(reason)


def digest(data):
    return hashlib.sha256(data).digest()


def b64(data):
    return base64.b64encode(data).decode("ascii")


def binary(text, length=None):
    require(type(text) is str and 0 < len(text) <= 100000, "encoded data")
    result = base64.b64decode(text, validate=True)
    require(b64(result) == text and (length is None or len(result) == length), "binary length")
    return result


def anchor(name):
    cert = x509.load_pem_x509_certificate((ANCHORS / f"{name}.pem").read_bytes())
    require(cert.fingerprint(hashes.SHA256()).hex() == FINGERPRINTS[name], "unexpected trust anchor")
    return cert


def leaf_certificate(chain, authority):
    require(isinstance(chain, list) and 2 <= len(chain) <= 4 and
            all(type(item) is bytes and 1 <= len(item) <= 16000 for item in chain), "certificate chain")
    certs = [x509.load_der_x509_certificate(item) for item in chain]
    store = crypto.X509Store()
    store.add_cert(crypto.X509.from_cryptography(anchor(authority)))
    crypto.X509StoreContext(store, crypto.X509.from_cryptography(certs[0]),
                            [crypto.X509.from_cryptography(c) for c in certs[1:]]).verify_certificate()
    require(not certs[0].extensions.get_extension_for_class(x509.BasicConstraints).value.ca, "expected a leaf")
    return certs[0]


def raw_extension(cert, suffix):
    oid = x509.ObjectIdentifier("1.2.840.113635.100.8." + suffix)
    return cert.extensions.get_extension_for_oid(oid).value.value


def point(key):
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1), "expected P-256")
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class AppleNonce(core.Sequence):
    _fields = [("nonce", core.OctetString, {"explicit": 1})]


class Attribute(core.Sequence):
    _fields = [("type", core.Integer), ("version", core.Integer), ("value", core.OctetString)]


class Attributes(core.SetOf):
    _child_spec = Attribute


def verify_receipt(receipt, app_id, public_key, now):
    """Validate the registration receipt. No paid fraud-risk API or refresh is used."""
    anchor("Receipt")
    require(type(receipt) is bytes and 0 < len(receipt) <= 65536, "receipt")
    signed = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                             "-CAfile", str(ANCHORS / "Receipt.pem"), "-no-CApath", "-no-CAstore",
                             "-purpose", "any"], input=receipt, capture_output=True, timeout=5)
    require(signed.returncode == 0, "CMS signature or chain")
    fields = {}
    for item in Attributes.load(signed.stdout, strict=True):
        type_id = item["type"].native
        require(type_id not in fields, "duplicate receipt field")
        fields[type_id] = item["value"].native
    require(fields[2] == app_id.encode() and fields[6] == b"ATTEST", "receipt app or type")
    created = dt.datetime.fromisoformat(fields[12].decode("ascii").replace("Z", "+00:00"))
    require(created.tzinfo is not None and -30 <= now - created.timestamp() <= 300, "receipt time")
    try:
        key = x509.load_der_x509_certificate(fields[3]).public_key()
    except ValueError:
        key = serialization.load_der_public_key(fields[3])
    require(hmac.compare_digest(point(key), point(public_key)), "receipt key")


def decode(data):
    require(type(data) is bytes and 0 < len(data) <= 73728, "CBOR payload")
    stream = io.BytesIO(data)
    result = cbor2.load(stream, max_depth=10, allow_duplicate_keys=False)
    require(stream.tell() == len(data) and type(result) is dict, "unexpected CBOR data")
    return result


@dataclass(frozen=True)
class Policy:
    app_id: str
    environment: str
    category: int
    bundle_version: str
    allow_legacy: bool = False

    def __post_init__(self):
        require(self.environment in ("production", "development") and self.category in (2, 3, 4, 5),
                "explicit environment and distribution category required")
        require(len(self.app_id.split(".", 1)[0]) == 10 and "." in self.app_id and self.bundle_version, "app identity")

    def check_extensions(self, data, flags):
        if flags & 0x80 == 0:
            require(self.allow_legacy and not data, "legacy evidence disabled")
            return False
        # If present, a mismatch is never downgraded to legacy evidence.
        fields = decode(data)
        category = fields.get("apple_validation_category_01", fields.get("validationCategory"))
        version = fields.get("apple_bundle_version_01", fields.get("bundleVersion"))
        require(type(category) is int and category == self.category and version == self.bundle_version,
                "missing or mismatched identity extensions")
        return True


def registration(policy, key_id, challenge, encoded, now):
    require(len(challenge) == 32 and len(key_id) == 32, "key id or challenge")
    attestation = decode(encoded)
    require(attestation.get("fmt") == "apple-appattest", "attestation format")
    statement, auth = attestation["attStmt"], attestation["authData"]
    require(type(auth) is bytes and 132 <= len(auth) <= 8192 and auth[32] & 0x40, "authenticator fields")
    leaf = leaf_certificate(statement["x5c"], "App")
    nonce_bytes = raw_extension(leaf, "2")
    nonce = AppleNonce.load(nonce_bytes, strict=True)
    require(len(nonce) == 1 and hmac.compare_digest(nonce["nonce"].native, digest(auth + digest(challenge))), "nonce")
    public = leaf.public_key()
    raw = point(public)
    require(hmac.compare_digest(digest(raw), key_id) and auth[:32] == digest(policy.app_id.encode()), "RP or key")
    expected = b"appattestdevelop" if policy.environment == "development" else b"appattest" + bytes(7)
    require(auth[33:37] == bytes(4) and auth[37:53] == expected, "initial counter or environment")
    require(auth[53:55] == b"\x00\x20" and hmac.compare_digest(auth[55:87], key_id), "credential id")
    stream = io.BytesIO(auth[87:])
    cose = cbor2.load(stream, max_depth=5, allow_duplicate_keys=False)
    require(type(cose) is dict and cose.get(1) == 2 and cose.get(3) == -7 and cose.get(-1) == 1 and
            cose.get(-2) == raw[1:33] and cose.get(-3) == raw[33:], "COSE key")
    extended = policy.check_extensions(stream.read(), auth[32])
    receipt = statement["receipt"]
    verify_receipt(receipt, policy.app_id, public, now)
    return raw, receipt, extended


def assertion(policy, raw_key, previous_counter, challenge, encoded):
    require(len(challenge) == 32, "challenge length")
    obj = decode(encoded)
    auth = obj["authenticatorData"]
    require(type(auth) is bytes and 37 <= len(auth) <= 8192 and auth[32] & 0x40 == 0, "assertion data")
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw_key)
    public_key.verify(obj["signature"], auth + digest(challenge), ec.ECDSA(hashes.SHA256()))
    require(auth[:32] == digest(policy.app_id.encode()), "wrong relying party")
    counter = int.from_bytes(auth[33:37], "big")
    require(counter > previous_counter, "non-increasing assertion counter")
    extended = policy.check_extensions(auth[37:], auth[32])
    return counter, extended


def managed_receipt(chain, nonce, expected_model, signer, issued):
    """Called by the MDM after associating this challenge with a specific enrollment.

    The caller must atomically consume the outstanding nonce from its own protected
    command store. No arbitrary client-submitted chain should be signed by an HTTP endpoint.
    """
    now = int(time.time())
    require(0 <= now - issued <= 600 and len(nonce) == 32, "expired MDM command")
    cert = leaf_certificate(chain, "Enterprise")
    freshness = raw_extension(cert, "11.1")
    # DeviceInformation supplies its nonce directly. ACME token processing is a different protocol.
    require(hmac.compare_digest(freshness, nonce), "wrong MDM freshness code")
    device = raw_extension(cert, "9.4").decode("ascii")
    require(device == expected_model, "software update device mismatch")
    require(isinstance(signer, ec.EllipticCurvePrivateKey) and isinstance(signer.curve, ec.SECP256R1), "organization key")
    data = json.dumps(dict(schema=1, source="AppleDeviceInformation", nonce=b64(nonce), model=device,
                           issuedAt=now, expiresAt=min(now + 300, int(issued) + 600), verified=True),
                      sort_keys=True, separators=(",", ":")).encode()
    return {"EnvCheckReceipt": b64(data), "EnvCheckSignature": b64(signer.sign(data, ec.ECDSA(hashes.SHA256())))}
