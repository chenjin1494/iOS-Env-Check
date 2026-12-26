"""Optional WSGI backend. Expose only through an operator-controlled authenticated HTTPS endpoint."""
import ipaddress
import json
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path

import apple_evidence as apple


class Service:
    def __init__(self, database, policy):
        self.database = str(database)
        self.policy = policy
        # Separate records by app, environment, key and verification policy.
        self.scope = f"{policy.app_id}/{policy.environment}/{policy.category}/{policy.bundle_version}/{policy.allow_legacy}"
        with closing(self.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS credentials (
                    scope TEXT, key_id TEXT, point BLOB NOT NULL, receipt BLOB NOT NULL,
                    counter INTEGER NOT NULL, extensions INTEGER NOT NULL, PRIMARY KEY (scope, key_id)
                );
                CREATE TABLE IF NOT EXISTS outstanding (
                    scope TEXT, challenge TEXT PRIMARY KEY, request_id TEXT NOT NULL, key_id TEXT NOT NULL,
                    purpose TEXT NOT NULL, created INTEGER NOT NULL,
                    UNIQUE(scope, request_id)
                );
                CREATE INDEX IF NOT EXISTS outstanding_time ON outstanding(created);
            """)

    def connect(self):
        return sqlite3.connect(self.database, timeout=5, isolation_level=None)

    def process(self, route, body):
        apple.require(type(body) is dict and route in ("challenge", "register", "assert"), "invalid route")
        expected = {"requestID", "keyID"}
        if route != "challenge":
            expected |= {"challenge", "proof"}
        apple.require(set(body) == expected, "unexpected fields")
        key = body["keyID"]
        key_bytes = apple.binary(key, 32)
        request_id = body["requestID"]
        apple.require(str(uuid.UUID(request_id)).upper() == request_id.upper(), "expected request uuid")
        now = int(time.time())
        with closing(self.connect()) as db:
            if route == "challenge":
                challenge = apple.b64(secrets.token_bytes(32))
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM outstanding WHERE created < ?", (now - 120,))
                count, = db.execute("SELECT count(*) FROM outstanding").fetchone()
                apple.require(count < 4096, "challenge limit")
                exists = db.execute("SELECT 1 FROM credentials WHERE scope=? AND key_id=?", (self.scope, key)).fetchone()
                purpose = "assert" if exists else "register"
                db.execute("INSERT INTO outstanding VALUES(?,?,?,?,?,?)",
                           (self.scope, challenge, request_id, key, purpose, now))
                db.commit()
                return dict(requestID=request_id, challenge=challenge, purpose=purpose)
            nonce = apple.binary(body["challenge"], 32)
            proof = apple.binary(body["proof"])
            # Consume before verification. Retries always require a new server challenge.
            cursor = db.execute("""
                DELETE FROM outstanding WHERE scope=? AND challenge=? AND key_id=? AND request_id=?
                AND purpose=? AND created BETWEEN ? AND ?
            """, (self.scope, body["challenge"], key, request_id, route, now - 120, now))
            apple.require(cursor.rowcount == 1, "expired, mismatched or reused challenge")
            if route == "register":
                raw, receipt, extensions = apple.registration(self.policy, key_bytes, nonce, proof, now)
                db.execute("INSERT INTO credentials VALUES(?,?,?,?,0,?)", (self.scope, key, raw, receipt, int(extensions)))
                counter = 0
            else:
                row = db.execute("SELECT point, counter, extensions FROM credentials WHERE scope=? AND key_id=?",
                                 (self.scope, key)).fetchone()
                apple.require(row is not None, "unregistered")
                raw, previous, registered_extensions = row
                counter, extensions = apple.assertion(self.policy, raw, previous, nonce, proof)
                apple.require(not registered_extensions or extensions, "missing expected extension data")
                updated = db.execute("""
                    UPDATE credentials SET counter=?, extensions=MAX(extensions,?)
                    WHERE scope=? AND key_id=? AND counter < ?
                """, (counter, int(extensions), self.scope, key, counter))
                apple.require(updated.rowcount == 1, "counter race")
                extensions = bool(registered_extensions and extensions)
        return dict(requestID=request_id, challenge=body["challenge"], purpose=route,
                    verified=True, counter=counter, extensions=extensions)

    def __call__(self, environ, start_response):
        headers = [("Content-Type", "application/json"), ("Cache-Control", "no-store")]
        try:
            apple.require(environ["REQUEST_METHOD"] == "POST" and not environ.get("QUERY_STRING"), "method")
            apple.require(environ.get("CONTENT_TYPE", "").split(";")[0].strip() == "application/json", "content type")
            apple.require(environ.get("wsgi.url_scheme") == "https", "HTTPS required")
            path = environ["PATH_INFO"]
            apple.require(path in ("/v1/challenge", "/v1/register", "/v1/assert"), "route")
            length = int(environ["CONTENT_LENGTH"])
            apple.require(0 < length <= 110000, "request size")
            raw = environ["wsgi.input"].read(length)
            apple.require(len(raw) == length, "incomplete body")
            result = self.process(path.split("/")[-1], json.loads(raw))
            # Optional direct-edge evidence. Never infer the peer from client-controlled HTTP headers.
            if path == "/v1/assert" and environ.get("envcheck.direct_tls") is True:
                remote = ipaddress.ip_address(environ["REMOTE_ADDR"])
                result["ipVersion"] = remote.version
                result["addressScope"] = "public" if remote.is_global else "nonPublic"
                tls = environ.get("SSL_PROTOCOL")
                if tls in ("TLSv1.2", "TLSv1.3"):
                    result["tlsVersion"] = tls
                protocol = environ.get("SERVER_PROTOCOL")
                if protocol in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
                    result["httpVersion"] = protocol
            status = "200 OK"
        except Exception:
            # Never echo untrusted certificate or key data. Gateway logs should omit request bodies.
            result, status = {"verified": False}, "400 Bad Request"
        payload = json.dumps(result, separators=(",", ":")).encode()
        start_response(status, headers + [("Content-Length", str(len(payload)))])
        return [payload]


def application_from_environment():
    """Construct in the WSGI host after configuring a private state directory."""
    policy = apple.Policy(os.environ["APP_ID"], os.environ["ATTEST_ENVIRONMENT"], int(os.environ["APP_CATEGORY"]),
                          os.environ["APP_BUNDLE_VERSION"], os.environ.get("ALLOW_LEGACY") == "1")
    path = Path(os.environ["ATTEST_DB"])
    apple.require(path.is_absolute() and path.parent.is_dir() and not path.parent.stat().st_mode & 0o077,
                  "Use a private absolute database path")
    return Service(path, policy)
