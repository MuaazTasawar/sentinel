#!/usr/bin/env python3
"""A stand-in for AWS KMS and the EC2 instance metadata service, for tests only.

It answers the two KMS calls Sentinel makes (TrentService.Encrypt and
TrentService.Decrypt) and the metadata paths Sentinel reads for an instance
role's credentials and region. It checks each KMS request's Signature
Version 4 signature with its own implementation (written from AWS's
description of the algorithm, not shared with Sentinel's), so a signing
mistake in the node shows up here as InvalidSignatureException.

Its "encryption" is an HMAC-SHA256 keystream with an HMAC tag, keyed by a
random master key kept in --state. It is good enough to check that the node
sends the right request and binds the right encryption context. It is NOT a
key management service: never put a real key behind it.

Standard library only. Run:
    python scripts/kms-standin.py --port 9099 --key alias/sentinel-test \
        --access-key-id AKIDTEST --secret-access-key secret --state kms-state.bin
"""

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE = "sentinel-test-role"


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def expected_signature(method, path, headers, signed_names, body, secret, amz_date, scope):
    canonical_headers = "".join(
        "%s:%s\n" % (name, " ".join(headers.get(name, "").split())) for name in signed_names
    )
    canonical_request = "\n".join(
        [method, path, "", canonical_headers, ";".join(signed_names), sha256_hex(body)]
    )
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_request.encode("utf-8"))]
    )
    date, region, service, terminal = scope.split("/")
    k = sign(("AWS4" + secret).encode("utf-8"), date)
    k = sign(k, region)
    k = sign(k, service)
    k = sign(k, terminal)
    return hmac.new(k, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


def keystream(master, nonce, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(master, b"stream" + nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def context_bytes(ctx):
    return json.dumps(ctx or {}, sort_keys=True, separators=(",", ":")).encode("utf-8")


class State:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.stats = {"encrypt": 0, "decrypt": 0, "refused": 0, "imds": 0}
        if os.path.exists(args.state):
            with open(args.state, "rb") as f:
                self.master = f.read()
        else:
            self.master = os.urandom(32)
            with open(args.state, "wb") as f:
                f.write(self.master)
        self.keys = set(args.key)

    def key_arn(self, key_id):
        return "arn:aws:kms:%s:000000000000:%s" % (self.args.region, key_id)


class Handler(BaseHTTPRequestHandler):
    server_version = "kms-standin"

    def log_message(self, fmt, *a):
        sys.stdout.write("%s %s\n" % (datetime.datetime.utcnow().strftime("%H:%M:%S"), fmt % a))
        sys.stdout.flush()

    def reply(self, status, obj, content_type="application/x-amz-json-1.1"):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, kind, message, status=400):
        with STATE.lock:
            STATE.stats["refused"] += 1
        self.log_message("REFUSED %s: %s", kind, message)
        self.reply(status, {"__type": kind, "message": message})

    # ---- instance metadata (IMDSv2 only) ----
    def do_PUT(self):
        if self.path == "/latest/api/token" and self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"):
            self.reply(200, STATE.args.imds_token.encode(), "text/plain")
        else:
            self.reply(403, b"", "text/plain")

    def do_GET(self):
        if self.path == "/_stats":
            with STATE.lock:
                self.reply(200, dict(STATE.stats), "application/json")
            return
        if self.headers.get("X-aws-ec2-metadata-token") != STATE.args.imds_token:
            self.reply(401, b"", "text/plain")
            return
        with STATE.lock:
            STATE.stats["imds"] += 1
        base = "/latest/meta-data/iam/security-credentials/"
        if self.path == base:
            self.reply(200, ROLE.encode(), "text/plain")
        elif self.path == base + ROLE:
            expires = datetime.datetime.utcnow() + datetime.timedelta(hours=1)
            self.reply(
                200,
                {
                    "Code": "Success",
                    "Type": "AWS-HMAC",
                    "AccessKeyId": STATE.args.access_key_id,
                    "SecretAccessKey": STATE.args.secret_access_key,
                    "Token": STATE.args.session_token or "standin-session-token",
                    "Expiration": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                "text/plain",
            )
        elif self.path == "/latest/meta-data/placement/region":
            self.reply(200, STATE.args.region.encode(), "text/plain")
        else:
            self.reply(404, b"", "text/plain")

    # ---- KMS ----
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        headers = {k.lower(): v for k, v in self.headers.items()}
        auth = headers.get("authorization", "")
        try:
            algo, rest = auth.split(" ", 1)
            parts = dict(p.strip().split("=", 1) for p in rest.split(","))
            access_key, scope = parts["Credential"].split("/", 1)
            signed_names = parts["SignedHeaders"].split(";")
            given = parts["Signature"]
        except Exception:
            return self.refuse("MissingAuthenticationTokenException", "no valid Authorization header")
        if algo != "AWS4-HMAC-SHA256":
            return self.refuse("IncompleteSignatureException", "unsupported algorithm")
        if access_key != STATE.args.access_key_id:
            return self.refuse("UnrecognizedClientException", "unknown access key")
        for needed in ("host", "x-amz-date", "x-amz-target", "content-type"):
            if needed not in signed_names:
                return self.refuse("IncompleteSignatureException", "%s is not signed" % needed)
        # Credentials from the environment carry no session token; those the
        # metadata service hands out carry this one, and it must be signed.
        token = STATE.args.session_token or "standin-session-token"
        sent = headers.get("x-amz-security-token")
        if sent is None and STATE.args.require_session_token:
            return self.refuse("UnrecognizedClientException", "a session token is required")
        if sent is not None and (sent != token or "x-amz-security-token" not in signed_names):
            return self.refuse("UnrecognizedClientException", "wrong or unsigned session token")
        date, region, service, terminal = scope.split("/")
        if region != STATE.args.region or service != "kms" or terminal != "aws4_request":
            return self.refuse("InvalidSignatureException", "wrong credential scope %s" % scope)
        amz_date = headers.get("x-amz-date", "")
        try:
            when = datetime.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ")
        except ValueError:
            return self.refuse("IncompleteSignatureException", "bad x-amz-date")
        if abs((datetime.datetime.utcnow() - when).total_seconds()) > 900 or not amz_date.startswith(date):
            return self.refuse("InvalidSignatureException", "request time too skewed")
        want = expected_signature(
            "POST", self.path.split("?")[0], headers, signed_names, body, STATE.args.secret_access_key, amz_date, scope
        )
        if not hmac.compare_digest(want, given):
            return self.refuse("InvalidSignatureException", "signature does not match")
        if headers.get("content-type") != "application/x-amz-json-1.1":
            return self.refuse("SerializationException", "wrong content type")
        try:
            req = json.loads(body)
        except ValueError:
            return self.refuse("SerializationException", "body is not JSON")
        target = headers.get("x-amz-target", "")
        if target == "TrentService.Encrypt":
            return self.encrypt(req)
        if target == "TrentService.Decrypt":
            return self.decrypt(req)
        return self.refuse("UnknownOperationException", target)

    def encrypt(self, req):
        key_id = req.get("KeyId", "")
        if key_id not in STATE.keys:
            return self.refuse("NotFoundException", "key %s does not exist" % key_id)
        plain = base64.b64decode(req.get("Plaintext", ""))
        nonce = os.urandom(16)
        kid = key_id.encode("utf-8")
        ct = bytes(a ^ b for a, b in zip(plain, keystream(STATE.master, nonce, len(plain))))
        tag = hmac.new(
            STATE.master, kid + nonce + ct + context_bytes(req.get("EncryptionContext")), hashlib.sha256
        ).digest()
        blob = len(kid).to_bytes(2, "big") + kid + nonce + ct + tag
        with STATE.lock:
            STATE.stats["encrypt"] += 1
        self.log_message("Encrypt %s (%d bytes)", key_id, len(plain))
        self.reply(200, {"CiphertextBlob": base64.b64encode(blob).decode(), "KeyId": STATE.key_arn(key_id)})

    def decrypt(self, req):
        try:
            blob = base64.b64decode(req.get("CiphertextBlob", ""))
            n = int.from_bytes(blob[:2], "big")
            kid, nonce, ct, tag = blob[2 : 2 + n], blob[2 + n : 18 + n], blob[18 + n : -32], blob[-32:]
        except Exception:
            return self.refuse("InvalidCiphertextException", "malformed ciphertext")
        key_id = kid.decode("utf-8", "replace")
        if req.get("KeyId") and req["KeyId"] != key_id:
            return self.refuse("IncorrectKeyException", "the ciphertext was not encrypted under %s" % req["KeyId"])
        if key_id not in STATE.keys:
            return self.refuse("NotFoundException", "key %s does not exist" % key_id)
        want = hmac.new(
            STATE.master, kid + nonce + ct + context_bytes(req.get("EncryptionContext")), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(want, tag):
            return self.refuse("InvalidCiphertextException", "the ciphertext or its encryption context is wrong")
        plain = bytes(a ^ b for a, b in zip(ct, keystream(STATE.master, nonce, len(ct))))
        with STATE.lock:
            STATE.stats["decrypt"] += 1
        self.log_message("Decrypt %s (%d bytes)", key_id, len(plain))
        self.reply(
            200,
            {
                "Plaintext": base64.b64encode(plain).decode(),
                "KeyId": STATE.key_arn(key_id),
                "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
            },
        )


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9099)
    p.add_argument("--region", default="eu-west-1")
    p.add_argument("--key", action="append", required=True, help="a key id the stand-in knows (repeatable)")
    p.add_argument("--access-key-id", required=True)
    p.add_argument("--secret-access-key", required=True)
    p.add_argument("--session-token", default="",
                   help="the session token the metadata service hands out and KMS calls must carry if they carry one")
    p.add_argument("--require-session-token", action="store_true",
                   help="refuse KMS calls without a session token")
    p.add_argument("--imds-token", default="standin-imds-token")
    p.add_argument("--state", required=True, help="file holding the master key (created if missing)")
    args = p.parse_args()
    global STATE
    STATE = State(args)
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print("kms-standin listening on http://%s:%d (region %s, keys %s)" % (args.host, args.port, args.region, ", ".join(args.key)))
    sys.stdout.flush()
    server.serve_forever()


if __name__ == "__main__":
    main()
