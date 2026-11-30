#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Faux serveur S3 (HTTPS) des batteries b53 : un bucket, objets sur disque,
adressage par chemin, ListObjectsV2, envoi en plusieurs parties.

Il vérifie la signature v4 de chaque requête par sa propre implémentation
(indépendante de scanoria/s3.py) : chaîne canonique, portée, clé dérivée.
Une signature fausse, une clé d'accès inconnue ou un en-tête manquant
renvoient 403 SignatureDoesNotMatch.

  fake_s3.py <port> <cert.pem> <key.pem> <répertoire> <bucket> <clé d'accès> <fichier du secret>
Chaque requête est notée dans <répertoire>/requests.log (méthode, chemin, statut).
"""

import hashlib
import hmac
import http.server
import os
import ssl
import sys
import urllib.parse

PORT, CERT, KEY, DIR, BUCKET, AK = sys.argv[1:7]
with open(sys.argv[7], encoding="utf-8") as _f:
    SK = _f.read().strip()
OBJ = os.path.join(DIR, "objects")
os.makedirs(OBJ, exist_ok=True)
UPLOADS = {}


def enc(s, slash):
    return urllib.parse.quote(s, safe="-_.~" + ("/" if slash else ""))


def check_sig(h, method, raw_path, query, body):
    auth = h.headers.get("Authorization", "")
    if not auth.startswith("AWS4-HMAC-SHA256 "):
        return False
    parts = dict(p.strip().split("=", 1) for p in auth[len("AWS4-HMAC-SHA256 "):].split(","))
    cred = parts.get("Credential", "").split("/")
    if len(cred) != 5 or cred[0] != AK or cred[3] != "s3" or cred[4] != "aws4_request":
        return False
    day, region = cred[1], cred[2]
    names = parts.get("SignedHeaders", "").split(";")
    if "host" not in names or "x-amz-date" not in names or "x-amz-content-sha256" not in names:
        return False
    payload = h.headers.get("x-amz-content-sha256", "")
    if payload != hashlib.sha256(body).hexdigest():
        return False
    cq = "&".join("%s=%s" % (enc(k, False), enc(v, False)) for k, v in sorted(query))
    ch = "".join("%s:%s\n" % (n, (h.headers.get(n) or "").strip()) for n in names)
    canon = "\n".join([method, enc(urllib.parse.unquote(raw_path), True), cq, ch, ";".join(names), payload])
    amz = h.headers.get("x-amz-date", "")
    scope = "%s/%s/s3/aws4_request" % (day, region)
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + SK).encode()
    for m in (day, region, "s3", "aws4_request"):
        k = hmac.new(k, m.encode(), hashlib.sha256).digest()
    want = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, parts.get("Signature", ""))


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, status, body=b"", ctype="application/xml", extra=None):
        with open(os.path.join(DIR, "requests.log"), "a", encoding="utf-8") as f:
            f.write("%s %s %d\n" % (self.command, self.path, status))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        u = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        q = dict(query)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        if not check_sig(self, self.command, u.path, query, body):
            return self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
        segs = urllib.parse.unquote(u.path).lstrip("/").split("/", 1)
        if segs[0] != BUCKET:
            return self.reply(404, b"<Error><Code>NoSuchBucket</Code></Error>")
        key = segs[1] if len(segs) > 1 else ""
        path = os.path.join(OBJ, key.replace("/", "%2F"))
        if self.command == "HEAD" and not key:
            return self.reply(200)
        if self.command == "GET" and not key and q.get("list-type") == "2":
            prefix = q.get("prefix", "")
            items = sorted(urllib.parse.unquote(n) for n in os.listdir(OBJ))
            items = [k.replace("%2F", "/") for k in items]
            xml = "".join("<Contents><Key>%s</Key><Size>%d</Size></Contents>" % (
                k, os.path.getsize(os.path.join(OBJ, k.replace("/", "%2F")))) for k in items if k.startswith(prefix))
            return self.reply(200, ('<?xml version="1.0"?><ListBucketResult>'
                                    "%s<IsTruncated>false</IsTruncated></ListBucketResult>" % xml).encode())
        if self.command == "POST" and "uploads" in q:
            uid = "up%d" % (len(UPLOADS) + 1)
            UPLOADS[uid] = {}
            return self.reply(200, ("<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>" % uid).encode())
        if self.command == "PUT" and "uploadId" in q:
            UPLOADS[q["uploadId"]][int(q["partNumber"])] = body
            return self.reply(200, extra={"ETag": '"%s"' % hashlib.sha256(body).hexdigest()[:32]})
        if self.command == "POST" and "uploadId" in q:
            parts = UPLOADS.pop(q["uploadId"])
            with open(path, "wb") as f:
                for i in sorted(parts):
                    f.write(parts[i])
            return self.reply(200, b"<CompleteMultipartUploadResult></CompleteMultipartUploadResult>")
        if self.command == "DELETE" and "uploadId" in q:
            UPLOADS.pop(q["uploadId"], None)
            return self.reply(204)
        if self.command == "PUT":
            with open(path, "wb") as f:
                f.write(body)
            return self.reply(200, extra={"ETag": '"x"'})
        if self.command == "GET":
            if not os.path.exists(path):
                return self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
            with open(path, "rb") as f:
                return self.reply(200, f.read(), "application/octet-stream")
        if self.command == "DELETE":
            if os.path.exists(path):
                os.unlink(path)
            return self.reply(204)
        return self.reply(400, b"<Error><Code>BadRequest</Code></Error>")

    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = handle_any


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(PORT)), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
