# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Client S3 compatible des sauvegardes globales (contrat 57), bibliothèque
standard seulement : HTTPS (TLS vérifié), signature AWS v4, adressage par
chemin (https://<hôte>[:port]/<bucket>/<clé>), envoi en plusieurs parties
au-delà de PART_SIZE.

Il ne tourne jamais dans le processus root : le helper le lance comme
utilisateur scanoria-backup (python3 -I run.py backup-s3 <opération>), seul
compte que nftables laisse sortir vers l'adresse épinglée du serveur S3
(table inet scanoria_backup, meta skuid). La configuration (adresses
épinglées, clé d'accès et secret déchiffrés par le helper) arrive par un
tube (--config-fd), jamais dans les arguments ni l'environnement ; le fichier
à envoyer arrive sur l'entrée standard et le fichier lu sort sur la sortie
standard, tous deux ouverts par root. Le résultat (JSON) sort par --result-fd.
Aucune erreur ne contient de secret ni de signature.
"""

import datetime
import hashlib
import hmac
import http.client
import os
import re
import socket
import ssl
import sys
import urllib.parse
import xml.etree.ElementTree as ET

PART_SIZE = 32 << 20
MAX_PARTS = 10000
MAX_LIST = 10000
MAX_XML = 4 << 20
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
KEY_RE = re.compile(r"[A-Za-z0-9!_.*'()/-]{1,1024}\Z")
BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
REGION_RE = re.compile(r"[a-z0-9-]{1,32}\Z")
UNRESERVED = "-_.~"


class S3Error(Exception):
    def __init__(self, code, message, status=None):
        super().__init__(message)
        self.code = code
        self.message = str(message)[:300]
        self.status = status


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _hmac(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def quote(s, safe_slash):
    return urllib.parse.quote(s, safe=UNRESERVED + ("/" if safe_slash else ""))


class Client:
    """Client minimal ; conf : host, port, addresses, bucket, region, access_key,
    secret_key, ca_pem (facultatif)."""

    def __init__(self, conf, timeout=120, now=None):
        self.host = conf["host"]
        self.port = int(conf["port"])
        self.addresses = list(conf["addresses"])
        self.bucket = conf["bucket"]
        self.region = conf.get("region") or "us-east-1"
        self.access_key = conf["access_key"]
        self.secret_key = conf["secret_key"]
        self.timeout = timeout
        self._now = now
        if not BUCKET_RE.match(self.bucket) or not REGION_RE.match(self.region) or not self.addresses:
            raise S3Error("config", "invalid S3 configuration")
        try:
            ctx = ssl.create_default_context(cafile=conf.get("ca_file") or CA_BUNDLE)
            if conf.get("ca_pem"):
                ctx.load_verify_locations(cadata=conf["ca_pem"])
        except (ssl.SSLError, OSError) as e:
            raise S3Error("tls", "CA certificates unusable") from e
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx = ctx

    # -- signature v4 -------------------------------------------------------

    def _when(self):
        return self._now() if self._now else datetime.datetime.now(datetime.timezone.utc)

    def sign(self, method, path, query, payload_hash, extra=None):
        """En-têtes signés d'une requête (fonction pure, testée sur un vecteur connu)."""
        t = self._when()
        amzdate = t.strftime("%Y%m%dT%H%M%SZ")
        day = t.strftime("%Y%m%d")
        host = self.host if self.port == 443 else "%s:%d" % (self.host, self.port)
        headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amzdate}
        for k, v in (extra or {}).items():
            headers[k.lower()] = str(v).strip()
        names = sorted(headers)
        canon_query = "&".join("%s=%s" % (quote(k, False), quote(v, False)) for k, v in sorted(query.items()))
        canon = "\n".join([method, quote(path, True), canon_query,
                           "".join("%s:%s\n" % (n, headers[n]) for n in names), ";".join(names), payload_hash])
        scope = "%s/%s/s3/aws4_request" % (day, self.region)
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, _sha(canon.encode("utf-8"))])
        k = _hmac(("AWS4" + self.secret_key).encode("utf-8"), day)
        for part in (self.region, "s3", "aws4_request"):
            k = _hmac(k, part)
        sig = hmac.new(k, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
            self.access_key, scope, ";".join(names), sig)
        return headers

    # -- transport ----------------------------------------------------------

    def _connect(self):
        last = None
        for addr in self.addresses:
            try:
                raw = socket.create_connection((addr, self.port), timeout=self.timeout)
            except OSError as e:
                last = e
                continue
            try:
                sock = self.ctx.wrap_socket(raw, server_hostname=self.host)
            except (ssl.SSLError, OSError) as e:
                raw.close()
                raise S3Error("tls", "TLS verification failed for %s" % self.host) from e
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
            conn.sock = sock
            return conn
        raise S3Error("unreachable", "S3 endpoint unreachable (%s)" % type(last).__name__)

    def request(self, method, key=None, query=None, body=b"", stream=None, extra=None, ok=(200,)):
        """(statut, en-têtes, corps lu ou réponse ouverte si stream est « response »)."""
        path = "/" + self.bucket + ("/" + key if key else "")
        if key is not None and not KEY_RE.match(key):
            raise S3Error("config", "invalid object key")
        query = query or {}
        payload = _sha(body) if isinstance(body, (bytes, bytearray)) else body[1]
        headers = self.sign(method, path, query, payload, extra)
        data = body if isinstance(body, (bytes, bytearray)) else body[0]
        if method in ("PUT", "POST"):
            headers["content-length"] = str(len(data))
        target = quote(path, True)
        if query:
            target += "?" + "&".join("%s=%s" % (quote(k, False), quote(v, False)) for k, v in sorted(query.items()))
        conn = self._connect()
        try:
            conn.request(method, target, body=data if method in ("PUT", "POST") else None, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            conn.close()
            raise S3Error("network", "S3 request failed (%s)" % type(e).__name__) from e
        if resp.status not in ok:
            text = resp.read(64 << 10)
            conn.close()
            code = _xml_text(text, "Code") or "HTTP%d" % resp.status
            raise S3Error("http", "S3 %s refused: %s" % (method, code[:64]), resp.status)
        if stream == "response":
            return resp.status, dict(resp.getheaders()), (conn, resp)
        out = resp.read(MAX_XML + 1)
        conn.close()
        if len(out) > MAX_XML:
            raise S3Error("http", "S3 response too large")
        return resp.status, dict(resp.getheaders()), out

    # -- opérations ---------------------------------------------------------

    def head_bucket(self):
        self.request("HEAD", None)

    def put_file(self, key, f, size):
        """Envoie le flux f (taille connue) ; plusieurs parties au-delà de PART_SIZE."""
        if size <= PART_SIZE:
            data = _read_exact(f, size)
            self.request("PUT", key, body=data)
            return
        if (size + PART_SIZE - 1) // PART_SIZE > MAX_PARTS:
            raise S3Error("config", "backup too large for S3")
        _, _, out = self.request("POST", key, query={"uploads": ""})
        upload = _xml_text(out, "UploadId")
        if not upload or len(upload) > 1024:
            raise S3Error("http", "S3 did not start the upload")
        parts = []
        try:
            left, n = size, 1
            while left > 0:
                data = _read_exact(f, min(PART_SIZE, left))
                _, hdr, _ = self.request("PUT", key, query={"partNumber": str(n), "uploadId": upload}, body=data)
                etag = {k.lower(): v for k, v in hdr.items()}.get("etag", "")
                if not re.fullmatch(r'"?[0-9A-Za-z-]{1,80}"?', etag):
                    raise S3Error("http", "S3 part without ETag")
                parts.append((n, etag))
                left -= len(data)
                n += 1
            body = "<CompleteMultipartUpload>%s</CompleteMultipartUpload>" % "".join(
                "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>" % (n, _esc(e)) for n, e in parts)
            _, _, out = self.request("POST", key, query={"uploadId": upload}, body=body.encode("ascii"))
            if b"<Error>" in out:
                raise S3Error("http", "S3 refused to complete the upload")
        except BaseException:
            try:
                self.request("DELETE", key, query={"uploadId": upload}, ok=(200, 204))
            except S3Error:
                pass
            raise

    def get_file(self, key, out, limit):
        _, hdr, (conn, resp) = self.request("GET", key, stream="response")
        total = 0
        try:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise S3Error("http", "S3 object larger than expected")
                out.write(chunk)
        finally:
            conn.close()
        return total

    def list(self, prefix):
        """[(clé, taille)] sous prefix, toutes pages comprises (bornées)."""
        items, token = [], None
        while True:
            q = {"list-type": "2", "prefix": prefix, "max-keys": "1000"}
            if token:
                q["continuation-token"] = token
            _, _, out = self.request("GET", None, query=q)
            root = _xml(out)
            for c in _children(root, "Contents"):
                k, s = _child_text(c, "Key"), _child_text(c, "Size")
                if k and s and s.isdigit():
                    items.append((k, int(s)))
            if len(items) > MAX_LIST:
                raise S3Error("http", "too many objects under the prefix")
            if _child_text(root, "IsTruncated") != "true":
                return items
            token = _child_text(root, "NextContinuationToken")
            if not token:
                return items

    def delete(self, key):
        self.request("DELETE", key, ok=(200, 204))


def _read_exact(f, n):
    buf = bytearray()
    while len(buf) < n:
        b = f.read(min(1 << 20, n - len(buf)))
        if not b:
            raise S3Error("config", "input shorter than announced")
        buf += b
    return bytes(buf)


def _esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xml(data):
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise S3Error("http", "unexpected XML")
    try:
        return ET.fromstring(data)  # nosec B314  # DOCTYPE et ENTITY refusés avant l'analyse
    except ET.ParseError as e:
        raise S3Error("http", "unreadable S3 XML") from e


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _children(el, name):
    return [c for c in el if _local(c.tag) == name]


def _child_text(el, name):
    for c in el:
        if _local(c.tag) == name:
            return (c.text or "").strip()
    return None


def _xml_text(data, name):
    try:
        root = _xml(data)
    except S3Error:
        return None
    if _local(root.tag) == name:
        return (root.text or "").strip()
    for el in root.iter():
        if _local(el.tag) == name:
            return (el.text or "").strip()
    return None


# --------------------------------------------------------------------------
# Processus fils (utilisateur scanoria-backup)
# --------------------------------------------------------------------------

def _read_fd(fd, limit=1 << 20):
    chunks, total = [], 0
    with os.fdopen(fd, "rb", closefd=True) as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            total += len(b)
            if total > limit:
                raise S3Error("config", "configuration too large")
            chunks.append(b)
    return b"".join(chunks)


def main(argv):
    """backup-s3 <test|put|get|list|delete> --config-fd N --result-fd M [clé] [taille]"""
    import json
    if len(argv) < 5 or argv[1] != "--config-fd" or argv[3] != "--result-fd":
        sys.stderr.write("backup-s3: usage\n")
        return 2
    op = argv[0]
    try:
        cfd, rfd = int(argv[2]), int(argv[4])
    except ValueError:
        return 2
    rest = argv[5:]
    result = {"ok": False}
    try:
        conf = json.loads(_read_fd(cfd).decode("utf-8"))
        c = Client(conf, timeout=int(conf.get("timeout") or 120))
        if op == "test":
            c.head_bucket()
            result["objects"] = [[k, s] for k, s in c.list(conf.get("prefix") or "")]
        elif op == "list":
            result["objects"] = [[k, s] for k, s in c.list(conf.get("prefix") or "")]
        elif op == "put" and len(rest) == 2 and rest[1].isdigit():
            c.put_file(rest[0], sys.stdin.buffer, int(rest[1]))
        elif op == "get" and len(rest) == 2 and rest[1].isdigit():
            result["size"] = c.get_file(rest[0], sys.stdout.buffer, int(rest[1]))
            sys.stdout.buffer.flush()
        elif op == "delete" and len(rest) == 1:
            c.delete(rest[0])
        else:
            raise S3Error("config", "unknown operation")
        result["ok"] = True
    except S3Error as e:
        result.update(error=e.code, message=e.message, status=e.status)
    except (ValueError, KeyError, TypeError, OSError) as e:
        result.update(error="config", message="S3 client error (%s)" % type(e).__name__)
    with os.fdopen(rfd, "w", encoding="utf-8") as out:
        out.write(json.dumps(result))
    return 0 if result["ok"] else 1
