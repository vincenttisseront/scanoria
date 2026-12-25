# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Validité hors ligne des secrets du code (module secret-check, Q6, 1.6.3).

Lit, SANS RÉSEAU NI EXÉCUTION, les fichiers du dépôt monté sur /src et dit de
chaque secret reconnu ce que sa seule forme apprend. Aucun fournisseur n'est
interrogé. Le SARIF écrit dans /out ne contient que des conclusions : règle,
fichier, ligne, état et date d'expiration, jamais la valeur, un extrait, une
empreinte ni une revendication de jeton.

  secret-check/jwt          jeton JWT : date d'expiration (exp), ou aucune
  secret-check/private-key  clé privée : chiffrée par une phrase de passe, ou
                            liée à un certificat du même dossier (sa date de fin)
  secret-check/github       jeton GitHub, somme de contrôle juste ou fausse
  secret-check/npm          jeton npm, même somme de contrôle
  secret-check/aws          identifiant d'exemple de la documentation d'AWS
  secret-check/stripe       clé de test ou publiable
  secret-check/known        clé publique d'un émulateur ou d'une documentation

États : expires (avec expires_at), no-expiry, encrypted, checksum-ok,
checksum-bad, example, test, public. La console compare elle-même la date au
jour. Tout le reste est absent du document, donc « inconnu », jamais « sans risque ».

Bibliothèque standard seulement (python3 -I) ; liens symboliques jamais suivis,
fichiers bornés en nombre et en taille, sortie déterministe et écrite de façon
atomique.
"""

import base64
import binascii
import datetime
import hashlib
import json
import os
import re
import ssl
import stat
import sys
import time
import zlib
from urllib.parse import quote

VERSION = "1.0.0"
MAX_FILES = 100000
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_DEPTH = 30
MAX_RESULTS = 5000
MAX_PER_FILE = 200
MAX_CERTS = 30
MAX_SECONDS = 240.0
SKIP_DIRS = {".git", ".hg", ".svn"}

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
JWT_RE = re.compile(rb"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,2000})\.(eyJ[A-Za-z0-9_-]{4,16000})\.([A-Za-z0-9_-]{0,4000})")
# Forme à 36 caractères seulement : les autres formes de jetons n'ont pas de somme de contrôle documentée.
FORGE_RE = re.compile(rb"(?<![A-Za-z0-9_])(gh[pousr]|npm)_([A-Za-z0-9]{30})([A-Za-z0-9]{6})(?![A-Za-z0-9_])")
AWS_ID_RE = re.compile(rb"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{9}EXAMPLE(?![A-Za-z0-9])")
AWS_SECRET_RE = re.compile(rb"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{30}EXAMPLEKEY(?![A-Za-z0-9/+=])")
STRIPE_RE = re.compile(rb"(?<![A-Za-z0-9_])(sk|rk|pk)_(test|live)_[A-Za-z0-9]{16,250}(?![A-Za-z0-9_])")
KEY88_RE = re.compile(rb"[A-Za-z0-9+/]{86}==")
KEY_BEGIN_RE = re.compile(rb"-----BEGIN ((?:[A-Z0-9]+ ){0,3})PRIVATE KEY-----")
FORGE_MARKERS = (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"npm_")

# SHA-256 de valeurs publiées par leur éditeur, relues à la source le 2026-12-25 :
# clé de compte d'Azurite, clé de l'émulateur Cosmos DB, jeton d'exemple de jwt.io.
KNOWN = {
    "0011cc25eb4320717494d2703e8cba85743e71b500283c21c8b88147992f9059",
    "aa6547439583c3a275d4542a0df6c1ad6a863971be9f2a2220f027cc02aef615",
    "7f75367e7881255134e1375e723d1dea8ad5f6a4fdb79d938df1f1754a830606",
}
CERT_SUFFIXES = (".crt", ".cer", ".cert", ".pem")
RULES = (("jwt", "Jeton JWT"), ("private-key", "Clé privée"), ("github", "Jeton GitHub"), ("npm", "Jeton npm"),
         ("aws", "Identifiant AWS d'exemple"), ("stripe", "Clé Stripe"), ("known", "Clé publiée par son éditeur"))


class Report:
    def __init__(self):
        self.results, self.files, self.skipped, self.bytes, self.truncated = [], 0, 0, 0, False

    def add(self, rel, line, kind, state, expires=None):
        if len(self.results) >= MAX_RESULTS:
            self.truncated = True
            return
        self.results.append((rel, line, kind, state, expires))


def is_known(value):
    return hashlib.sha256(value).hexdigest() in KNOWN


def iso(ts):
    """Date UTC d'un horodatage ; None hors des dates plausibles (1990 à 2200)."""
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not 631152000 <= ts < 7258118400:
        return None
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def b64_json(part):
    try:
        doc = json.loads(base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4)))
    except (binascii.Error, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def jwt_state(m):
    """(état, expiration) d'un JWT ; None s'il n'en est pas un."""
    if is_known(m.group(0)):
        return "example", None
    head, body = b64_json(m.group(1)), b64_json(m.group(2))
    if head is None or body is None or not isinstance(head.get("alg"), str):
        return None
    # Clé anonyme de Supabase : destinée au navigateur, les droits sont portés par la base.
    if body.get("iss") == "supabase" and body.get("role") == "anon":
        return "public", None
    if "exp" not in body:
        return "no-expiry", None
    when = iso(body["exp"])
    return ("expires", when) if when else None


def checksum(text):
    n, out = zlib.crc32(text), ""
    while n:
        n, r = divmod(n, 62)
        out = BASE62[r] + out
    return out.rjust(6, "0").encode()


def openssh_encrypted(block):
    """Chiffrement d'une clé OpenSSH (nom du chiffre en tête du bloc) ; None si illisible."""
    body = b"".join(block.split())
    try:
        raw = base64.b64decode(body[:200 - 200 % 4], validate=True)
    except (binascii.Error, ValueError):
        return None
    magic = b"openssh-key-v1\0"
    if not raw.startswith(magic) or len(raw) < len(magic) + 4:
        return None
    n = int.from_bytes(raw[len(magic):len(magic) + 4], "big")
    name = raw[len(magic) + 4:len(magic) + 4 + n]
    return None if len(name) != n or not n else name != b"none"


def cert_not_after(path):
    """Fin de validité du premier certificat d'un fichier PEM, en secondes ; None si illisible."""
    try:
        return ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(path)["notAfter"])
    except (AttributeError, KeyError, OSError, ValueError, TypeError):
        return None


def regular(path, limit=MAX_FILE_BYTES):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit


def paired_expiry(path):
    """Fin de validité du certificat du même dossier qui porte la clé de ce fichier ; None sinon."""
    folder = os.path.dirname(path)
    try:
        names = sorted(n for n in os.listdir(folder) if n.lower().endswith(CERT_SUFFIXES))
    except OSError:
        return None
    ends = []
    for full in [path] + [os.path.join(folder, n) for n in names[:MAX_CERTS] if os.path.join(folder, n) != path]:
        if not regular(full):
            continue
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            # Échoue si la clé n'est pas celle du certificat ; jamais de question posée au terminal.
            ctx.load_cert_chain(full, path, password=lambda: b"")
        except (OSError, ValueError, TypeError):
            continue
        end = cert_not_after(full)
        if end is not None:
            ends.append(end)
    # Plusieurs certificats pour une même clé : le plus tardif, la clé sert encore jusque-là.
    return max(ends) if ends else None


def key_state(data, m, path, alone):
    """État d'une clé privée PEM ; None si rien ne s'en déduit."""
    kind = m.group(1).strip()
    end = data.find(b"-----END", m.end())
    block = data[m.end():end if end > 0 else m.end() + 20000]
    if kind == b"ENCRYPTED" or b"Proc-Type: 4,ENCRYPTED" in block[:200]:
        return "encrypted", None
    if kind == b"OPENSSH":
        return ("encrypted", None) if openssh_encrypted(block) else None
    if not alone:
        return None
    when = iso(paired_expiry(path))
    # Une clé n'expire pas : seul son certificat a une date de fin.
    return ("certificate", when) if when else None


def known_keys(data):
    """Positions des clés de 88 caractères publiées par leur éditeur (recherche depuis « == », bien plus rare)."""
    at = data.find(b"==")
    while at >= 0:
        if at >= 86 and KEY88_RE.fullmatch(data, at - 86, at + 2) and is_known(data[at - 86:at + 2]):
            yield at - 86
        at = data.find(b"==", at + 2)


def facts(data, path):
    """(position, type, état, expiration) de chaque secret reconnu dans un fichier.
    Une expression n'est essayée que si son repère figure dans le fichier."""
    if b"eyJ" in data:
        for m in JWT_RE.finditer(data):
            got = jwt_state(m)
            if got:
                yield m.start(), "jwt", got[0], got[1]
    if any(k in data for k in FORGE_MARKERS):
        for m in FORGE_RE.finditer(data):
            yield m.start(), "npm" if m.group(1) == b"npm" else "github", \
                "checksum-ok" if checksum(m.group(2)) == m.group(3) else "checksum-bad", None
    if b"EXAMPLE" in data:
        for rx in (AWS_ID_RE, AWS_SECRET_RE):
            for m in rx.finditer(data):
                yield m.start(), "aws", "example", None
    if b"k_test_" in data or b"pk_live_" in data:
        for m in STRIPE_RE.finditer(data):
            if m.group(1) == b"pk":
                yield m.start(), "stripe", "public", None
            elif m.group(2) == b"test":
                yield m.start(), "stripe", "test", None
    for at in known_keys(data):
        yield at, "known", "example", None
    if b"PRIVATE KEY-----" in data:
        keys = list(KEY_BEGIN_RE.finditer(data))
        for m in keys[:MAX_PER_FILE]:
            got = key_state(data, m, path, len(keys) == 1)
            if got:
                yield m.start(), "private-key", got[0], got[1]


def scan_file(path, rel, rep):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        rep.skipped += 1
        return
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            rep.skipped += 1
            return
        data = f.read(MAX_FILE_BYTES)
    rep.files += 1
    rep.bytes += len(data)
    seen, pos, line = set(), 0, 1
    for n, (at, kind, state, when) in enumerate(sorted(facts(data, path), key=lambda x: (x[0], x[1], x[2]))):
        if n >= MAX_PER_FILE:
            rep.truncated = True
            return
        line += data.count(b"\n", pos, at)
        pos = at
        if (line, kind, state, when) not in seen:
            seen.add((line, kind, state, when))
            rep.add(rel, line, kind, state, when)


def build(root):
    rep, root, start = Report(), os.path.abspath(root), time.monotonic()
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        depth = 0 if rel_base == "." else rel_base.count(os.sep) + 1
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS and depth < MAX_DEPTH and not os.path.islink(os.path.join(base, d))]
        for f in sorted(files):
            if rep.files >= MAX_FILES or rep.bytes >= MAX_TOTAL_BYTES or time.monotonic() - start > MAX_SECONDS:
                rep.truncated = True
                return rep
            scan_file(os.path.join(base, f), f if rel_base == "." else os.path.join(rel_base, f), rep)
    return rep


def sarif(rep):
    out = []
    for rel, line, kind, state, when in rep.results:
        props = {"state": state}
        if when:
            props["expires_at"] = when
        out.append({"ruleId": "secret-check/" + kind, "kind": "informational", "level": "none", "message": {"text": state},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(os.fsencode(rel), safe="/")},
                                                        "region": {"startLine": line}}}], "properties": props})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "secret-check", "version": VERSION, "informationUri": "https://github.com/vincenttisseront/scanoria",
                            "rules": [{"id": "secret-check/" + k, "shortDescription": {"text": t}} for k, t in RULES]}},
        "properties": {"scanoria/secret-check": {"version": 1, "files": rep.files, "skipped": rep.skipped, "truncated": rep.truncated}},
        "results": out}]}


def run(src, out):
    """Faits relevés dans src écrits dans out (écriture atomique) ; 0 si réussi, 2 si src n'est pas un dossier."""
    if not os.path.isdir(src):
        print("secret-check: sources introuvables", file=sys.stderr)
        return 2
    rep = build(src)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sarif(rep), fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, out)
    print("secret-check: %d fichiers, %d faits%s" % (rep.files, len(rep.results), ", tronqué" if rep.truncated else ""))
    return 0


SRC_DIR = "/src"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif")


def main(argv):
    """Point d'entrée du conteneur : sources /src, sortie /out/<nom>.sarif, rien d'autre."""
    if len(argv) != 3 or argv[1] != SRC_DIR or os.path.dirname(argv[2]) != OUT_DIR \
            or not OUT_NAME_RE.fullmatch(os.path.basename(argv[2])):
        print("usage: secret_check.py /src /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(SRC_DIR, os.path.join(OUT_DIR, os.path.basename(argv[2])))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
