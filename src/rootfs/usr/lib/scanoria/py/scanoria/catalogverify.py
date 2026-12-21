# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Index du catalogue : téléchargement, vérification et publication (demande refresh-catalog).

Source : la dernière release « catalog-v<N> » du dépôt public (API GitHub sans
jeton ; repli sur le flux releases.atom en cas de limite de débit ou d'API
injoignable). Fichiers : SHA256SUMS, SHA256SUMS.sig (Ed25519 brut, même clé et
même procédé que le lot de mise à jour), catalog-index.json.

Rien n'est publié tant que tout n'est pas vérifié : signature, empreinte de
l'index, schéma catalog-index.schema.json, contrôles propres au moteur
(identifiants, images épinglées par empreinte, unicité), numéro N de l'index
égal au tag et jamais inférieur à celui de l'index installé. La publication
(/var/lib/scanoria/catalog/catalog-index.json, root:scanoria 0640) est atomique.
"""

import os
import re
import shutil
import xml.etree.ElementTree as ET

from . import common, schema, selfupdate
from .common import Fail, set_step

CATALOG_DIR = common.VARLIB + "/catalog"
INDEX_FILE = CATALOG_DIR + "/catalog-index.json"
SOURCE_FILE = CATALOG_DIR + "/source.json"
OVERRIDE_FILE = common.ETC + "/catalog.json"
# 0.10 (F15, contrat 52) : catalogues privés, publiés à côté de l'officiel par
# privcatalog.py ; modules.json est leur vue fusionnée (origine « private:<nom> »).
PRIVATE_DIR = CATALOG_DIR + "/private"
PRIVATE_MODULES_FILE = PRIVATE_DIR + "/modules.json"

MAX_SUMS = 64 * 1024
MAX_INDEX = 8 << 20
MAX_TAG = 999999999
SIG_SIZE = 64

TAG_RE = re.compile(r"catalog-v([1-9][0-9]{0,8})\Z")
SUMS_LINE_RE = re.compile(
    r"([0-9a-f]{64})  (catalog-index\.json|testbed-[a-z0-9][a-z0-9-]{1,40}-[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}\.tar\.zst)\Z")
MODULE_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,40}\Z")
MODULE_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}\Z")
IMAGE_RE = re.compile(
    r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?/[a-z0-9]([a-z0-9._/-]{0,253}[a-z0-9])?"
    r"(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}\Z", re.ASCII)
ENV_KEY_RE = re.compile(r"(?!LD_|PATH\Z|HOME\Z)[A-Z][A-Z0-9_]{0,63}\Z")
TYPES = ("scanner", "service", "feed", "runner")
RESTRICTIONS = ("none", "private-code-forbidden", "no-redistribution", "other")


# --------------------------------------------------------------------------
# Source
# --------------------------------------------------------------------------

def source_repo():
    """Dépôt de l'index : /etc/scanoria/catalog.json {"repo"} s'il existe, sinon le
    dépôt des mises à jour de la console (aucun réglage nécessaire)."""
    try:
        obj = common.load_json_file(OVERRIDE_FILE, 4096)
    except FileNotFoundError:
        return selfupdate.source_repo()
    except (OSError, common.JsonError):
        raise Fail("E_PRECONDITION", "unreadable %s" % OVERRIDE_FILE)
    repo = obj.get("repo") if isinstance(obj, dict) else None
    if not isinstance(repo, str) or not selfupdate.REPO_RE.match(repo):
        raise Fail("E_PRECONDITION", "invalid catalog source")
    return repo


def tag_number(tag):
    m = TAG_RE.match(tag) if isinstance(tag, str) else None
    return int(m.group(1)) if m else None


API_PAGES = 5


def _latest_from_api(tmp, repo):
    """Parcourt jusqu'à API_PAGES pages de 30 releases, jusqu'à trouver une catalog-v<N>."""
    best, code = None, 0
    for page in range(1, API_PAGES + 1):
        suffix = "" if page == 1 else "&page=%d" % page
        code, obj = selfupdate.api_get(tmp, "/repos/%s/releases?per_page=30%s" % (repo, suffix))
        if code != 200 or not isinstance(obj, list):
            return (code if page == 1 else 200), best
        for rel in obj:
            if not isinstance(rel, dict) or rel.get("draft") is not False or selfupdate.rejected(rel.get("name")):
                continue
            n = tag_number(rel.get("tag_name"))
            if n is not None and (best is None or n > best):
                best = n
        if best is not None or len(obj) < 30:
            break
    return 200, best


def _latest_from_atom(tmp, repo):
    dest = os.path.join(tmp, "releases.atom")
    code, _ = selfupdate.curl("%s/%s/releases.atom" % (selfupdate.GITHUB, repo), dest, 1 << 20, timeout=30)
    if code == 0:
        raise Fail("E_NETWORK", "GitHub unreachable")
    if code != 200:
        raise Fail("E_NETWORK", "releases feed HTTP %d" % code)
    with open(dest, "rb") as f:
        data = f.read()
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise Fail("E_NETWORK", "unexpected releases feed")
    ns = "{http://www.w3.org/2005/Atom}"
    try:
        root = ET.fromstring(data)  # nosec B314  # DOCTYPE et ENTITY refusés avant l'analyse
    except ET.ParseError:
        raise Fail("E_NETWORK", "unreadable releases feed")
    best = None
    prefix = "%s/%s/releases/tag/" % (selfupdate.GITHUB, repo)
    for e in root.findall(ns + "entry"):
        if selfupdate.rejected((e.findtext(ns + "title") or "").strip()):
            continue
        for link in e.findall(ns + "link"):
            href = link.get("href") or ""
            if href.lower().startswith(prefix.lower()):
                n = tag_number(href[len(prefix):])
                if n is not None and (best is None or n > best):
                    best = n
    return best


# Sondage des adresses publiques (1.4.1) : le flux Atom ne liste que les dix
# dernières releases ; dix versions de l'appliance publiées après le dernier
# catalogue l'en font sortir. Les numéros de catalogue se suivent (catalog/VERSION
# augmenté de un) : recherche par bonds puis par dichotomie, puis pas à pas au-delà,
# jusqu'à PROBE_GAPS numéros absents de suite (un trou plus large n'est pas suivi).
PROBE_MAX = 100000
PROBE_GAPS = 3
# Plancher du sondage (1.4.3) : dernier catalogue publié connu à la construction
# de cette version. Les premiers numéros ont des trous (catalog-v4 à v8 n'ont
# jamais été publiés) : une appliance neuve, sans index installé, qui sondait
# depuis 0 s'arrêtait sur catalog-v3. Le sondage part du plus grand de ce
# plancher et de l'index installé ; un plancher absent (autre dépôt) est ignoré.
# Vérifié par b11 : jamais au-delà de catalog/VERSION.
CATALOG_FLOOR = 61
PROBE_REJECTED = 20
TITLE_RE = re.compile(rb"<title>([^<]{0,400})</title>", re.I)


def _probe(tmp, repo, n):
    """La release catalog-v<n> publie-t-elle ses empreintes (adresse publique) ?"""
    dest = os.path.join(tmp, "probe")
    code, _ = selfupdate.curl(download_url(repo, n, "SHA256SUMS"), dest, MAX_SUMS, timeout=30)
    if os.path.exists(dest):
        os.unlink(dest)
    if code == 0:
        raise Fail("E_NETWORK", "GitHub unreachable")
    if code not in (200, 404):
        raise Fail("E_NETWORK", "cannot probe catalog-v%d (HTTP %d)" % (n, code))
    return code == 200


def _tag_rejected(tmp, repo, n):
    """Nom de la release lu dans le titre de sa page publique (« Release <nom> ·
    <dépôt> · GitHub ») et marqué comme le fait selfupdate.rejected(). Page
    illisible : non rejetée (l'index reste vérifié par la clé épinglée)."""
    dest = os.path.join(tmp, "tag.html")
    code, _ = selfupdate.curl("%s/%s/releases/tag/catalog-v%d" % (selfupdate.GITHUB, repo, n), dest, 4 << 20, timeout=30)
    try:
        with open(dest, "rb") as f:
            m = TITLE_RE.search(f.read()) if code == 200 else None
    except FileNotFoundError:
        m = None
    finally:
        if os.path.exists(dest):
            os.unlink(dest)
    if not m:
        return False
    name = m.group(1).decode("utf-8", "replace").strip()
    if name.startswith("Release "):
        name = name[len("Release "):]
    return selfupdate.rejected(name.strip())


def _latest_by_probe(tmp, repo, low, trusted=None):
    """Plus grand N publié et non rejeté au-delà de `low` (numéro connu, 0 =
    aucun) ; `low` lui-même s'il n'y a rien de plus récent ; None si rien.
    `trusted` (défaut `low`) : numéro déjà accepté, jamais recontrôlé ; un
    plancher au-dessus de lui est contrôlé comme les autres candidats."""
    trusted = low if trusted is None else min(trusted, low)
    lo = low if low and _probe(tmp, repo, low) else 0
    hi, step = None, 1
    while hi is None:
        k = lo + step
        if k > PROBE_MAX:
            hi = PROBE_MAX + 1
        elif _probe(tmp, repo, k):
            lo, step = k, step * 2
        else:
            hi = k
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if _probe(tmp, repo, mid):
            lo = mid
        else:
            hi = mid
    k, misses = lo + 1, 0
    while misses < PROBE_GAPS and k <= PROBE_MAX:
        if _probe(tmp, repo, k):
            lo, misses = k, 0
        else:
            misses += 1
        k += 1
    for _ in range(PROBE_REJECTED):
        if lo <= trusted or not _tag_rejected(tmp, repo, lo):
            return lo or None
        lo -= 1
        while lo > trusted and not _probe(tmp, repo, lo):
            lo -= 1
    raise Fail("E_NOT_FOUND", "only rejected catalog releases after catalog-v%d" % trusted)


def catalog_floor():
    """Plancher du sondage ; en mode test, SCANORIA_TEST_CATALOG_FLOOR (0 par défaut)."""
    if common.TEST_ROOT:
        v = os.environ.get("SCANORIA_TEST_CATALOG_FLOOR", "0")
        return int(v) if re.fullmatch(r"[0-9]{1,6}", v) else 0
    return CATALOG_FLOOR


def find_latest(tmp, repo):
    """Numéro N de la dernière release catalog-v<N> publiée, ou Fail."""
    code, best = _latest_from_api(tmp, repo)
    if code == 200:
        if best is None:
            raise Fail("E_NOT_FOUND", "no catalog release found")
        return best
    if code == 404:
        raise Fail("E_NOT_FOUND", "repository or releases not found")
    # 403/429 ou API injoignable : flux Atom, puis sondage au-delà du plus grand
    # numéro connu. Un catalogue trouvé dans le flux est gardé si le sondage échoue.
    try:
        best = _latest_from_atom(tmp, repo)
    except Fail as e:
        common.log("catalog: releases feed unusable (%s), probing release addresses" % e.message)
        best = None
    if best is None:
        cur = installed_number()
        best = _latest_by_probe(tmp, repo, max(cur, catalog_floor()), cur)
    else:
        try:
            best = max(best, _latest_by_probe(tmp, repo, best) or 0)
        except Fail as e:
            common.log("catalog: probing after the releases feed failed (%s)" % e.message)
    if best is None:
        raise Fail("E_NOT_FOUND", "no catalog release found")
    return best


def download_url(repo, n, name):
    return "%s/%s/releases/download/catalog-v%d/%s" % (selfupdate.GITHUB, repo, n, name)


def fetch(tmp, repo, n):
    for name, limit in (("SHA256SUMS", MAX_SUMS), ("SHA256SUMS.sig", SIG_SIZE),
                        ("catalog-index.json", MAX_INDEX)):
        code, _ = selfupdate.curl(download_url(repo, n, name), os.path.join(tmp, name), limit)
        if code == 404:
            raise Fail("E_NOT_FOUND", "catalog asset %s not found" % name)
        if code != 200:
            raise Fail("E_NETWORK", "cannot download %s (HTTP %d)" % (name, code))


# --------------------------------------------------------------------------
# Vérifications
# --------------------------------------------------------------------------

def verify_signature(d):
    if not os.path.isfile(common.PUBKEY):
        raise Fail("E_PRECONDITION", "pinned public key missing")
    verify_signature_with(d, common.PUBKEY)


def verify_signature_with(d, pubkey):
    """Signature Ed25519 brute de d/SHA256SUMS par la clé pubkey, et elle seule
    (0.10 : chaque index n'est vérifié que par sa propre clé)."""
    sums, sig = os.path.join(d, "SHA256SUMS"), os.path.join(d, "SHA256SUMS.sig")
    if not os.path.isfile(sums) or os.path.getsize(sums) > MAX_SUMS:
        raise Fail("E_SIGNATURE", "SHA256SUMS missing or too large")
    if not os.path.isfile(sig) or os.path.getsize(sig) != SIG_SIZE:
        raise Fail("E_SIGNATURE", "SHA256SUMS.sig must be a raw 64-byte Ed25519 signature")
    r = common.run("openssl", ["pkeyutl", "-verify", "-pubin", "-inkey", pubkey,
                               "-rawin", "-in", sums, "-sigfile", sig], timeout=30)
    if r.returncode != 0 or "Signature Verified Successfully" not in r.text:
        raise Fail("E_SIGNATURE", "invalid catalog signature")


def parse_sums(path):
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_SUMS + 1).decode("ascii")
    except (OSError, UnicodeDecodeError):
        raise Fail("E_CHECKSUM", "unreadable SHA256SUMS")
    if not text.endswith("\n"):
        raise Fail("E_CHECKSUM", "SHA256SUMS must end with a newline")
    sums = {}
    for ln in text[:-1].split("\n"):
        m = SUMS_LINE_RE.match(ln)
        if not m or m.group(2) in sums:
            raise Fail("E_CHECKSUM", "malformed SHA256SUMS line")
        sums[m.group(2)] = m.group(1)
    if "catalog-index.json" not in sums:
        raise Fail("E_CHECKSUM", "SHA256SUMS does not list catalog-index.json")
    return sums


def _index_validator():
    """Schéma de l'index (fourni par le chantier catalogue). Échec fermé s'il manque.
    En mode test, une copie posée sous la racine de test est prioritaire."""
    if common.TEST_ROOT:
        alt = common.p("/usr/share/scanoria/schemas/catalog-index.schema.json")
        if os.path.isfile(alt):
            return schema.Validator(common.load_json_file(alt, 1 << 20))
    try:
        return schema.load("schemas", "catalog-index")
    except FileNotFoundError:
        raise Fail("E_PRECONDITION", "catalog index schema missing")


def index_validator():
    return _index_validator()


def _check_command(cmd, what):
    if not isinstance(cmd, list) or not 1 <= len(cmd) <= 64:
        raise Fail("E_CHECKSUM", "%s: invalid command" % what)
    for a in cmd:
        if not isinstance(a, str) or not 0 < len(a) <= 1024 or "\x00" in a:
            raise Fail("E_CHECKSUM", "%s: invalid command argument" % what)


SIDECAR_ARG_RE = re.compile(r"[A-Za-z0-9._/:=@,+-]{1,256}\Z")
SIDECAR_NAME_RE = re.compile(r"[a-z][a-z0-9]{0,15}\Z")
MAX_SIDECARS = 4


def sidecars(m):
    """0.10 (B) : conteneurs annexes d'un service (service.sidecars), déjà validés par check_module."""
    svc = m.get("service") if isinstance(m, dict) else None
    sc = svc.get("sidecars") if isinstance(svc, dict) else None
    return sc if isinstance(sc, list) else []


def module_images(m):
    """Images d'un module : la sienne, puis celles de ses conteneurs annexes (toutes par empreinte)."""
    out = [m["image"]] if isinstance(m.get("image"), str) else []
    out += [s["image"] for s in sidecars(m) if isinstance(s, dict) and isinstance(s.get("image"), str)]
    return out


def _check_sidecars(m, what):
    svc = m.get("service")
    raw = svc.get("sidecars") if isinstance(svc, dict) else None
    if raw is None:
        return
    if m["type"] != "service" or not isinstance(raw, list) or not 1 <= len(raw) <= MAX_SIDECARS:
        raise Fail("E_CHECKSUM", "%s: invalid service.sidecars" % what)
    names = set()
    vols = {v.get("name") for v in (svc.get("volumes") or []) if isinstance(v, dict)}
    for s in raw:
        if not isinstance(s, dict) or not isinstance(s.get("name"), str) or not SIDECAR_NAME_RE.match(s["name"]) \
                or s["name"] in names:
            raise Fail("E_CHECKSUM", "%s: invalid sidecar name" % what)
        names.add(s["name"])
        if not isinstance(s.get("image"), str) or not IMAGE_RE.match(s["image"]):
            raise Fail("E_CHECKSUM", "%s: sidecar image must be pinned by digest" % what)
        if s.get("command") is not None:
            _check_command(s["command"], what)
            # Argument écrit dans Exec= d'une unité Quadlet : ni guillemet, ni espace, ni saut de ligne.
            if not all(isinstance(a, str) and SIDECAR_ARG_RE.match(a) for a in s["command"]):
                raise Fail("E_CHECKSUM", "%s: invalid sidecar command" % what)
        ep = s.get("entrypoint")
        if ep is not None and (not isinstance(ep, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,200}", ep) or ".." in ep):
            raise Fail("E_CHECKSUM", "%s: invalid sidecar entrypoint" % what)
        mem = s.get("memory_mb", 512)
        if not isinstance(mem, int) or isinstance(mem, bool) or not 64 <= mem <= 16384:
            raise Fail("E_CHECKSUM", "%s: invalid sidecar memory" % what)
        sv = s.get("volumes", [])
        if not isinstance(sv, list) or any(v not in vols for v in sv):
            raise Fail("E_CHECKSUM", "%s: sidecar volume not declared by the service" % what)


def check_module(m):
    """Contrôles propres au moteur, indépendants du schéma (défense en profondeur)."""
    if not isinstance(m, dict):
        raise Fail("E_CHECKSUM", "module entry must be an object")
    mid, ver = m.get("id"), m.get("version")
    if not isinstance(mid, str) or not MODULE_ID_RE.match(mid):
        raise Fail("E_CHECKSUM", "invalid module id")
    if not isinstance(ver, str) or not MODULE_VERSION_RE.match(ver):
        raise Fail("E_CHECKSUM", "%s: invalid version" % mid)
    what = "%s %s" % (mid, ver)
    if m.get("type") not in TYPES:
        raise Fail("E_CHECKSUM", "%s: invalid type" % what)
    # Un feed est déclaratif en 0.2 (sans image) ; tout autre module a une image.
    if (m["type"] != "feed" or m.get("image") is not None) and \
            (not isinstance(m.get("image"), str) or not IMAGE_RE.match(m["image"])):
        raise Fail("E_CHECKSUM", "%s: image must be pinned by digest" % what)
    _check_sidecars(m, what)
    lic = m.get("license")
    if not isinstance(lic, dict) or lic.get("restrictions") not in RESTRICTIONS:
        raise Fail("E_CHECKSUM", "%s: invalid license" % what)
    if m["type"] == "scanner":
        scan = m.get("scan")
        if not isinstance(scan, dict):
            raise Fail("E_CHECKSUM", "%s: scanner without scan" % what)
        _check_command(scan.get("command"), what)
        if scan.get("sbom_command") is not None:   # 0.5, contrat 14
            _check_command(scan["sbom_command"], what)
        if scan.get("image_command") is not None:  # 0.10, H10
            _check_command(scan["image_command"], what)
        for flag in ("requires_sbom", "prefers_sbom", "service_optional", "incremental"):
            if not isinstance(scan.get(flag, False), bool):
                raise Fail("E_CHECKSUM", "%s: invalid scan.%s" % (what, flag))
        env = scan.get("env") or {}
        if not isinstance(env, dict) or any(not isinstance(k, str) or not ENV_KEY_RE.match(k)
                                            or not isinstance(v, str) or len(v) > 1024 or "\x00" in v
                                            for k, v in env.items()):
            raise Fail("E_CHECKSUM", "%s: invalid scan.env" % what)
        codes = scan.get("exit_codes_ok", [0, 1])
        if not isinstance(codes, list) or not codes or any(
                not isinstance(x, int) or isinstance(x, bool) or not 0 <= x <= 255 or x in (125, 126, 127)
                for x in codes):
            raise Fail("E_CHECKSUM", "%s: invalid scan.exit_codes_ok" % what)
    if m["type"] == "service" and (m.get("service") or {}).get("variants"):
        from . import variants
        try:
            variants.declared(m)
        except Fail as f:
            raise Fail("E_CHECKSUM", "%s: %s" % (what, f.message))
    h = m.get("health")
    if isinstance(h, dict) and "command" in h:
        _check_command(h["command"], what)
    tb = m.get("testbed_sha256")
    if tb is not None and not (isinstance(tb, str) and re.fullmatch(r"[0-9a-f]{64}", tb)):
        raise Fail("E_CHECKSUM", "%s: invalid testbed_sha256" % what)


def verify_index(d, expected_n):
    """Vérifie le contenu de d ; retourne (index, octets de l'index, empreintes)."""
    verify_signature(d)
    sums = parse_sums(os.path.join(d, "SHA256SUMS"))
    ipath = os.path.join(d, "catalog-index.json")
    if not os.path.isfile(ipath) or os.path.getsize(ipath) > MAX_INDEX:
        raise Fail("E_CHECKSUM", "catalog-index.json missing or too large")
    if selfupdate.sha256_file(ipath) != sums["catalog-index.json"]:
        raise Fail("E_CHECKSUM", "catalog-index.json checksum mismatch")
    with open(ipath, "rb") as f:
        raw = f.read()
    try:
        idx = common.loads_strict(raw)
    except common.JsonError:
        raise Fail("E_CHECKSUM", "catalog-index.json is not valid JSON")
    v = _index_validator()
    errs = v.errors(idx)
    if errs:
        raise Fail("E_CHECKSUM", "catalog index does not match its schema: %s" % "; ".join(errs[:3]))
    if not isinstance(idx, dict) or idx.get("schema") != 1:
        raise Fail("E_CHECKSUM", "unsupported catalog index format")
    n = idx.get("version")
    if not isinstance(n, int) or isinstance(n, bool) or n != expected_n:
        raise Fail("E_VERSION", "index number differs from the release tag")
    seen = set()
    for m in idx.get("modules") or []:
        check_module(m)
        key = (m["id"], m["version"])
        if key in seen:
            raise Fail("E_CHECKSUM", "duplicate module %s %s" % key)
        seen.add(key)
        arch = m.get("testbed_archive")
        if arch is not None and arch != "testbed-%s-%s.tar.zst" % key:
            raise Fail("E_CHECKSUM", "%s %s: unexpected testbed archive name" % key)
        if arch is not None and sums.get(arch) != m.get("testbed_sha256"):
            raise Fail("E_CHECKSUM", "%s %s: testbed checksum differs from SHA256SUMS" % key)
    return idx, raw, sums


def installed_index():
    try:
        idx = common.load_json_file(INDEX_FILE, MAX_INDEX)
    except FileNotFoundError:
        return None
    except (OSError, common.JsonError):
        common.log("installed catalog index unreadable: it will be replaced")
        return None
    return idx if isinstance(idx, dict) else None


def verify_installed():
    """1.1 : index officiel installé revérifié (signature par la clé épinglée,
    empreinte de l'index) avant de tirer l'image d'une mise à jour de module."""
    if installed_index() is None:
        raise Fail("E_PRECONDITION", "catalog index not available")
    try:
        verify_index(CATALOG_DIR, installed_number())
    except Fail as f:
        raise Fail(f.code, "installed catalog index no longer verifies (%s): check the catalogue again, "
                           "or import a signed offline bundle" % f.message)


def installed_number():
    idx = installed_index()
    n = idx.get("version") if idx else None
    return n if isinstance(n, int) and not isinstance(n, bool) else 0


def private_modules(official_ids):
    """Modules des catalogues privés publiés (0.10, F15), chacun avec son origine.

    Un identifiant du catalogue officiel n'est jamais remplacé : un module privé
    qui en porte un (index officiel enrichi après la publication du privé) est
    écarté ici, et la console le signale."""
    try:
        doc = common.load_json_file(PRIVATE_MODULES_FILE, 16 << 20)
    except FileNotFoundError:
        return []
    except (OSError, common.JsonError):
        common.log("private catalogs view unreadable: ignored")
        return []
    out = []
    for m in (doc.get("modules") if isinstance(doc, dict) else None) or []:
        if not isinstance(m, dict) or m.get("id") in official_ids:
            continue
        origin = m.get("origin")
        if not isinstance(origin, str) or not re.fullmatch(r"private:[a-z0-9][a-z0-9-]{0,39}", origin):
            continue
        try:
            check_module(m)
        except Fail:
            continue
        out.append(m)
    return out


def source_info():
    try:
        s = common.load_json_file(SOURCE_FILE, 4096)
    except (OSError, common.JsonError):
        return None
    if not isinstance(s, dict) or not isinstance(s.get("repo"), str) \
            or not selfupdate.REPO_RE.match(s["repo"]) or tag_number(s.get("tag")) is None:
        return None
    return s


# --------------------------------------------------------------------------
# Demande refresh-catalog
# --------------------------------------------------------------------------

def refresh():
    from . import mirror
    if mirror.configured():
        # Appliance miroir déclarée (F17) : index pris dans son dernier lot signé,
        # vérifié par la clé épinglée du catalogue comme un téléchargement direct.
        return mirror.refresh_catalog()
    repo = source_repo()
    common.shared_dir(CATALOG_DIR)
    tmp = selfupdate.new_staging("catalog")
    try:
        set_step("catalog-find")
        n = find_latest(tmp, repo)
        cur = installed_number()
        if n < cur:
            raise Fail("E_VERSION", "catalog-v%d is older than the installed index (%d)" % (n, cur))
        set_step("catalog-download")
        fetch(tmp, repo, n)
        set_step("catalog-verify")
        idx, raw, _ = verify_index(tmp, n)
        changed = n != cur
        # 1.1 : signature gardée aussi quand elle manquait (index publié avant 0.2.x).
        kept = all(os.path.isfile(os.path.join(CATALOG_DIR, x)) for x in ("SHA256SUMS", "SHA256SUMS.sig"))
        if changed or installed_index() is None or not kept:
            set_step("catalog-publish")
            # Signature et empreintes gardées à côté : preuve de l'origine de l'index publié.
            for name in ("SHA256SUMS", "SHA256SUMS.sig"):
                with open(os.path.join(tmp, name), "rb") as f:
                    common.atomic_write(os.path.join(CATALOG_DIR, name), f.read(), 0o640)
            common.atomic_write(INDEX_FILE, raw, 0o640)
        common.write_json(SOURCE_FILE, {"repo": repo, "tag": "catalog-v%d" % n,
                                        "checked_at": common.iso(common.now())})
        return {"version": n, "previous": cur or None, "changed": changed,
                "modules": len(idx.get("modules") or []), "packs": len(idx.get("packs") or [])}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
