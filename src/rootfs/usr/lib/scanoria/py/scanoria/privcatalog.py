# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Catalogues privés (F15, contrat 52) : demande set-private-catalog {catalog_id[, upload_id]}.

Le helper relit lui-même la ligne private_catalogs (la demande ne porte que des
identifiants), puis :

- ligne absente ou désactivée : retire la publication du catalogue, sauf si un
  module installé en vient (E_PRIVCAT_IN_USE) ;
- sinon : récupère l'index privé (URL HTTPS déclarée, ou fichier signé
  téléversé pour une appliance hors ligne), le vérifie **avec la clé de ce
  catalogue seulement** (jamais la clé officielle, jamais celle d'un autre
  catalogue privé), puis le publie de façon atomique à côté de l'index officiel.

Refusés : clé mal formée, clé officielle, empreinte différente de celle que
l'administrateur a confirmée ; signature invalide ; fichier non listé ou
d'empreinte différente ; index ou manifeste hors schéma ; image sans empreinte ;
identifiant qui existe dans le catalogue officiel ou dans un autre catalogue
privé ; numéro d'index qui régresse, ou republié avec un autre contenu ; scanner
sans banc d'essai (F12) ; archive téléversée avec un chemin, un lien ou un
fichier spécial.

Publication (/var/lib/scanoria/catalog/private/) :
- <catalog_id>/ : SHA256SUMS, SHA256SUMS.sig, catalog-index.json et meta.json,
  preuve de l'origine de ce qui est publié ;
- modules.json : vue fusionnée lue par la console et par le moteur de modules,
  chaque module portant son origine « private:<nom> ». Écrite en dernier, en un
  seul fichier : c'est elle qui rend la publication atomique.
Les bancs d'essai vérifiés sont rangés dans le cache par empreinte du moteur
(testbed.CACHE) : installation et canaris les y retrouvent hors ligne.
"""

import base64
import hashlib
import os
import re
import shutil
import stat
import tarfile

from . import catalogverify, common, schema, selfupdate, testbed
from .common import Fail, set_step

PRIVATE_DIR = catalogverify.PRIVATE_DIR
MERGED_FILE = catalogverify.PRIVATE_MODULES_FILE
UPLOAD_NAME = "catalog.tar"
MAX_UPLOAD = 512 << 20
MAX_TESTBED = 16 << 20
MAX_CATALOGS = 20
MAX_MODULES = 200

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
FP_RE = re.compile(r"[0-9a-f]{64}\Z")
# Adresse de l'index : HTTPS, sans identifiants, requête ni fragment.
URL_RE = re.compile(r"https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~%+/-]{0,400})?\Z", re.ASCII)
# Clé publique Ed25519 (SubjectPublicKeyInfo, 44 octets en DER).
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
PEM_HEAD = "-----BEGIN PUBLIC KEY-----"
PEM_TAIL = "-----END PUBLIC KEY-----"
B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=]{1,76}\Z", re.ASCII)
TESTBED_NAME_RE = re.compile(r"testbed-[a-z0-9][a-z0-9-]{1,40}-[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}\.tar\.zst\Z")
FIXED_NAMES = ("SHA256SUMS", "SHA256SUMS.sig", "catalog-index.json")

ROW_SQL = r"""SELECT json_build_object(
  'id', id, 'name', name, 'public_key', public_key, 'fingerprint', fingerprint,
  'index_url', index_url, 'enabled', enabled, 'index_version', index_version)
FROM private_catalogs WHERE id = :'cat'::uuid;
"""


# --------------------------------------------------------------------------
# Clés
# --------------------------------------------------------------------------

def raw_public_key(pem):
    """Clé Ed25519 brute (32 octets) d'un PEM « PUBLIC KEY », ou None.

    Analyse ligne à ligne, sans expression ambiguë : un seul bloc, aucune
    en-tête, corps base64 canonique, SPKI Ed25519 exact. Tout le reste (clé
    privée comprise) est refusé."""
    if not isinstance(pem, str) or not pem.isascii() or len(pem) > 2000:
        return None
    lines = pem.replace("\r\n", "\n").strip("\n").split("\n")
    if len(lines) < 3 or lines[0] != PEM_HEAD or lines[-1] != PEM_TAIL:
        return None
    body = lines[1:-1]
    if not all(B64_LINE_RE.match(ln) for ln in body):
        return None
    b64 = "".join(body)
    try:
        der = base64.b64decode(b64, validate=True)
    except ValueError:
        return None
    if base64.b64encode(der).decode("ascii") != b64:
        return None
    if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
        return None
    return der[len(ED25519_SPKI_PREFIX):]


def fingerprint(pem):
    raw = raw_public_key(pem)
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def official_fingerprint():
    try:
        with open(common.PUBKEY, "r", encoding="ascii") as f:
            return fingerprint(f.read(4096))
    except (OSError, UnicodeDecodeError):
        return None


def check_key(row):
    """Contrôle la clé de la ligne ; retourne son empreinte."""
    fp = fingerprint(row["public_key"])
    if fp is None:
        raise Fail("E_PRIVCAT_KEY", "the enterprise key is not an Ed25519 public key in PEM form")
    if fp != row["fingerprint"]:
        # L'administrateur a confirmé une empreinte précise : jamais une autre clé.
        raise Fail("E_PRIVCAT_KEY", "the key does not match its confirmed fingerprint")
    if fp == official_fingerprint():
        raise Fail("E_PRIVCAT_KEY", "the official catalog key cannot sign a private catalog")
    return fp


# --------------------------------------------------------------------------
# Ligne de la base
# --------------------------------------------------------------------------

def load_row(catalog_id, timeout=60):
    """Ligne private_catalogs, ou None si elle n'existe plus."""
    script = "\\set cat '%s'\n%s" % (catalog_id, ROW_SQL)
    r = common.run("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q",
                               "-v", "ON_ERROR_STOP=1", "-d", "scanoria"],
                   input=script.encode("ascii"), timeout=timeout, stdout_limit=64 << 10)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "cannot read the private catalog")
    text = r.text.strip()
    if not text:
        return None
    try:
        row = common.loads_strict(text.encode("utf-8"))
    except common.JsonError:
        raise Fail("E_INTERNAL", "private catalog row unreadable")
    return check_row(row, catalog_id)


def check_row(row, catalog_id):
    """Forme exacte de la ligne : rien n'est supposé sûr parce que vient de la base."""
    if not isinstance(row, dict) or row.get("id") != catalog_id:
        raise Fail("E_PRIVCAT_NOT_FOUND", "private catalog not found")
    if not isinstance(row.get("name"), str) or not NAME_RE.match(row["name"]):
        raise Fail("E_PRIVCAT_NOT_FOUND", "private catalog has an invalid name")
    if not isinstance(row.get("fingerprint"), str) or not FP_RE.match(row["fingerprint"]):
        raise Fail("E_PRIVCAT_KEY", "invalid key fingerprint")
    if not isinstance(row.get("public_key"), str):
        raise Fail("E_PRIVCAT_KEY", "invalid enterprise key")
    url = row.get("index_url")
    if url is not None and not (isinstance(url, str) and URL_RE.match(url) and ".." not in url.split("/")):
        raise Fail("E_PRIVCAT_SOURCE", "invalid index address")
    if not isinstance(row.get("enabled"), bool):
        raise Fail("E_INTERNAL", "private catalog row malformed")
    v = row.get("index_version")
    if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
        raise Fail("E_INTERNAL", "private catalog row malformed")
    return row


# --------------------------------------------------------------------------
# Publication en place
# --------------------------------------------------------------------------

def catalog_dir(catalog_id):
    return os.path.join(PRIVATE_DIR, catalog_id)


def published_meta(catalog_id):
    try:
        m = common.load_json_file(os.path.join(catalog_dir(catalog_id), "meta.json"), 64 << 10)
    except (OSError, common.JsonError):
        return None
    if not isinstance(m, dict) or m.get("id") != catalog_id or not isinstance(m.get("name"), str):
        return None
    return m


def published_ids():
    try:
        names = os.listdir(PRIVATE_DIR)
    except FileNotFoundError:
        return []
    return sorted(n for n in names if UUID_RE.match(n) and os.path.isdir(os.path.join(PRIVATE_DIR, n))
                  and not os.path.islink(os.path.join(PRIVATE_DIR, n)))


def published_index(catalog_id):
    try:
        idx = common.load_json_file(os.path.join(catalog_dir(catalog_id), "catalog-index.json"),
                                    catalogverify.MAX_INDEX)
    except (OSError, common.JsonError):
        return None
    return idx if isinstance(idx, dict) else None


def rebuild_merged():
    """Réécrit modules.json depuis les catalogues publiés (un seul fichier, atomique)."""
    catalogs, modules = [], []
    for cid in published_ids():
        meta, idx = published_meta(cid), published_index(cid)
        if meta is None or idx is None:
            continue
        mods = []
        for m in idx.get("modules") or []:
            if isinstance(m, dict):
                mods.append(dict(m, origin="private:" + meta["name"], catalog_id=cid))
        modules += mods
        catalogs.append({"id": cid, "name": meta["name"], "fingerprint": meta.get("fingerprint"),
                         "version": idx.get("version"), "generated_at": idx.get("generated_at"),
                         "published_at": meta.get("published_at"), "modules": len(mods)})
    common.shared_dir(PRIVATE_DIR)
    common.write_json(MERGED_FILE, {"schema": 1, "updated_at": common.iso(common.now()),
                                    "catalogs": catalogs, "modules": modules}, 0o640)
    return catalogs


def installed_from(name):
    """Modules installés qui viennent du catalogue privé « name »."""
    from . import modules
    reg = modules.load_registry()
    origin = "private:" + name
    return sorted(mid for mid, e in reg["modules"].items()
                  if isinstance(e.get("manifest"), dict) and e["manifest"].get("origin") == origin)


def unpublish(catalog_id, reason):
    meta = published_meta(catalog_id)
    d = catalog_dir(catalog_id)
    if meta is None and not os.path.lexists(d):
        rebuild_merged()
        return {"catalog_id": catalog_id, "action": reason, "removed": False}
    if meta is not None:
        used = installed_from(meta["name"])
        if used:
            raise Fail("E_PRIVCAT_IN_USE", "installed modules come from this catalog: %s" % ", ".join(used[:20]),
                       {"modules": used[:50]})
    if os.path.islink(d) or not os.path.isdir(d):
        if os.path.lexists(d):
            os.unlink(d)
    else:
        shutil.rmtree(d)
    rebuild_merged()
    return {"catalog_id": catalog_id, "action": reason, "removed": True}


# --------------------------------------------------------------------------
# Récupération
# --------------------------------------------------------------------------

def fetch_url(tmp, base, names_after_index):
    """Télécharge les fichiers fixes, puis les bancs d'essai listés (callback)."""
    base = base.rstrip("/")
    for name, limit in (("SHA256SUMS", catalogverify.MAX_SUMS), ("SHA256SUMS.sig", catalogverify.SIG_SIZE),
                        ("catalog-index.json", catalogverify.MAX_INDEX)):
        _download(base, name, tmp, limit)
    for name in names_after_index(tmp):
        _download(base, name, tmp, MAX_TESTBED)


def _download(base, name, tmp, limit):
    code, _ = selfupdate.curl("%s/%s" % (base, name), os.path.join(tmp, name), limit, timeout=120)
    if code == 0:
        raise Fail("E_NETWORK", "private catalog source unreachable")
    if code != 200:
        raise Fail("E_PRIVCAT_SOURCE", "cannot download %s (HTTP %d)" % (name, code))


def open_upload(upload_id):
    if not isinstance(upload_id, str) or not common.UUID4_RE.match(upload_id):
        raise Fail("E_INVALID_PARAM", "invalid upload id")
    d = os.path.join(selfupdate.UPLOADS, upload_id)
    try:
        dst = os.lstat(d)
    except FileNotFoundError:
        raise Fail("E_PRIVCAT_SOURCE", "upload not found")
    if not stat.S_ISDIR(dst.st_mode):
        raise Fail("E_PRIVCAT_ARCHIVE", "invalid upload directory")
    try:
        fd = os.open(os.path.join(d, UPLOAD_NAME), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise Fail("E_PRIVCAT_SOURCE", "%s missing from the upload" % UPLOAD_NAME)
    except OSError:
        raise Fail("E_PRIVCAT_ARCHIVE", "upload is not a regular file")
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_UPLOAD:
        os.close(fd)
        raise Fail("E_PRIVCAT_ARCHIVE", "upload is not a regular file of an acceptable size")
    os.set_blocking(fd, True)
    return d, os.fdopen(fd, "rb")


def extract_upload(f, tmp):
    """Archive tar non compressée, à plat : fichiers ordinaires aux noms attendus seulement."""
    seen = set()
    try:
        with tarfile.open(fileobj=f, mode="r|") as tf:
            for mem in tf:
                name = mem.name
                if name.startswith("./"):
                    name = name[2:]
                if not mem.isreg() or "/" in name or name in seen or \
                        not (name in FIXED_NAMES or TESTBED_NAME_RE.match(name)):
                    raise Fail("E_PRIVCAT_ARCHIVE", "unexpected archive member")
                limit = {"SHA256SUMS": catalogverify.MAX_SUMS, "SHA256SUMS.sig": catalogverify.SIG_SIZE,
                         "catalog-index.json": catalogverify.MAX_INDEX}.get(name, MAX_TESTBED)
                if mem.size > limit or len(seen) >= MAX_MODULES + len(FIXED_NAMES):
                    raise Fail("E_PRIVCAT_ARCHIVE", "archive member too large")
                seen.add(name)
                src = tf.extractfile(mem)
                fd = os.open(os.path.join(tmp, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
    except tarfile.TarError:
        raise Fail("E_PRIVCAT_ARCHIVE", "unreadable archive (plain tar expected)")
    for name in FIXED_NAMES:
        if name not in seen:
            raise Fail("E_PRIVCAT_ARCHIVE", "%s missing from the archive" % name)
    return seen


# --------------------------------------------------------------------------
# Vérification
# --------------------------------------------------------------------------

def verify_signature(tmp, pem):
    keyfile = os.path.join(tmp, ".key.pem")
    with open(keyfile, "w", encoding="ascii") as f:
        f.write(pem.strip() + "\n")
    try:
        catalogverify.verify_signature_with(tmp, keyfile)
    except Fail as e:
        raise Fail("E_PRIVCAT_SIGNATURE", e.message)
    finally:
        os.unlink(keyfile)


def _sums(tmp):
    try:
        return catalogverify.parse_sums(os.path.join(tmp, "SHA256SUMS"))
    except Fail as e:
        raise Fail("E_PRIVCAT_CHECKSUM", e.message)


def _module_validator():
    try:
        return schema.load("schemas", "module")
    except FileNotFoundError:
        raise Fail("E_PRECONDITION", "module manifest schema missing")


def check_index(tmp, sums, official, others):
    """Index privé vérifié ; retourne (index, octets)."""
    ipath = os.path.join(tmp, "catalog-index.json")
    if not os.path.isfile(ipath) or os.path.islink(ipath):
        raise Fail("E_PRIVCAT_CHECKSUM", "catalog-index.json missing")
    if selfupdate.sha256_file(ipath) != sums["catalog-index.json"]:
        raise Fail("E_PRIVCAT_CHECKSUM", "catalog-index.json checksum mismatch")
    with open(ipath, "rb") as f:
        raw = f.read(catalogverify.MAX_INDEX + 1)
    try:
        idx = common.loads_strict(raw)
    except common.JsonError:
        raise Fail("E_PRIVCAT_SCHEMA", "catalog-index.json is not valid JSON")
    for m in (idx.get("modules") if isinstance(idx, dict) else None) or []:
        # Image d'abord : code précis pour une image sans empreinte (principe 6).
        img = m.get("image") if isinstance(m, dict) else None
        if isinstance(m, dict) and (m.get("type") != "feed" or img is not None):
            if not isinstance(img, str) or not catalogverify.IMAGE_RE.match(img):
                raise Fail("E_PRIVCAT_IMAGE", "%s: image must be pinned by digest (@sha256:)" % m.get("id"))
        if isinstance(m, dict) and m.get("type") == "scanner" and \
                (m.get("testbed_archive") is None or m.get("testbed_sha256") is None):
            raise Fail("E_PRIVCAT_TESTBED", "%s: a scanner ships a testbed (F12)" % m.get("id"))
    errs = catalogverify.index_validator().errors(idx)
    if errs:
        raise Fail("E_PRIVCAT_SCHEMA", "private index does not match its schema: %s" % "; ".join(errs[:3]))
    if idx.get("packs"):
        raise Fail("E_PRIVCAT_SCHEMA", "a private catalog carries no packs")
    mods = idx["modules"]
    if len(mods) > MAX_MODULES:
        raise Fail("E_PRIVCAT_SCHEMA", "too many modules in a private catalog")
    mv = _module_validator()
    own = {m.get("id") for m in mods if isinstance(m, dict)}
    seen = set()
    for m in mods:
        mid = m.get("id")
        if mid in official:
            raise Fail("E_PRIVCAT_OFFICIAL_ID", "module %s exists in the official catalog" % mid)
        if mid in others:
            raise Fail("E_PRIVCAT_CONFLICT", "module %s already comes from private catalog %s" % (mid, others[mid]))
        if "origin" in m or "catalog_id" in m:
            raise Fail("E_PRIVCAT_SCHEMA", "%s: origin is set by the appliance, never by the index" % mid)
        manifest = {k: v for k, v in m.items() if k not in ("testbed_archive", "testbed_sha256")}
        if manifest.get("image_pending") is not None:
            raise Fail("E_PRIVCAT_SCHEMA", "%s: image_pending is not allowed in a private catalog" % mid)
        errs = mv.errors(manifest)
        if errs:
            raise Fail("E_PRIVCAT_SCHEMA", "%s: manifest does not match its schema: %s" % (mid, "; ".join(errs[:3])))
        try:
            catalogverify.check_module(m)
        except Fail as e:
            raise Fail("E_PRIVCAT_SCHEMA", e.message)
        key = (mid, m["version"])
        if key in seen:
            raise Fail("E_PRIVCAT_SCHEMA", "duplicate module %s %s" % key)
        seen.add(key)
        for dep in (m.get("requires") or {}).get("modules") or []:
            if dep not in official and dep not in own:
                raise Fail("E_PRIVCAT_SCHEMA", "%s requires %s, absent from both catalogs" % (mid, dep))
        arch, digest = m.get("testbed_archive"), m.get("testbed_sha256")
        if m["type"] == "scanner" and (arch is None or digest is None):
            raise Fail("E_PRIVCAT_TESTBED", "%s: a scanner ships a testbed (F12)" % mid)
        if arch is not None and arch != "testbed-%s-%s.tar.zst" % key:
            raise Fail("E_PRIVCAT_TESTBED", "%s: unexpected testbed archive name" % mid)
        if arch is not None and sums.get(arch) != digest:
            raise Fail("E_PRIVCAT_TESTBED", "%s: testbed checksum differs from SHA256SUMS" % mid)
    listed = {m["testbed_archive"] for m in mods if m.get("testbed_archive")}
    if set(sums) - {"catalog-index.json"} != listed:
        raise Fail("E_PRIVCAT_CHECKSUM", "SHA256SUMS and the index list different testbeds")
    return idx, raw


def check_testbeds(tmp, sums, present):
    for name, digest in sorted(sums.items()):
        if name == "catalog-index.json":
            continue
        if name not in present:
            raise Fail("E_PRIVCAT_TESTBED", "%s missing" % name)
        path = os.path.join(tmp, name)
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_TESTBED:
            raise Fail("E_PRIVCAT_TESTBED", "%s is not an acceptable file" % name)
        if selfupdate.sha256_file(path) != digest:
            raise Fail("E_PRIVCAT_TESTBED", "%s checksum mismatch" % name)


def other_private_ids(catalog_id):
    """Identifiants des modules des autres catalogues privés publiés : {id: nom}."""
    out = {}
    for cid in published_ids():
        if cid == catalog_id:
            continue
        meta, idx = published_meta(cid), published_index(cid)
        if meta is None or idx is None:
            continue
        for m in idx.get("modules") or []:
            if isinstance(m, dict) and isinstance(m.get("id"), str):
                out[m["id"]] = meta["name"]
    return out


# --------------------------------------------------------------------------
# Demande
# --------------------------------------------------------------------------

def act_set_private_catalog(c):
    prm = c.req["params"]
    upload_id = prm.get("upload_id")
    try:
        return _set_private_catalog(c, prm["catalog_id"], upload_id)
    finally:
        if isinstance(upload_id, str) and common.UUID4_RE.match(upload_id):
            # Fichier téléversé lu une seule fois, quelle que soit l'issue.
            shutil.rmtree(os.path.join(selfupdate.UPLOADS, upload_id), ignore_errors=True)


def _set_private_catalog(c, cid, upload_id):
    if not UUID_RE.match(cid):
        raise Fail("E_INVALID_PARAM", "invalid catalog id")
    common.shared_dir(catalogverify.CATALOG_DIR)
    common.shared_dir(PRIVATE_DIR)
    set_step("privcat-row")
    row = load_row(cid, timeout=min(60, c.left()))
    if row is None:
        return unpublish(cid, "removed")
    if not row["enabled"]:
        return unpublish(cid, "disabled")
    fp = check_key(row)
    meta = published_meta(cid)
    if meta is None and len(published_ids()) >= MAX_CATALOGS:
        raise Fail("E_PRIVCAT_CONFLICT", "too many private catalogs (%d at most)" % MAX_CATALOGS)
    if meta is not None and meta.get("name") != row["name"]:
        used = installed_from(meta["name"])
        if used:
            raise Fail("E_PRIVCAT_IN_USE", "installed modules come from this catalog under its former name",
                       {"modules": used[:50]})
    official_idx = catalogverify.installed_index() or {}
    official = {m.get("id") for m in official_idx.get("modules") or [] if isinstance(m, dict)}
    tmp = selfupdate.new_staging("privcat")
    try:
        set_step("privcat-fetch")
        if upload_id is not None:
            _, f = open_upload(upload_id)
            try:
                present = extract_upload(f, tmp)
            finally:
                f.close()
        elif row["index_url"]:
            present = set(FIXED_NAMES)

            def after_index(t):
                # Signature d'abord : rien d'autre n'est téléchargé pour un index non signé.
                verify_signature(t, row["public_key"])
                names = [n for n in _sums(t) if n != "catalog-index.json"]
                for n in names:
                    if not TESTBED_NAME_RE.match(n):
                        raise Fail("E_PRIVCAT_CHECKSUM", "unexpected file in SHA256SUMS")
                present.update(names)
                return names
            fetch_url(tmp, row["index_url"], after_index)
        else:
            raise Fail("E_PRIVCAT_SOURCE", "no index address and no uploaded file")
        set_step("privcat-verify")
        verify_signature(tmp, row["public_key"])
        sums = _sums(tmp)
        extra = present - set(sums) - {"SHA256SUMS", "SHA256SUMS.sig"}
        if extra:
            raise Fail("E_PRIVCAT_CHECKSUM", "files not listed in SHA256SUMS")
        idx, raw = check_index(tmp, sums, official, other_private_ids(cid))
        check_testbeds(tmp, sums, present)
        n = idx["version"]
        cur_idx = published_index(cid)
        cur = max(row["index_version"] or 0, (meta or {}).get("version") or 0)
        if n < cur:
            raise Fail("E_PRIVCAT_VERSION", "private index %d is older than the published one (%d)" % (n, cur))
        same = cur_idx is not None and cur_idx.get("version") == n
        if same and selfupdate.sha256_file(os.path.join(catalog_dir(cid), "catalog-index.json")) != sums["catalog-index.json"]:
            raise Fail("E_PRIVCAT_VERSION", "index %d was already published with another content" % n)
        key_changed = meta is not None and meta.get("fingerprint") != fp
        set_step("privcat-publish")
        for name in sorted(sums):
            if name != "catalog-index.json":
                testbed._to_cache(sums[name], os.path.join(tmp, name))
        d = catalog_dir(cid)
        if os.path.islink(d):
            os.unlink(d)
        common.shared_dir(d)
        for name in ("SHA256SUMS", "SHA256SUMS.sig"):
            with open(os.path.join(tmp, name), "rb") as f:
                common.atomic_write(os.path.join(d, name), f.read(), 0o640)
        common.atomic_write(os.path.join(d, "catalog-index.json"), raw, 0o640)
        common.write_json(os.path.join(d, "meta.json"), {
            "id": cid, "name": row["name"], "fingerprint": fp, "version": n,
            "source": "upload" if upload_id is not None else "url",
            "published_at": common.iso(common.now())}, 0o640)
        rebuild_merged()
        return {"catalog_id": cid, "name": row["name"], "action": "unchanged" if same else "published",
                "version": n, "previous": cur or None, "modules": len(idx["modules"]),
                "key_changed": key_changed, "fingerprint": fp}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
