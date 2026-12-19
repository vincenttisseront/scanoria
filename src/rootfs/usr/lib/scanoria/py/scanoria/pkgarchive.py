# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Archives des dépendances publiques, pour une analyse hors ligne (1.2.13, P4, GuardDog).

Décision du 2026-12-19 (option recommandée) : l'appliance télécharge les
archives publiées des dépendances verrouillées, vérifie chacune contre
l'empreinte du lockfile, puis GuardDog les analyse dans son conteneur sans
réseau. Le code des paquets n'est jamais exécuté ni installé : il n'est que lu.

Le runner fait la récupération lui-même, avant le conteneur, et ne fait
confiance à rien dans le dépôt :
- lockfiles lus sans suivre de lien, taille bornée, nombre de fichiers et de
  paquets bornés : package-lock.json et npm-shrinkwrap.json (version 2 et 3),
  Pipfile.lock, poetry.lock, uv.lock, requirements*.txt avec --hash ;
- seul un paquet servi par le registre public est demandé : npm dont le
  « resolved » est exactement l'archive de registry.npmjs.org, PyPI dont la
  source est pypi.org. Un paquet d'un registre privé ou d'une autre source
  (Git, fichier, lien) n'est jamais demandé au registre public : son nom
  ne sort pas (confusion de dépendances, P4) ;
- l'URL est construite ici vers un hôte fixe (registry.npmjs.org, pypi.org,
  files.pythonhosted.org), composants validés ; aucune redirection ;
- curl : HTTPS seul, certificat vérifié, taille et délai bornés, proxy de
  /etc/environment s'il existe (comme les dates de paquets, H5) ;
- une archive n'est gardée que si son empreinte est celle du lockfile
  (sha512 de npm, sha256 de PyPI) ; une empreinte absente ou plus faible
  (sha1) : le paquet n'est pas analysé, et c'est compté.

Ce qui sort : le nom et la version de dépendances publiques, comme pour la
quarantaine des nouvelles versions (H5). Jamais le code du projet.

Verdicts en cache (root, VARLIB/cache/package-verdicts/<module>/<image>) : un
verdict est attaché à l'empreinte de l'archive et à l'image du module, donc
seules les nouvelles dépendances sont téléchargées et analysées. Il est
revalidé strictement à la lecture comme à l'écriture.

Sans Internet : rien n'est récupéré, le module tourne sur ce qui est en cache
et le reste est noté dans la couverture (G15), jamais une erreur (G13).
"""

import base64
import concurrent.futures
import hashlib
import json
import os
import re
import stat
import tempfile
import time

from . import common, feeds

CACHE = common.VARLIB + "/cache/package-verdicts"
MOUNT = "/packages"
INDEX = "index.json"
VERDICTS = "verdicts.json"

MAX_PACKAGES = 300
MAX_LOCKFILES = 40
MAX_LOCKFILE = 32 << 20
MAX_DEPTH = 8
MAX_WALK = 20000
MAX_ARCHIVE = 64 << 20
MAX_TOTAL = 512 << 20
MAX_META = 4 << 20
REQUEST_TIMEOUT = 60
BUDGET_S = 600
WORKERS = 4
OFFLINE_AFTER = 3
NETWORK_REASONS = ("proxy unreachable", "host name does not resolve", "connection refused or unreachable",
                   "timed out", "TLS handshake failed")
SKIP_DIRS = {"node_modules", ".git", "vendor", ".venv", "venv", "__pycache__", "site-packages", "dist", "build"}

NPM_HOST = "https://registry.npmjs.org"
PYPI_HOST = "https://pypi.org"
PYPI_FILES = "https://files.pythonhosted.org/packages/"
PYPI_SIMPLE = ("https://pypi.org/simple", "https://pypi.org/simple/", "https://pypi.python.org/simple",
               "https://pypi.python.org/simple/")

NPM_NAME_RE = re.compile(r"(@[a-z0-9][a-z0-9._~-]{0,100}/)?[a-z0-9][a-z0-9._~-]{0,113}\Z")
PYPI_NAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?\Z")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_!-]{0,63}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
SHA512_B64_RE = re.compile(r"sha512-([A-Za-z0-9+/]{86}==)\Z")
FILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\Z")
NPM_KEY_RE = re.compile(r'^[ \t]*"((?:[^"\\]|\\.){1,600})"[ \t]*:[ \t]*\{')
REQ_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,99})(?:\[[A-Za-z0-9,._ -]{0,200}\])?[ \t]*==[ \t]*([0-9A-Za-z][0-9A-Za-z.+_!-]{0,63})")
REQ_HASH_RE = re.compile(r"--hash[= ]sha256:([0-9a-f]{64})")
REQ_INDEX_RE = re.compile(r"^[ \t]*(?:-i|--index-url|--extra-index-url|-f|--find-links)[ \t=]+(\S+)", re.M)
REQ_NAME_RE = re.compile(r"requirements[A-Za-z0-9._-]{0,60}\.txt\Z")
TOML_NAME_RE = re.compile(r'^name[ \t]*=[ \t]*"([^"]{1,200})"')

LABELS = ("no_risks_detected", "low", "suspicious", "high_risk")
RULE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,80}\Z")
PKG_PATH_RE = re.compile(r"[A-Za-z0-9._@+-]{1,100}(/[A-Za-z0-9._@+-]{1,100}){0,15}\Z")
ID_RE = re.compile(r"p[0-9]{4}\Z")


class Network(Exception):
    """Réseau injoignable (proxy, résolution, délai) : la récupération s'arrête."""


def spec_of(m):
    """scan.packages du manifeste ({"ecosystems": [...]}) ou None."""
    p = ((m or {}).get("scan") or {}).get("packages")
    if not isinstance(p, dict):
        return None
    eco = [e for e in p.get("ecosystems") or [] if e in ("npm", "pypi")]
    return {"ecosystems": eco} if eco else None


def _base(kind):
    # Mode test seulement : registres servis par un faux serveur local (tests/b65-guarddog.sh).
    if common.TEST_ROOT and os.environ.get("SCANORIA_TEST_PKGARCHIVE_BASE"):
        return os.environ["SCANORIA_TEST_PKGARCHIVE_BASE"].rstrip("/") + "/" + kind
    return {"npm": NPM_HOST, "pypi": PYPI_HOST, "files": PYPI_FILES.rstrip("/")}[kind]


def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


# --------------------------------------------------------------------------
# Lockfiles
# --------------------------------------------------------------------------

def _read(path):
    """Contenu d'un fichier ordinaire de taille bornée, sans suivre de lien ; None sinon."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_LOCKFILE:
            return None
        data = f.read(MAX_LOCKFILE + 1)
    if len(data) > MAX_LOCKFILE:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def lockfiles(src):
    """[(chemin relatif, type)] des lockfiles de src, sans suivre de lien, bornés."""
    out, seen = [], 0
    for root, dirs, names in os.walk(src, followlinks=False):
        rel_root = os.path.relpath(root, src)
        depth = 0 if rel_root == "." else rel_root.count(os.sep) + 1
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and depth < MAX_DEPTH)
        for n in sorted(names):
            seen += 1
            if seen > MAX_WALK or len(out) >= MAX_LOCKFILES:
                return out
            kind = None
            if n in ("package-lock.json", "npm-shrinkwrap.json"):
                kind = "npm"
            elif n == "Pipfile.lock":
                kind = "pipfile"
            elif n == "poetry.lock":
                kind = "poetry"
            elif n == "uv.lock":
                kind = "uv"
            elif REQ_NAME_RE.match(n):
                kind = "requirements"
            if kind:
                out.append((n if rel_root == "." else rel_root.replace(os.sep, "/") + "/" + n, kind))
    return out


def _pkg(eco, name, version, hashes, lockfile, line):
    return {"ecosystem": eco, "name": name, "version": version, "hashes": sorted(set(hashes)),
            "lockfile": lockfile, "line": max(1, int(line or 1))}


def parse_npm(text, rel, counts):
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        counts["unreadable"] += 1
        return []
    pkgs = doc.get("packages") if isinstance(doc, dict) else None
    if not isinstance(pkgs, dict):
        counts["unsupported"] += 1          # lockfile v1 : « dependencies » imbriquées, non lu
        return []
    lines = {}
    for i, ln in enumerate(text.splitlines()[:2000000], 1):
        mt = NPM_KEY_RE.match(ln)
        if mt and mt.group(1) not in lines:
            lines[mt.group(1)] = i
    out = []
    for key, v in pkgs.items():
        if not key or not isinstance(v, dict) or "node_modules/" not in key:
            continue
        if v.get("link") or v.get("inBundle") or v.get("bundled"):
            continue                        # lien local ; paquet embarqué dans l'archive de son parent
        name = key.rsplit("node_modules/", 1)[1]
        version, resolved = v.get("version"), v.get("resolved")
        if not (isinstance(version, str) and NPM_NAME_RE.match(name) and VERSION_RE.match(version)):
            counts["unsupported"] += 1
            continue
        base = name.rsplit("/", 1)[-1]
        if resolved != "%s/%s/-/%s-%s.tgz" % (NPM_HOST, name, base, version):
            counts["private"] += 1          # autre registre, Git, fichier, alias : jamais demandé
            continue
        integ = [m.group(1) for m in (SHA512_B64_RE.match(x) for x in str(v.get("integrity") or "").split()) if m]
        if not integ:
            counts["unverifiable"] += 1
            continue
        out.append(_pkg("npm", name, version, ["sha512-" + x for x in integ], rel, lines.get(key)))
    return out


def _toml(text, counts):
    try:
        import tomllib
    except ImportError:                     # Python < 3.11 : jamais sur l'appliance
        counts["unsupported"] += 1
        return None
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError):
        counts["unreadable"] += 1
        return None


def _toml_lines(text):
    """{nom normalisé: ligne} des « name = "…" » d'un lockfile TOML."""
    out = {}
    for i, ln in enumerate(text.splitlines(), 1):
        mt = TOML_NAME_RE.match(ln)
        if mt:
            out.setdefault(pep503(mt.group(1)), i)
    return out


def _sha256s(values):
    out = []
    for h in values:
        if isinstance(h, str) and h.startswith("sha256:") and SHA256_RE.match(h[7:]):
            out.append(h[7:])
    return out


def _pypi(name, version, hashes, rel, line, counts, out):
    if isinstance(version, str) and version.startswith("=="):
        version = version[2:]
    if not (isinstance(name, str) and isinstance(version, str) and PYPI_NAME_RE.match(name) and VERSION_RE.match(version)):
        counts["unsupported"] += 1
        return
    if not hashes:
        counts["unverifiable"] += 1
        return
    out.append(_pkg("pypi", pep503(name), version, hashes, rel, line))


def parse_poetry(text, rel, counts):
    doc = _toml(text, counts)
    lines, out = _toml_lines(text), []
    for p in (doc or {}).get("package") or []:
        if not isinstance(p, dict):
            continue
        if p.get("source"):
            counts["private"] += 1          # [package.source] : registre privé, Git, fichier
            continue
        hashes = _sha256s(f.get("hash") for f in p.get("files") or [] if isinstance(f, dict))
        _pypi(p.get("name"), p.get("version"), hashes, rel, lines.get(pep503(str(p.get("name")))), counts, out)
    return out


def parse_uv(text, rel, counts):
    doc = _toml(text, counts)
    lines, out = _toml_lines(text), []
    for p in (doc or {}).get("package") or []:
        if not isinstance(p, dict):
            continue
        source = p.get("source") if isinstance(p.get("source"), dict) else {}
        if source.get("registry") not in PYPI_SIMPLE:
            if "editable" not in source and "virtual" not in source:
                counts["private"] += 1
            continue
        files = ([p["sdist"]] if isinstance(p.get("sdist"), dict) else []) + \
            [w for w in p.get("wheels") or [] if isinstance(w, dict)]
        _pypi(p.get("name"), p.get("version"), _sha256s(f.get("hash") for f in files), rel,
              lines.get(pep503(str(p.get("name")))), counts, out)
    return out


def parse_pipfile(text, rel, counts):
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        counts["unreadable"] += 1
        return []
    if not isinstance(doc, dict):
        counts["unreadable"] += 1
        return []
    sources = {}
    for s in ((doc.get("_meta") or {}).get("sources") or []) if isinstance(doc.get("_meta"), dict) else []:
        if isinstance(s, dict) and isinstance(s.get("name"), str):
            sources[s["name"]] = s.get("url")
    default_src = next(iter(sources.values()), PYPI_SIMPLE[0]) if sources else PYPI_SIMPLE[0]
    lines = {}
    for i, ln in enumerate(text.splitlines(), 1):
        mt = NPM_KEY_RE.match(ln)
        if mt:
            lines.setdefault(pep503(mt.group(1)), i)
    out = []
    for section in ("default", "develop"):
        for name, v in (doc.get(section) or {}).items() if isinstance(doc.get(section), dict) else []:
            if not isinstance(v, dict) or not isinstance(v.get("version"), str):
                continue                    # Git, chemin local : pas de version publiée
            url = sources.get(v.get("index")) if v.get("index") else default_src
            if url not in PYPI_SIMPLE:
                counts["private"] += 1
                continue
            _pypi(name, v["version"], _sha256s(v.get("hashes") or []), rel, lines.get(pep503(name)), counts, out)
    return out


def parse_requirements(text, rel, counts):
    if any(u not in PYPI_SIMPLE for u in REQ_INDEX_RE.findall(text)):
        counts["private"] += 1              # index ou dépôt de fichiers autre que PyPI : rien n'est demandé
        return []
    out, logical, start = [], "", 1
    for i, ln in enumerate(text.splitlines() + [""], 1):
        if not logical:
            start = i
        stripped = ln.split(" #", 1)[0].rstrip()
        if stripped.endswith("\\"):
            logical += stripped[:-1] + " "
            continue
        logical += stripped
        line, logical = logical.strip(), ""
        if not line or line.startswith(("#", "-")):
            continue
        mt = REQ_RE.match(line)
        if not mt:
            continue
        hashes = REQ_HASH_RE.findall(line)
        if not hashes:
            continue                        # sans --hash : rien à vérifier, déjà signalé par supply-check
        _pypi(mt.group(1), mt.group(2), hashes, rel, start, counts, out)
    return out


PARSERS = {"npm": parse_npm, "pipfile": parse_pipfile, "poetry": parse_poetry, "uv": parse_uv,
           "requirements": parse_requirements}
ECOSYSTEM = {"npm": "npm", "pipfile": "pypi", "poetry": "pypi", "uv": "pypi", "requirements": "pypi"}


def collect(src, ecosystems):
    """(paquets dédupliqués, compteurs) des lockfiles de src pour les écosystèmes demandés."""
    counts = {"unsupported": 0, "unreadable": 0, "private": 0, "unverifiable": 0, "truncated": 0}
    seen, out = set(), []
    for rel, kind in lockfiles(src):
        if ECOSYSTEM[kind] not in ecosystems:
            continue
        text = _read(os.path.join(src, rel))
        if text is None:
            counts["unreadable"] += 1
            continue
        for p in PARSERS[kind](text, rel, counts):
            k = (p["ecosystem"], p["name"], p["version"])
            if k in seen:
                continue
            seen.add(k)
            if len(out) >= MAX_PACKAGES:
                counts["truncated"] += 1
                continue
            out.append(p)
    return out, counts


def key_of(p):
    raw = "\0".join([p["ecosystem"], p["name"], p["version"], ",".join(p["hashes"])])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Verdicts
# --------------------------------------------------------------------------

def clean_verdict(v):
    """Verdict GuardDog revalidé ({label, score, rules, files}) ou None."""
    if not isinstance(v, dict) or v.get("label") not in LABELS:
        return None
    score = v.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        return None
    rules, files = v.get("rules"), v.get("files")
    if not isinstance(rules, list) or not isinstance(files, list) or len(rules) > 16 or len(files) > 5:
        return None
    if not all(isinstance(r, str) and RULE_RE.match(r) for r in rules):
        return None
    if not all(isinstance(f, str) and PKG_PATH_RE.match(f) and ".." not in f.split("/") for f in files):
        return None
    return {"label": v["label"], "score": round(float(score), 1), "rules": sorted(set(rules)), "files": list(files)}


def _cache_dir(m):
    digest = (m.get("image") or "").rsplit("@sha256:", 1)[-1]
    if not SHA256_RE.match(digest):
        return None
    d = os.path.join(CACHE, m["id"], digest[:16])
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or (not common.TEST_ROOT and st.st_uid != 0):
            return None
    except OSError:
        return None
    return d


def cache_get(d, key):
    if not d:
        return None
    try:
        fd = os.open(os.path.join(d, key + ".json"), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            obj = common.loads_strict(f.read(16384))
    except (OSError, common.JsonError):
        return None
    if not isinstance(obj, dict) or obj.get("key") != key:
        return None
    return clean_verdict(obj.get("verdict"))


def cache_put(d, key, verdict):
    if not d or not SHA256_RE.match(key):
        return
    try:
        common.atomic_write(os.path.join(d, key + ".json"), json.dumps({"key": key, "verdict": verdict}),
                            mode=0o600, group_scanoria=False)
    except OSError as e:
        common.log("package-archives: verdict not cached: %s" % e)


# --------------------------------------------------------------------------
# Téléchargement
# --------------------------------------------------------------------------

def _curl(url, dest, max_size, accept):
    """Code HTTP ; Network si le réseau échoue ; None pour toute autre erreur de curl."""
    args = ["--disable", "--proto", "=https", "--tlsv1.2", "--silent", "--connect-timeout", "10",
            "--max-time", str(REQUEST_TIMEOUT), "--max-filesize", str(max_size), "--max-redirs", "0",
            "--user-agent", feeds.user_agent(), "--header", "Accept: " + accept,
            "--output", dest, "--write-out", "%{http_code}", url]
    r = common.run("curl", args, timeout=REQUEST_TIMEOUT + 30, env=feeds.proxy_env())
    if r.returncode != 0:
        if feeds.CURL_REASONS.get(r.returncode, "") in NETWORK_REASONS:
            raise Network(feeds.CURL_REASONS[r.returncode])
        return None
    try:
        return int(r.text.strip()[-3:])
    except ValueError:
        return None


def _digest(path, algo):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h


def _npm_url(p):
    base = p["name"].rsplit("/", 1)[-1]
    return "%s/%s/-/%s-%s.tgz" % (_base("npm"), p["name"], base, p["version"]), base + "-" + p["version"] + ".tgz"


def _pypi_file(p, work):
    """(url, nom, sha256) de l'archive PyPI dont l'empreinte est dans le lockfile, sdist d'abord."""
    fd, tmp = tempfile.mkstemp(dir=work)
    os.close(fd)
    try:
        code = _curl("%s/pypi/%s/%s/json" % (_base("pypi"), p["name"], p["version"]), tmp, MAX_META, "application/json")
        if code != 200 or os.path.getsize(tmp) > MAX_META:
            return None
        with open(tmp, "rb") as f:
            doc = common.loads_strict(f.read(MAX_META + 1))
    except common.JsonError:
        return None
    finally:
        os.unlink(tmp)
    files = doc.get("urls") if isinstance(doc, dict) else None
    wanted = set(p["hashes"])
    picks = []
    for f in files if isinstance(files, list) else []:
        if not isinstance(f, dict):
            continue
        sha = (f.get("digests") or {}).get("sha256") if isinstance(f.get("digests"), dict) else None
        url, fname = f.get("url"), f.get("filename")
        if sha not in wanted or not isinstance(url, str) or not isinstance(fname, str) or not FILE_RE.match(fname):
            continue
        if not url.startswith(_base("files") + "/") or not url.endswith("/" + fname) or ".." in url:
            continue
        if not fname.endswith((".tar.gz", ".zip", ".whl")):
            continue
        rank = 0 if f.get("packagetype") == "sdist" else (1 if fname.endswith("-none-any.whl") else 2)
        picks.append((rank, fname, url, sha))
    if not picks:
        return None
    _, fname, url, sha = sorted(picks)[0]
    return url, fname, sha


def fetch_one(p, dest_dir, work):
    """Nom du fichier gardé dans dest_dir, ou None (absent, trop gros, empreinte fausse)."""
    if p["ecosystem"] == "npm":
        url, fname = _npm_url(p)
        algo, expected = "sha512", {h[7:] for h in p["hashes"]}
    else:
        pick = _pypi_file(p, work)
        if not pick:
            return None
        url, fname, sha = pick
        algo, expected = "sha256", {sha}
    fd, tmp = tempfile.mkstemp(dir=work)
    os.close(fd)
    try:
        code = _curl(url, tmp, MAX_ARCHIVE, "application/octet-stream")
        if code != 200 or not 0 < os.path.getsize(tmp) <= MAX_ARCHIVE:
            return None
        h = _digest(tmp, algo)
        got = base64.b64encode(h.digest()).decode() if algo == "sha512" else h.hexdigest()
        if got not in expected:
            common.log("package-archives: %s %s@%s: digest differs from the lockfile" % (p["ecosystem"], p["name"], p["version"]))
            return None
        ext = ".tgz" if p["ecosystem"] == "npm" else (".whl" if fname.endswith(".whl") else (".zip" if fname.endswith(".zip") else ".tar.gz"))
        out = p["id"] + ext
        os.chmod(tmp, 0o644)
        os.replace(tmp, os.path.join(dest_dir, out))
        tmp = None
        return out
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


class Staged:
    """Paquets préparés pour /packages : index, correspondance id → clé de verdict, compteurs."""

    def __init__(self, cache_dir):
        self.cache_dir = cache_dir
        self.keys = {}
        self.counts = {}

    @property
    def incomplete(self):
        c = self.counts
        return bool(c.get("unfetched") or c.get("truncated"))

    def summary(self):
        return {k: int(v) for k, v in sorted(self.counts.items()) if isinstance(v, int)}


def stage(src, dest, m, deadline_s=BUDGET_S):
    """Prépare dest (monté sur /packages) : archives vérifiées, verdicts en cache, index.json."""
    spec = spec_of(m) or {"ecosystems": []}
    os.makedirs(dest, mode=0o755, exist_ok=True)
    work = tempfile.mkdtemp(prefix=".dl-", dir=dest)
    st = Staged(_cache_dir(m))
    try:
        pkgs, counts = collect(src, spec["ecosystems"])
        counts.update(packages=len(pkgs), cached=0, fetched=0, unfetched=0)
        todo = []
        for i, p in enumerate(pkgs, 1):
            p["id"] = "p%04d" % i
            key = key_of(p)
            st.keys[p["id"]] = key
            p["verdict"] = cache_get(st.cache_dir, key)
            p["file"] = None
            if p["verdict"]:
                counts["cached"] += 1
            else:
                todo.append(p)
        end = time.monotonic() + deadline_s
        state = {"bytes": 0, "net_errors": 0, "net_total": 0, "offline": False}

        def job(p):
            if state["offline"] or time.monotonic() > end or state["bytes"] > MAX_TOTAL:
                return p, None
            try:
                f = fetch_one(p, dest, work)
                state["net_errors"] = 0
            except Network:
                state["net_errors"] += 1
                state["net_total"] += 1
                if state["net_errors"] >= OFFLINE_AFTER:
                    state["offline"] = True
                return p, None
            if f:
                state["bytes"] += os.path.getsize(os.path.join(dest, f))
            return p, f

        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for p, f in ex.map(job, todo):
                p["file"] = f
                counts["fetched" if f else "unfetched"] += 1
        if state["offline"] or (state["net_total"] and not counts["fetched"]):
            counts["offline"] = 1
        index = [{k: p[k] for k in ("id", "ecosystem", "name", "version", "lockfile", "line", "file", "verdict")}
                 for p in pkgs if p["file"] or p["verdict"]]
        common.atomic_write(os.path.join(dest, INDEX), json.dumps({"packages": index}, separators=(",", ":")),
                            mode=0o644, group_scanoria=False)
        st.counts = counts
        return st
    finally:
        _rmtree(work)


def _rmtree(d):
    import shutil
    shutil.rmtree(d, ignore_errors=True)


def remember(st, out_dir):
    """Range en cache les verdicts rendus par le conteneur (out_dir/verdicts.json), revalidés."""
    if st is None or not st.cache_dir:
        return 0
    path = os.path.join(out_dir, VERDICTS)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return 0
            doc = common.loads_strict(f.read(4 << 20))
    except (OSError, common.JsonError):
        return 0
    n = 0
    verdicts = doc.get("verdicts") if isinstance(doc, dict) else None
    for pid, v in (verdicts.items() if isinstance(verdicts, dict) else []):
        key = st.keys.get(pid) if isinstance(pid, str) and ID_RE.match(pid) else None
        v = clean_verdict(v)
        if key and v:
            cache_put(st.cache_dir, key, v)
            n += 1
    return n
