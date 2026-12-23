# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Contrôles de chaîne d'approvisionnement sans réseau (module supply-check, P4, 1.2.3).

Lit, SANS RIEN EXÉCUTER ni télécharger, les manifestes, lockfiles, fichiers de
configuration des registres et Dockerfile du dépôt monté sur /src, et écrit un
SARIF 2.1.0 dans /out :

  supply-check/insecure-source        URL http:// d'un registre ou d'une archive
                                      (lockfile, .npmrc, pip, yarn) : medium
  supply-check/dependency-confusion   portée npm privée résolue sur le registre
                                      public, paquet sans portée servi par un
                                      registre privé à côté du public, ou
                                      --extra-index-url (pip) : medium
  supply-check/lockfile-integrity     entrée de lockfile sans empreinte
                                      (integrity, hashes, checksum) : low
  supply-check/typosquat              dépendance directe à une lettre d'un
                                      paquet populaire (liste embarquée) : medium
  supply-check/unpinned-base-image    FROM sans @sha256 : low

Les gravités restent ≤ medium : le gate par défaut (vuln_block_from: high) ne
change pas, conformément à la décision P1–P7 (règles du chemin critique vides
par défaut). Aucune valeur de configuration n'est recopiée hors du nom d'hôte :
les identifiants d'une URL (« user:pass@ ») et sa requête sont retirés.

Bibliothèque standard seulement (python3 -I) ; liens symboliques jamais suivis,
fichiers bornés en nombre et en taille, sortie déterministe et écrite de façon
atomique.
"""

import bisect
import json
import os
import re
import stat
import sys
from urllib.parse import quote, urlsplit

VERSION = "1.0.0"
MAX_FILES = 5000
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 12
MAX_RESULTS = 2000
MAX_PER_FILE = 200

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
             ".venv", "venv", "site-packages", ".tox", "dist", "build", "target", "__pycache__"}

PUBLIC_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"}
PUBLIC_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org", "pypi.python.org"}

# Paquets très téléchargés (npm et PyPI), relevés le 2026-12-12 : cibles habituelles
# des typosquats. Une dépendance qui figure elle-même dans la liste n'est jamais signalée,
# d'où la présence de voisins légitimes (color/colors, eslint/tslint, scipy/scapy…).
POPULAR_NPM = frozenset("""
react react-dom preact lodash express axios chalk commander debug moment request typescript webpack eslint
tslint prettier mocha underscore async bluebird yargs minimist rimraf mkdirp semver dotenv cross-env
body-parser cors jsonwebtoken bcrypt bcryptjs mongoose mongodb mysql mysql2 redis ioredis socket.io node-fetch
cheerio puppeteer playwright vite rollup esbuild babel-core core-js classnames prop-types redux react-redux
react-router react-router-dom styled-components tailwindcss postcss autoprefixer nodemon concurrently
inquirer colors color kleur picocolors dayjs date-fns luxon fs-extra graceful-fs through2 readable-stream
event-stream coffee-script jquery bootstrap angular rxjs zone.js tslib ts-node nodemailer passport helmet
morgan winston sequelize sqlite3 prisma graphql apollo-server electron electron-builder js-yaml xml2js
marked highlight.js handlebars mustache validator formik immer svelte chart.js three sharp multer
cookie-parser express-session http-proxy superagent form-data mime-types minimatch chokidar node-gyp
node-sass ethers discord.js twilio stripe aws-sdk firebase crypto-js shelljs execa cross-spawn
http-server lerna husky lint-staged vitest karma jasmine sinon supertest babel-loader css-loader
style-loader file-loader url-loader html-webpack-plugin ua-parser-js event-source-polyfill left-pad
is-promise kind-of set-value ansi-regex strip-ansi supports-color inherits safe-buffer object-assign
nanoid pnpm yarn serve-static finalhandler on-finished
@babel/core @babel/preset-env @types/node @types/react @angular/core @vue/cli @nestjs/core @aws-sdk/client-s3
@typescript-eslint/parser @typescript-eslint/eslint-plugin @testing-library/react @mui/material @emotion/react
@reduxjs/toolkit @apollo/client @prisma/client @sentry/node @nuxt/kit @vitejs/plugin-react
""".split())

POPULAR_PYPI = frozenset("""
requests urllib3 numpy pandas django flask fastapi boto boto3 botocore setuptools wheel python-dateutil
pyyaml certifi charset-normalizer cryptography pyjwt jinja2 markupsafe click attrs packaging pytest
pytest-cov coverage black flake8 pylint mypy isort sqlalchemy psycopg2 psycopg2-binary pymysql redis
celery kombu gunicorn uvicorn starlette pydantic httpx aiohttp beautifulsoup4 lxml scrapy selenium
pillow matplotlib scipy scapy scikit-learn tensorflow torch keras opencv-python transformers openai
langchain colorama typer paramiko fabric ansible docker kubernetes pyopenssl pycryptodome bcrypt
passlib python-dotenv pyserial protobuf grpcio google-cloud-storage azure-storage-blob awscli simplejson
ujson orjson marshmallow werkzeug itsdangerous wtforms flask-login djangorestframework django-cors-headers
psycopg psycopg-binary psycopg-c psycopg-pool tzdata arrow pendulum chardet babel sphinx docutils pygments networkx sympy spacy gensim xgboost
lightgbm seaborn plotly streamlit jupyter ipython notebook virtualenv pipenv poetry twine cython numba
pyarrow tables openpyxl xlrd xlsxwriter python-multipart websockets pyzmq tornado twisted gevent eventlet
greenlet psutil pywin32 pexpect termcolor tabulate pyinstaller jsonschema toml tomli filelock
platformdirs distlib importlib-metadata typing-extensions wrapt decorator cachetools retrying tenacity
backoff structlog loguru sentry-sdk
""".split())

RULES = [
    ("insecure-source", "Package registry or archive fetched over plain HTTP", 5.5,
     "Use https:// for every registry and archive URL: over HTTP anyone on the path can swap the package."),
    ("dependency-confusion", "Dependency confusion: private packages can be resolved from a public registry", 5.5,
     "Pin each private scope to its registry (.npmrc @scope:registry=), scope internal packages, and replace "
     "pip --extra-index-url with a single index that proxies the public one."),
    ("lockfile-integrity", "Lockfile entry without an integrity hash", 3.0,
     "Regenerate the lockfile with the package manager so that every entry carries its hash "
     "(npm integrity, pip --require-hashes, poetry/uv/Cargo checksums)."),
    ("typosquat", "Direct dependency name one character away from a popular package", 5.5,
     "Check that the dependency is the intended package and not a look-alike published to steal secrets."),
    ("unpinned-base-image", "Base image not pinned by digest", 3.0,
     "Pin the image by digest (FROM name:tag@sha256:...) so that a rebuilt tag cannot change what is built."),
]
RULE_IDS = {r[0] for r in RULES}
SCORES = {r[0]: r[2] for r in RULES}

CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def clean(text, limit):
    """Texte d'un message : caractères de contrôle et bidirectionnels retirés, longueur bornée."""
    t = CTRL_RE.sub("", str(text))
    return t if len(t) <= limit else t[: limit - 1] + "…"


def host_of(url):
    """Nom d'hôte d'une URL (sans identifiants ni port), en minuscules ; None si illisible."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
    except ValueError:
        return None
    return host.lower() if host else None


TOKEN_SEGMENT_RE = re.compile(r"(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_.~%+=-]{20,}")


def show_url(url):
    """URL affichable : schéma, hôte et chemin seulement, jamais d'identifiants ni de requête ; un
    segment de chemin qui ressemble à un jeton (20 caractères ou plus, lettres et chiffres) devient « … »."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
        port = ":%d" % parts.port if parts.port else ""
    except ValueError:
        return "(unreadable URL)"
    path = "/".join("…" if TOKEN_SEGMENT_RE.fullmatch(seg) else seg for seg in parts.path[:400].split("/"))
    path = path if len(path) <= 80 else path[:79] + "…"
    return clean("%s://%s%s%s" % (parts.scheme or "?", host, port, path), 160)


def is_http(url):
    return isinstance(url, str) and url.strip().lower().startswith("http://")


QUOTED_RE = re.compile(r'"[^"\n]{0,300}"')
TOML_NAME_RE = re.compile(r'^name = "[^"\n]{0,300}"', re.M)


class TextIndex:
    """Index d'un fichier, construit une fois : débuts de ligne, première position de chaque chaîne
    entre guillemets et de chaque « name = "…" » (TOML). Sans lui, chercher la ligne de chaque entrée
    d'un gros lockfile serait quadratique."""

    def __init__(self, text):
        self.text = text
        self.newlines = [m.start() for m in re.finditer("\n", text)]
        self.first = None

    def line(self, pos):
        return bisect.bisect_left(self.newlines, pos) + 1

    def find(self, needle):
        if self.first is None:
            self.first = {}
            for rx in (QUOTED_RE, TOML_NAME_RE):
                for m in rx.finditer(self.text):
                    self.first.setdefault(m.group(0), m.start())
        pos = self.first.get(needle)
        if pos is None:
            pos = self.text.find(needle) if needle else -1
            self.first[needle] = pos
        return self.line(pos) if pos >= 0 else 1


_INDEX = [None]


def index_of(text):
    if _INDEX[0] is None or _INDEX[0].text is not text:
        _INDEX[0] = TextIndex(text)
    return _INDEX[0]


def line_of(text, needle):
    """Numéro de ligne (1…) de la première occurrence de needle (ou needle s'il est déjà un numéro) ; 1 si absente."""
    return needle if isinstance(needle, int) else index_of(text).find(needle)


class Report:
    def __init__(self):
        self.results = []
        self.seen = set()
        self.files = 0
        self.lockfiles = 0
        self.errors = 0
        self.skipped = 0
        self.truncated = False
        self.per_file = {}
        self.unreadable = []

    def add(self, rule, path, line, message, props=None):
        key = (rule, path, message)
        if key in self.seen:
            return
        if len(self.results) >= MAX_RESULTS or self.per_file.get(path, 0) >= MAX_PER_FILE:
            self.truncated = True
            return
        self.seen.add(key)
        self.per_file[path] = self.per_file.get(path, 0) + 1
        self.results.append({
            "ruleId": "supply-check/" + rule,
            "level": "warning" if SCORES[rule] >= 4 else "note",
            "message": {"text": clean(message, 600)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(path, safe="/._-~+@")},
                "region": {"startLine": max(1, int(line))},
            }}],
            "properties": dict({k: clean(v, 200) for k, v in (props or {}).items()},
                               **{"security-severity": "%.1f" % SCORES[rule]}),
        })


# --- npm -------------------------------------------------------------------------------------------

NPMRC_SCOPE_RE = re.compile(r"^[ \t]*(@[a-z0-9][a-z0-9._-]{0,213}):registry[ \t]*=[ \t]*(\S+)", re.I)
NPMRC_REG_RE = re.compile(r"^[ \t]*registry[ \t]*=[ \t]*(\S+)", re.I)


YARN_SCOPE_RE = re.compile(r"^([ \t]+)[\"']?([a-z0-9][a-z0-9._-]{0,213})[\"']?:[ \t]*$", re.I)
YARN_SERVER_RE = re.compile(r"^[ \t]*npmRegistryServer:[ \t]*[\"']?([^\s\"']+)", re.I)


def private_scope(ctx, rel, scope, url, n):
    """Portée privée déclarée par la configuration rel : elle ne vaut que pour les lockfiles du même
    dossier et de ses sous-dossiers (un .npmrc d'un sous-projet ne parle pas des autres)."""
    host = host_of(url)
    if host and host not in PUBLIC_NPM_HOSTS:
        base = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
        ctx["private_scopes"].setdefault((base, scope), (rel, n))


def scope_source(ctx, rel, scope):
    """Configuration qui déclare scope privée pour le lockfile rel, ou None."""
    for (base, s), src in sorted(ctx["private_scopes"].items()):
        if s == scope and rel.startswith(base):
            return src
    return None


def scan_npmrc(rel, text, rep, ctx):
    """.npmrc / .yarnrc / .yarnrc.yml : portées privées (@portée:registry=, npmScopes de Yarn 2+)
    et registres en http://."""
    yarn_scope, scopes_indent = None, None
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            continue
        url = None
        m = NPMRC_SCOPE_RE.match(line)
        if m:
            url = m.group(2).strip("\"'")
            private_scope(ctx, rel, m.group(1).lower(), url, n)
        elif re.match(r"^npmScopes:[ \t]*$", line):
            scopes_indent, yarn_scope = 0, None
            continue
        elif scopes_indent is not None:
            ms = YARN_SCOPE_RE.match(line)
            if line.strip() and not line[0].isspace():
                scopes_indent, yarn_scope = None, None
            elif ms and (scopes_indent == 0 or len(ms.group(1)) <= scopes_indent):
                scopes_indent, yarn_scope = len(ms.group(1)), "@" + ms.group(2).lower().lstrip("@")
                continue
        if url is None:
            m = NPMRC_REG_RE.match(line) or YARN_SERVER_RE.match(line)
            url = m.group(1).strip("\"'") if m else None
            if url and yarn_scope and line.lstrip().lower().startswith("npmregistryserver"):
                private_scope(ctx, rel, yarn_scope, url, n)
        if url and is_http(url):
            rep.add("insecure-source", rel, n, "Registry %s is configured over plain HTTP." % show_url(url))


def npm_scope(name):
    return name.split("/", 1)[0].lower() if name.startswith("@") and "/" in name else None


def scan_package_lock(rel, text, rep, ctx):
    try:
        doc = json.loads(text)
    except ValueError:
        rep.errors += 1
        return
    if not isinstance(doc, dict):
        return
    rep.lockfiles += 1
    entries = []
    packages = doc.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if key and isinstance(meta, dict) and "node_modules/" in key:
                entries.append((key.rsplit("node_modules/", 1)[1], key, meta))
    else:
        stack = [doc.get("dependencies")]
        while stack:
            deps = stack.pop()
            if not isinstance(deps, dict):
                continue
            for name, meta in deps.items():
                if isinstance(meta, dict):
                    entries.append((name, name, meta))
                    stack.append(meta.get("dependencies"))
    lock_entries(rel, text, rep, ctx, [(n, line_of(text, '"%s"' % k), m.get("resolved"), m.get("integrity"),
                                        bool(m.get("link")) or bool(m.get("bundled")))
                                       for n, k, m in entries])


def lock_entries(rel, text, rep, ctx, entries):
    """Entrées npm communes (package-lock, yarn, pnpm) : (nom, ligne, resolved, integrity, ignorée)."""
    hosts = {}
    for name, needle, resolved, integrity, skip in entries:
        if skip or not isinstance(name, str):
            continue
        resolved = resolved if isinstance(resolved, str) else None
        host = host_of(resolved) if resolved and re.match(r"https?://", resolved, re.I) else None
        if host:
            hosts.setdefault(host, []).append((name, needle))
        if resolved and is_http(resolved):
            rep.add("insecure-source", rel, line_of(text, needle),
                    "%s is downloaded over plain HTTP from %s." % (name, show_url(resolved)), {"package": name})
        if host and not integrity and "#" not in resolved:
            rep.add("lockfile-integrity", rel, line_of(text, needle),
                    "%s has no integrity hash in the lockfile." % name, {"package": name})
        src = scope_source(ctx, rel, npm_scope(name)) if host in PUBLIC_NPM_HOSTS and npm_scope(name) else None
        if src:
            scope, n = npm_scope(name), src[1]
            src = src[0]
            rep.add("dependency-confusion", rel, line_of(text, needle),
                    "%s belongs to the private scope %s (%s line %d) but is resolved from the public registry %s."
                    % (name, scope, src, n, host), {"package": name})
    public = [h for h in hosts if h in PUBLIC_NPM_HOSTS]
    private = [h for h in hosts if h not in PUBLIC_NPM_HOSTS]
    # Un registre privé qui sert aussi les paquets publics (miroir) ne dit rien ; c'est le mélange
    # d'un registre privé et du registre public qui expose les noms sans portée à la confusion.
    if public and private:
        for h in sorted(private):
            for name, needle in hosts[h]:
                if not name.startswith("@"):
                    rep.add("dependency-confusion", rel, line_of(text, needle),
                            "%s has no scope and comes from the private registry %s while other packages come from "
                            "the public registry: anyone can publish %s there with a higher version." % (name, h, name),
                            {"package": name})


YARN_BLOCK_RE = re.compile(r"^(\S[^\n]*):[ \t]*$", re.M)


def scan_yarn_lock(rel, text, rep, ctx):
    rep.lockfiles += 1
    entries = []
    heads = list(YARN_BLOCK_RE.finditer(text))
    for i, m in enumerate(heads):
        head = m.group(1)
        if head.startswith("__metadata"):
            continue
        body = text[m.end(): heads[i + 1].start() if i + 1 < len(heads) else len(text)]
        first = head.split(",")[0].strip().strip("\"")
        name = first[: first.rfind("@")] if first.rfind("@") > 0 else first
        res = re.search(r"^[ \t]+resolved:?[ \t]+\"?([^\"\s]+)", body, re.M)
        integ = re.search(r"^[ \t]+(integrity|checksum):?[ \t]+\S", body, re.M)
        resolution = re.search(r"^[ \t]+resolution:[ \t]+\"?([^\"\n]+)", body, re.M)
        line = index_of(text).line(m.start())
        resolved = res.group(1) if res else None
        if resolved is None and resolution and "@npm:" in resolution.group(1):
            # yarn 2+ : pas d'URL, seulement la somme de contrôle.
            if not integ:
                rep.add("lockfile-integrity", rel, line,
                        "%s has no checksum in the lockfile." % name, {"package": name})
            continue
        entries.append((name, line, resolved, bool(integ), False))
    lock_entries(rel, text, rep, ctx, entries)


PNPM_KEY_RE = re.compile(r"^  (['\"]?)(/?[^\s'\"]+)\1:[ \t]*$")


def pnpm_name(key):
    """Nom du paquet d'une clé pnpm : « name@version » (v6 récent, v9), « /name@version », ou
    « /name/version » et « /@scope/name/version » (v5, suffixe de pairs « _… » compris)."""
    key = key.lstrip("/").split("(", 1)[0]
    parts = key.split("/")
    scoped = parts[0].startswith("@")
    if len(parts) == (3 if scoped else 2) and parts[-1][:1].isdigit():
        return "/".join(parts[:-1])
    at = key.rfind("@")
    return key[:at] if at > 0 else key


def scan_pnpm_lock(rel, text, rep, ctx):
    """pnpm-lock.yaml, lu ligne à ligne : section « packages: », une clé par paquet (2 espaces),
    puis sa résolution (integrity, tarball, directory ou dépôt Git)."""
    rep.lockfiles += 1
    entries = []
    section = None
    current = None
    for n, line in enumerate(text.splitlines(), 1):
        if line and not line[0].isspace():
            section = line.split(":", 1)[0].strip()
            current = None
            continue
        if section != "packages" or len(line) > 4000:
            continue
        m = PNPM_KEY_RE.match(line)
        if m:
            current = [pnpm_name(m.group(2)), n, None]
            entries.append(current)
            continue
        if current is not None and current[2] is None and "resolution:" in line:
            current[2] = line.split("resolution:", 1)[1]
    out = []
    for name, needle, inner in entries:
        if inner is None or "directory:" in inner or "type: git" in inner or "repo:" in inner:
            continue
        tarball = re.search(r"tarball:[ \t]*['\"]?([^,'\"\s}]+)", inner)
        if tarball:
            out.append((name, needle, tarball.group(1), "integrity:" in inner, False))
        elif "integrity:" not in inner:
            # Sans tarball, le registre vient de .npmrc : l'hôte n'est pas connu ici, seule l'empreinte compte.
            rep.add("lockfile-integrity", rel, needle, "%s has no integrity hash in the lockfile." % name,
                    {"package": name})
    lock_entries(rel, text, rep, ctx, out)


# --- Python ----------------------------------------------------------------------------------------

PIP_OPT_RE = re.compile(r"(?:^|(?<=\s))(--extra-index-url|--index-url|-i|--trusted-host|extra-index-url|index-url)"
                        r"(?:[ \t]*=[ \t]*|[ \t]+)(\S+)", re.I)


def scan_pip_config(rel, text, rep):
    """requirements*.txt, pip.conf, pip.ini, Dockerfile et workflows : index pip."""
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000 or line.lstrip().startswith("#"):
            continue
        for m in PIP_OPT_RE.finditer(line):
            opt, url = m.group(1).lower().lstrip("-"), m.group(2).strip("\"'")
            if opt == "trusted-host":
                rep.add("insecure-source", rel, n,
                        "pip trusts %s without TLS verification (--trusted-host)." % (host_of("//" + url) or "an index"))
                continue
            if "$" in url or "{" in url:
                continue
            if is_http(url):
                rep.add("insecure-source", rel, n, "pip index %s is used over plain HTTP." % show_url(url))
            if opt == "extra-index-url":
                rep.add("dependency-confusion", rel, n,
                        "pip --extra-index-url %s: pip picks the highest version across all indexes, so a public "
                        "package can replace a private one with the same name." % show_url(url))
        if re.search(r"\bPIP_EXTRA_INDEX_URL\b\s*[=:]", line):
            rep.add("dependency-confusion", rel, n,
                    "PIP_EXTRA_INDEX_URL adds a second index: pip picks the highest version across all indexes.")


def toml_doc(text, rep):
    try:
        import tomllib
        doc = tomllib.loads(text)
    except (ImportError, ValueError, RecursionError):
        rep.errors += 1
        return None
    return doc if isinstance(doc, dict) else None


def scan_poetry_lock(rel, text, rep):
    doc = toml_doc(text, rep)
    if doc is None:
        return
    rep.lockfiles += 1
    legacy = (doc.get("metadata") or {}).get("files") if isinstance(doc.get("metadata"), dict) else None
    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
        if source.get("type") in ("directory", "file", "git", "url"):
            if source.get("type") == "url" and is_http(source.get("url")):
                rep.add("insecure-source", rel, line_of(text, 'name = "%s"' % pkg["name"]),
                        "%s is downloaded over plain HTTP from %s." % (pkg["name"], show_url(source["url"])))
            continue
        if is_http(source.get("url")):
            rep.add("insecure-source", rel, line_of(text, 'name = "%s"' % pkg["name"]),
                    "%s comes from the plain HTTP source %s." % (pkg["name"], show_url(source["url"])))
        files = pkg.get("files")
        if files is None and isinstance(legacy, dict):
            files = legacy.get(pkg["name"])
        if not files or not all(isinstance(f, dict) and f.get("hash") for f in files):
            rep.add("lockfile-integrity", rel, line_of(text, 'name = "%s"' % pkg["name"]),
                    "%s has no hash in the lockfile." % pkg["name"], {"package": pkg["name"]})


def scan_uv_lock(rel, text, rep):
    doc = toml_doc(text, rep)
    if doc is None:
        return
    rep.lockfiles += 1
    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
        registry = source.get("registry")
        if not isinstance(registry, str):
            continue
        line = line_of(text, 'name = "%s"' % pkg["name"])
        if is_http(registry):
            rep.add("insecure-source", rel, line, "%s comes from the plain HTTP index %s." % (pkg["name"], show_url(registry)))
        dists = [pkg.get("sdist")] + list(pkg.get("wheels") or [])
        dists = [d for d in dists if isinstance(d, dict)]
        if not dists or not all(d.get("hash") for d in dists):
            rep.add("lockfile-integrity", rel, line, "%s has no hash in the lockfile." % pkg["name"], {"package": pkg["name"]})


def scan_pipfile_lock(rel, text, rep):
    try:
        doc = json.loads(text)
    except ValueError:
        rep.errors += 1
        return
    if not isinstance(doc, dict):
        return
    rep.lockfiles += 1
    meta = doc.get("_meta") if isinstance(doc.get("_meta"), dict) else {}
    for src in meta.get("sources") or []:
        if isinstance(src, dict) and is_http(src.get("url")):
            rep.add("insecure-source", rel, line_of(text, '"sources"'), "Pipenv source %s is used over plain HTTP." % show_url(src["url"]))
    for section in ("default", "develop"):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for name, meta_ in deps.items():
            if not isinstance(meta_, dict) or any(k in meta_ for k in ("path", "git", "file", "editable")):
                continue
            if not meta_.get("hashes"):
                rep.add("lockfile-integrity", rel, line_of(text, '"%s"' % name),
                        "%s has no hash in the lockfile." % name, {"package": name})


def scan_cargo_lock(rel, text, rep):
    doc = toml_doc(text, rep)
    if doc is None:
        return
    rep.lockfiles += 1
    for pkg in doc.get("package") or []:
        if isinstance(pkg, dict) and str(pkg.get("source", "")).startswith("registry+") and not pkg.get("checksum") \
                and isinstance(pkg.get("name"), str):
            rep.add("lockfile-integrity", rel, line_of(text, 'name = "%s"' % pkg["name"]),
                    "%s has no checksum in the lockfile." % pkg["name"], {"package": pkg["name"]})


# --- Dépendances directes (typosquat) --------------------------------------------------------------

def py_norm(name):
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def near(a, b):
    """Vrai si a et b sont à une opération près (insertion, suppression, substitution, transposition)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def look_alike(name, popular, separators):
    """Paquet populaire dont name semble une copie, ou None. Un nom à portée npm n'est comparé qu'aux
    noms à portée, un nom sans portée qu'aux noms sans portée ; les noms de moins de 6 caractères ne
    sont jamais des cibles (trop de voisins légitimes)."""
    if name in popular:
        return None
    scoped = name.startswith("@")
    flat = re.sub(r"[-_.]", "", name)
    for p in sorted(popular):
        if len(p) < 6 or p.startswith("@") != scoped:
            continue
        if near(name, p) or (separators and flat == re.sub(r"[-_.]", "", p)):
            return p
    return None


def typosquat(rel, text, rep, names, popular, separators):
    for name in names[:2000]:
        p = look_alike(name, popular, separators)
        if p:
            rep.add("typosquat", rel, line_of(text, '"%s"' % name if separators else name),
                    "Dependency %s looks like the popular package %s (one character away): check that it is the "
                    "intended package." % (clean(name, 120), p), {"package": name, "similar_to": p})


def scan_package_json(rel, text, rep):
    try:
        doc = json.loads(text)
    except ValueError:
        rep.errors += 1
        return
    if not isinstance(doc, dict):
        return
    names = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = doc.get(key)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                if not isinstance(name, str) or not isinstance(spec, str):
                    continue
                if spec.startswith(("file:", "link:", "workspace:", "git", "github:")):
                    continue
                if is_http(spec):
                    rep.add("insecure-source", rel, line_of(text, '"%s"' % name),
                            "%s is downloaded over plain HTTP from %s." % (name, show_url(spec)), {"package": name})
                names.append(name.lower())
    typosquat(rel, text, rep, sorted(set(names)), POPULAR_NPM, True)


REQ_NAME_RE = re.compile(r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]{0,100})[ \t]*(?:\[[^\]\n]*\])?[ \t]*(?:[<>=!~;@(,]|$)")


def requirement_names(lines):
    out = []
    for line in lines:
        if not isinstance(line, str) or line.lstrip().startswith(("#", "-")):
            continue
        m = REQ_NAME_RE.match(line)
        if m:
            out.append(py_norm(m.group(1)))
    return out


def scan_requirements(rel, text, rep):
    scan_pip_config(rel, text, rep)
    typosquat(rel, text, rep, sorted(set(requirement_names(text.splitlines()))), POPULAR_PYPI, False)


def scan_pyproject(rel, text, rep):
    doc = toml_doc(text, rep)
    if doc is None:
        return
    names = requirement_names((doc.get("project") or {}).get("dependencies") or []) \
        if isinstance(doc.get("project"), dict) else []
    tool = doc.get("tool") if isinstance(doc.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    for key in ("dependencies", "dev-dependencies"):
        deps = poetry.get(key)
        if isinstance(deps, dict):
            names += [py_norm(n) for n in deps if n.lower() != "python"]
    for src in poetry.get("source") or []:
        if isinstance(src, dict) and isinstance(src.get("url"), str):
            if is_http(src["url"]):
                rep.add("insecure-source", rel, line_of(text, src["url"]), "Poetry source %s is used over plain HTTP." % show_url(src["url"]))
            if str(src.get("priority", "")).lower() in ("supplemental", "secondary") or src.get("secondary") is True:
                rep.add("dependency-confusion", rel, line_of(text, src["url"]),
                        "Poetry source %s is searched in addition to PyPI: a public package can replace a private one "
                        "with the same name. Use priority = \"explicit\" and pin private packages to it." % show_url(src["url"]))
    typosquat(rel, text, rep, sorted(set(names)), POPULAR_PYPI, False)


def scan_pipfile(rel, text, rep):
    doc = toml_doc(text, rep)
    if doc is None:
        return
    for src in doc.get("source") or []:
        if isinstance(src, dict) and is_http(src.get("url")):
            rep.add("insecure-source", rel, line_of(text, src["url"]), "Pipenv source %s is used over plain HTTP." % show_url(src["url"]))
    names = []
    for key in ("packages", "dev-packages"):
        if isinstance(doc.get(key), dict):
            names += [py_norm(n) for n in doc[key]]
    typosquat(rel, text, rep, sorted(set(names)), POPULAR_PYPI, False)


# --- Dockerfile ------------------------------------------------------------------------------------

FROM_RE = re.compile(r"^[ \t]*FROM[ \t]+((?:--[a-z-]+=\S+[ \t]+)*)(\S+)(?:[ \t]+AS[ \t]+(\S+))?", re.I)


def scan_dockerfile(rel, text, rep):
    """FROM sans empreinte ; les lignes continuées (« \\ ») sont jointes en gardant le numéro de la
    première, et le contenu d'un heredoc (<<EOF … EOF) n'est jamais lu comme une instruction."""
    stages = set()
    logical, buf, start, heredoc = [], "", 0, None
    for n, raw in enumerate(text.splitlines(), 1):
        if heredoc is not None:
            if raw.strip() == heredoc:
                heredoc = None
            continue
        if not buf:
            start = n
        if len(raw) > 4000:
            buf = ""
            continue
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        line = buf + raw
        buf = ""
        logical.append((start, line))
        h = re.search(r"<<-?[ \t]*[\"']?([A-Za-z_][A-Za-z0-9_]{0,40})[\"']?", line)
        if h and not FROM_RE.match(line):
            heredoc = h.group(1)
    for n, line in logical:
        m = FROM_RE.match(line)
        if not m:
            continue
        image, alias = m.group(2), m.group(3)
        low = image.lower()
        # Une étape précédente (FROM build), scratch ou une image paramétrée (ARG) ne se juge pas ici.
        if low != "scratch" and low not in stages and "$" not in image and "@sha256:" not in low:
            rep.add("unpinned-base-image", rel, n,
                    "Base image %s is not pinned by digest." % clean(image, 200), {"image": clean(image, 200)})
        if alias:
            stages.add(alias.lower())
    scan_pip_config(rel, text, rep)


# --- Parcours --------------------------------------------------------------------------------------

def classify(name, rel):
    low = name.lower()
    if low == "package-lock.json" or low == "npm-shrinkwrap.json":
        return "package-lock"
    if low == "yarn.lock":
        return "yarn-lock"
    if low == "pnpm-lock.yaml":
        return "pnpm-lock"
    if low in (".npmrc", ".yarnrc", ".yarnrc.yml"):
        return "npmrc"
    if low == "package.json":
        return "package-json"
    if low == "poetry.lock":
        return "poetry-lock"
    if low == "uv.lock":
        return "uv-lock"
    if low == "pipfile.lock":
        return "pipfile-lock"
    if low == "pipfile":
        return "pipfile"
    if low == "cargo.lock":
        return "cargo-lock"
    if low == "pyproject.toml":
        return "pyproject"
    if re.fullmatch(r"requirements([-_.][\w.-]{1,40})?\.(txt|in)", low) or low in ("constraints.txt",):
        return "requirements"
    if low in ("pip.conf", "pip.ini"):
        return "pip-config"
    if low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile.")) \
            or low.endswith((".dockerfile", ".containerfile")):
        return "dockerfile"
    if re.search(r"(^|/)\.(github|forgejo|gitea)/workflows/[^/]+\.ya?ml$", rel) or low == ".gitlab-ci.yml":
        return "pip-config"
    return None


def read_regular(path):
    """Contenu d'un fichier ordinaire (jamais un lien), ou None."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        chunks, size = [], 0
        while size <= MAX_FILE_BYTES:
            data = os.read(fd, 1 << 20)
            if not data:
                break
            chunks.append(data)
            size += len(data)
    finally:
        os.close(fd)
    if size > MAX_FILE_BYTES:
        return None
    return b"".join(chunks).decode("utf-8", errors="replace")


def walk(root, rep):
    root = os.path.abspath(root)
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        depth = 0 if rel_base == "." else rel_base.count(os.sep) + 1
        keep = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                # Couverture (G15) : un dossier de dépendances ou de construction ignoré est compté.
                if d not in (".git", ".hg", ".svn", "__pycache__"):
                    rep.skipped += 1
                continue
            if os.path.islink(os.path.join(base, d)) or depth >= MAX_DEPTH:
                rep.skipped += 1
                continue
            keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            rel = (f if rel_base == "." else os.path.join(rel_base, f)).replace(os.sep, "/")
            kind = classify(f, rel)
            if not kind:
                continue
            full = os.path.join(base, f)
            if os.path.islink(full):
                rep.skipped += 1
                continue
            yield rel, full, kind


SCANNERS = {
    "npmrc": lambda r, t, rep, ctx: scan_npmrc(r, t, rep, ctx),
    "package-lock": lambda r, t, rep, ctx: scan_package_lock(r, t, rep, ctx),
    "yarn-lock": lambda r, t, rep, ctx: scan_yarn_lock(r, t, rep, ctx),
    "pnpm-lock": lambda r, t, rep, ctx: scan_pnpm_lock(r, t, rep, ctx),
    "package-json": lambda r, t, rep, ctx: scan_package_json(r, t, rep),
    "poetry-lock": lambda r, t, rep, ctx: scan_poetry_lock(r, t, rep),
    "uv-lock": lambda r, t, rep, ctx: scan_uv_lock(r, t, rep),
    "pipfile-lock": lambda r, t, rep, ctx: scan_pipfile_lock(r, t, rep),
    "pipfile": lambda r, t, rep, ctx: scan_pipfile(r, t, rep),
    "cargo-lock": lambda r, t, rep, ctx: scan_cargo_lock(r, t, rep),
    "pyproject": lambda r, t, rep, ctx: scan_pyproject(r, t, rep),
    "requirements": lambda r, t, rep, ctx: scan_requirements(r, t, rep),
    "pip-config": lambda r, t, rep, ctx: scan_pip_config(r, t, rep),
    "dockerfile": lambda r, t, rep, ctx: scan_dockerfile(r, t, rep),
}


def build(root):
    rep = Report()
    files = []
    for item in walk(root, rep):
        if len(files) >= MAX_FILES:
            rep.truncated = True
            break
        files.append(item)
    # Les configurations de registre d'abord : une portée privée déclarée n'importe où dans le
    # dépôt s'applique aux lockfiles lus ensuite.
    files.sort(key=lambda it: (it[2] != "npmrc", it[0]))
    ctx = {"private_scopes": {}}
    for rel, full, kind in files:
        text = read_regular(full)
        if text is None:
            rep.skipped += 1
            continue
        rep.files += 1
        before = rep.errors
        try:
            SCANNERS[kind](rel, text, rep, ctx)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, MemoryError):
            rep.errors += 1
        if rep.errors > before and len(rep.unreadable) < 100:
            rep.unreadable.append(rel)
    rep.results.sort(key=lambda r: (r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                                    r["locations"][0]["physicalLocation"]["region"]["startLine"],
                                    r["ruleId"], r["message"]["text"]))
    return rep


def sarif(rep):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "supply-check",
                "version": VERSION,
                "informationUri": "https://spdx.org/licenses/AGPL-3.0-or-later.html",
                "rules": [{
                    "id": "supply-check/" + r,
                    "shortDescription": {"text": t},
                    "help": {"text": h},
                    "defaultConfiguration": {"level": "warning" if s >= 4 else "note"},
                    "properties": {"security-severity": "%.1f" % s, "tags": ["security", "supply-chain"]},
                } for r, t, s, h in RULES],
            }},
            "properties": {"scanoria/supply": {
                "files": rep.files, "lockfiles": rep.lockfiles, "truncated": rep.truncated,
                "errors": rep.errors, "skipped": rep.skipped,
            }},
            # Fichier illisible (lockfile en conflit, JSON ou TOML invalide) : signalé dans
            # l'invocation, jamais compté comme « sain » ; les autres fichiers sont tout de même lus.
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [{
                    "level": "warning",
                    "message": {"text": "File could not be parsed: its dependencies were not checked."},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(r, safe="/._-~+@")}}}],
                } for r in rep.unreadable],
            }],
            "results": rep.results,
        }],
    }


def run(src, out):
    """Contrôles de src écrits dans out (écriture atomique) ; 0 si réussi, 2 si src n'est pas un dossier."""
    if not os.path.isdir(src):
        print("supply-check: sources introuvables", file=sys.stderr)
        return 2
    rep = build(src)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sarif(rep), fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, out)
    print("supply-check: %d fichiers, %d lockfiles, %d résultats%s" % (
        rep.files, rep.lockfiles, len(rep.results), ", tronqué" if rep.truncated else ""))
    return 0


SRC_DIR = "/src"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif")


def main(argv):
    """Point d'entrée du conteneur : sources /src, sortie /out/<nom>.sarif, rien d'autre."""
    if len(argv) != 3 or argv[1] != SRC_DIR or os.path.dirname(argv[2]) != OUT_DIR \
            or not OUT_NAME_RE.fullmatch(os.path.basename(argv[2])):
        print("usage: supply_check.py /src /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(SRC_DIR, os.path.join(OUT_DIR, os.path.basename(argv[2])))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
