# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""1.6.4 (Q4) : ce qui part en production et ce qui ne sert qu'au développement.

Après la liste des fichiers (treeindex), le runner écrit results/<tâche>/scopes.json :
  - locks : pour chaque fichier de verrouillage lisible, les paquets
    « nom@version » de production et de développement ; « opaque » quand le
    format ne dit pas ce qui est de développement ou que le fichier est
    illisible (la console n'en conclut alors rien) ;
  - images : pour chaque Dockerfile, les sources qu'il copie, son
    .dockerignore, et les écosystèmes dont il installe aussi les dépendances de
    développement dans l'image finale.
Le module LIT, sans rien exécuter ni suivre de lien, des fichiers de l'arbre
analysé, et ne juge de rien : la console tranche (webui/server/findings/scope.ts).
Dans le doute, tout est présumé livré. Ne lève jamais.
"""

import os
import posixpath
import re
import shlex
import tomllib

from . import common, treeindex
from .common import JsonError, loads_strict
from .sbom import read_tree_file

OUT_NAME = "scopes.json"
MAX_LOCKS = 64
MAX_IMAGES = 32
MAX_LOCK = 32 << 20
MAX_TOML = 6 << 20
MAX_TOTAL = 96 << 20
MAX_PACKAGES = 60_000
MAX_DOCKERFILE = 256 << 10
MAX_COPIES = 200
MAX_STAGES = 100
MAX_RUN = 16_000
MAX_IGNORE = 500
MAX_OUT = 8 << 20

DEV_REQ_RE = re.compile(r"(?:^|[-_.])(?:dev|develop|development|test|tests|testing|lint|docs?|ci)(?:[-_.]|\Z)", re.I)
PIN_RE = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]{0,200})(?:\[[^\]]{0,200}\])?\s*={2,3}\s*([A-Za-z0-9][A-Za-z0-9.!+_-]{0,100})")
OPAQUE_LOCKS = {"pnpm-lock.yaml": "npm", "yarn.lock": "npm", "bun.lock": "npm", "bun.lockb": "npm"}


class Packages:
    """Paquets d'un verrou ; un paquet vu une fois en production l'est."""

    def __init__(self):
        self.dev, self.prod = set(), set()

    def add(self, name, version, dev):
        if isinstance(name, str) and isinstance(version, str) and 0 < len(name) <= 255 and 0 < len(version) <= 128:
            (self.dev if dev else self.prod).add("%s@%s" % (name, version))


def _npm(data, out):
    doc = loads_strict(data)
    pkgs = doc.get("packages")
    if isinstance(pkgs, dict):
        for key, e in pkgs.items():
            if "node_modules/" in key and isinstance(e, dict) and e.get("link") is not True:
                name = e.get("name") if isinstance(e.get("name"), str) else key.rsplit("node_modules/", 1)[1]
                out.add(name, e.get("version"), e.get("dev") is True)
        return
    if not isinstance(doc.get("dependencies", {}), dict):
        raise ValueError("dependencies is not an object")
    stack = [doc.get("dependencies", {})]
    while stack:
        for name, e in stack.pop().items():
            if isinstance(e, dict):
                out.add(name, e.get("version"), e.get("dev") is True)
                if isinstance(e.get("dependencies"), dict):
                    stack.append(e["dependencies"])


def _composer(data, out):
    doc = loads_strict(data)
    for key, dev in (("packages", False), ("packages-dev", True)):
        for e in doc.get(key) or []:
            if isinstance(e, dict):
                v = e.get("version")
                out.add(e.get("name"), v, dev)
                if isinstance(v, str) and re.match(r"v\d", v):
                    out.add(e.get("name"), v[1:], dev)


def _pipfile(data, out):
    doc = loads_strict(data)
    for key, dev in (("default", False), ("develop", True)):
        for name, e in (doc.get(key) or {}).items():
            if isinstance(e, dict) and isinstance(e.get("version"), str):
                out.add(name, e["version"].lstrip("="), dev)


def _toml(data):
    doc = tomllib.loads(data.decode("utf-8"))
    return [p for p in doc.get("package") or [] if isinstance(p, dict)]


def _groups(data, out):
    """poetry.lock (category, puis groups) et pdm.lock (groups) ; opaque si une entrée n'en dit rien."""
    for p in _toml(data):
        groups = p.get("groups")
        if isinstance(groups, list) and groups:
            dev = not {"main", "default"} & {g for g in groups if isinstance(g, str)}
        elif isinstance(p.get("category"), str):
            dev = p["category"] == "dev"
        else:
            raise ValueError("no dependency group")
        out.add(p.get("name"), p.get("version"), dev)


def _uv(data, out):
    pkgs = _toml(data)
    by_name = {}
    for p in pkgs:
        by_name.setdefault(p.get("name"), []).append(p)
    local = [p for p in pkgs if isinstance(p.get("source"), dict) and {"virtual", "editable", "directory"} & set(p["source"])]
    if not local:
        raise ValueError("no root package")
    seen, todo = {id(p) for p in local}, list(local)
    while todo:
        p = todo.pop()
        deps = list(p.get("dependencies") or [])
        for extra in (p.get("optional-dependencies") or {}).values():
            deps += extra
        for d in deps:
            for q in by_name.get(d.get("name"), []):
                if id(q) not in seen:
                    seen.add(id(q))
                    todo.append(q)
    roots = {id(p) for p in local}
    for p in pkgs:
        if id(p) not in roots:
            out.add(p.get("name"), p.get("version"), id(p) not in seen)


def _requirements(dev):
    def read(data, out):
        for line in data.decode("utf-8", "replace").splitlines():
            m = PIN_RE.match(line[:500])
            if m:
                out.add(m.group(1), m.group(2), dev)
    return read


def lock_reader(path):
    """(écosystème, lecteur) d'un fichier de dépendances ; lecteur None si le format ne dit rien ; None sinon."""
    base = posixpath.basename(path)
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return "npm", _npm
    if base in OPAQUE_LOCKS:
        return OPAQUE_LOCKS[base], None
    if base == "composer.lock":
        return "composer", _composer
    if base == "Pipfile.lock":
        return "pypi", _pipfile
    if base in ("poetry.lock", "pdm.lock"):
        return "pypi", _groups
    if base == "uv.lock":
        return "pypi", _uv
    stem, ext = posixpath.splitext(base)
    if ext == ".txt" and ("requirements" in stem.lower() or posixpath.basename(posixpath.dirname(path)) == "requirements"):
        return "pypi", _requirements(bool(DEV_REQ_RE.search(stem)))
    return None


def read_locks(src, paths):
    out, budget, count = [], MAX_TOTAL, 0
    for path in paths:
        found = lock_reader(path)
        if not found:
            continue
        eco, reader = found
        entry = {"path": path, "ecosystem": eco, "opaque": True, "dev": [], "prod": []}
        out.append(entry)
        if reader is None or len(out) > MAX_LOCKS or budget <= 0:
            continue
        limit = min(budget, MAX_TOML if path.endswith((".lock",)) and reader in (_groups, _uv) else MAX_LOCK)
        data = read_tree_file(src, path, limit)
        if data is None:
            continue
        budget -= len(data)
        pk = Packages()
        try:
            reader(data, pk)
        except (JsonError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
            continue
        dev = pk.dev - pk.prod
        count += len(dev) + len(pk.prod)
        if count > MAX_PACKAGES:
            continue
        entry.update(opaque=False, dev=sorted(dev), prod=sorted(pk.prod))
    return out


# --------------------------------------------------------------------------
# Dockerfile
# --------------------------------------------------------------------------
IMAGE_RE = re.compile(r"(?:.*\.)?(?:Dockerfile|Containerfile)\Z|(?:Dockerfile|Containerfile)[._-][A-Za-z0-9._-]+\Z", re.I)
DEV_IMAGE_RE = re.compile(r"(?:^|/)\.devcontainer/|(?:^|[-_./])(?:dev|development|test|tests)(?:[-_.][^/]*)?\Z|(?:^|/)(?:dev|test)\.[^/]*\Z", re.I)
DEPS_DIR = {"npm": ("node_modules",), "composer": ("vendor",), "pypi": (".venv", "venv", "site-packages")}
PROD_FLAGS = {
    "npm": re.compile(r"--omit[= ]dev|--production(?!=false)|--only[= ]prod|--prod\b|(?:^|\s)-P\b|NODE_ENV=production|workspaces focus"),
    "composer": re.compile(r"--no-dev|COMPOSER_NO_DEV=1"),
    "pypi": re.compile(r"--no-dev|--only[= ]main|--without[= ]\S*dev|--no-default-groups|--prod\b|--production"),
}
INSTALL_RE = {
    "npm": re.compile(r"\b(?:npm|pnpm)\s+(?:ci|i|install|clean-install)\b|\byarn(?:\s+install|\s+--|\s*(?=\Z|&|;|\|))|\bbun\s+(?:i|install)\b"),
    "composer": re.compile(r"\bcomposer(?:\.phar)?\s+(?:install|i|update)\b"),
    "pypi": re.compile(r"\b(?:poetry|pdm)\s+(?:install|sync)\b|\buv\s+sync\b"),
}
PIPENV_RE = re.compile(r"\bpipenv\s+(?:install|sync)\b")
PIP_RE = re.compile(r"\bpip3?\s+install\b")
# Commande dont le contenu n'est pas dans le Dockerfile : script, variable, make.
HIDDEN_RE = re.compile(r"\s*(?:(?:exec|time|sudo)\s+)?(?:\$|\.{1,2}/|make\b|just\b|task\b|source\s|\.\s|(?:ba|da|k|z)?sh\s+(?!-c\b)|[^\s=]{0,300}\.sh(?:\s|\Z))")
PRUNE_RE = re.compile(r"\b(?:npm|pnpm)\s+prune\b[^&;|]*(?:--omit[= ]dev|--production|--prod\b)|\brm\s+-\S*r\S*\s[^&;|]*node_modules")


def instructions(text):
    """(mot, argument) de chaque instruction, lignes continuées réunies, commentaires et heredocs retirés."""
    out, current, end = [], "", None
    for line in text.splitlines():
        if end is not None:
            if line.strip() == end:
                end = None
            elif out:
                out[-1] = (out[-1][0], out[-1][1] + "\n" + line)
            continue
        if line.lstrip().startswith("#"):
            continue
        cont = line.rstrip().endswith("\\")
        current += (line.rstrip()[:-1] if cont else line) + " "
        if cont:
            continue
        word, _, arg = current.strip().partition(" ")
        current = ""
        if word:
            out.append((word.upper(), arg.strip()))
            m = re.search(r"<<-?[\"']?([A-Za-z_]\w*)", arg)
            if m and word.upper() in ("RUN", "COPY", "ADD"):
                end = m.group(1)
    return out


def _args(arg):
    """Sources et options d'un COPY ou ADD ; None si illisible."""
    opts = {}
    arg = arg.partition("\n")[0]
    while arg.startswith("--"):
        opt, _, arg = arg.partition(" ")
        k, _, v = opt[2:].partition("=")
        opts[k.lower()] = v
        arg = arg.strip()
    try:
        parts = loads_strict(('{"a":%s}' % arg).encode())["a"] if arg.startswith("[") else shlex.split(arg)
    except (JsonError, ValueError):
        return opts, None
    if not isinstance(parts, list) or len(parts) < 2 or not all(isinstance(p, str) for p in parts):
        return opts, None
    return opts, parts[:-1]


def _installs(run, env_prod):
    """Écosystèmes dont cette commande installe les dépendances de développement."""
    for eco, rex in INSTALL_RE.items():
        if rex.search(run) and not re.search(r"\s(?:-g|--global)\b", run) and not PROD_FLAGS[eco].search(run) \
                and not (eco == "npm" and env_prod):
            return {eco}
    words = run.split()
    if PIPENV_RE.search(run) and {"--dev", "-d"} & set(words):
        return {"pypi"}
    if PIP_RE.search(run) and any("requirement" in w.lower() and DEV_REQ_RE.search(posixpath.splitext(posixpath.basename(w))[0]) for w in words):
        return {"pypi"}
    return set()


def _run(st, arg, env_prod):
    """Effet d'un RUN sur les dépendances de l'étape, commande après commande."""
    text = arg
    while text.startswith("--"):
        text = text.partition(" ")[2].lstrip()
    if len(text) > MAX_RUN:
        st["unknown"] = True
        return
    if text.startswith("["):
        text = " ".join(re.findall(r'"([^"]*)"', text))
    for piece in re.split(r"&&|;|\|\||\n", text):
        if PRUNE_RE.search(piece):
            st["dev"].discard("npm")
            continue
        st["dev"] |= _installs(piece, env_prod)
        if HIDDEN_RE.match(piece):
            st["unknown"] = True


def _carries(src, workdir, eco):
    """La source copiée d'une étape contient-elle le dossier des dépendances ? Dans le doute, oui."""
    s = src.rstrip("/") or "/"
    if "$" in s or "*" in s or s in (".", "/"):
        return True
    if any(d in s.split("/") for d in DEPS_DIR[eco]):
        return True
    full = posixpath.normpath(posixpath.join(workdir or "/", s))
    return "$" in (workdir or "") or full == (workdir or "/") or (workdir or "/").startswith(full.rstrip("/") + "/")


def read_dockerfile(text):
    """{copies, opaque, dev_installs, dev_unknown} d'un Dockerfile. dev_unknown : une
    commande de l'image finale peut installer ces dépendances sans que cela se voie."""
    stages, copies, opaque = [], [], False
    for word, arg in instructions(text):
        if word == "FROM":
            if len(stages) >= MAX_STAGES:
                return {"copies": [], "opaque": True, "dev_installs": [], "dev_unknown": True}
            parts = [p for p in arg.split() if not p.startswith("--")]
            base = next((s for s in reversed(stages) if parts and parts[0].lower() in (s["name"], str(s["n"]))), None)
            stages.append({"n": len(stages), "name": parts[2].lower() if len(parts) > 2 and parts[1].upper() == "AS" else "",
                           "workdir": base["workdir"] if base else "/", "prod": base["prod"] if base else False,
                           "dev": set(base["dev"]) if base else set(), "unknown": base["unknown"] if base else False})
            continue
        if not stages:
            continue
        st = stages[-1]
        if word == "WORKDIR":
            st["workdir"] = posixpath.normpath(posixpath.join(st["workdir"], arg.strip("\"'")))
        elif word == "ENV" and re.search(r"\bNODE_ENV[= ]", arg):
            st["prod"] = bool(re.search(r"\bNODE_ENV[= ][\"']?production", arg))
        elif word == "RUN":
            if re.search(r"--mount=\S*type=bind(?!\S*from=)", arg):
                opaque = True
            _run(st, arg, st["prod"])
        elif word in ("COPY", "ADD"):
            opts, sources = _args(arg)
            if sources is None:
                opaque = True
                continue
            if "from" in opts:
                origin = next((s for s in stages[:-1] if opts["from"].lower() in (s["name"], str(s["n"]))), None)
                if origin:
                    st["dev"] |= {e for e in origin["dev"] if any(_carries(s, origin["workdir"], e) for s in sources)}
                    if origin["unknown"] and any(_carries(s, origin["workdir"], e) for s in sources for e in DEPS_DIR):
                        st["unknown"] = True
                continue
            for s in sources:
                if re.match(r"[a-z]+://|git@", s) or s.startswith("<<"):
                    continue
                if any(c in s for c in "$[\\") or len(copies) >= MAX_COPIES:
                    opaque = True
                    continue
                s = posixpath.normpath("/" + s)[1:]
                if s not in copies:
                    copies.append(s)
    return {"copies": copies, "opaque": opaque or not stages, "dev_installs": sorted(stages[-1]["dev"]) if stages else [],
            "dev_unknown": not stages or stages[-1]["unknown"]}


def read_images(src, paths):
    out, known = [], set(paths)
    for path in paths:
        if not IMAGE_RE.match(posixpath.basename(path)) or path.endswith(".dockerignore"):
            continue
        entry = {"path": path, "dev": bool(DEV_IMAGE_RE.search(path)), "copies": [], "opaque": True, "dev_installs": [], "dev_unknown": True, "ignore": {}}
        out.append(entry)
        if len(out) > MAX_IMAGES:
            continue
        data = read_tree_file(src, path, MAX_DOCKERFILE)
        if data is None:
            continue
        entry.update(read_dockerfile(data.decode("utf-8", "replace")))
        # Contexte de construction inconnu : le dossier du Dockerfile et chacun de ses parents.
        ctx, own = posixpath.dirname(path), path + ".dockerignore"
        while True:
            rel = own if own in known else posixpath.join(ctx, ".dockerignore")
            raw = read_tree_file(src, rel, MAX_DOCKERFILE) if rel in known else b""
            lines = [x.strip() for x in (raw or b"").decode("utf-8", "replace").splitlines()]
            lines = [x for x in lines if x and not x.startswith("#")]
            if raw is None or len(lines) > MAX_IGNORE or any(len(x) > 500 or "[" in x or "\\" in x for x in lines):
                entry["opaque"] = True
            else:
                entry["ignore"][ctx] = lines
            if not ctx:
                break
            ctx = posixpath.dirname(ctx)
    return out


def capture(src, rdir):
    """Écrit rdir/scopes.json ; retourne le nombre de fichiers lus (0 en cas d'échec). Ne lève jamais."""
    try:
        paths = treeindex.list_paths(src)
        doc = {"schema": 1, "locks": read_locks(src, paths), "images": read_images(src, paths)}
        data = common.dumps(doc).encode("utf-8")
        if len(data) > MAX_OUT:
            raise ValueError("scopes.json too large")
        common.atomic_write(os.path.join(rdir, OUT_NAME), data, 0o640)
        return len(doc["locks"]) + len(doc["images"])
    except Exception as e:  # noqa: BLE001 — une aide : jamais un échec de l'analyse
        common.log("runner: dependency scopes not read: %r" % (e,))
        return 0
