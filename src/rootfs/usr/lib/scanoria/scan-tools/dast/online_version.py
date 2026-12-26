# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Version que l'application en ligne laisse voir (1.6.18, T9).

Deux sources, en GET seulement :
  - ce qu'elle annonce : balise « meta » ou en-tête de l'accueil, puis quelques
    adresses usuelles (/version.json, /api/version…), ou la seule adresse
    déclarée par un administrateur ;
  - ses fichiers publics : ceux que la console désigne, d'après les releases du
    projet, sont demandés et résumés par leur empreinte Git.

Rien n'est conclu ici : la console compare le relevé aux releases. Les réponses
sont hostiles : tailles, nombres et formes bornés ; seule une valeur qui a la
forme d'une version ou d'un commit est relevée, jamais le reste de la réponse.
"""

import hashlib
import html.parser
import json
import os
import re

import crawl

MAX_FILES = 40
MAX_URLS = 2
MAX_FILE = 1 << 20
MAX_TEXT = 64 << 10
MAX_VALUES = 10
REQUESTS = MAX_FILES * MAX_URLS + 8
PROBES = ("/version.json", "/version", "/version.txt", "/api/version", "/actuator/info")
URL_RE = re.compile(r"/(?!/)[A-Za-z0-9._~@+/%-]{1,299}\Z")
KEY_RE = re.compile(r"[A-Za-z0-9_-]{1,60}(?:\.[A-Za-z0-9_-]{1,60}){0,5}\Z")
VERSION_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9_]{0,30}[-_/@]?)?\d{1,8}(?:\.\d{1,8}){1,3}(?:[-+._][0-9A-Za-z.+_-]{1,60})?\Z")
COMMIT_RE = re.compile(r"[0-9a-f]{7,64}\Z")
VERSION_KEYS = {"version", "appversion", "applicationversion", "release", "tag", "buildversion"}
COMMIT_KEYS = {"commit", "commitid", "commitsha", "commithash", "gitcommit", "gitsha", "githash", "revision", "sha", "gitrevision", "commitidabbrev"}
HEADERS = {"x-app-version": "version", "x-application-version": "version", "x-release": "version", "x-version": "version",
           "x-git-commit": "commit", "x-commit": "commit", "x-revision": "commit"}


def wanted():
    """Demande de la console : fichiers publics à comparer, et source déclarée ; None si le contrôle n'est pas demandé."""
    raw = os.environ.get("SCANORIA_DAST_VERSION")
    if not raw:
        return None
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        return None
    files = []
    for urls in doc.get("files") if isinstance(doc.get("files"), list) else []:
        ok = [u for u in urls if isinstance(u, str) and URL_RE.match(u)][:MAX_URLS] if isinstance(urls, list) else []
        if ok:
            files.append(ok)
    s = doc.get("source")
    source = None
    if isinstance(s, dict) and isinstance(s.get("path"), str) and URL_RE.match(s["path"]):
        key = s.get("key")
        source = {"path": s["path"], "key": key if isinstance(key, str) and KEY_RE.match(key) else None}
    return {"files": files[:MAX_FILES], "source": source}


def value(kind, v):
    """Valeur annoncée si elle a la forme attendue, sinon None."""
    if isinstance(v, (int, float)) or not isinstance(v, str):
        return None
    v = v.strip()
    if kind == "commit":
        v = v.lower()
        return v if COMMIT_RE.match(v) else None
    return v if len(v) <= 100 and VERSION_RE.match(v) else None


def either(v):
    """(genre, valeur) d'un texte dont le genre n'est pas dit."""
    for kind in ("version", "commit"):
        got = value(kind, v)
        if got:
            return kind, got
    return None


def _norm(key):
    return re.sub(r"[^a-z]", "", key.lower())


def from_json(doc, depth=0):
    """Valeurs sous des clés usuelles, deux niveaux au plus sous la racine (git.commit.id, build.version)."""
    out = []
    if not isinstance(doc, dict) or depth > 2:
        return out
    for k, v in list(doc.items())[:50]:
        n = _norm(str(k))
        if n in VERSION_KEYS and value("version", v):
            out.append(("version", value("version", v)))
        elif n in COMMIT_KEYS:
            if value("commit", v):
                out.append(("commit", value("commit", v)))
            elif isinstance(v, dict) and value("commit", v.get("id")):
                out.append(("commit", value("commit", v.get("id"))))
        elif n in ("git", "build", "app", "application") and isinstance(v, dict):
            out += from_json(v, depth + 1)
    return out


def pick(doc, key):
    for part in key.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return None
        doc = doc[part]
    return doc


class _Meta(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.found = []

    def handle_starttag(self, tag, attrs):
        if tag != "meta" or len(self.found) >= MAX_VALUES:
            return
        a = {k: v or "" for k, v in attrs}
        n = _norm(a.get("name", ""))
        kind = "version" if n in VERSION_KEYS else "commit" if n in COMMIT_KEYS else None
        got = value(kind, a.get("content", "")) if kind else None
        if got:
            self.found.append((kind, got))


def read(page, key=None):
    """Valeurs annoncées par une réponse ; key : celle que l'administrateur a désignée."""
    if page is None or page.status != 200 or page.cls != "ok" or not page.body:
        return []
    text = page.body.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        doc = None
    if key is not None:
        got = pick(doc, key)
        found = either(got) if isinstance(got, str) else None
        return [found] if found else []
    if isinstance(doc, dict):
        return from_json(doc)
    if "html" in page.ctype:
        return []
    found = either(doc if isinstance(doc, str) else text) if len(text) <= 200 else None
    return [found] if found else []


def blob(data):
    """Empreinte d'un fichier telle que Git la calcule."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def survey(site, base, want):
    root = base.rstrip("/")
    announced, complete = [], True

    def note(found, where, how):
        for kind, v in found:
            item = {"kind": kind, "value": v, "from": how, "where": where}
            if len(announced) < MAX_VALUES and item not in announced:
                announced.append(item)
    if want["source"]:
        path = root + want["source"]["path"]
        page = None if crawl.acts(path) else site.get(path, keep=True, limit=MAX_TEXT)
        complete = page is not None
        note(read(page, want["source"]["key"]), want["source"]["path"], "setting")
    else:
        home = site.get(base, keep=True)
        complete = home is not None
        if home is not None and home.status == 200:
            meta = _Meta()
            try:
                meta.feed(home.body.decode("utf-8", "replace"))
            except (ValueError, AssertionError):
                pass
            note(meta.found, "/", "page")
        for name, kind in HEADERS.items():
            got = value(kind, home.headers.get(name)) if home is not None else None
            note([(kind, got)] if got else [], "/", "header")
        for probe in PROBES:
            page = site.get(root + probe, keep=True, limit=MAX_TEXT)
            complete = complete and page is not None
            note(read(page), probe, "address")
    files = []
    for urls in want["files"]:
        for u in urls:
            page = None if crawl.acts(root + u) else site.get(root + u, keep=True, limit=MAX_FILE + 1)
            if page is None:
                complete = False
                break
            # Protection, limite de débit ou panne : on ne sait pas si le fichier est là.
            if page.cls not in ("ok", "auth", "refused") and page.status not in (404, 410):
                complete = False
            # Une page HTML servie à la place d'un fichier dit « introuvable », pas « modifié ».
            if page.status == 200 and page.body and "html" not in page.ctype and page.cls == "ok" and len(page.body) <= MAX_FILE:
                files.append({"url": u, "blob": blob(page.body)})
                break
    return {"announced": announced, "files": files, "asked": len(want["files"]), "complete": complete and not site.over}
