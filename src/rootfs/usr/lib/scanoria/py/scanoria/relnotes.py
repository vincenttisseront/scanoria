# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Notes de version amont des dépendances directes (W10, 1.3.5).

Demande « upstream-releases » : au plus 300 dépôts github.com (« propriétaire/nom »),
ceux que les registres déclarent pour les dépendances directes des projets
(W9). Pour chacun, le helper lit le flux Atom public des releases
(https://github.com/<propriétaire>/<nom>/releases.atom, sans jeton) et rend
{"repos": {"propriétaire/nom": {"status": …, "entries": [...]}}, "stats": {...}}
avec, par release (20 au plus, les plus récentes) : tag, titre, lien, date et
texte brut des notes (HTML retiré, 4 000 caractères au plus).

Le helper ne fait confiance à rien :
- chaque dépôt est validé (jeu de caractères de GitHub), l'URL est construite ici ;
- curl : HTTPS seul, aucune redirection suivie, taille (2 Mio) et délai bornés ;
- le flux est refusé s'il déclare un DOCTYPE ou une entité (aucune expansion
  possible), puis lu par ElementTree ; un lien qui ne mène pas à une release du
  même dépôt sur github.com est ignoré, comme un tag mal formé ;
- les textes sont nettoyés (caractères de contrôle, blancs repliés) et bornés
  en unités UTF-16, comme ceux des autres sources de la veille.
Le texte des notes est public ; la console y cherche des mots-clés de sécurité
sans IA, puis seulement le propose à l'IA (décision D6). Aucun cache ici : la
console décide quand relire un dépôt (une fois par jour au plus). Sans Internet,
chaque dépôt est « unfinished » et la demande réussit.
"""

import concurrent.futures
import html.parser
import os
import re
import shutil
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET

from . import advisoryfeeds, common, feeds, pkgdates

MAX_REPOS = 300
MAX_ENTRIES = 20
MAX_FEED = 2 << 20
TEXT_LIMIT = 4000
TITLE_LIMIT = 300
TAG_LIMIT = 128
REQUEST_TIMEOUT = 20
BUDGET_S = 300
WORKERS = 4
OFFLINE_AFTER = 3
ATOM = "{http://www.w3.org/2005/Atom}"
GITHUB = "https://github.com"
REPO_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})\Z")
DECL_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
TAG_RE = re.compile(r"[^\x00-\x1f\x7f\s]{1,%d}\Z" % TAG_LIMIT)
BLOCK_TAGS = {"p", "br", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "div", "tr", "table", "blockquote"}


def _base():
    # Mode test seulement : les flux sont servis par un faux serveur local.
    if common.TEST_ROOT and os.environ.get("SCANORIA_TEST_RELNOTES_BASE"):
        return os.environ["SCANORIA_TEST_RELNOTES_BASE"].rstrip("/")
    return GITHUB


class Invalid(Exception):
    pass


def valid_repo(repo):
    if not isinstance(repo, str):
        return None
    m = REPO_RE.match(repo)
    if not m or m.group(2) in (".", ".."):
        return None
    return m.group(1), m.group(2)


class _Text(html.parser.HTMLParser):
    """Texte brut d'un fragment HTML : balises retirées, entités décodées, blocs séparés."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.size = 0
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif tag in BLOCK_TAGS:
            self.out.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1
        elif tag in BLOCK_TAGS:
            self.out.append(" ")

    def handle_data(self, data):
        if self.skip or self.size > TEXT_LIMIT * 4:
            return
        self.out.append(data)
        self.size += len(data)


def html_text(fragment):
    if not isinstance(fragment, str):
        return None
    p = _Text()
    try:
        p.feed(fragment[:MAX_FEED])
        p.close()
    except (ValueError, AssertionError, RecursionError):
        return None
    return advisoryfeeds._text("".join(p.out), TEXT_LIMIT)


def parse_feed(data, owner, name):
    """Releases d'un flux Atom (liste, la plus récente d'abord) ; Invalid si le flux est inexploitable."""
    if not isinstance(data, bytes) or len(data) > MAX_FEED or DECL_RE.search(data):
        raise Invalid("declaration or size")
    # Un flux en UTF-16 ou UTF-32 cacherait une déclaration au contrôle ci-dessus : refusé.
    if b"\x00" in data or data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise Invalid("encoding")
    try:
        root = ET.fromstring(data)  # nosec B314  # DOCTYPE et ENTITY refusés avant l'analyse
    except (ET.ParseError, ValueError, RecursionError):
        raise Invalid("xml") from None
    if root.tag != ATOM + "feed":
        raise Invalid("not an Atom feed")
    prefix = ("%s/%s/%s/releases/tag/" % (GITHUB, owner, name)).lower()
    entries, seen = [], set()
    for e in root.findall(ATOM + "entry")[:200]:
        href = None
        for link in e.findall(ATOM + "link"):
            if link.get("rel", "alternate") == "alternate" and isinstance(link.get("href"), str):
                href = link.get("href")
                break
        if not href or len(href) > 600 or not href.lower().startswith(prefix):
            continue
        try:
            tag = urllib.parse.unquote(href[len(prefix):], errors="strict")
        except UnicodeDecodeError:
            continue
        if not TAG_RE.match(tag) or tag in seen:
            continue
        published = pkgdates.norm_date((e.findtext(ATOM + "updated") or "").strip())
        if not published:
            continue
        content = e.find(ATOM + "content")
        text = None
        if content is not None:
            text = html_text(content.text) if content.get("type", "text") == "html" else advisoryfeeds._text(content.text, TEXT_LIMIT)
        seen.add(tag)
        entries.append({
            "tag": tag,
            "title": advisoryfeeds._text(e.findtext(ATOM + "title"), TITLE_LIMIT) or tag,
            "url": "%s/%s/%s/releases/tag/%s" % (GITHUB, owner, name, urllib.parse.quote(tag, safe="")),
            "published_at": published,
            "text": text or "",
        })
    entries.sort(key=lambda x: x["published_at"], reverse=True)
    return entries[:MAX_ENTRIES]


def fetch_feed(owner, name, work):
    """(code HTTP, contenu) ; Network si le réseau échoue, Transient sur 429 et 5xx."""
    url = "%s/%s/%s/releases.atom" % (_base(), urllib.parse.quote(owner, safe=""), urllib.parse.quote(name, safe=""))
    fd, dest = tempfile.mkstemp(dir=work)
    os.close(fd)
    args = ["--disable", "--proto", "=https", "--tlsv1.2", "--silent", "--connect-timeout", "10",
            "--max-time", str(REQUEST_TIMEOUT), "--max-filesize", str(MAX_FEED), "--max-redirs", "0",
            "--user-agent", feeds.user_agent(), "--header", "Accept: application/atom+xml",
            "--output", dest, "--write-out", "%{http_code}", url]
    try:
        r = common.run("curl", args, timeout=REQUEST_TIMEOUT + 30, env=feeds.proxy_env())
        if r.returncode != 0:
            if feeds.CURL_REASONS.get(r.returncode, "") in pkgdates.NETWORK_REASONS:
                raise pkgdates.Network(r.returncode)
            return 0, None
        try:
            code = int(r.text.strip()[-3:])
        except ValueError:
            return 0, None
        if code == 429 or code >= 500:
            raise pkgdates.Transient(str(code))
        if code != 200 or os.path.getsize(dest) > MAX_FEED:
            return code, None
        with open(dest, "rb") as f:
            return code, f.read(MAX_FEED + 1)
    finally:
        try:
            os.unlink(dest)
        except OSError:
            pass


def read_repos(repos, deadline_s=BUDGET_S):
    end = time.monotonic() + deadline_s
    out = {}
    stats = {"read": 0, "absent": 0, "invalid": 0, "unfinished": 0, "offline": False, "entries": 0}
    todo = []
    for repo in repos[:MAX_REPOS]:
        parts = valid_repo(repo)
        if parts is None:
            out[repo] = {"status": "invalid", "entries": []}
            stats["invalid"] += 1
            continue
        todo.append((repo, parts))
    state = {"network_errors": 0}
    work = tempfile.mkdtemp(prefix="relnotes-", dir=common.p("/run/scanoria") if os.path.isdir(common.p("/run/scanoria")) else None)

    def one(item):
        repo, (owner, name) = item
        if state["network_errors"] >= OFFLINE_AFTER or time.monotonic() > end:
            return repo, "unfinished", []
        try:
            code, data = fetch_feed(owner, name, work)
        except (pkgdates.Network, common.Fail):
            state["network_errors"] += 1
            return repo, "unfinished", []
        except pkgdates.Transient:
            return repo, "unfinished", []
        state["network_errors"] = 0
        # 404, ou 3xx d'un dépôt renommé ou déplacé (redirection jamais suivie) : dépôt absent sous ce nom.
        if code == 404 or 300 <= code < 400:
            return repo, "absent", []
        if data is None:
            return repo, "invalid", []
        try:
            return repo, "ok", parse_feed(data, owner, name)
        except Invalid:
            return repo, "invalid", []

    try:
        if todo:
            with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
                for repo, status, entries in pool.map(one, todo):
                    out[repo] = {"status": status, "entries": entries}
                    key = {"ok": "read"}.get(status, status)
                    stats[key] += 1
                    stats["entries"] += len(entries)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    stats["offline"] = state["network_errors"] >= OFFLINE_AFTER
    return out, stats


def act_upstream_releases(c):
    budget = max(10, min(BUDGET_S, int(c.left()) - 30))
    repos, stats = read_repos(c.params["repos"], budget)
    return {"repos": repos, "stats": stats}
