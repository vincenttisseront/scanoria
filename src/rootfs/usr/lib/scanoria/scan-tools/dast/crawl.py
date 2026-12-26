# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Visite en lecture seule d'une application en ligne (1.6.9, T4).

GET seulement, une requête à la fois, à la cadence de la garde (guard.py), sur
la seule origine de la cible : une redirection vers une autre adresse n'est pas
suivie. Une adresse dont le nom annonce une action (suppression, envoi,
déconnexion…) n'est pas appelée, même en GET : sur une application en
production, un lien « /articles/12/supprimer » peut vraiment supprimer. Le
choix se fait sur les mots de l'adresse, larges exprès : mieux vaut ne pas
demander une page que déclencher une action.

Les pages lues sont des données hostiles : tailles, nombre de pages et temps
bornés, rien n'est exécuté, aucun corps n'est recopié dans la sortie.
"""

import hashlib
import html.parser
import re
import time
import unicodedata
import urllib.parse

import guard

MAX_PAGE = 512 << 10
MAX_SCRIPT = 4 << 20
MAX_LINKS = 400
MAX_URL = 1000
STATIC_RE = re.compile(r"(?i)\.(?:css|m?js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|pdf|zip|gz|tar|exe|dmg|docx?|xlsx?|pptx?|csv)\Z")
ACTION_WORDS = {
    "delete", "remove", "destroy", "purge", "reset", "wipe", "drop", "clear", "flush", "logout", "logoff", "signout",
    "disconnect", "send", "resend", "unsubscribe", "subscribe", "confirm", "cancel", "approve", "reject", "disable",
    "enable", "activate", "deactivate", "revoke", "run", "exec", "execute", "trigger", "start", "stop", "restart",
    "reboot", "shutdown", "kill", "rebuild", "deploy", "migrate", "import", "sync", "refresh", "pay", "checkout",
    "buy", "order", "vote", "create", "add", "update", "edit", "save", "install", "uninstall", "rotate", "regenerate",
    "supprimer", "effacer", "retirer", "reinitialiser", "envoyer", "confirmer", "annuler", "valider", "refuser",
    "activer", "desactiver", "deconnexion", "payer", "commander", "ajouter", "modifier", "creer", "lancer", "arreter",
    "del", "rm", "accept", "decline", "deny", "join", "leave", "invite", "verify", "follow", "unfollow", "like", "unlike",
    "mark", "exit", "end", "expire", "claim", "redeem", "transfer", "publish", "unpublish", "archive", "restore", "lock",
    "unlock", "ban", "block", "unblock", "opt", "optin", "optout", "impersonate", "switch", "toggle", "set", "apply",
    "accepter", "rejoindre", "quitter", "inviter", "verifier", "suivre", "marquer", "publier", "archiver", "restaurer",
    "bloquer", "debloquer", "terminer", "fermer", "valide", "confirme"}
# Racines assez longues pour être cherchées aussi dans un mot collé : « /deleteaccount », « /removeitem ».
ACTION_ROOTS = ("delete", "remove", "destroy", "logout", "signout", "logoff", "disconnect", "purge", "disable", "deactivat",
                "revoke", "subscrib", "uninstall", "approve", "reject", "checkout", "regenerate", "activate", "confirm",
                "cancel", "supprim", "desactiv", "annul", "deconnect", "deconnex", "reinitialis", "effacer", "envoyer")
# Verbes suivis d'un autre mot collé : « /resetpassword », « /sendmail » ; ni « /updates », ni « /sender ».
ACTION_PREFIX_RE = re.compile(r"(?:reset|send|create|update|trigger|restart|reboot|shutdown|execute|install|unlock|restore|import|deploy|clear|flush)(?!ers\Z)[a-z]{3,}\Z")
# Titre d'une page de connexion, y compris sans champ mot de passe (lien par courriel, connexion unique) ; titre ou
# début de réponse qui annonce une erreur avec un code 200.
LOGIN_TITLE_RE = re.compile(r"(?i)\b(?:log[ -]?in|sign[ -]?in|(?:se )?connecter|connexion|authentification|authentication|identifiez-vous)\b")
MISSING_RE = re.compile(r"(?i)\b(?:404|not[ _-]?found|does not exist|introuvable|n.existe pas|erreur|error)\b")
WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def words(path):
    try:
        path = urllib.parse.unquote(path)
    except ValueError:
        return set()
    path = unicodedata.normalize("NFD", path).encode("ascii", "ignore").decode()   # sans accents
    out = {w.lower() for w in WORD_RE.findall(path)}
    # « log-out », « sign_out » : deux mots pour une seule action.
    joined = re.sub(r"[-_]", "", path.lower())
    return out | {w for w in ACTION_ROOTS if w in joined}


def acts(path):
    """Vrai si l'adresse annonce une action : elle n'est jamais appelée."""
    found = words(path)
    return bool(found & (ACTION_WORDS | set(ACTION_ROOTS))) or any(ACTION_PREFIX_RE.match(w) for w in found)


class _Links(html.parser.HTMLParser):
    """Liens, formulaires et scripts d'une page ; jamais d'exécution."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts = [], [], []
        self.password = False
        self.base = None
        self.heading, self._in = "", 0

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag in ("title", "h1"):
            self._in += 1
        if tag in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "link" and a.get("href") and a.get("rel", "").lower() in ("alternate", "next", "prev", "canonical"):
            self.links.append(a["href"])
        elif tag == "form":
            self.forms.append(((a.get("method") or "get").upper(), a.get("action") or ""))
        elif tag == "script" and a.get("src"):
            self.scripts.append((a["src"], bool(a.get("integrity"))))
        elif tag == "link" and a.get("href") and (a.get("rel", "").lower() == "modulepreload" or
                                                  (a.get("rel", "").lower() == "preload" and a.get("as", "").lower() == "script")):
            self.scripts.append((a["href"], bool(a.get("integrity"))))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password = True
        elif tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]

    def handle_endtag(self, tag):
        if tag in ("title", "h1") and self._in:
            self._in -= 1

    def handle_data(self, data):
        if self._in and len(self.heading) < 500:
            self.heading += " " + data[:500]


class Page:
    __slots__ = ("path", "status", "cls", "ctype", "links", "forms", "scripts", "password", "digest", "size", "location", "body", "signin", "missing", "headers")

    def __init__(self, path, status, cls, ctype="", body=b"", location=None):
        self.path, self.status, self.cls, self.ctype, self.location = path, status, cls, ctype, location
        self.links, self.forms, self.scripts, self.password = [], [], [], False
        self.body, self.size = body, len(body)
        self.signin = self.missing = False
        self.headers = {}
        # Page comparée sans ce qui change à chaque appel : jetons, nombres, et le chemin demandé lui-même.
        text = re.sub(rb"[A-Za-z0-9_+/=-]{16,}|\d+", b"", body.replace(path.encode(), b""))
        self.digest = hashlib.sha256(text).hexdigest() if body else ""


class Site:
    """Lecture de la cible, à la cadence et sous la surveillance de la garde."""

    def __init__(self, g, budget_s, max_requests, clock=time.monotonic, sleep=time.sleep):
        self.g = g
        self.clock, self.sleep = clock, sleep
        self.end = clock() + budget_s
        self.left = max_requests
        self.next_at = 0.0
        self.requests = 0
        self.auth = None   # en-têtes d'un autre compte que celui du test (1.6.15, T6)
        self.odd = 0
        u = urllib.parse.urlsplit(g.url)
        self.origin = guard.origin(u)
        self.root = "%s://%s" % (u.scheme, u.netloc)

    @property
    def over(self):
        return self.left <= 0 or self.clock() >= self.end or self.g.stopped.is_set()

    def local(self, href, page="/"):
        """Chemin (avec sa requête) d'un lien vers la cible, ou None."""
        if not href or len(href) > MAX_URL:
            return None
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(self.root + page, href.strip()))
            if u.scheme not in ("http", "https") or guard.origin(u) != self.origin or u.username or u.password:
                return None
        except ValueError:
            return None
        path = urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~._-")
        if path.startswith("//"):
            return None
        return path + ("?" + urllib.parse.quote(u.query, safe="/%:@!$&'()*+,;=~._-?") if u.query else "")

    def absolute(self, src, page):
        """Adresse complète d'un script, http ou https, ou None."""
        try:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(self.root + page, src.strip()))
            ok = len(src) <= MAX_URL and u.scheme in ("http", "https") and u.hostname and not u.username and not u.password
            return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path or "/", u.query, "")) if ok else None
        except ValueError:
            return None

    def get(self, path, keep=False, limit=MAX_PAGE):
        """Page demandée, ou None quand le budget est épuisé ou le test arrêté par la garde."""
        if self.over:
            return None
        wait = self.next_at - self.clock()
        if wait > 0:
            self.sleep(wait)
        self.next_at = self.clock() + 1.0 / max(1, self.g.rate)
        self.left -= 1
        self.requests += 1
        t0 = self.clock()
        status, headers, body = self.g.fetch(path, limit, self.auth)
        cls = "unreachable" if status is None else guard.classify(status, headers, body, self.root + path)
        self.watch(cls, int((self.clock() - t0) * 1000))
        if status is None:
            return Page(path, None, cls)
        h = {k.lower(): v or "" for k, v in headers}
        page = Page(path, status, cls, h.get("content-type", "").split(";")[0].strip().lower(),
                    body, h.get("location"))
        if "html" in page.ctype and body:
            p = _Links()
            try:
                p.feed(body.decode("utf-8", "replace"))
            except (ValueError, AssertionError):
                pass   # page malformée : ce qui a été lu avant suffit
            base = self.local(p.base, path) if p.base else None
            here = base or path
            page.links = [x for x in (self.local(v, here) for v in p.links[:MAX_LINKS]) if x]
            page.forms = [(m, x) for m, x in ((m, self.local(v or path, here)) for m, v in p.forms[:50]) if x]
            page.scripts = [(self.absolute(s, here), i) for s, i in p.scripts[:100]]
            page.password = p.password
            page.signin = LOGIN_TITLE_RE.search(p.heading) is not None
            page.missing = MISSING_RE.search(p.heading) is not None
        elif body:
            page.missing = MISSING_RE.search(body[:2048].decode("utf-8", "replace")) is not None
        if keep:
            page.headers = h
        else:
            page.body = b""   # des centaines de pages restent en mémoire : seul leur relevé est gardé
        return page

    def watch(self, cls, ms):
        """La garde ne relit que l'accueil toutes les quelques secondes : une limite de débit lui est dite tout de
        suite, et trois réponses anormales de suite lui font relire l'accueil avant de continuer."""
        if cls == "throttled":
            self.g.observe(cls, ms)
            return
        slow = self.g.baseline_ms is not None and ms > max(guard.SLOW_MIN_MS, guard.SLOW_FACTOR * self.g.baseline_ms)
        self.odd = self.odd + 1 if slow or cls in ("error", "unreachable", "challenge") else 0
        if self.odd >= guard.STRIKES and not self.over:
            c, _, t = self.g.probe()
            self.g.observe(c, t)
            if c in ("ok", "auth") and t <= guard.SLOW_MIN_MS:
                self.odd = 0   # l'application va bien : ces pages-là seulement répondent mal


def crawl(site, start, max_pages, visit, seeds=(), keep=False):
    """Parcourt les liens en largeur ; visit(page) pour chaque page lue. Rend (chemins vus, écartés, fini).

    seeds : adresses déjà connues, visitées après start ; keep : corps des pages laissé à visit."""
    queue, seen, skipped = [start, *seeds], {start.split("?")[0]}, set()
    for extra in ("/robots.txt", "/sitemap.xml"):
        page = site.get(extra, keep=True)
        if page is None or page.status != 200 or "html" in page.ctype:
            continue
        text = page.body.decode("utf-8", "replace")
        found = re.findall(r"(?im)^\s*(?:dis)?allow:\s*(/[^\s#*$]*)", text) if extra == "/robots.txt" \
            else re.findall(r"<loc>\s*([^<\s]{1,1000})\s*</loc>", text)
        queue += [p for p in (site.local(v) for v in found[:MAX_LINKS]) if p]
    pages, done = 0, set()
    while queue:
        path = queue.pop(0)
        bare = path.split("?")[0]
        if bare in done or STATIC_RE.search(bare):
            continue
        done.add(bare)
        seen.add(bare)
        if acts(path):
            skipped.add(bare)
            continue
        if pages >= max_pages:
            return seen, skipped, False
        page = site.get(path, keep=keep)
        if page is None:
            return seen, skipped, False
        pages += 1
        visit(page)
        follow = list(page.links)
        if page.location:
            to = site.local(page.location, path)
            follow += [to] if to else []
        queue += [p for p in follow if p.split("?")[0] not in done]
    return seen, skipped, True
