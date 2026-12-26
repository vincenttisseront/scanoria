# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Sessions et droits par rôle d'une application en ligne (module roles-check, 1.6.15, T6).

Usage : roles_check.py --out=/out/<nom>.sarif

Lecture seule : des GET, à la cadence de la garde, sur la seule cible
autorisée. Les comptes de test ont été connectés par le navigateur confiné ;
seules leurs sessions arrivent ici, jamais un identifiant ni un mot de passe.

Droits : l'application est visitée avec chaque compte. Une page que seul le
premier compte voit liée est redemandée avec la session du second. Elle n'est
dite ouverte que si la réponse contient ce que le second compte n'avait vu
nulle part (mots propres à cette page), jamais sur le seul code 200. Une
comparaison qui ne permet pas de conclure est rendue comme telle.

Session : attributs des cookies sans lesquels la session ne tient plus,
durée annoncée, et, sur une recette seulement, session du second compte
rejouée après sa déconnexion. Cette déconnexion est la seule requête qui
agit ; elle ne touche que la session ouverte pour le test, jamais en production.
"""

import base64
import html
import html.parser
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import crawl  # noqa: E402
import dast_run  # noqa: E402
import routes  # noqa: E402

VERSION = "1.0.0"
BUDGET_S = 900
PAGES = {"production": 50, "recette": 150}
MAX_COMPARED = {"production": 100, "recette": 300}
MAX_ITEMS = 200
MAX_COOKIES = 12
MAX_WORDS = 4000
MIN_OWN = 5          # mots propres à une page, en dessous desquels rien n'est conclu
SAME = 0.8
LONG_DAYS = 30
PATH_RE = re.compile(r"/(?!/)[!-~]{0,499}\Z")
HEADER_RE = re.compile(r"[ -~]{1,8000}\Z")
WORD_RE = re.compile(r"[^\W\d_]{3,40}")
HIDDEN_RE = re.compile(r"<(?:(script|style|noscript|template)\b|!--)")
TAG_RE = re.compile(r"<[^<>]*>")
LOGOUT_RE = re.compile(r"(?i)(?<![a-z0-9])(?:log-?_?out|sign-?_?out|logoff|d(?:e|%C3%A9|é)connexion|se-deconnecter|disconnect)(?![a-z0-9])")

RULES = {
    "open-to-other-role": ("medium", "CWE-285", "Page of an account open to another account",
                           "The application shows this page to one test account only, but gives the same content to the other test account "
                           "when it asks for the address directly. The server probably hides the link without checking the rights."),
    "reserved-open-without-session": ("low", "CWE-306", "Reserved page open without signing in",
                                      "This page is linked only after signing in and its address looks reserved, but it gives the same content "
                                      "to someone who is not signed in."),
    "cookie-not-secure": ("low", "CWE-614", "Session cookie without the Secure attribute",
                          "The browser would also send this session cookie over an unencrypted connection."),
    "cookie-readable-by-scripts": ("low", "CWE-1004", "Session cookie readable by scripts",
                                   "Without the HttpOnly attribute, any script running in a page can read the session cookie."),
    "session-long-lived": ("low", "CWE-613", "Session announced for a long time",
                           "The session of the test account is announced valid for more than 30 days: a stolen session stays usable for as long."),
    "session-alive-after-sign-out": ("medium", "CWE-613", "Session still accepted after signing out",
                                     "The application signed the test account out, but still accepts the old session: signing out only clears the browser."),
}


# --------------------------------------------------------------------------
# Entrées
# --------------------------------------------------------------------------

def _headers(v):
    ok = isinstance(v, list) and len(v) <= 4 and all(isinstance(h, list) and len(h) == 2 and all(isinstance(x, str) and HEADER_RE.match(x) for x in h) for h in v)
    if not ok:
        raise dast_run.ConfigError("invalid SCANORIA_DAST_ROLES")
    return [tuple(h) for h in v]


def _account(v):
    if not isinstance(v, dict):
        return None
    paths = [p for p in v.get("paths") or [] if isinstance(p, str) and PATH_RE.match(p)] if isinstance(v.get("paths"), list) else []
    cookies = [c for c in v.get("cookies") or [] if isinstance(c, dict) and isinstance(c.get("name"), str)] if isinstance(v.get("cookies"), list) else []
    probe = v.get("probe") if isinstance(v.get("probe"), dict) else None
    return {"headers": _headers(v.get("headers") or []), "paths": paths[:60], "cookies": cookies[:MAX_COOKIES], "probe": probe,
            "marker": v.get("marker") if isinstance(v.get("marker"), str) else "",
            "state": "verified" if v.get("state") == "verified" else "failed", "reason": v.get("reason") if isinstance(v.get("reason"), str) else None}


def accounts():
    """(sans session, premier compte, second compte ou None, droits du second) ; None sans compte de test."""
    raw = os.environ.get("SCANORIA_DAST_ROLES")
    if not raw:
        return None
    v = json.loads(raw)
    if not isinstance(v, dict):
        raise dast_run.ConfigError("invalid SCANORIA_DAST_ROLES")
    first = _account(v.get("first"))
    if first is None:
        raise dast_run.ConfigError("invalid SCANORIA_DAST_ROLES")
    return _headers(v.get("anonymous") or []), first, _account(v.get("second")), "same" if v.get("rights") == "same" else "lower"


# --------------------------------------------------------------------------
# Droits
# --------------------------------------------------------------------------

def without_hidden(text):
    """Page (en minuscules) sans ses scripts, styles ni commentaires, lue en une seule passe même si elle est hostile."""
    out, pos, unclosed = [], 0, set()
    for m in HIDDEN_RE.finditer(text):
        closing = "</" + m.group(1) if m.group(1) else "-->"
        if m.start() < pos or closing in unclosed:
            continue
        end = text.find(closing, m.end())
        end = text.find(">", end) if end >= 0 else -1
        if end < 0:
            unclosed.add(closing)
            continue
        out.append(text[pos:m.start()])
        pos = end + 1
    return " ".join(out + [text[pos:]])


def words(body, path):
    """Mots visibles d'une page (ou d'une réponse d'API), sans ceux de son adresse."""
    text = html.unescape(TAG_RE.sub(" ", without_hidden(body.decode("utf-8", "replace").lower()))).lower()
    out = set()
    for m in WORD_RE.finditer(text):
        out.add(m.group(0))
        if len(out) >= MAX_WORDS:
            break
    return out - set(WORD_RE.findall(urllib.parse.unquote(path).lower()))


def shows(page):
    """La réponse montre-t-elle une page (et non un refus, une connexion ou une absence dite avec un code 200) ?"""
    return page.status == 200 and page.cls == "ok" and not page.signin and not page.password and not page.missing


def bare(path):
    return path.split("?")[0]


class View:
    """Ce qu'un compte voit de l'application en suivant ses liens."""

    def __init__(self, site, base, account, limit):
        self.pages, self.linked, self.words, self.signout = {}, {bare(p) for p in account["paths"]}, set(), None
        self.seen_words = []
        site.auth = account["headers"]
        seen, _, self.complete = crawl.crawl(site, base, limit, self.visit, seeds=[p for p in account["paths"] if not crawl.acts(p)], keep=True)
        self.linked |= seen

    def visit(self, page):
        links = [bare(x) for x in page.links]
        self.linked.update(links)
        if self.signout is None:
            for x in page.links:
                if LOGOUT_RE.search(x):
                    self.signout = ("GET", x, page.path)
            for method, x in page.forms:
                if LOGOUT_RE.search(x):
                    self.signout = (method, x, page.path)
        if shows(page):
            w = words(page.body, page.path)
            self.pages[bare(page.path)] = (page.path, w, page.status)
            self.words |= w
            self.seen_words.append(w)
        page.body = b""

    def common(self):
        """Mots du cadre (menu, pied de page) : présents dans au moins la moitié des pages, deux au moins."""
        count = {}
        for w in self.seen_words:
            for x in w:
                count[x] = count.get(x, 0) + 1
        floor = max(2, (len(self.seen_words) + 1) // 2)
        return {x for x, n in count.items() if n >= floor}


def compare(site, owner, other, anonymous, other_headers, state):
    """Pages que seul owner voit liées, redemandées sans session puis avec celle de l'autre compte."""
    items, frame = [], owner.common()
    for key in sorted(owner.pages):
        path, seen, _ = owner.pages[key]
        if key in other.linked:
            state["shared"] += 1
            continue
        if state["left"] <= 0 or site.over:
            state["complete"] = False
            break
        state["left"] -= 1
        site.auth = anonymous
        page = site.get(path, keep=True)
        if page is None:
            state["complete"] = False
            break
        # Hors du cadre commun : une coquille d'application monopage, rendue à toute adresse, ne prouve rien.
        mine = seen - frame
        got = len(mine & words(page.body, path)) if shows(page) else 0
        if len(mine) >= MIN_OWN and got >= SAME * len(mine):
            items.append({"path": key, "state": "public", "status": page.status, "own": len(mine), "found": got})
            continue
        site.auth = other_headers
        page = site.get(path, keep=True)
        if page is None:
            state["complete"] = False
            break
        own = seen - frame - other.words
        got = len(own & words(page.body, path)) if shows(page) else 0
        if page.status is None or page.status >= 500 or page.cls in ("challenge", "throttled"):
            what = "unsure"
        elif not shows(page):
            what = "closed"
        elif len(own) < MIN_OWN:
            what = "unsure"
        else:
            what = "open" if got >= SAME * len(own) else "different"
        items.append({"path": key, "state": what, "status": page.status, "own": len(own), "found": got})
    return items


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------

def holds(site, account, headers=None):
    """La session est-elle acceptée ? None quand l'application n'offre pas de quoi le dire."""
    p = account["probe"]
    if not p or not isinstance(p.get("path"), str) or not PATH_RE.match(p["path"]):
        return None
    site.auth = account["headers"] if headers is None else headers
    page = site.get(p["path"], keep=True)
    if page is None or page.status is None or page.status >= 500 or page.cls in ("challenge", "throttled"):
        return None
    return page.status == 200 and (p.get("kind") != "marker" or account["marker"].encode("utf-8") in page.body)


def _cookies(headers):
    for i, (name, value) in enumerate(headers):
        if name.lower() == "cookie":
            return i, [p for p in re.split(r";\s*", value) if "=" in p]
    return None, []


def token_days(value, now):
    """Durée annoncée d'un jeton JWT, en jours, ou None."""
    m = re.search(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,4000}\.([A-Za-z0-9_-]{8,4000})\.", value)
    if not m:
        return None
    try:
        v = json.loads(base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)))
    except (ValueError, RecursionError):
        return None
    exp, iat = (v.get("exp"), v.get("iat")) if isinstance(v, dict) else (None, None)
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return None
    start = iat if isinstance(iat, (int, float)) and not isinstance(iat, bool) else now
    days = (exp - start) / 86400
    return round(days, 1) if 0 <= days <= 36500 else None


def session_facts(site, account, now=None):
    """Session du premier compte : ce qui la porte (cookies indispensables, trouvés en les retirant un à un) et sa durée."""
    now = time.time() if now is None else now
    out = {"kind": "token" if any(n.lower() == "authorization" for n, _ in account["headers"][-1:]) else "cookie", "cookies": [], "days": None, "checked": False}
    if out["kind"] == "token":
        out["days"], out["checked"] = token_days(account["headers"][-1][1], now), True
        return out
    at, parts = _cookies(account["headers"])
    if at is None or holds(site, account) is not True:
        return out
    known = {c["name"]: c for c in account["cookies"]}
    for part in parts:
        name, _, value = part.partition("=")
        c = known.get(name)
        if c is None:
            continue
        rest = "; ".join(p for p in parts if p is not part)
        without = [h for i, h in enumerate(account["headers"]) if i != at] + ([("Cookie", rest)] if rest else [])
        if holds(site, account, without) is not False:
            continue
        days = c.get("days") if isinstance(c.get("days"), (int, float)) and not isinstance(c.get("days"), bool) else None
        jwt = token_days(value, now)
        out["cookies"].append({"name": dast_run.clean(name, 100), "secure": c.get("secure") is True, "http_only": c.get("http_only") is True,
                               "same_site": c.get("same_site") if c.get("same_site") in ("Strict", "Lax", "None") else None,
                               "days": min((d for d in (days, jwt) if d is not None), default=None)})
    out["checked"] = bool(out["cookies"])
    # La session dure ce que dure le plus court des cookies dont elle a besoin.
    out["days"] = min((c["days"] for c in out["cookies"] if c["days"] is not None), default=None)
    return out


class _Hidden(html.parser.HTMLParser):
    """Champs cachés du formulaire de déconnexion (jeton anti-CSRF)."""

    def __init__(self, action):
        super().__init__(convert_charrefs=True)
        self.action, self.inside, self.fields = action, False, []

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "form":
            self.inside = LOGOUT_RE.search(a.get("action", "")) is not None and not self.fields
        elif tag == "input" and self.inside and a.get("type", "").lower() == "hidden" and a.get("name") and len(self.fields) < 20:
            self.fields.append((a["name"][:200], a.get("value", "")[:4000]))

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def sign_out(site, account, view):
    """closed, alive, ou unknown : la déconnexion n'a pas pu être faite ou vérifiée."""
    if view.signout is None or holds(site, account) is not True:
        return "unknown"
    method, path, page_path = view.signout
    at, parts = _cookies(account["headers"])
    if at is None:
        return "unknown"   # jeton : la déconnexion se passe dans le navigateur
    body = None
    if method != "GET":
        site.auth = account["headers"]
        page = site.get(page_path, keep=True)
        if page is None:
            return "unknown"
        p = _Hidden(path)
        p.feed(page.body.decode("utf-8", "replace"))
        body = urllib.parse.urlencode(p.fields).encode("ascii")
    status, headers = site.g.submit(path, account["headers"], body)
    names = {p.split("=", 1)[0] for p in parts}
    cleared = [v for k, v in headers if k.lower() == "set-cookie" and v and v.split("=", 1)[0].strip() in names]
    if status is None or status >= 400:
        return "unknown"
    alive = holds(site, account)
    if alive is False:
        return "closed"
    # Sans cookie de session effacé ni remplacé, rien ne dit que la déconnexion a eu lieu.
    return "alive" if alive and cleared else "unknown"


# --------------------------------------------------------------------------
# Relevé et résultats
# --------------------------------------------------------------------------

def survey(site, base, ctx, kind):
    anonymous, first, second, rights = ctx
    report = {"rights": rights if second else None, "pages": {"first": 0, "second": 0}, "complete": True, "compared": 0, "shared": 0,
              "items": [], "items_total": 0, "second": second is not None, "held": None, "signed_out": "not-tested"}
    report["session"] = session_facts(site, first)
    if second is None:
        return report
    a = View(site, base, first, PAGES[kind])
    b = View(site, base, second, PAGES[kind])
    report["pages"] = {"first": len(a.pages), "second": len(b.pages)}
    state = {"left": MAX_COMPARED[kind], "shared": 0, "complete": a.complete and b.complete}
    items = [dict(i, of="first") for i in compare(site, a, b, anonymous, second["headers"], state)]
    report["shared"] = state["shared"]
    if rights == "same":
        items += [dict(i, of="second") for i in compare(site, b, a, anonymous, first["headers"], state)]
    report["held"] = holds(site, second)
    for i in items:
        # Session perdue en route : un refus ne dit plus rien des droits.
        if i["state"] == "closed" and i["of"] == "first" and report["held"] is False:
            i["state"] = "unsure"
    if kind == "recette":
        report["signed_out"] = sign_out(site, second, b)
    rank = ("open", "public", "different", "unsure", "closed")
    items.sort(key=lambda i: (rank.index(i["state"]), i["path"]))
    report["compared"] = len(items)
    hidden = dast_run.secret_values(first["headers"] + second["headers"])   # session recopiée dans une adresse
    report["items"], report["items_total"] = [dict(i, path=dast_run.clean(i["path"], routes.MAX_PATH, hidden) or "/") for i in items[:MAX_ITEMS]], len(items)
    report["complete"] = state["complete"] and not site.g.stopped.is_set()
    return report


def reserved(path):
    return bool(crawl.words(path) & routes.SENSITIVE)


def findings(report, https):
    """[(règle, chemin ou nom, message)]"""
    out = []
    for i in report["items"]:
        if i["state"] == "open":
            who = "first" if i["of"] == "first" else "second"
            out.append(("open-to-other-role", i["path"], "GET %s, linked for the %s test account only, answers the other account with the same content (%d of its %d own words)" % (
                i["path"], who, i["found"], i["own"])))
        elif i["state"] == "public" and reserved(i["path"]):
            out.append(("reserved-open-without-session", i["path"], "GET %s, linked only after signing in, answers without a session with the same content" % i["path"]))
    s = report["session"]
    for c in s["cookies"]:
        if https and not c["secure"]:
            out.append(("cookie-not-secure", c["name"], "Session cookie %s has no Secure attribute" % c["name"]))
        if not c["http_only"]:
            out.append(("cookie-readable-by-scripts", c["name"], "Session cookie %s has no HttpOnly attribute" % c["name"]))
    if s["days"] is not None and s["days"] > LONG_DAYS:
        out.append(("session-long-lived", "session", "The session of the test account is announced valid for %d days" % s["days"]))
    if report["signed_out"] == "alive":
        out.append(("session-alive-after-sign-out", "session", "The old session of the second test account is still accepted after signing out"))
    return out


def to_sarif(found, root):
    used = {k for k, _, _ in found}
    rules = [{"id": "roles-check/" + k, "name": r[2], "shortDescription": {"text": r[2]}, "fullDescription": {"text": r[3]}, "help": {"text": r[3]},
              "properties": {"severity": r[0], "tags": ["dast", r[1]]}} for k, r in RULES.items() if k in used]
    results = []
    for k, what, msg in found:
        res = dast_run.result("roles-check/" + k, dast_run.LEVELS[RULES[k][0]], msg, root + (what if what.startswith("/") else "/"), (what,))
        res["properties"]["severity"] = RULES[k][0]
        results.append(res)
    return dast_run.sarif("Scanoria roles-check", VERSION, "https://github.com/vincenttisseront/scanoria", rules, results)


def run(out):
    url, _, _, _, auth = dast_run.target()
    ctx = accounts()
    g, extra = dast_run.new_guard(url, auth), {}
    if ctx and ctx[2] and ctx[2]["state"] != "verified" and g.session and g.session.get("state") == "verified":
        # La connexion du second compte a échoué : aucun droit n'a été comparé, le test n'est pas concluant.
        g.session = {"state": "failed", "reason": ctx[2]["reason"] or "page-error", "probe": None}
        extra["account"] = 2
    report, found = None, []
    if g.preflight() and ctx:
        g.start()
        kind = g.pace_kind
        site = crawl.Site(g, BUDGET_S, max_requests=2 * PAGES[kind] + 2 * MAX_COMPARED[kind] + 40)
        report = survey(site, g.base, ctx, kind)
        found = findings(report, g.scheme == "https")
        g.finish()
    doc = to_sarif(found, "%s://%s" % (g.scheme, g.url.split("://", 1)[1].split("/", 1)[0]))
    if report:
        doc["runs"][0]["properties"]["scanoria"]["online"] = {"roles": report}
    dast_run.write(out, dast_run.with_access(doc, g, **extra))
    return dast_run.RC_OK


def main(argv):
    out = dast_run.output_path(argv[0]) if len(argv) == 1 else None
    if out is None:
        sys.stderr.write("usage: roles_check.py --out=/out/<name>.sarif\n")
        return dast_run.RC_CONFIG
    try:
        return run(out)
    except dast_run.ConfigError as e:
        sys.stderr.write("roles_check: %s\n" % e)
        return dast_run.RC_CONFIG
    except (OSError, ValueError, KeyError) as e:
        sys.stderr.write("roles_check: failed (%s)\n" % type(e).__name__)
        return dast_run.RC_TOOL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
