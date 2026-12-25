# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Routes du code comparées aux routes en ligne (1.6.9, T4).

Les routes du code viennent de la dernière cartographie du dépôt (surface-index,
I22) ; la console les transmet avec la tâche. Chacune est demandée une fois,
sans être connecté, en GET seulement ; les autres méthodes ne sont jamais
appelées. Puis les pages en ligne sont visitées, et ce que le code n'annonce
pas est relevé.

États en ligne :
  open       répond à quelqu'un qui n'est pas connecté ;
  protected  demande une connexion, ou la refuse (401, 403, page de connexion) ;
  redirect   renvoie ailleurs dans l'application ;
  absent     n'existe pas à cette adresse ;
  error      erreur du serveur ;
  unknown    la réponse ne permet pas de conclure (paramètre inventé, réponse
             identique à celle d'une adresse qui n'existe pas, protection) ;
  skipped    jamais demandée : autre méthode que GET, ou adresse qui annonce
             une action.
Rien n'est jamais conclu d'une route non demandée.
"""

import re
import secrets

import crawl

MAX_CODE = 400
MAX_ONLINE = 200
MAX_PATH = 300
PARAM_RE = re.compile(r"\{[^{}/]{1,100}\}|<[^<>/]{1,100}>|\(\?P<[^/]{1,150}\)|\[{1,2}[^\[\]/]{1,100}\]{1,2}|:[A-Za-z_]\w{0,60}(?:\([^/]{0,80}\))?\??|\*\w{0,60}")
# Segments qui désignent une partie réservée ou technique, comparés par mots entiers.
SENSITIVE = {"admin", "administration", "administrator", "backoffice", "debug", "actuator", "metrics", "internal", "console",
             "phpinfo", "phpmyadmin", "env", "backup", "backups", "dump", "heapdump", "threaddump", "trace", "config",
             "configuration", "settings", "management", "supervision", "graphiql", "profiler"}


def has_params(path):
    return PARAM_RE.search(path) is not None


def concrete(path):
    """Adresse à demander : chaque paramètre reçoit « 0 », une valeur qui ne désigne en principe personne."""
    return PARAM_RE.sub("0", path)


MAX_SEGMENTS = 30
PREFIX = 4


def _segment(seg):
    """« None » : autant de segments que voulu ; sinon expression d'un seul segment."""
    if re.fullmatch(r"\*\w{0,60}|\[{1,2}\.\.\.[^\[\]/]*\]{1,2}|\{\*?[^{}/]*\.\.\.\}|\{\*[^{}/]*\}|<path:[^<>/]*>", seg):
        return None
    params = list(PARAM_RE.finditer(seg))
    if len(params) > 2:
        return re.compile(r"[^/]+")   # au-delà, l'expression deviendrait coûteuse sur une adresse hostile
    out, pos = "", 0
    for m in params:
        out += re.escape(seg[pos:m.start()]) + "[^/]+"
        pos = m.end()
    return re.compile(out + re.escape(seg[pos:]))


def matcher(path):
    """Fonction qui reconnaît les adresses en ligne d'une route du code, préfixe de montage compris.

    Segment par segment : le temps reste borné, quelles que soient la route et l'adresse."""
    segs = [_segment(s) for s in path.split("/") if s][:MAX_SEGMENTS]
    literal = PARAM_RE.sub("", path).strip("/")
    if not literal and None in segs:
        return lambda _: False   # route « tout le reste » : elle ne dit rien d'une adresse précise

    def match(online):
        parts = [p for p in online.split("/") if p]
        if len(online) > MAX_PATH or len(parts) > MAX_SEGMENTS:
            return False
        # Un routeur monté dans un autre fichier ajoute un préfixe que l'index ne voit pas : accepté
        # seulement si la route porte au moins un mot à elle.
        at = set(range(min(PREFIX, len(parts)) + 1)) if literal else {0}
        for s in segs:
            if s is None:
                at = set(range(min(at), len(parts) + 1)) if at else at
            else:
                at = {i + 1 for i in at if i < len(parts) and s.fullmatch(parts[i])}
        return len(parts) in at
    return match


def sensitive(path):
    return bool({w for w in re.split(r"[^a-z0-9]+", path.lower()) if w} & SENSITIVE)


def state(page, control, params):
    if page.status is None:
        return "error"
    if page.cls in ("challenge", "throttled"):
        return "unknown"
    if page.cls in ("auth", "refused"):
        return "protected"
    if page.status >= 500:
        return "error"
    if page.status in (404, 410):
        # Avec un paramètre inventé, « introuvable » peut ne viser que l'objet.
        return "unknown" if params or (control and control.status not in (404, 410)) else "absent"
    if 300 <= page.status < 400:
        return "redirect"
    if 200 <= page.status < 300:
        if control and 200 <= (control.status or 0) < 300 and page.digest == control.digest:
            return "unknown"   # application monopage : la même page pour toute adresse
        if page.password or page.signin:
            return "protected"
        return "unknown" if page.missing else "open"   # « introuvable » dit avec un code 200
    return "unknown"


def compare(site, base, code, max_pages):
    """Relevé complet ; code : [{method, path, auth}] déjà borné et validé."""
    control = site.get(base.rstrip("/") + "/scanoria-%s" % secrets.token_hex(8))
    routes = []
    pages = {}
    for r in code[:MAX_CODE]:
        path, method = r["path"], r["method"]
        item = {"path": path, "method": method, "code": r.get("auth") or "unknown", "online": "skipped", "status": None}
        routes.append(item)
        if method not in ("GET", "HEAD", "ANY"):
            item["why"] = "method"
            continue
        asked = site.local(base.rstrip("/") + concrete(path))
        if asked is None:
            item["online"] = "unknown"
            continue
        if crawl.acts(asked):
            item["why"] = "action"
            continue
        page = pages.get(asked) or site.get(asked)
        if page is None:
            item["why"] = "budget"
            continue
        pages[asked] = page
        item["online"], item["status"] = state(page, control, has_params(path)), page.status
    known = [(matcher(r["path"]), r) for r in routes]
    extra, answered = {}, {}

    def visit(page):
        answered[page.path.split("?")[0]] = state(page, control, False)
        for m, action in page.forms:
            if m != "GET":
                extra.setdefault(action.split("?")[0], {"path": action.split("?")[0][:MAX_PATH], "method": m if m in ("POST", "PUT", "DELETE", "PATCH") else "POST",
                                                        "code": "none", "online": "skipped", "status": None, "why": "method"})
        extra[page.path.split("?")[0]] = {"path": page.path.split("?")[0][:MAX_PATH], "method": "GET", "code": "none",
                                          "online": answered[page.path.split("?")[0]], "status": page.status}
    _, skipped, finished = crawl.crawl(site, base, max_pages, visit)
    for p in sorted(skipped):
        extra.setdefault(p, {"path": p[:MAX_PATH], "method": "GET", "code": "none", "online": "skipped", "status": None, "why": "action"})
    online = []
    for path in sorted(extra):
        item = extra[path]
        match = [r for same, r in known if same(path)]
        for r in match:
            # Vue en ligne sous un préfixe : la route existe donc bien.
            if r["online"] == "absent":
                r["online"], r["status"], r["under"] = item["online"], item["status"], path[:MAX_PATH]
        # Une adresse introuvable citée par robots.txt ou un lien mort n'est pas une route en ligne.
        if not match and item["online"] != "absent":
            online.append(item)
    return {"code": routes, "online": online[:MAX_ONLINE], "online_total": len(online), "complete": finished and not site.over,
            "requests": site.requests}


def findings(report, gated):
    """[(règle, route)] à signaler. gated : la cible exige une authentification que le test a envoyée ; une
    route « ouverte » ne l'est alors pas pour tout le monde."""
    if gated:
        return []
    out = []
    for r in report["code"]:
        if r["online"] != "open":
            continue
        if r["code"] == "seen":
            out.append(("guard-missing-online", r))
        elif sensitive(r["path"]):
            out.append(("sensitive-route-open", r))
    # Sans aucune route connue, « inconnue du code » ne veut rien dire.
    out += [] if not report["code"] else [("undeclared-route-open", r) for r in report["online"] if r["online"] == "open" and sensitive(r["path"])]
    for rule, r in out:
        r["flag"] = rule   # l'écran montre les mêmes routes que les résultats
    return out
