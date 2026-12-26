# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Contrôles d'une application en ligne (module online-check, 1.6.9).

Usage : online_check.py --out=/out/<nom>.sarif

Lecture seule quel que soit le mode : des GET, à la cadence de la garde
(guard.py), sur la seule cible autorisée (réseau « target », contrat 50).
Un compte de test n'est jamais utilisé ici : on regarde ce que voit quelqu'un
qui n'est pas connecté.

T4 (1.6.9) : routes du code comparées aux routes en ligne (routes.py). Le
relevé part dans run.properties.scanoria.online.routes ; les écarts qui
méritent un regard deviennent des résultats, de gravité moyenne au plus.

T9 (1.6.18) : version que l'application laisse voir (online_version.py), relevée
avant les routes. Elle ne crée aucun résultat : la console la compare aux
releases du projet.
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import crawl  # noqa: E402
import dast_run  # noqa: E402
import online_version  # noqa: E402
import routes  # noqa: E402

VERSION = "1.1.0"
BUDGET_S = 900
PAGES = {"production": 120, "recette": 300}
METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY")
PATH_RE = re.compile(r"/(?!/)[^\s\x00-\x1f\x7f]{0,299}\Z")

RULES = {
    "guard-missing-online": ("medium", "CWE-306", "Protected in the code, open online",
                             "The code of this route shows an authentication guard, but the online application answers without "
                             "signing in. The guard may be bypassed, disabled by configuration, or missing from the version online."),
    "sensitive-route-open": ("medium", "CWE-306", "Sensitive route open without signing in",
                             "This route looks reserved or technical, no authentication guard is visible next to it in the code, "
                             "and the online application answers without signing in."),
    "undeclared-route-open": ("low", "CWE-1059", "Sensitive address online, unknown to the code",
                              "This address looks reserved or technical and answers without signing in, but it was not found among the "
                              "routes of the code: added by a proxy, a framework or a component, or left from an older version."),
}


def code_routes():
    """Routes transmises par la console ; ce qui n'a pas la forme attendue est ignoré."""
    raw = os.environ.get("SCANORIA_DAST_ROUTES")
    if not raw:
        return None
    doc = json.loads(raw)
    items = doc.get("items") if isinstance(doc, dict) else None
    out, seen = [], set()
    for r in items if isinstance(items, list) else []:
        if not isinstance(r, dict) or r.get("method") not in METHODS or not isinstance(r.get("path"), str) or not PATH_RE.match(r["path"]):
            continue
        key = (r["method"], r["path"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"method": r["method"], "path": r["path"], "auth": r.get("auth") if r.get("auth") in ("seen", "not-seen") else None})
    return out[:routes.MAX_CODE]


def to_sarif(found, root):
    used = {k for k, _ in found}
    rules = [{"id": "online-check/" + k, "name": RULES[k][2], "shortDescription": {"text": RULES[k][2]}, "fullDescription": {"text": RULES[k][3]},
              "help": {"text": RULES[k][3]}, "properties": {"severity": RULES[k][0], "tags": ["dast", RULES[k][1]]}} for k in RULES if k in used]
    results = []
    for k, r in found:
        url = root + (r.get("under") or r["path"])
        res = dast_run.result("online-check/" + k, dast_run.LEVELS[RULES[k][0]], "%s: %s %s answers %s without signing in" % (
            RULES[k][2], r["method"], dast_run.clean(r["path"], routes.MAX_PATH), r["status"]), url, (r["method"], r["path"]))
        res["properties"]["severity"] = RULES[k][0]
        results.append(res)
    return dast_run.sarif("Scanoria online-check", VERSION, "https://github.com/vincenttisseront/scanoria", rules, results)


def run(out):
    url, _, _, _, auth = dast_run.target()
    code = code_routes()
    want = online_version.wanted()
    g = dast_run.new_guard(url, auth)
    report, seen, found = None, None, []
    if g.preflight():
        g.start()
        site = crawl.Site(g, BUDGET_S, max_requests=PAGES[g.pace_kind] + routes.MAX_CODE + 10)
        if want:
            # Budget à part : la version ne prive pas les routes de leurs requêtes.
            site.left += online_version.REQUESTS
            left = site.left
            seen = online_version.survey(site, g.base, want)
            site.left -= online_version.REQUESTS - (left - site.left)
        report = routes.compare(site, g.base, code or [], PAGES[g.pace_kind])
        report["declared"] = bool(report["code"])
        report["gated"] = bool(auth)   # authentification fournie par l'administrateur : « ouverte » l'est derrière elle
        found = routes.findings(report, bool(auth))
        g.finish()
    doc = to_sarif(found, "%s://%s" % (g.scheme, g.url.split("://", 1)[1].split("/", 1)[0]))
    if report:
        doc["runs"][0]["properties"]["scanoria"]["online"] = dict({"routes": report}, **({"version": seen} if seen else {}))
    dast_run.write(out, dast_run.with_access(doc, g))
    return dast_run.RC_OK


def main(argv):
    out = dast_run.output_path(argv[0]) if len(argv) == 1 else None
    if out is None:
        sys.stderr.write("usage: online_check.py --out=/out/<name>.sarif\n")
        return dast_run.RC_CONFIG
    try:
        return run(out)
    except dast_run.ConfigError as e:
        sys.stderr.write("online_check: %s\n" % e)
        return dast_run.RC_CONFIG
    except (OSError, ValueError) as e:
        sys.stderr.write("online_check: failed (%s)\n" % type(e).__name__)
        return dast_run.RC_TOOL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
