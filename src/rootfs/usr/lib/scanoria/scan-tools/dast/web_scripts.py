# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Scripts et bibliothèques réellement servis (module web-scripts, 1.6.13, T7).

Usage : web_scripts.py --out=/out/<nom>.sarif

Lecture seule, à la cadence de la garde, sur la seule cible autorisée. Les pages
de l'application donnent la liste des scripts qu'un navigateur chargerait. Ceux
de l'application sont lus et comparés à la base de Retire.js (feed retire-db,
hors ligne), jamais exécutés. Ceux d'un tiers sont listés sans être demandés :
seule leur adresse dit parfois la bibliothèque et sa version.

Un script lu sans bibliothèque reconnue reste « non reconnu », jamais « sain ».
La reconnaissance suit celle de Retire.js 6 (adresse, nom de fichier, contenu,
empreinte), sans ses analyses du code (« func », « ast »).
"""

import gzip
import hashlib
import json
import os
import re
import signal
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import crawl  # noqa: E402
import dast_run  # noqa: E402

VERSION = "1.0.0"
DB = "/feeds/retire-db/export.jsonl.gz"
BUDGET_S = 900
PAGES = {"production": 40, "recette": 120}
SCRIPTS = {"production": 60, "recette": 150}
MAX_LIBS, MAX_VULNS, MAX_THIRD, MAX_OWN = 60, 12, 100, 100
MATCH_S = 20
ORDER = ("low", "medium", "high", "critical")
HASHLIKE_RE = re.compile(r"[0-9a-f]{7,}\Z")


class Slow(Exception):
    pass


def _alarm(*_):
    raise Slow()


# --------------------------------------------------------------------------
# Reconnaissance (Retire.js 6, lib/retire.js)
# --------------------------------------------------------------------------

def load_db(path=DB):
    with gzip.open(path, "rt", encoding="ascii") as f:
        libs = [json.loads(line) for line in f]
    for lib in libs:
        ext = lib["extractors"]
        # Le nom de fichier est comparé en entier, le reste n'importe où.
        lib["re"] = {k: [re.compile("^(?:%s)$" % p if k == "filename" else p[0] if isinstance(p, list) else p) for p in v] for k, v in ext.items()}
        lib["to"] = [p[1] for p in ext.get("filecontentreplace", [])]
    if not libs:
        raise ValueError("empty library database")
    return libs


def _parts(version):
    tokens = re.split(r"([.\-+])", version)
    return [((0 if i and tokens[i - 1] == "-" else 2), int(t)) if re.fullmatch(r"[0-9]+", t) else (1, t) for i, t in enumerate(tokens) if i % 2 == 0]


def at_or_above(a, b):
    a, b = _parts(a), _parts(b)
    for i in range(max(len(a), len(b))):
        x, y = a[i] if i < len(a) else (2, 0), b[i] if i < len(b) else (2, 0)
        if x != y:
            return x > y
    return True


def _clean(version):
    return re.sub(r"[.-]min\Z", "", version or "")[:64]


def by_url(libs, url):
    """{bibliothèque: versions} d'après l'adresse seule."""
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
    name = re.split(r"[/\\]", path)[-1]
    out = {}
    for lib in libs:
        for kind, text in (("uri", path), ("filename", name)):
            for r in lib["re"].get(kind, []):
                for m in r.finditer(text):
                    v = _clean(m.group(1))
                    # Un outil de construction met une empreinte là où l'on attend une version.
                    if v and not HASHLIKE_RE.match(v):
                        out.setdefault(lib["name"], set()).add(v)
    return out


def by_content(libs, body, seconds=MATCH_S):
    """{bibliothèque: versions} d'après le contenu ; None si la comparaison a pris trop de temps."""
    text = body.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    out = {}
    previous = signal.signal(signal.SIGALRM, _alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        for lib in libs:
            for r in lib["re"].get("filecontent", []):
                for m in r.finditer(text):
                    out.setdefault(lib["name"], set()).add(_clean(m.group(1)))
        if not out:
            for lib in libs:
                for r, to in zip(lib["re"].get("filecontentreplace", []), lib["to"]):
                    for m in r.finditer(text):
                        out.setdefault(lib["name"], set()).add(_clean(m.expand(to)))
        if not out:
            digest = hashlib.sha1(text.encode("utf-8"), usedforsecurity=False).hexdigest()
            out = {lib["name"]: {lib["hashes"][digest]} for lib in libs if digest in lib["hashes"]}
    except Slow:
        return None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    return {k: {v for v in vs if v} for k, vs in out.items() if any(vs)}


def vulnerabilities(lib, version):
    return [v for v in lib["vulns"] if (not v["below"] or not at_or_above(version, v["below"]))
            and (not v["since"] or at_or_above(version, v["since"])) and version not in v["excludes"]]


def fixed_in(vulns):
    """Première version que plus aucune faille connue ne touche, ou None."""
    if any(not v["below"] for v in vulns):
        return None
    best = None
    for v in vulns:
        if best is None or at_or_above(v["below"], best):
            best = v["below"]
    # « 3.999.999 » : écriture de la base pour une branche abandonnée, jamais corrigée.
    return None if best and re.search(r"\.9{2,}(?:\.|\Z)", best) else best


# --------------------------------------------------------------------------
# Relevé
# --------------------------------------------------------------------------

def survey(site, base, libs, kind):
    own, third = {}, {}
    pages = [0]

    def visit(page):
        pages[0] += 1
        for url, integrity in page.scripts:
            if url is None:
                continue
            local = site.local(url)
            if local is not None:
                own.setdefault(local, page.path)
            else:
                u = url.split("?")[0]
                third[u] = third.get(u, True) and integrity
    _, _, finished = crawl.crawl(site, base, PAGES[kind], visit)
    found, scripts = {}, []

    def note(names, url, how, is_third):
        for name, versions in names.items():
            for v in versions:
                e = found.setdefault((name, v), {"name": name, "version": v, "by": how, "urls": [], "third": is_third})
                e["third"] = e["third"] and is_third
                if how == "content":
                    e["by"] = how
                if url not in e["urls"]:
                    e["urls"].append(url)
    for path in list(own)[:SCRIPTS[kind]]:
        bare = path.split("?")[0][:500]
        # Une adresse qui annonce une action n'est jamais demandée, même appelée comme un script : non lue.
        if crawl.acts(path):
            scripts.append({"path": bare, "state": "unread"})
            continue
        page = site.get(path, keep=True, limit=crawl.MAX_SCRIPT)
        if page is None:
            break
        ok = page.status == 200 and "html" not in page.ctype and page.body
        got = by_content(libs, page.body) if ok else None
        # Le contenu prime : une adresse peut garder un vieux numéro.
        names = dict(by_url(libs, path) if ok else {}, **(got or {}))
        cut = ok and len(page.body) >= crawl.MAX_SCRIPT
        note({k: v for k, v in names.items() if k in (got or {})}, bare, "content", False)
        note({k: v for k, v in names.items() if k not in (got or {})}, bare, "url", False)
        scripts.append({"path": bare, "state": "unread" if not ok else "partial" if got is None or cut else "recognised" if names else "unknown"})
    for url in list(third):
        note(by_url(libs, url), url[:500], "url", True)
    hosts = {}
    for url, integrity in third.items():
        h = hosts.setdefault(urllib.parse.urlsplit(url).hostname or "", {"host": (urllib.parse.urlsplit(url).hostname or "")[:253], "scripts": 0, "without_integrity": 0})
        h["scripts"] += 1
        h["without_integrity"] += 0 if integrity else 1
    index = {lib["name"]: lib for lib in libs}
    out = []
    for (name, version), e in found.items():
        vulns = sorted(vulnerabilities(index[name], version), key=lambda v: -ORDER.index(v["severity"]))
        out.append({"name": name, "version": version, "by": e["by"], "third_party": e["third"], "urls": e["urls"][:5], "fixed_in": fixed_in(vulns) if vulns else None,
                    "vulns_total": len(vulns), "vulns": [{k: v[k] for k in ("ids", "severity", "summary")} for v in vulns[:MAX_VULNS]]})
    out.sort(key=lambda x: (-(ORDER.index(x["vulns"][0]["severity"]) + 1 if x["vulns"] else 0), x["name"], x["version"]))
    # Dans l'ordre de ce qui demande un regard : non lus, non reconnus, puis reconnus.
    rank = {"unread": 0, "partial": 1, "unknown": 2, "recognised": 3}
    scripts.sort(key=lambda s: (rank[s["state"]], s["path"]))
    return {"pages": pages[0], "complete": finished and len(scripts) == len(own) and not site.g.stopped.is_set(),
            "libraries": out[:MAX_LIBS], "libraries_total": len(out),
            "scripts": scripts[:MAX_OWN], "scripts_total": len(own),
            "states": {s: sum(1 for x in scripts if x["state"] == s) for s in rank},
            "third_parties": sorted(hosts.values(), key=lambda h: (-h["scripts"], h["host"]))[:MAX_THIRD], "third_total": len(hosts)}


def to_sarif(report, root):
    rules, results = {}, []
    for lib in report["libraries"]:
        if not lib["vulns"]:
            continue
        # L'usage de la fonction vulnérable n'est pas prouvé : « medium » au plus, la gravité de chaque faille reste au relevé.
        sev = "low" if lib["vulns"][0]["severity"] == "low" else "medium"
        rid = "web-scripts/" + re.sub(r"[^A-Za-z0-9._-]+", "-", lib["name"]).strip("-").lower()
        if rid not in rules or sev == "medium":
            text = "The application serves a version of %s that has known vulnerabilities to its users." % dast_run.clean(lib["name"], 100)
            rules[rid] = {"id": rid, "name": "Vulnerable JavaScript library online", "shortDescription": {"text": "Vulnerable JavaScript library online: %s" % dast_run.clean(lib["name"], 100)},
                          "fullDescription": {"text": text}, "help": {"text": text + " Update the library in the code, then deploy."},
                          "properties": {"severity": sev, "tags": ["dast", "CWE-1395"]}}
        ids = [i for v in lib["vulns"] for i in v["ids"]]
        first = lib["urls"][0]
        msg = "%s %s is served by the application (%s); %d known vulnerabilities%s%s" % (
            dast_run.clean(lib["name"], 100), dast_run.clean(lib["version"], 64), "read in the script" if lib["by"] == "content" else "from the address of the script", lib["vulns_total"],
            ": " + ", ".join(ids[:8]) if ids else "", "; fixed in %s" % dast_run.clean(lib["fixed_in"], 64) if lib["fixed_in"] else "")
        r = dast_run.result(rid, dast_run.LEVELS[sev], msg, first if "://" in first else root + first, (lib["name"], lib["version"]))
        r["properties"]["severity"] = sev
        results.append(r)
    return dast_run.sarif("Scanoria web-scripts", VERSION, "https://github.com/vincenttisseront/scanoria", list(rules.values()), results)


def run(out, db=DB):
    url, _, _, _, auth = dast_run.target()
    libs = load_db(db)
    g = dast_run.new_guard(url, auth)
    report = {"libraries": []}
    if g.preflight():
        g.start()
        kind = g.pace_kind
        site = crawl.Site(g, BUDGET_S, max_requests=PAGES[kind] + SCRIPTS[kind] + 10)
        report = survey(site, g.base, libs, kind)
        g.finish()
    doc = to_sarif(report, "%s://%s" % (g.scheme, g.url.split("://", 1)[1].split("/", 1)[0]))
    if "pages" in report:
        doc["runs"][0]["properties"]["scanoria"]["online"] = {"scripts": report}
    dast_run.write(out, dast_run.with_access(doc, g))
    return dast_run.RC_OK


def main(argv):
    out = dast_run.output_path(argv[0]) if len(argv) == 1 else None
    if out is None:
        sys.stderr.write("usage: web_scripts.py --out=/out/<name>.sarif\n")
        return dast_run.RC_CONFIG
    try:
        return run(out)
    except dast_run.ConfigError as e:
        sys.stderr.write("web_scripts: %s\n" % e)
        return dast_run.RC_CONFIG
    except (OSError, ValueError, KeyError, EOFError, re.error) as e:
        sys.stderr.write("web_scripts: failed (%s)\n" % type(e).__name__)
        return dast_run.RC_TOOL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
