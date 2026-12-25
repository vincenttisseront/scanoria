# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Base des bibliothèques JavaScript vulnérables (module feed retire-db, 1.6.13, T7).

Source : jsrepository-v5.json du projet Retire.js (Apache-2.0), téléchargée en
entier : aucune requête ne cite une bibliothèque vue chez nous. Le document est
validé puis réduit à ce que lit scan-tools/dast/web_scripts.py, une ligne JSON
par bibliothèque : expressions qui reconnaissent un fichier et sa version,
empreintes connues, intervalles vulnérables. Les expressions écrites pour
JavaScript sont compilées ici ; celle que Python ne lit pas est comptée et
laissée de côté. Celles qui demandent d'exécuter le script (« func ») ou de
l'analyser comme du code (« ast ») ne sont pas reprises.
"""

import gzip
import json
import re

MAX_DOC = 32 << 20
MAX_LIBRARIES = 2000
MIN_LIBRARIES = 40
MAX_PATTERNS = 60
MAX_PATTERN = 2000
MAX_VULNS = 300
MAX_HASHES = 500
KINDS = ("uri", "filename", "filecontent", "filecontentreplace")
SEVERITIES = ("low", "medium", "high", "critical")
VERSION = "[0-9][0-9.a-z_\\\\-]+"
NAME_RE = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._+ -]{0,99}\Z")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}\Z")
HASH_RE = re.compile(r"[0-9a-f]{40}\Z")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}\Z")
GHSA_RE = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}\Z")
REPLACE_RE = re.compile(r"/(.*[^\\])/([^/]+)/\Z", re.DOTALL)


LOOKBEHIND_RE = re.compile(r"\(§§version§§\)\(\?<=((?:\[[^\]]*\]|\\.|\{[0-9,]+\}|[^()\\\[])+)\)")


class Invalid(Exception):
    pass


def pattern(kind, raw):
    """Expression Python (et remplacement éventuel) d'un motif de la base, ou None si elle est inutilisable."""
    if not isinstance(raw, str) or not 0 < len(raw) <= MAX_PATTERN:
        return None
    # « version qui se termine par X », X étant lui-même un numéro complet (avec un point) : Python refuse
    # cette forme quand X est de longueur variable, la version est alors X. Toute autre forme reste telle quelle.
    raw = LOOKBEHIND_RE.sub(lambda m: "(%s)" % m.group(1) if "{" in m.group(1) and "\\." in m.group(1) else m.group(0), raw).replace("§§version§§", VERSION)
    to = None
    if kind == "filecontentreplace":
        m = REPLACE_RE.match(raw)
        if not m:
            return None
        raw, to = m.group(1), re.sub(r"\$(\d)", r"\\\1", m.group(2).replace("\\", "\\\\"))
    try:
        # Le nom de fichier est comparé en entier : la forme employée au moment du relevé doit être valide aussi.
        groups = re.compile("^(?:%s)$" % raw if kind == "filename" else raw).groups
        if to is not None:
            re.compile(raw).sub(to, "")
    except (re.error, RecursionError, IndexError, OverflowError):
        return None
    if groups < 1:
        return None
    return [raw, to] if to is not None else raw


def _version(v):
    return v if isinstance(v, str) and VERSION_RE.match(v) else None


def vulnerability(v):
    """Intervalle vulnérable, ou None s'il n'est pas lisible (jamais élargi)."""
    if not isinstance(v, dict) or v.get("severity") not in SEVERITIES:
        return None
    below, since = _version(v.get("below")), _version(v.get("atOrAbove"))
    if (v.get("below") is not None and below is None) or (v.get("atOrAbove") is not None and since is None) or (below is None and since is None):
        return None
    ids = v.get("identifiers") if isinstance(v.get("identifiers"), dict) else {}
    cves = [c for c in ids.get("CVE") or [] if isinstance(c, str) and CVE_RE.match(c)] if isinstance(ids.get("CVE"), list) else []
    ghsa = ids.get("githubID") if isinstance(ids.get("githubID"), str) and GHSA_RE.match(ids["githubID"]) else None
    summary = re.sub(r"[\x00-\x1f\x7f]+", " ", ids["summary"]).strip()[:300] if isinstance(ids.get("summary"), str) else ""
    excludes = v.get("excludes") if isinstance(v.get("excludes"), list) else []
    return {"below": below, "since": since, "severity": v["severity"], "ids": cves[:10] + ([ghsa] if ghsa else []), "summary": summary,
            "excludes": [x for x in excludes[:50] if _version(x)]}


def library(name, v):
    if not NAME_RE.match(name) or not isinstance(v, dict) or not isinstance(v.get("extractors"), dict) or not isinstance(v.get("vulnerabilities"), list):
        raise Invalid("library is not valid")
    ext, dropped = {}, 0
    for kind in KINDS:
        raws = v["extractors"].get(kind) or []
        kept = [p for p in (pattern(kind, r) for r in raws[:MAX_PATTERNS]) if p is not None] if isinstance(raws, list) else []
        dropped += len(raws) - len(kept) if isinstance(raws, list) else 1
        if kept:
            ext[kind] = kept
    hashes = v["extractors"].get("hashes")
    hashes = {h: ver for h, ver in list(hashes.items())[:MAX_HASHES] if HASH_RE.match(h) and _version(ver)} if isinstance(hashes, dict) else {}
    vulns = [x for x in (vulnerability(i) for i in v["vulnerabilities"][:MAX_VULNS]) if x]
    dropped += len(v["vulnerabilities"]) - len(vulns)
    npm = v.get("npmname")
    return {"name": name, "npm": npm if isinstance(npm, str) and NAME_RE.match(npm) else None, "extractors": ext, "hashes": hashes, "vulns": vulns}, dropped


def parse_retire(doc, out):
    """Document jsrepository (déjà lu en JSON) → out (jsonl.gz) ; retourne les détails."""
    if not isinstance(doc, dict) or len(doc) > MAX_LIBRARIES:
        raise Invalid("document is not a library list")
    kept, skipped, dropped, vulns = [], 0, 0, 0
    for name in sorted(doc):
        try:
            lib, d = library(name, doc[name])
        except Invalid:
            skipped += 1
            continue
        dropped += d
        if lib["extractors"] or lib["hashes"]:
            kept.append(lib)
            vulns += len(lib["vulns"])
    if len(kept) < MIN_LIBRARIES:
        raise Invalid("only %d valid libraries, document refused" % len(kept))
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for lib in kept:
            w.write((json.dumps(lib, separators=(",", ":"), ensure_ascii=True, sort_keys=True) + "\n").encode("ascii"))
    return {"rows": len(kept), "vulnerabilities": vulns, "skipped": skipped, "dropped": dropped}
