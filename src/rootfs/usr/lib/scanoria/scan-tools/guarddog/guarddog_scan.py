#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""GuardDog sur les archives des dépendances, sans réseau (1.2.13, P4).

  guarddog_scan.py /out/<nom>.sarif

Le runner a déposé sur /packages (lecture seule) les archives publiées des
dépendances verrouillées, vérifiées contre l'empreinte du lockfile, et les
verdicts déjà connus (py/scanoria/pkgarchive.py). Ce script :
- lance « guarddog <npm|pypi> scan <archive> » pour chaque archive, sans
  réseau ni installation : l'archive est lue, jamais exécutée ;
- rend un résultat par paquet jugé « high_risk » par GuardDog, placé sur la
  ligne du lockfile qui le déclare ; « suspicious » et en dessous ne donnent
  rien (capacités ordinaires : réseau, fichiers, processus), mais sont comptés ;
- n'écrit jamais le code des paquets : seuls le nom et la version, le score,
  les noms des règles et des fichiers de l'archive (jeux de caractères bornés) ;
- écrit /out/verdicts.json, que le runner revalide et range en cache.

Gravité medium (security-severity 5.5) au plus : avec le gate par défaut,
aucun verdict ne change (décision P1–P7).

Sans /packages (banc d'essai F12 seulement, le runner monte toujours
/packages pour une analyse), l'index est lu dans /src/.guarddog-testbed/.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from urllib.parse import quote

PACKAGES = "/packages"
TESTBED = "/src/.guarddog-testbed"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif\Z")
ID_RE = re.compile(r"p[0-9]{4}\Z")
FILE_RE = re.compile(r"p[0-9]{4}\.(tgz|tar\.gz|zip|whl)\Z")
NAME_RE = re.compile(r"(@[a-z0-9][a-z0-9._~-]{0,100}/)?[A-Za-z0-9][A-Za-z0-9._~-]{0,113}\Z")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_!-]{0,63}\Z")
LOCK_RE = re.compile(r"[A-Za-z0-9._@+-]{1,100}(/[A-Za-z0-9._@+-]{1,100}){0,15}\Z")
RULE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,80}\Z")
PKG_PATH_RE = re.compile(r"[A-Za-z0-9._@+-]{1,100}(/[A-Za-z0-9._@+-]{1,100}){0,15}\Z")
LABELS = ("no_risks_detected", "low", "suspicious", "high_risk")
MAX_INDEX = 4 << 20
MAX_REPORT = 32 << 20
PER_PACKAGE_TIMEOUT = 120
SEVERITY = "5.5"
VERSION = os.environ.get("SCANORIA_GUARDDOG_VERSION", "")
if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", VERSION):
    VERSION = "0.0.0"


def load_index(base):
    """Entrées valides de base/index.json (les autres sont ignorées et comptées)."""
    path = os.path.join(base, "index.json")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        data = f.read(MAX_INDEX + 1)
    if len(data) > MAX_INDEX:
        raise ValueError("index too large")
    doc = json.loads(data)
    out, bad = [], 0
    for p in (doc.get("packages") or []) if isinstance(doc, dict) else []:
        if not (isinstance(p, dict) and isinstance(p.get("id"), str) and ID_RE.match(p["id"])
                and p.get("ecosystem") in ("npm", "pypi") and isinstance(p.get("name"), str)
                and NAME_RE.match(p["name"]) and isinstance(p.get("version"), str) and VERSION_RE.match(p["version"])
                and isinstance(p.get("lockfile"), str) and LOCK_RE.match(p["lockfile"])
                and ".." not in p["lockfile"].split("/")):
            bad += 1
            continue
        f = p.get("file")
        if f is not None and not (isinstance(f, str) and FILE_RE.match(f) and f.startswith(p["id"] + ".")):
            bad += 1
            continue
        line = p.get("line")
        p["line"] = line if isinstance(line, int) and not isinstance(line, bool) and 0 < line < 10 ** 8 else 1
        out.append(p)
    return out, bad


def clean_verdict(v):
    if not isinstance(v, dict) or v.get("label") not in LABELS:
        return None
    score = v.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        return None
    rules = [r for r in v.get("rules") or [] if isinstance(r, str) and RULE_RE.match(r)][:16]
    files = [f for f in v.get("files") or [] if isinstance(f, str) and PKG_PATH_RE.match(f)
             and ".." not in f.split("/")][:5]
    return {"label": v["label"], "score": round(float(score), 1), "rules": sorted(set(rules)), "files": files}


def verdict_of(report):
    """Verdict réduit d'un rapport JSON de GuardDog : jamais le code relevé."""
    rs = report.get("risk_score") if isinstance(report, dict) else None
    if not isinstance(rs, dict):
        raise ValueError("no risk_score in the report")
    risks = [r for r in report.get("risks") or [] if isinstance(r, dict)]
    top = [r for r in risks if r.get("severity") == "high"] or risks
    rules, files = [], []
    for r in top:
        rule = r.get("threat_rule")
        if isinstance(rule, str) and RULE_RE.match(rule) and rule not in rules:
            rules.append(rule)
        f = r.get("file_path")
        if isinstance(f, str) and PKG_PATH_RE.match(f) and ".." not in f.split("/") and f not in files:
            files.append(f)
    v = clean_verdict({"label": rs.get("label"), "score": rs.get("score"), "rules": rules[:16], "files": files[:5]})
    if v is None:
        raise ValueError("unexpected risk_score in the report")
    return v


def scan_one(eco, archive, work):
    """Verdict de GuardDog sur une archive ; ValueError si l'outil échoue."""
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": work, "TMPDIR": work,
           "LANG": "C.UTF-8", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    with tempfile.TemporaryFile(dir=work) as out, tempfile.TemporaryFile(dir=work) as err:
        try:
            rc = subprocess.run(["guarddog", eco, "scan", archive, "--output-format", "json", "--no-sandbox"], stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, cwd=work, env=env, timeout=PER_PACKAGE_TIMEOUT).returncode
        except subprocess.TimeoutExpired:
            raise ValueError("timed out")
        out.seek(0)
        data = out.read(MAX_REPORT + 1)
    if rc != 0 or len(data) > MAX_REPORT:
        raise ValueError("guarddog exited with code %d" % rc)
    try:
        return verdict_of(json.loads(data))
    except (ValueError, RecursionError):
        raise ValueError("unreadable report")


def result(p, v):
    rules = ", ".join(v["rules"][:8]) or "none"
    files = ", ".join(v["files"][:3])
    msg = ("Dependency %s@%s (%s) is rated high risk by GuardDog (score %.1f): %s%s. "
           "Check the package before installing it; its code was read, never run."
           % (p["name"], p["version"], p["ecosystem"], v["score"], rules, (" in " + files) if files else ""))
    return {
        "ruleId": "guarddog/high-risk",
        "level": "warning",
        "message": {"text": msg[:900]},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": quote(p["lockfile"], safe="/._-~+@")},
            "region": {"startLine": p["line"]},
        }}],
        "properties": {"security-severity": SEVERITY, "package": "%s@%s" % (p["name"], p["version"]),
                       "ecosystem": p["ecosystem"], "guarddog-score": v["score"], "guarddog-rules": v["rules"]},
    }


def sarif(results, stats):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "guarddog",
                "version": VERSION,
                "informationUri": "https://github.com/DataDog/guarddog",
                "rules": [{
                    "id": "guarddog/high-risk",
                    "shortDescription": {"text": "Dependency rated high risk by GuardDog (possible malicious package)"},
                    "help": {"text": "GuardDog found malicious patterns (install hooks, obfuscated execution, "
                                     "exfiltration, reverse shell) in the published archive of this dependency."},
                    "defaultConfiguration": {"level": "warning"},
                    "properties": {"security-severity": SEVERITY, "tags": ["security", "supply-chain", "malware"]},
                }],
            }},
            "properties": {"scanoria/guarddog": stats},
            "results": results,
        }],
    }


def atomic(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=True, separators=(",", ":"))
    os.replace(tmp, path)


def run(out_path):
    base = os.path.abspath(PACKAGES if os.path.isdir(PACKAGES) else TESTBED)
    try:
        pkgs, bad = load_index(base)
    except (OSError, ValueError, RecursionError) as e:
        print("guarddog-scan: index unreadable (%s)" % type(e).__name__, file=sys.stderr)
        return 3
    stats = {"packages": len(pkgs), "invalid": bad, "scanned": 0, "reused": 0, "failed": 0, "high_risk": 0,
             "suspicious": 0}
    verdicts, results = {}, []
    work = tempfile.mkdtemp(prefix="guarddog-", dir="/tmp" if os.path.isdir("/tmp") else None)
    for p in pkgs:
        v = clean_verdict(p.get("verdict")) if p.get("verdict") is not None else None
        if v:
            stats["reused"] += 1
        elif p.get("file"):
            archive = os.path.join(base, p["file"])
            if not os.path.isfile(archive) or os.path.islink(archive):
                stats["failed"] += 1
                continue
            try:
                v = scan_one(p["ecosystem"], archive, work)
            except ValueError as e:
                stats["failed"] += 1
                print("guarddog-scan: %s@%s not scanned (%s)" % (p["name"], p["version"], e), file=sys.stderr)
                continue
            stats["scanned"] += 1
            verdicts[p["id"]] = v
        else:
            continue
        if v["label"] == "high_risk":
            stats["high_risk"] += 1
            results.append(result(p, v))
        elif v["label"] == "suspicious":
            stats["suspicious"] += 1
    results.sort(key=lambda r: (r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                                r["locations"][0]["physicalLocation"]["region"]["startLine"], r["message"]["text"]))
    atomic(os.path.join(OUT_DIR, "verdicts.json"), {"verdicts": verdicts})
    atomic(out_path, sarif(results, stats))
    print("guarddog-scan: %(packages)d packages, %(scanned)d scanned, %(reused)d known, %(failed)d failed, "
          "%(high_risk)d high risk" % stats)
    tried = stats["scanned"] + stats["failed"]
    if tried and stats["failed"] * 2 > tried:
        print("guarddog-scan: most packages could not be scanned", file=sys.stderr)
        return 3
    return 0


def main(argv):
    if len(argv) != 2 or os.path.dirname(argv[1]) != OUT_DIR or not OUT_NAME_RE.match(os.path.basename(argv[1])):
        print("usage: guarddog_scan.py /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(argv[1])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
