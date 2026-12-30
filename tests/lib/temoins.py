#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Dépôts témoins de référence (tests/temoins/, docs/TESTING.md).

  temoins.py modules                       modules éprouvés sur les témoins (un id par ligne)
  temoins.py materialize TÉMOIN DEST       copie prête à analyser (suffixe .temoin retiré,
                                           secrets factices de graine fixe, dépôt Git)
  temoins.py plan TÉMOIN                   modules applicables au témoin (V6), un par ligne
  temoins.py check-spec                    attendus.yaml cohérents avec le catalogue (code 1 sinon)
  temoins.py compare TÉMOIN MODULE SARIF   résultat d'un module comparé à attendus.yaml (code 1 sinon)
  temoins.py observed SARIF                règles relevées (« règle nombre »), pour écrire les attendus

Chaque témoin (python, node, go, iac) est un petit dépôt piégé : dépendances
anciennes, code fautif, IaC fautive, faux secrets. Ses fichiers portent le
suffixe .temoin : les outils du dépôt Scanoria (dependency-review, SonarQube
Cloud, CodeQL, osv-scanner, shellcheck) ne les voient pas comme du code. Les
secrets n'y figurent que sous forme de marqueur (@@SECRET:<forme>@@), remplacé
à la matérialisation par une valeur de graine fixe : aucune exception gitleaks.

attendus.yaml liste, pour chaque module applicable au témoin (applicabilité
de l'appliance, V6), soit des attentes {rule, min}, soit « empty: true » avec
un motif (le module tourne et ne doit rien trouver). Un module applicable
sans entrée, ou une entrée pour un module non applicable, fait échouer
check-spec : un module ajouté au catalogue doit dire ce qu'il trouve sur
chaque témoin.
"""

import json
import os
import random
import shutil
import string
import subprocess
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEMOINS = os.path.join(ROOT, "tests", "temoins")
SUFFIX = ".temoin"
# 1.6.20 : Trivy, KICS et SonarQube lisent aussi « Dockerfile.<suffixe> » comme un Dockerfile.
RENAMED = {"image": "Dockerfile"}
sys.path.insert(0, os.path.join(ROOT, "src", "rootfs", "usr", "lib", "scanoria", "py"))
sys.path.insert(0, os.path.join(ROOT, "tests", "lib"))

# Formes de secrets factices : (alphabet, longueur, préfixe).
SECRETS = {
    "aws-key": (string.ascii_uppercase + "234567", 16, "AKIA"),
    # Chiffres et lettres rares, sans voyelle : aucun mot de la liste d'exclusion
    # de la règle generic-api-key, entropie au-dessus de son seuil (3,5).
    "generic": (string.digits + "QXZJKVqxzjkv", 40, ""),
}


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def module_manifest(mid):
    return load_yaml(os.path.join(ROOT, "modules", mid, "module.yaml"))


def modules():
    """Scanners éprouvés comme b10-live : confinés sans réseau, image publiée, hors SBOM et système."""
    out = []
    for mid in sorted(os.listdir(os.path.join(ROOT, "modules"))):
        path = os.path.join(ROOT, "modules", mid, "module.yaml")
        if not os.path.isfile(path):
            continue
        m = load_yaml(path)
        if m.get("type") != "scanner" or m.get("image_pending"):
            continue
        if (m.get("scan") or {}).get("network") != "none":
            continue
        if {"sbom", "system"} & set(m.get("categories") or []):
            continue
        out.append(mid)
    return out


def temoins():
    return sorted(d for d in os.listdir(TEMOINS) if os.path.isfile(os.path.join(TEMOINS, d, "attendus.yaml")))


def source_files(name):
    base = os.path.join(TEMOINS, name)
    for d, dirs, files in os.walk(base):
        dirs.sort()
        for f in sorted(files):
            yield os.path.relpath(os.path.join(d, f), base)


# Graine fixe : les faux secrets sont les mêmes à chaque exécution. Tirés au hasard,
# certains tirages contenaient un mot de la liste d'exclusion de la règle
# generic-api-key de gitleaks et n'étaient pas détectés (b57 instable). Ils ne
# figurent toujours pas dans le dépôt : ils sont calculés à la matérialisation.
SEED = "scanoria-temoins-v1"


def materialize(name, dest, git=True):
    rnd = random.Random("%s/%s" % (SEED, name))
    base = os.path.join(TEMOINS, name)
    os.makedirs(dest, exist_ok=True)
    for rel in source_files(name):
        if not rel.endswith(SUFFIX):
            continue
        d, base_name = os.path.split(rel[: -len(SUFFIX)])
        out = os.path.join(dest, d, RENAMED.get(base_name, base_name))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(os.path.join(base, rel), encoding="utf-8") as f:
            text = f.read()
        for kind, (alphabet, n, prefix) in SECRETS.items():
            marker = "@@SECRET:%s@@" % kind
            while marker in text:
                text = text.replace(marker, prefix + "".join(rnd.choice(alphabet) for _ in range(n)), 1)
        if "@@SECRET:" in text:
            raise SystemExit("temoins: marqueur de secret inconnu dans %s/%s" % (name, rel))
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        if text.startswith("#!"):
            os.chmod(out, 0o755)
    if git:
        env = dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
        ident = ["-c", "user.name=Témoin", "-c", "user.email=temoin@exemple.test", "-c", "init.defaultBranch=main",
                 "-c", "commit.gpgsign=false"]
        subprocess.run(["git", *ident, "init", "-q", dest], check=True, env=env)
        subprocess.run(["git", *ident, "-C", dest, "add", "-A"], check=True, env=env)
        subprocess.run(["git", *ident, "-C", dest, "commit", "-q", "-m", "témoin"], check=True, env=env)


def plan(name):
    """Modules applicables au témoin, selon l'applicabilité de l'appliance (V6)."""
    from scanoria import applicability
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"), "temoins-plan-%d-%s" % (os.getpid(), name))
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        materialize(name, tmp, git=False)
        _tree, detection, paths = applicability.inspect(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return [mid for mid in modules() if applicability.applies(module_manifest(mid), detection, paths) is None]


def spec_problems():
    probs = []
    catalog = set(modules())
    names = temoins()
    for want in ("python", "node", "go", "iac"):
        if want not in names:
            probs.append("témoin %s absent" % want)
    for name in names:
        base = os.path.join(TEMOINS, name)
        for rel in source_files(name):
            if rel != "attendus.yaml" and not rel.endswith(SUFFIX) and rel != "README.md":
                probs.append("%s/%s : fichier sans suffixe %s" % (name, rel, SUFFIX))
        spec = load_yaml(os.path.join(base, "attendus.yaml")) or {}
        entries = spec.get("modules") or {}
        applicable = set(plan(name))
        for mid in sorted(applicable - set(entries)):
            probs.append("%s : module applicable %s sans attentes dans attendus.yaml" % (name, mid))
        for mid in sorted(set(entries) - applicable):
            why = "absent des modules éprouvés" if mid not in catalog else "non applicable à ce témoin (V6)"
            probs.append("%s : attentes pour %s, %s" % (name, mid, why))
        for mid, e in sorted(entries.items()):
            if not isinstance(e, dict):
                probs.append("%s/%s : entrée invalide" % (name, mid))
                continue
            if e.get("empty") is True:
                if not str(e.get("reason") or "").strip() or e.get("expect"):
                    probs.append("%s/%s : « empty » exige un motif et aucune attente" % (name, mid))
                continue
            exp = e.get("expect")
            if not isinstance(exp, list) or not exp:
                probs.append("%s/%s : attentes vides (« empty: true » avec un motif sinon)" % (name, mid))
                continue
            for x in exp:
                if not isinstance(x, dict) or not str(x.get("rule") or "").strip() \
                        or not isinstance(x.get("min"), int) or x["min"] < 1:
                    probs.append("%s/%s : attente invalide %r (rule et min ≥ 1)" % (name, mid, x))
    return probs


def rules_of(sarif):
    from modcheck import sarif_results
    counts = {}
    for r in sarif_results(sarif):
        k = r.get("ruleId") or "?"
        counts[k] = counts.get(k, 0) + 1
    return counts


def compare(name, mid, sarif_path):
    spec = load_yaml(os.path.join(TEMOINS, name, "attendus.yaml"))["modules"][mid]
    with open(sarif_path, encoding="utf-8") as f:
        counts = rules_of(json.load(f))
    ok = True
    if spec.get("empty"):
        total = sum(counts.values())
        print("  %s %s/%s : %d résultat(s), aucun attendu (%s)" % ("ok  " if total == 0 else "FAIL", name, mid,
                                                                    total, spec["reason"]))
        ok = total == 0
    else:
        for x in spec["expect"]:
            n = counts.get(x["rule"], 0)
            good = n >= x["min"]
            ok = ok and good
            print("  %s %s/%s : %s × %d (au moins %d)" % ("ok  " if good else "FAIL", name, mid, x["rule"], n, x["min"]))
    if not ok:
        print("  relevé : " + json.dumps(counts, sort_keys=True))
    return ok


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd == "modules":
        print("\n".join(modules()))
    elif cmd == "materialize":
        materialize(args[0], args[1])
    elif cmd == "plan":
        print("\n".join(plan(args[0])))
    elif cmd == "check-spec":
        probs = spec_problems()
        for p in probs:
            print("ÉCART " + p)
        if not probs:
            print("temoins: %d témoins, attendus cohérents avec %d modules" % (len(temoins()), len(modules())))
        return 1 if probs else 0
    elif cmd == "compare":
        return 0 if compare(args[0], args[1], args[2]) else 1
    elif cmd == "observed":
        with open(args[0], encoding="utf-8") as f:
            for k, n in sorted(rules_of(json.load(f)).items()):
                print("%s %d" % (k, n))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
