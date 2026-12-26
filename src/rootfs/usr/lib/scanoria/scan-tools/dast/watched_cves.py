# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""CVE à haut risque vérifiées sur une application en ligne (1.6.17, T10).

La veille (W13) signale une CVE exploitée qui touche un projet ; l'appliance
demande alors à Nuclei les seuls modèles de cette CVE. La liste arrive du
runner dans SCANORIA_DAST_CVES : {"only": bool, "items": ["CVE-…"]}. « only » :
contrôle ciblé, aucun autre modèle ; sinon ces modèles passent en premier.

État rendu pour chaque CVE, jamais un « sain » :
  found        le modèle a répondu : la faille est visible sur l'application ;
  no-match     le modèle a tourné sur toute l'application sans rien voir ;
  hidden       il a tourné, mais une protection ou une page de connexion a caché
               une partie de l'application ;
  unsafe       un modèle existe, mais il écrit, exécute un script ou n'est pas du
               HTTP simple : jamais lancé en lecture seule ;
  no-template  aucun modèle pour cette CVE dans la base installée ;
  not-tested   le modèle n'a pas pu tourner (application injoignable, test arrêté).
"""

import json
import os
import re

VAR = "SCANORIA_DAST_CVES"
MAX_CVES = 50
MAX_TEMPLATE = 1 << 20
MAX_NAMES = 5
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}\Z")
ANY_CVE_RE = re.compile(r"(?i)\bCVE-[0-9]{4}-[0-9]{4,12}\b")
# « cve-id: CVE-A,CVE-B », ou une liste YAML sur les lignes suivantes.
CVE_ID_RE = re.compile(r"(?m)^[ \t]{1,8}cve-id:([^\n]*(?:\n[ \t]+-[^\n]*){0,50})")
ID_RE = re.compile(r"(?m)^id:[ \t]*[\"']?([A-Za-z0-9][A-Za-z0-9._-]{0,120})")


class InvalidList(Exception):
    pass


def requested():
    """(liste triée, contrôle ciblé ou non) ; ([], False) sans demande."""
    raw = os.environ.get(VAR)
    if not raw:
        return [], False
    try:
        v = json.loads(raw)
        items = v["items"]
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_CVES or not all(isinstance(c, str) and CVE_RE.match(c) for c in items):
            raise ValueError
        return sorted(set(items)), v.get("only") is True
    except (ValueError, KeyError, TypeError, AttributeError):
        raise InvalidList("invalid %s" % VAR) from None


def index(templates, cves):
    """{cve: {chemin: identifiant du modèle}}, dans toute la base : un modèle qui ne tournera pas compte aussi."""
    wanted, out = set(cves), {c: {} for c in cves}
    for base, subdirs, files in os.walk(templates):
        subdirs[:] = sorted(d for d in subdirs if not d.startswith("."))
        for name in sorted(files):
            if not name.endswith((".yaml", ".yml")):
                continue
            path = os.path.join(base, name)
            try:
                with open(path, "rb") as f:
                    data = f.read(MAX_TEMPLATE)
            except OSError:
                continue
            if b"CVE-" not in data and b"cve-" not in data:
                continue
            text = data.decode("utf-8", "replace")
            tid = ID_RE.search(text)
            if not tid:
                continue   # workflow ou fichier d'accompagnement
            declared = " ".join([tid.group(1)] + CVE_ID_RE.findall(text))
            for cve in {c.upper() for c in ANY_CVE_RE.findall(declared)} & wanted:
                out[cve][path] = tid.group(1)
    return out


def report(cves, only, found, runnable, done, results, whole):
    """Relevé « cves ». found : index ; runnable : modèles retenus ; done : modèles passés ;
    results : {identifiant de modèle} avec un constat ; whole : toute l'application a été vue."""
    items = []
    for cve in cves:
        ids = found[cve]
        mine = [p for p in sorted(ids) if p in runnable]
        if any(ids[p] in results for p in mine):
            state = "found"
        elif not ids:
            state = "no-template"
        elif not mine:
            state = "unsafe"
        elif any(p not in done for p in mine):
            state = "not-tested"
        else:
            state = "no-match" if whole else "hidden"
        names = sorted({ids[p] for p in (mine or ids)})
        items.append({"cve": cve, "state": state, "templates": names[:MAX_NAMES]})
    return {"only": only, "items": items}
