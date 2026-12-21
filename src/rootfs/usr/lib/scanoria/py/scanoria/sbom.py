# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""SBOM d'une analyse, partagé entre modules (contrat 14 de la 0.5).

Un module dont la sortie déclarée est « cyclonedx » et qui ne lit pas lui-même
de SBOM (Syft) le produit ; les modules qui déclarent l'entrée « sbom » le
lisent ensuite, en lecture seule, sur /sbom/sbom.cdx.json :
  - scan.sbom_command : argv lancé à la place de scan.command quand le SBOM
    existe (Grype : « grype sbom:/sbom/sbom.cdx.json ») ; sans SBOM, le module
    garde sa commande habituelle (Grype analyse alors /src lui-même) ;
  - scan.requires_sbom : le module ne fait rien d'autre que lire le SBOM
    (dtrack-upload) ; sans SBOM, il est « skipped » avec sa raison.
Le runner lance d'abord les producteurs, puis les consommateurs, sans changer
l'ordre des modules dans le résultat. Le SBOM est une copie validée (G2) de la
sortie publiée dans results/<id>/, déposée dans l'espace de travail de
l'analyse (supprimé à la fin) et donnée à l'utilisateur des conteneurs.
"""

import os
import posixpath
import re
import shutil
import stat
import threading

from . import testbed
from .common import Fail, JsonError, loads_strict

MOUNT = "/sbom"
FILE = "sbom.cdx.json"
E_SBOM_MISSING = "E_SBOM_MISSING"
REF_LABEL_RE = re.compile(r"[A-Za-z0-9._/-]{1,200}\Z")


def consumes(m):
    """Le module lit le SBOM de l'analyse (entrée « sbom » déclarée)."""
    scan = m.get("scan") or {}
    return "sbom" in (scan.get("inputs") or []) and (scan.get("requires_sbom") is True or prefers(m))


def prefers(m):
    """Le module analyse le SBOM de l'analyse plutôt que le dépôt quand il existe
    (scan.prefers_sbom, Grype) : scan.sbom_command, SBOM monté sur /src comme
    pour une re-corrélation (contrat 16). Les autres modules qui déclarent
    sbom_command (OSV-Scanner, Trivy) ne s'en servent qu'en re-corrélation et
    analysent le dépôt lui-même dans une analyse."""
    scan = m.get("scan") or {}
    return scan.get("prefers_sbom") is True and bool(scan.get("sbom_command"))


def required(m):
    return (m.get("scan") or {}).get("requires_sbom") is True


def command_of(m, options):
    """scan.sbom_command rendu avec les options (G3), ou None."""
    cmd = (m.get("scan") or {}).get("sbom_command")
    if not cmd:
        return None
    return testbed.render_command(cmd, options)


def ordered(runnable):
    """Producteurs (et modules indépendants) d'abord, consommateurs ensuite ; ordre stable."""
    return sorted(runnable, key=lambda es: 1 if consumes(es[1]["manifest"]) else 0)


def sbom_dir(ws):
    return os.path.join(ws, "sbom")


def available(ws):
    """Répertoire à monter sur /sbom s'il contient le SBOM de l'analyse, sinon None."""
    d = sbom_dir(ws)
    p = os.path.join(d, FILE)
    if os.path.isdir(d) and not os.path.islink(d) and os.path.isfile(p) and not os.path.islink(p):
        return d
    return None


_OFFER_LOCK = threading.Lock()


def offer(ws, published):
    """Dépose une copie du premier SBOM produit (déjà validé par le runner) ; sans effet ensuite.

    Modules exécutés en parallèle (V5) : un seul dépôt à la fois."""
    with _OFFER_LOCK:
        return _offer(ws, published)


def _offer(ws, published):
    d = sbom_dir(ws)
    if os.path.lexists(d):
        return False
    tmp = d + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.mkdir(tmp, 0o700)
    try:
        src = os.open(published, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(src, "rb") as f, open(os.path.join(tmp, FILE), "xb") as out:
            if f.seek(0, os.SEEK_END) > testbed.MAX_OUTPUT:
                raise Fail("E_TESTBED", "SBOM too large")
            f.seek(0)
            shutil.copyfileobj(f, out, 1 << 20)
        os.chmod(os.path.join(tmp, FILE), 0o400)
        testbed._give_to_container(tmp)
        os.rename(tmp, d)
    except (OSError, Fail):
        shutil.rmtree(tmp, ignore_errors=True)
        return False
    return True


def ref_label(source):
    """Version du projet dans un service : la référence (branche ou étiquette) ou « archive »."""
    if source.get("kind") != "git":
        return "archive"
    ref = source.get("ref") or ""
    for prefix in ("refs/heads/", "refs/tags/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
    ref = ref.strip("/")
    return ref if REF_LABEL_RE.match(ref) and ".." not in ref else "unknown"


# --------------------------------------------------------------------------
# 1.4.6 : dépendances directes déclarées (npm)
# --------------------------------------------------------------------------
# Syft ne relie pas la racine du SBOM aux paquets, et range les dépendances de
# développement hors du graphe : la console ne savait pas quelles dépendances
# sont directes et signalait le retard de version de tout le fichier de
# verrouillage (scanoria-outdated). Le runner lit, sans rien exécuter ni suivre
# de lien, le package.json voisin de chaque package-lock.json et marque chaque
# composant npm de ce fichier : propriété « scanoria:direct » à « true » pour la
# version installée au premier niveau d'une dépendance déclarée, « false »
# sinon. Un fichier illisible laisse ses composants sans marque (inconnu).
DIRECT_PROP = "scanoria:direct"
_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_DECL_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
MAX_MANIFEST = 1 << 20
MAX_LOCK = 32 << 20


def _read_tree_json(src, rel, limit):
    """JSON d'un fichier de l'arbre analysé, sans suivre aucun lien ; None sinon."""
    parts = [x for x in rel.split("/") if x]
    if not parts or ".." in parts or "\0" in rel:
        return None
    cur = src
    try:
        for part in parts[:-1]:
            cur = os.path.join(cur, part)
            if not stat.S_ISDIR(os.lstat(cur).st_mode):
                return None
        fd = os.open(os.path.join(cur, parts[-1]), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None
            data = f.read(limit + 1)
    except OSError:
        return None
    if len(data) > limit:
        return None
    try:
        doc = loads_strict(data)
    except JsonError:
        return None
    return doc if isinstance(doc, dict) else None


def declared_npm(src, lock_rel):
    """{nom: version installée au premier niveau} des dépendances déclarées par le
    package.json voisin de lock_rel ; None si l'un des deux fichiers est illisible."""
    base = posixpath.dirname(lock_rel)
    manifest = _read_tree_json(src, posixpath.join(base, "package.json") if base else "package.json", MAX_MANIFEST)
    lock = _read_tree_json(src, lock_rel, MAX_LOCK)
    if manifest is None or lock is None:
        return None
    names = set()
    for key in _DECL_KEYS:
        if isinstance(manifest.get(key), dict):
            names.update(k for k in manifest[key] if isinstance(k, str))
    pkgs = lock.get("packages") if isinstance(lock.get("packages"), dict) else None
    old = lock.get("dependencies") if isinstance(lock.get("dependencies"), dict) else {}
    out = {}
    for name in names:
        e = pkgs.get("node_modules/" + name) if pkgs is not None else old.get(name)
        if isinstance(e, dict) and isinstance(e.get("version"), str):
            out[name] = e["version"]
    return out


def _location(c):
    for prop in c.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "syft:location:0:path" and isinstance(prop.get("value"), str):
            return prop["value"].lstrip("/")
    return None


def mark_direct(doc, src):
    """Marque les composants npm d'un SBOM CycloneDX (dict modifié en place) ;
    rend le nombre de composants marqués."""
    comps = doc.get("components") if isinstance(doc, dict) else None
    if not isinstance(comps, list) or not os.path.isdir(src):
        return 0
    cache, marked = {}, 0
    for c in comps:
        if not isinstance(c, dict) or not str(c.get("purl") or "").startswith("pkg:npm/"):
            continue
        loc = _location(c)
        if not loc or posixpath.basename(loc) not in _LOCKS:
            continue
        if loc not in cache:
            cache[loc] = declared_npm(src, loc)
        decl = cache[loc]
        if decl is None:
            continue
        props = [p for p in (c.get("properties") or []) if not (isinstance(p, dict) and p.get("name") == DIRECT_PROP)]
        direct = decl.get(c.get("name")) == c.get("version") and c.get("version") is not None
        props.append({"name": DIRECT_PROP, "value": "true" if direct else "false"})
        c["properties"] = props
        marked += 1
    return marked
