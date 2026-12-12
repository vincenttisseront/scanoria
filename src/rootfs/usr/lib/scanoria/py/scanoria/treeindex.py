# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""P1 (1.2) : liste des fichiers de la source analysée, pour le chemin critique.

Après la récupération et le bornage de l'arbre (fetch.bound_tree, qui a déjà
retiré liens et fichiers spéciaux), le runner écrit dans
results/<tâche>/paths.txt la liste triée des chemins relatifs des fichiers
ordinaires, un par ligne, SANS RIEN LIRE NI EXÉCUTER du contenu. La console la
lit (webui/server/critical/record.ts) pour classer les fichiers en zones
critiques d'après leur seul chemin.

Bornes : 50 000 chemins et 4 Mio au plus ; un chemin de plus de 1 024
octets, non UTF-8 ou contenant un saut de ligne est omis. Les dossiers .git et
les dépendances vendorisées (node_modules) ne sont pas parcourus. Une liste
incomplète est sans conséquence : la console classe aussi les fichiers cités
par les résultats et les index, et la signale (borne atteinte). Une source
illisible n'écrit AUCUNE liste : la console note alors l'absence de liste
(couverture), au lieu de croire à un arbre vide. Ne lève jamais.
"""

import os

from . import common

OUT_NAME = "paths.txt"
MAX_PATHS = 50_000
MAX_BYTES = 4 * 1024 * 1024
MAX_PATH_BYTES = 1024
SKIP_DIRS = frozenset({".git", "node_modules"})


def list_paths(src):
    """Chemins relatifs triés des fichiers ordinaires de src (sans suivre de lien), bornés."""
    out = []
    size = 0
    def fail(err):
        raise err
    for d, dirs, names in os.walk(src, topdown=True, followlinks=False, onerror=fail):
        dirs[:] = sorted(n for n in dirs if n not in SKIP_DIRS and not os.path.islink(os.path.join(d, n)))
        reld = os.path.relpath(d, src)
        for n in sorted(names):
            full = os.path.join(d, n)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = n if reld == "." else reld + "/" + n
            if "\n" in rel or "\r" in rel:
                continue
            try:
                data = rel.encode("utf-8")
            except UnicodeEncodeError:
                continue
            if len(data) > MAX_PATH_BYTES:
                continue
            if len(out) >= MAX_PATHS or size + len(data) + 1 > MAX_BYTES:
                return sorted(out)
            out.append(rel)
            size += len(data) + 1
    return sorted(out)


def capture(src, rdir):
    """Écrit rdir/paths.txt ; retourne le nombre de chemins écrits (0 en cas d'échec). Ne lève jamais."""
    try:
        paths = list_paths(src)
        common.atomic_write(os.path.join(rdir, OUT_NAME), ("\n".join(paths) + ("\n" if paths else "")).encode("utf-8"), 0o640)
        return len(paths)
    except Exception as e:  # noqa: BLE001 — une aide : jamais un échec de l'analyse
        common.log("runner: tree paths not listed: %r" % (e,))
        return 0
