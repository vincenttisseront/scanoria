# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Maintenance d'un module (mise à jour) sans interrompre une analyse (§ 4.3).

Poignée de main entre le service root (helper) et scanoria-runner, par fichiers
sous /run/scanoria (tmpfs, effacé au redémarrage) :

- le helper pose RUN/maintenance/<id> puis attend qu'aucune analyse en cours
  n'utilise le module ; au-delà du délai, il renonce sans rien changer
  (E_MODULE_BUSY) et retire sa marque ;
- le runner, avant d'exécuter une tâche, attend qu'aucun module de la tâche (ni
  module requis par eux, ex. sonar-scanner → sonarqube) ne soit en maintenance ;
  il ne publie les modules de la tâche dans son marqueur jobs/work/<id>.running
  qu'ensuite, puis vérifie de nouveau : si une maintenance est apparue entre-temps,
  il retire ses modules et attend. Au-delà de HOLD_MAX_S, la tâche est rendue en
  erreur d'infrastructure (E_MODULE_BUSY), relancée plus tard par le worker. Les deux côtés posent leur marque avant de
  lire celle de l'autre : jamais une analyse et une mise à jour du même module
  en même temps, et l'un des deux finit toujours par passer.
"""

import json
import os
import time

from . import common

DIR = common.RUN + "/maintenance"
# Attente du helper avant de renoncer : courte, car il tient son verrou global
# (les autres demandes d'administration attendent derrière lui).
IDLE_WAIT_S = int(os.environ.get("SCANORIA_MAINT_IDLE_WAIT_S", "90")) if common.TEST_ROOT else 90
# Attente du runner : au-delà, la tâche est rendue en erreur d'infrastructure
# (relancée par le worker, G12), jamais exécutée pendant la maintenance.
HOLD_MAX_S = int(os.environ.get("SCANORIA_MAINT_HOLD_MAX_S", "3600")) if common.TEST_ROOT else 3600
POLL_S = float(os.environ.get("SCANORIA_MAINT_POLL_S", "5")) if common.TEST_ROOT else 5.0


def _valid(mid):
    from . import catalogverify
    return isinstance(mid, str) and bool(catalogverify.MODULE_ID_RE.match(mid))


def begin(mid, request_id=None):
    """Marque le module en maintenance (le runner ne lance plus d'analyse qui l'utilise)."""
    if not _valid(mid):
        raise ValueError("invalid module id")
    os.makedirs(DIR, mode=0o750, exist_ok=True)
    common.atomic_write(os.path.join(DIR, mid),
                        json.dumps({"since": common.iso(common.now()), "request": request_id}).encode(), 0o640)


def end(mid):
    if not _valid(mid):
        return
    try:
        os.unlink(os.path.join(DIR, mid))
    except FileNotFoundError:
        pass


def clear_all():
    """Au démarrage du helper (verrou tenu : aucune mise à jour en cours) : marques orphelines retirées."""
    for mid in active():
        end(mid)


def active():
    try:
        names = os.listdir(DIR)
    except OSError:
        return set()
    return {n for n in names if _valid(n)}


def closure(reg, ids):
    """Modules utilisés par une tâche : les siens et ceux qu'ils requièrent, de proche en proche."""
    seen, todo = set(), [i for i in ids if _valid(i)]
    while todo:
        mid = todo.pop()
        if mid in seen:
            continue
        seen.add(mid)
        m = ((reg.get("modules") or {}).get(mid) or {}).get("manifest") or {}
        req = m.get("requires") or {}
        for d in list(req.get("modules") or []) + list(req.get("feeds") or []):
            if _valid(d) and d not in seen:
                todo.append(d)
    return seen


def in_use(reg, work_dir):
    """Modules utilisés par les analyses en cours (marqueurs du runner)."""
    used = set()
    try:
        names = os.listdir(work_dir)
    except OSError:
        return used
    for n in names:
        if not n.endswith(".running"):
            continue
        try:
            mk = common.load_json_file(os.path.join(work_dir, n), 1 << 16)
        except (OSError, common.JsonError):
            continue
        mods = mk.get("modules") if isinstance(mk, dict) else None
        if isinstance(mods, list):
            used |= closure(reg, [x for x in mods if isinstance(x, str)])
    return used


def wait_idle(mid, reg, work_dir, left, on_wait=None):
    """Attend qu'aucune analyse en cours n'utilise mid. left() : secondes restantes
    de la demande. Retourne les secondes attendues ; lève E_MODULE_BUSY au-delà."""
    waited = 0.0
    limit = min(IDLE_WAIT_S, max(0, left() - 600))
    while mid in in_use(reg, work_dir):
        if waited >= limit:
            raise common.Fail("E_MODULE_BUSY", "scans still use %s after %d s: update postponed, nothing changed"
                              % (mid, int(waited)))
        if on_wait and waited == 0:
            on_wait()
        time.sleep(POLL_S)
        waited += POLL_S
    return waited


def hold(job_ids, reg, publish, log=None):
    """Côté runner : attend la fin des maintenances qui touchent la tâche, puis
    publie ses modules (publish(list)) ; retourne les secondes attendues."""
    needed = closure(reg, job_ids)
    waited = 0.0
    while True:
        busy = needed & active()
        if busy:
            if waited >= HOLD_MAX_S:
                raise common.Fail("E_MODULE_BUSY", "module update of %s still in progress after %d s"
                                  % (", ".join(sorted(busy)), int(waited)))
            if log and waited == 0:
                log(sorted(busy))
            time.sleep(POLL_S)
            waited += POLL_S
            continue
        publish(sorted(set(job_ids)))
        if not (needed & active()):
            return waited
        # Maintenance posée entre-temps : on se retire et on attend qu'elle finisse.
        publish([])
