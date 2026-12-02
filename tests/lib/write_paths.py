#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Écritures relevées en test comparées aux unités systemd (docs/TESTING.md).

  write_paths.py check   --units DIR --tmpfiles F --log FICHIER.jsonl   écart → code 1
  write_paths.py summary --units DIR --log FICHIER.jsonl   liste des chemins écrits
  write_paths.py units   --units DIR                       chemins inscriptibles par unité (JSON)
  write_paths.py static  --units DIR --tmpfiles F          cohérence unités ↔ tmpfiles.d → code 1

Contrôles statiques (« static »), pour les services Node (console, worker,
scanoria-ai) que le relevé dynamique ne suit pas :
  - un répertoire de tmpfiles.d qui appartient à un utilisateur de service
    (scanoria, scanoria-ai) et lui est ouvert en écriture existe pour qu'il y
    écrive : une unité en ProtectSystem=strict qui tourne sous cet utilisateur
    doit l'avoir dans ses chemins inscriptibles (sinon EROFS, comme
    /var/lib/scanoria/images en 1.0.8) ;
  - chaque ReadWritePaths d'une unité qui ne tourne pas en root désigne un
    répertoire de tmpfiles.d où cet utilisateur peut écrire (lui-même ou un
    sous-répertoire), sinon l'entrée est morte ou trompeuse ;
  - chaque ReadWritePaths d'une unité root existe sur l'appliance (tmpfiles.d
    ou arborescence système connue), sinon systemd refuse de démarrer l'unité.

Le journal vient de scanoria/writeaudit.py (une ligne JSON par écriture, chemin
ramené à l'appliance). Une commande de run.py (runner, helper, state…) est
rattachée aux unités dont ExecStart lance /usr/sbin/scanoria-<commande>. Pour
une unité en ProtectSystem=strict, tout chemin écrit doit relever de ses
ReadWritePaths, de ses répertoires gérés (RuntimeDirectory, StateDirectory,
CacheDirectory, LogsDirectory) ou de /tmp et /var/tmp avec PrivateTmp ; sinon
l'appliance répond EROFS. Une unité sans ProtectSystem=strict n'est pas
contrainte ici (b16 et b55 contrôlent son durcissement).

Un mkdir d'un répertoire que tmpfiles.d crée au démarrage n'est pas une
écriture : il existe déjà sur l'appliance, et le noyau répond EEXIST avant
EROFS (os.makedirs(..., exist_ok=True) passe).
"""

import argparse
import collections
import json
import os
import sys

# Commande de run.py → lanceur /usr/sbin (scanoria-<x>).
LAUNCHERS = {
    "runner": "scanoria-runner",
    "helper": "scanoria-helper",
    "state": "scanoria-state",
    "selftest": "scanoria-selftest",
    "selfupdate": "scanoria-selfupdate",
    "ai-setup": "scanoria-ai-setup",
    "hardening": "scanoria-hardening",
}
# Sous-arbres d'API laissés inscriptibles par ProtectSystem=strict.
API_FS = ("/dev", "/proc", "/sys")
MANAGED = {
    "RuntimeDirectory": "/run",
    "StateDirectory": "/var/lib",
    "CacheDirectory": "/var/cache",
    "LogsDirectory": "/var/log",
}


def parse_unit(path):
    """Clés de la section [Service] ; une clé répétée accumule ses valeurs."""
    keys = collections.defaultdict(list)
    section = None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if section != "Service" or "=" not in line:
                continue
            k, v = line.split("=", 1)
            keys[k.strip()].append(v.strip())
    return keys


def writable(keys):
    """None si l'unité n'est pas en ProtectSystem=strict, sinon la liste des préfixes inscriptibles."""
    if "strict" not in keys.get("ProtectSystem", []):
        return None
    out = list(API_FS)
    for v in keys.get("ReadWritePaths", []):
        for p in v.split():
            p = p.lstrip("-+")
            if p:
                out.append(os.path.normpath(p))
    for k, base in MANAGED.items():
        for v in keys.get(k, []):
            for name in v.split():
                out.append(os.path.join(base, name.split(":")[0]))
    if any(v.lower() in ("yes", "true", "1") for v in keys.get("PrivateTmp", [])):
        out += ["/tmp", "/var/tmp"]
    return sorted(set(out))


def load_units(units_dir):
    units = {}
    for name in sorted(os.listdir(units_dir)):
        if name.endswith(".service"):
            keys = parse_unit(os.path.join(units_dir, name))
            units[name] = {
                "exec": " ".join(keys.get("ExecStart", [])),
                "writable": writable(keys),
            }
    return units


# Arborescences système (hors tmpfiles.d de Scanoria) qu'une unité root peut ouvrir.
SYSTEM_RW = ("/run", "/var/lib/containers", "/etc/containers/networks")
SERVICE_USERS = ("scanoria", "scanoria-ai")


def user_of(keys):
    return (keys.get("User") or ["root"])[-1]


def static_problems(units_dir, tmpfiles):
    dirs = tmpfiles_dirs(tmpfiles)
    raw = {}
    for name in sorted(os.listdir(units_dir)):
        if name.endswith(".service"):
            raw[name] = parse_unit(os.path.join(units_dir, name))
    strict = {n: (user_of(k), writable(k)) for n, k in raw.items() if writable(k) is not None}
    probs = []
    # 1. Répertoire d'un utilisateur de service → ouvert par une de ses unités strictes.
    for d, (mode, owner, _group) in sorted(dirs.items()):
        if owner not in SERVICE_USERS or len(mode) < 3 or not int(mode[-3]) & 2:
            continue
        mine = [n for n, (u, _) in strict.items() if u == owner]
        if mine and not any(covered(d, strict[n][1]) for n in mine):
            probs.append("%s (%s %s) : aucune unité de %s (%s) ne l'ouvre en écriture ; "
                         "ajouter ReadWritePaths=%s" % (d, owner, mode, owner, ", ".join(mine), d))
    # 2. et 3. Chaque ReadWritePaths désigne un répertoire réel et utile.
    for n, k in sorted(raw.items()):
        if n not in strict:
            continue
        user = strict[n][0]
        for v in k.get("ReadWritePaths", []):
            for path in v.split():
                opt = path.startswith("-")
                path = os.path.normpath(path.lstrip("-+"))
                if user == "root":
                    if path not in dirs and not covered(path, SYSTEM_RW) and not opt:
                        probs.append("%s : ReadWritePaths=%s absent de tmpfiles.d (l'unité ne démarre pas)" % (n, path))
                    continue
                ok = False
                for d, (mode, owner, group) in dirs.items():
                    if not covered(d, [path]):
                        continue
                    if owner == user and int(mode[-3]) & 2:
                        ok = True
                    elif group == user and int(mode[-2]) & 2:
                        ok = True
                if not ok:
                    probs.append("%s : ReadWritePaths=%s sans répertoire de tmpfiles.d inscriptible par %s" % (n, path, user))
    return probs


def units_for(cmd, units):
    launcher = "/usr/sbin/" + LAUNCHERS.get(cmd, "scanoria-" + cmd)
    return [n for n, u in units.items() if u["exec"].split(" ")[0] == launcher]


def covered(path, prefixes):
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def read_log(log):
    recs = []
    if not os.path.exists(log):
        return recs
    with open(log, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                recs.append(json.loads(line))
    return recs


def tmpfiles_dirs(path):
    """Répertoires (type d/D) créés par un fichier tmpfiles.d : {chemin: (mode, propriétaire, groupe)}."""
    out = {}
    if not path:
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 5 and parts[0] in ("d", "D") and not line.lstrip().startswith("#"):
                out[os.path.normpath(parts[1])] = (parts[2], parts[3], parts[4])
    return out


def violations(recs, units, dirs=()):
    """{(unité, chemin): {opérations}} pour chaque écriture hors des chemins déclarés."""
    out = collections.defaultdict(set)
    for r in recs:
        if r["op"] == "os.mkdir" and r["path"] in dirs:
            continue
        for unit in units_for(r["cmd"], units):
            prefixes = units[unit]["writable"]
            if prefixes is None:
                continue
            if not covered(r["path"], prefixes):
                out[(unit, r["path"])].add(r["op"])
    return out


def top(path, depth=4):
    return "/".join(path.split("/")[: depth + 1]) or "/"


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("check", "summary", "units", "static"))
    ap.add_argument("--units", required=True)
    ap.add_argument("--log")
    ap.add_argument("--tmpfiles")
    a = ap.parse_args(argv)
    if a.action == "static":
        probs = static_problems(a.units, a.tmpfiles)
        for pr in probs:
            print("ÉCART " + pr)
        if not probs:
            print("write_paths: unités et tmpfiles.d cohérents")
        return 1 if probs else 0
    units = load_units(a.units)
    if a.action == "units":
        print(json.dumps({n: u["writable"] for n, u in units.items() if u["writable"] is not None}, indent=2))
        return 0
    recs = read_log(a.log)
    if a.action == "summary":
        seen = collections.Counter((r["cmd"], top(os.path.dirname(r["path"]))) for r in recs)
        for (cmd, p), n in sorted(seen.items()):
            print("%-10s %6d  %s" % (cmd, n, p))
        return 0
    bad = violations(recs, units, tmpfiles_dirs(a.tmpfiles))
    checked = sum(1 for r in recs if any(units[u]["writable"] is not None for u in units_for(r["cmd"], units)))
    if not bad:
        print("write_paths: %d écritures relevées, %d sous ProtectSystem=strict, aucune hors des chemins déclarés" % (len(recs), checked))
        return 0
    # Regroupées par sous-arbre pour un message lisible (un chemin d'exemple chacun).
    groups = collections.defaultdict(list)
    for (unit, path), ops in sorted(bad.items()):
        groups[(unit, top(path))].append((path, ops))
    for (unit, t), items in sorted(groups.items()):
        path, ops = items[0]
        print("HORS CHEMINS DÉCLARÉS %s : %s (%d chemin(s), ex. %s, %s) : EROFS sur l'appliance ; "
              "ajouter ReadWritePaths= (et le répertoire dans tmpfiles.d)" % (unit, t, len(items), path, ",".join(sorted(ops))))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
