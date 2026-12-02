# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Relevé des écritures sur disque, en mode test seulement (docs/TESTING.md).

Les batteries lancent les commandes hors de systemd : un chemin écrit que
l'unité ne déclare pas (ReadWritePaths, RuntimeDirectory, PrivateTmp…) passe
en test et échoue en EROFS sur l'appliance (1.0.7, baux des bases du runner).
Quand SCANORIA_TEST_ROOT et SCANORIA_TEST_WRITE_LOG sont définis, run.py
installe ce crochet d'audit (PEP 578) : chaque ouverture en écriture, création,
renommage, suppression ou changement de droits est ajoutée au journal, une
ligne JSON par opération : {"cmd": "runner", "op": "open", "path": "/var/lib/…"},
le chemin étant ramené à l'appliance (préfixe SCANORIA_TEST_ROOT retiré ;
"outside": true pour un chemin hors de cette racine, /tmp compris).
tests/lib/write_paths.py compare ensuite ces chemins aux unités systemd.

Jamais actif sur l'appliance : SCANORIA_TEST_ROOT n'y est pas défini.
Limite : les processus enfants (git, podman…) ne sont pas suivis.
"""

import json
import os
import sys

# Journal des commandes simulées (common.run en mode test) : n'existe pas sur l'appliance.
TEST_JOURNAL = "/test-commands.log"
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# Événement d'audit → positions des arguments qui sont des chemins écrits, et
# position de l'argument dir_fd associé (None si aucun).
_EVENTS = {
    "os.mkdir": ((0,), 2),
    "os.remove": ((0,), 1),
    "os.rmdir": ((0,), 1),
    "os.rename": ((0, 1), None),
    "os.replace": ((0, 1), None),
    "os.symlink": ((1,), 2),
    "os.link": ((1,), None),
    "os.chmod": ((0,), 2),
    "os.chown": ((0,), 3),
    "os.truncate": ((0,), None),
    "os.utime": ((0,), None),
    "os.mkfifo": ((0,), 2),
    "os.mknod": ((0,), 3),
    "os.setxattr": ((0,), None),
    "os.removexattr": ((0,), None),
    "shutil.rmtree": ((0,), 1),
}


def _is_write_open(mode, flags):
    if isinstance(mode, str) and any(c in mode for c in "wax+"):
        return True
    return isinstance(flags, int) and flags >= 0 and bool(flags & _WRITE_FLAGS)


def _resolve(path, dir_fd):
    if isinstance(path, int):
        return None  # descripteur déjà ouvert : son ouverture a été relevée
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    if not isinstance(path, str) and hasattr(path, "__fspath__"):
        path = os.fspath(path)
        if isinstance(path, bytes):
            path = os.fsdecode(path)
    if not isinstance(path, str) or not path:
        return None
    if not os.path.isabs(path):
        base = None
        if isinstance(dir_fd, int) and dir_fd >= 0:
            try:
                base = os.readlink("/proc/self/fd/%d" % dir_fd)
            except OSError:
                base = None
        path = os.path.join(base or os.getcwd(), path)
    return os.path.normpath(path)


def install(cmd, log_path):
    """Installe le crochet ; cmd = commande de run.py (runner, helper…)."""
    log_path = os.path.realpath(log_path)
    root = os.path.realpath(os.environ.get("SCANORIA_TEST_ROOT", "/"))
    state = {"busy": False}

    def emit(op, path):
        if path is None or path == log_path:
            return
        rec = {"cmd": cmd, "op": op, "path": path}
        if root != "/" and (path == root or path.startswith(root + "/")):
            rec["path"] = path[len(root):] or "/"
            if rec["path"] == TEST_JOURNAL:
                return
        else:
            rec["outside"] = True
        state["busy"] = True
        try:
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(rec) + "\n").encode())
            finally:
                os.close(fd)
        except OSError:
            pass
        finally:
            state["busy"] = False

    def hook(event, args):
        if state["busy"]:
            return
        try:
            if event == "open":
                path, mode, flags = (tuple(args) + (None, None, None))[:3]
                if _is_write_open(mode, flags):
                    emit("open", _resolve(path, None))
                return
            spec = _EVENTS.get(event)
            if spec is None:
                return
            positions, fd_pos = spec
            dir_fd = args[fd_pos] if fd_pos is not None and fd_pos < len(args) else None
            for i in positions:
                if i < len(args):
                    emit(event, _resolve(args[i], dir_fd))
        except Exception:  # un crochet d'audit ne doit jamais casser la commande testée
            pass

    sys.addaudithook(hook)
