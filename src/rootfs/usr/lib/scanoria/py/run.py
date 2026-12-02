# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Point d'entrée des commandes Python : python3 -I run.py <commande> [arguments].

Lancé par les lanceurs bash de /usr/sbin ; -I isole de l'environnement
(PYTHONPATH, site utilisateur, répertoire courant), d'où l'ajout explicite du
seul répertoire de la bibliothèque.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

COMMANDS = {
    "helper": "scanoria.helper",
    "selfupdate": "scanoria.selfupdate",
    "state": "scanoria.state",
    "selftest": "scanoria.selftest",
    "ai-setup": "scanoria.aiendpoint",
    "runner": "scanoria.runner",
    "hardening": "scanoria.hardening",
    # 1.0 (C) : client S3 des sauvegardes, lancé par le helper comme scanoria-backup.
    "backup-s3": "scanoria.s3",
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.stderr.write("run.py: unknown command\n")
        return 2
    import importlib
    # Mode test seulement (SCANORIA_TEST_ROOT) : relevé des écritures, comparé
    # aux unités systemd par tests/lib/write_paths.py (docs/TESTING.md).
    if os.environ.get("SCANORIA_TEST_ROOT") and os.environ.get("SCANORIA_TEST_WRITE_LOG"):
        from scanoria import writeaudit
        writeaudit.install(sys.argv[1], os.environ["SCANORIA_TEST_WRITE_LOG"])
    mod = importlib.import_module(COMMANDS[sys.argv[1]])
    return mod.main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
