# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Convertit une sortie native enregistrée (modules/zap/tests/native.json,
modules/nuclei/tests/native.jsonl) en SARIF avec les convertisseurs de
dast_run.py ; utilisé par b46-dast.sh pour vérifier modules/<id>/tests/converted.sarif."""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src", "rootfs", "usr", "lib", "scanoria", "scan-tools", "dast"))
import dast_run  # noqa: E402


def main(engine, native, out):
    if engine == "zap":
        with open(native, encoding="utf-8") as f:
            doc = dast_run.convert_zap(json.load(f), ["jeton-factice-a-masquer"])
    elif engine == "nuclei":
        with open(native, encoding="utf-8") as f:
            doc = dast_run.convert_nuclei(f.read().splitlines(), "3.11.1", ["jeton-factice-a-masquer"])
    else:
        raise SystemExit("unknown engine %s" % engine)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
