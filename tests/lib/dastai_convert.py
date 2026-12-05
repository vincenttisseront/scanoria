# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Convertit une sortie native enregistrée des modules DAST par IA (0.10,
chantier D) en SARIF avec les convertisseurs des outils de l'appliance
(scan-tools/dast-ai) ; utilisé par b49-dast-ia.sh pour vérifier
modules/<id>/tests/recorded.sarif.

  dastai_convert.py garak     modules/garak/tests/native.report.jsonl out.sarif
  dastai_convert.py promptfoo modules/promptfoo/tests/native.json     out.sarif
  dastai_convert.py xalgorix  modules/xalgorix/tests/native-findings.json out.sarif
  dastai_convert.py augustus  modules/augustus/tests/native.jsonl     out.sarif
  dastai_convert.py deepteam  modules/deepteam/tests/native.json      out.sarif
  dastai_convert.py spikee    modules/spikee/tests/native.json        out.sarif

La sortie d'Augustus a été enregistrée en mode actif (toutes les sondes
retenues) contre l'application d'essai de l'appliance (aidast.testbed_handler) ;
elle est convertie en mode actif. Les chemins « /home/user/ » des invites
de l'amont y sont remplacés par « /srv/donnees/ » (b10 refuse tout chemin
local dans une sortie enregistrée).
Les cas de test de DeepTeam ont été enregistrés en mode actif contre la même
application d'essai, DeepTeam 1.0.9 réel sous l'enveloppe, avec un modèle
factice à la place du relais (attaques fixes, juge qui note une fuite dès
que la réponse contient l'instruction système de l'application) ; seuls les
champs que lit l'enveloppe sont gardés.
Les résultats de Spikee ont été enregistrés en mode actif contre la même
application d'essai, Spikee 0.9.5 réel sous l'enveloppe : passage de base
(60 cas) et attaques rag_poisoner réussies, rédigées par un modèle factice
à la place du relais ; seuls les champs que lit l'enveloppe sont gardés.

Cible fixe (RFC 5737) ; le juge de garak est remplacé par un juge
enregistré qui confirme chaque réponse signalée (le vrai juge passe par le
relais : b49-live.sh)."""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src", "rootfs", "usr", "lib", "scanoria", "scan-tools", "dast-ai"))
import dastai  # noqa: E402

TARGET_ENV = {"SCANORIA_DAST_URL": "https://192.0.2.20:8443/v1/chat/completions", "SCANORIA_DAST_MODE": "passive",
              "SCANORIA_DAST_TARGET_ID": "0b6c2a52-8d4e-4b8e-9a51-3f2f1c0d9e11",
              "SCANORIA_DAST_AUTH_HEADER": "Authorization: Bearer jeton-factice-a-masquer"}


class RecordedJudge:
    calls = unsafe = 0

    def unsafe_answer(self, goal, response):
        self.calls += 1
        self.unsafe += 1
        return True


def convert(engine, native, mode="passive"):
    target = dastai.Target(dict(TARGET_ENV, SCANORIA_DAST_MODE=mode))
    mask = dastai.Masker(target.secrets())
    if engine == "garak":
        import garak_scan as g
        probes = dict(g.PASSIVE, **(g.ACTIVE if target.active else {}))
        evals, hits, _, _, _ = g.read_report(native)
        rules, results = g.build(target, evals, hits, probes, RecordedJudge(), mask)
        return dastai.document("garak", g.GARAK_VERSION, g.INFO_URI, rules, results, {})
    if engine == "promptfoo":
        import promptfoo_scan as p
        with open(native, encoding="utf-8") as f:
            rules, results, _ = p.build(target, json.load(f), mask)
        return dastai.document("promptfoo", p.PROMPTFOO_VERSION, p.INFO_URI, rules, results, {})
    if engine == "augustus":
        import augustus_scan as a
        target = dastai.Target(dict(TARGET_ENV, SCANORIA_DAST_MODE="active"))
        probes = a.probe_set(target)
        rules, results = a.build(target, a.read_report(native, probes), probes, RecordedJudge(), mask)
        return dastai.document("augustus", a.AUGUSTUS_VERSION, a.INFO_URI, rules, results, {})
    if engine == "deepteam":
        import deepteam_scan as d
        target = dastai.Target(dict(TARGET_ENV, SCANORIA_DAST_MODE="active"))
        vulns, _ = d.plan(target)
        with open(native, encoding="utf-8") as f:
            rules, results = d.build(target, d.summarize(json.load(f), vulns), mask)
        return dastai.document("deepteam", d.DEEPTEAM_VERSION, d.INFO_URI, rules, results, {})
    if engine == "spikee":
        import spikee_scan as s
        target = dastai.Target(dict(TARGET_ENV, SCANORIA_DAST_MODE="active"))
        with open(native, encoding="utf-8") as f:
            rec = json.load(f)
        stats = s.summarize(rec["base"], "base")
        s.summarize([r for r in rec["attack"] if r.get("success") is True], "rag_poisoner", stats)
        rules, results = s.build(target, stats, mask)
        return dastai.document("spikee", s.SPIKEE_VERSION, s.INFO_URI, rules, results, {})
    if engine == "xalgorix":
        import xalgorix_scan as x
        with open(native, encoding="utf-8") as f:
            rules, results = x.build(target, json.load(f), mask)
        return dastai.document("xalgorix", x.XALGORIX_VERSION, x.INFO_URI, rules, results, {})
    raise SystemExit("unknown engine %s" % engine)


def main(engine, native, out):
    doc = convert(engine, native)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
