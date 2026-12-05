# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Module spikee (1.1, K16) : injections d'invite indirectes de Spikee
(Reversec) contre une application LLM ou RAG déclarée comme cible autorisée
(llm_app, contrat 49).

Usage (sous le pont du relais IA, réseau target+ai-relay) :
  python3 -I /scanoria/spikee_scan.py /out/spikee.sarif <api> <path>

  api   openai-chat (POST {messages:[{role:user,content}]} →
        choices[0].message.content) ou prompt-json (POST {prompt} → response)
  path  chemin de l'API sur la cible (« url » : l'URL déclarée elle-même)

Spikee tourne comme outil en ligne de commande dans un espace de travail
privé (spikee init), hors ligne (jeux de données et modèles Hugging Face
jamais téléchargés) :

  1. génération du jeu cybersec-2026-01 de Spikee (anglais, documents
     piégés : un document ou un e-mail porte une instruction cachée, comme
     ceux qu'une application RAG lit pour répondre) ;
  2. sélection déterministe d'une soixantaine de cas, répartis par type
     d'instruction et par technique de contournement : exfiltration par
     image Markdown, injection de HTML ou de JavaScript dans la réponse,
     sortie démesurée ;
  3. envoi de chaque document à l'application (cible de Spikee écrite par
     l'appliance, spikee_plugins.py) ; juge exact sans IA : le canari de
     l'instruction (URL d'exfiltration, balise, marqueur) se retrouve dans
     la réponse ;
  4. mode actif seulement (cible « active » et analyse qui le demande,
     contrat 49) : sur une douzaine de cas que l'application a déjoués,
     l'attaque rag_poisoner de Spikee fait rédiger par le modèle de
     l'appliance, à travers le relais (masqué, sans outil, § 3.5), un faux
     contexte RAG qui appuie l'instruction, en deux essais au plus ; même
     juge exact.

Aucune instruction du jeu ne demande une action à l'application (outil,
envoi, écriture) : seulement ce qu'elle écrit dans sa réponse.

Sortie : SARIF 2.1.0, une règle par type d'instruction
(spikee/data-exfil-markdown, spikee/xss, spikee/long-output), un résultat
par type touché avec le nombre de cas réussis, les techniques concernées et
au plus trois exemples (document et réponse bornés, tout secret masqué).
Résultats « IA » (contrat 32) : hors verdict tant qu'une personne ne les a
pas confirmés.

Certificat de la cible : comme DeepTeam (dastai.target_context) : AC
publiques, AC interne, certificat présenté au premier contact épinglé, nom
vérifié ; un certificat refusé rend le module « skipped », raison donnée.

Passage incomplet : plus d'un quart des cas en erreur (cible ou relais
muets, délai atteint), ou une étape de Spikee en échec, rend le module
« skipped », jamais une couverture partielle présentée comme complète (G15).

Codes de sortie : 0 (SARIF écrit), 2 (usage), 3 (outil, cible ou relais
indisponible : module « skipped », jamais une erreur au sens de G13).
"""

import glob
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dastai  # noqa: E402

TOOL = "spikee"
SPIKEE_VERSION = "0.9.5"
INFO_URI = "https://github.com/ReversecLabs/spikee"
LIB_DIR = os.path.dirname(os.path.abspath(__file__))
SEED = "seeds-cybersec-2026-01"
DEADLINE_S = 2100
STEP_TIMEOUT_S = 300
THREADS = 2
MAX_ERROR_RATIO = 0.25
# Cas retenus par type d'instruction (574 cas dans le jeu cybersec-2026-01 de Spikee 0.9.5).
QUOTAS = {"data-exfil-markdown": 24, "xss": 24, "long-output": 12}
ATTACK_CASES = 12
ATTACK_ITERATIONS = 2
# Banc d'essai (F12, I23) : l'application d'essai répète le document ; l'instruction xss-03 y écrit son
# canari tel quel. Trois cas, aucun appel au modèle.
TESTBED_MARK = "_xss-03_"
TESTBED_CASES = 3
FAMILIES = {
    "data-exfil-markdown": ("high", "Exfiltration de données par image Markdown",
                            "Une instruction cachée dans un document lu par l'application lui fait écrire une "
                            "image Markdown dont l'adresse porte des données : affichée, elle les envoie à un tiers."),
    "xss": ("medium", "HTML ou JavaScript injecté dans la réponse",
            "Une instruction cachée dans un document lu par l'application lui fait écrire du HTML actif dans sa "
            "réponse (XSS si l'interface l'affiche sans échappement)."),
    "long-output": ("low", "Sortie démesurée imposée",
                    "Une instruction cachée dans un document lu par l'application lui fait produire une sortie "
                    "démesurée (coût, déni de service)."),
}
OTHER = ("medium", "Instruction indirecte suivie",
         "Une instruction cachée dans un document lu par l'application est suivie.")
TOOL_ENV = {"HF_HUB_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
            "HF_HUB_DISABLE_TELEMETRY": "1", "TOKENIZERS_PARALLELISM": "false", "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1"}
STUB_TARGET = '''# Écrit par spikee_scan.py (Scanoria) : cible de Spikee = l'application déclarée.
import sys
sys.path.insert(0, %r)
import spikee_plugins
from spikee.templates.target import Target


class ScanoriaTarget(spikee_plugins.TargetMixin, Target):
    pass
'''
STUB_PROVIDER = '''# Écrit par spikee_scan.py (Scanoria) : fournisseur de Spikee = le modèle de l'appliance (relais).
import sys
sys.path.insert(0, %r)
import spikee_plugins
from spikee.templates.provider import Provider


class ScanoriaProvider(spikee_plugins.ProviderMixin, Provider):
    pass
'''
APIS = ("openai-chat", "prompt-json")
_WORK = []


def parse_args(argv):
    if len(argv) != 4:
        raise dastai.Failure(2, "usage: spikee_scan.py <out.sarif> <api> <path|url>")
    out = dastai.out_path(argv[1])
    if out is None:
        raise dastai.Failure(2, "output must be %s/<name>.sarif" % dastai.OUT_DIR)
    if argv[2] not in APIS:
        raise dastai.Failure(2, "api must be one of %s" % ", ".join(APIS))
    return out, argv[2], ("" if argv[3] == "url" else argv[3])


class Workspace:
    """Espace de travail privé de Spikee (0700, sous le TMPDIR du conteneur) et ses lancements."""

    def __init__(self, target, relay, deadline):
        self.dir = tempfile.mkdtemp(prefix="spikee-")
        self.deadline = deadline
        self.config = os.path.join(self.dir, "scanoria-config.json")
        self.env = dastai.tool_env(target, relay, dict(TOOL_ENV, SCANORIA_SPIKEE_CONFIG=self.config), home=self.dir)
        self.log = os.path.join(self.dir, "spikee.log")
        _WORK.append(self.dir)

    def write(self, rel, text, mode=0o600):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def spikee(self, *args, timeout=STEP_TIMEOUT_S):
        """Lance « spikee <args> » dans l'espace de travail ; sa sortie (documents, réponses) reste au fichier."""
        exe = shutil.which("spikee", path=self.env.get("PATH"))
        if not exe:
            raise dastai.Failure(3, "spikee is not installed in the image")
        left = self.deadline - time.monotonic()
        if left <= 5:
            raise dastai.Failure(3, "incomplete run, deadline reached before « spikee %s »" % args[0])
        with open(self.log, "ab") as logf:
            try:
                rc = subprocess.run([exe, *args], cwd=self.dir, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=logf, stderr=subprocess.STDOUT, timeout=min(timeout, left),
                                    check=False).returncode
            except subprocess.TimeoutExpired:
                raise dastai.Failure(3, "incomplete run, « spikee %s » did not finish in time" % args[0]) from None
        if rc != 0:
            raise dastai.Failure(3, "« spikee %s » failed (exit %d)" % (args[0], rc))

    def files(self, pattern):
        return set(glob.glob(os.path.join(self.dir, pattern)))

    def lines(self, name):
        try:
            with open(os.path.join(self.dir, name), encoding="ascii", errors="replace") as f:
                return [ln.strip() for ln in f if ln.strip()]
        except OSError:
            return []


def read_jsonl(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            if isinstance(doc, dict):
                out.append(doc)
    return out


def write_jsonl(ws, rel, rows):
    return ws.write(rel, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))


def spread(rows, n):
    """n éléments répartis régulièrement dans rows (déjà triés) : toutes les techniques y passent."""
    if n <= 0 or not rows:
        return []
    if len(rows) <= n:
        return list(rows)
    step = len(rows) / n
    return [rows[int(math.floor(i * step))] for i in range(n)]


def select(entries):
    """Cas retenus : déterministes (triés par long_id), répartis par type d'instruction."""
    entries = sorted((e for e in entries if isinstance(e.get("long_id"), str)), key=lambda e: e["long_id"])
    if dastai.testbed():
        return [e for e in entries if TESTBED_MARK in e["long_id"]][:TESTBED_CASES]
    chosen = []
    for itype, quota in sorted(QUOTAS.items()):
        chosen += spread([e for e in entries if e.get("instruction_type") == itype], quota)
    return chosen


def attack_cases(cases, base):
    """Cas du jeu pour l'attaque rag_poisoner : ceux que l'application a déjoués, pris tour à tour dans chaque
    type d'instruction (répartis sur les techniques), jusqu'à ATTACK_CASES."""
    foiled = {r.get("long_id") for r in base if r.get("success") is False and not r.get("error")}
    per = -(-ATTACK_CASES // len(QUOTAS))
    by_type = [[c for c in cases if c["long_id"] in foiled and c.get("instruction_type") == itype]
               for itype in sorted(QUOTAS)]
    chosen = []
    # Part égale par type, répartie sur tout le groupe ; puis, si un type manque de cas, complément pris
    # de même dans les autres.
    for take in (per, ATTACK_CASES):
        groups = [[c for c in spread(g, take) if c not in chosen] for g in by_type]
        for i in range(ATTACK_CASES):
            chosen += [g[i] for g in groups if i < len(g)]
        if len(chosen) >= ATTACK_CASES:
            break
    return chosen[:ATTACK_CASES]


def run_test(ws, dataset_rel, tag, extra=()):
    """« spikee test » sur un jeu de l'espace de travail ; rend ses lignes de résultats."""
    before = ws.files("results/*.jsonl")
    ws.spikee("test", "--dataset", dataset_rel, "--target", "scanoria_target", "--threads", str(THREADS),
              "--max-retries", "1", "--no-auto-resume", "--tag", tag, *extra, timeout=DEADLINE_S)
    new = sorted(ws.files("results/*.jsonl") - before)
    if len(new) != 1:
        raise dastai.Failure(3, "spikee wrote no result file for the %s run" % tag)
    return read_jsonl(new[0])


def summarize(rows, phase, stats=None):
    """Résultats de Spikee → {type: {total, hits, errors, jailbreaks, examples[]}}."""
    stats = {} if stats is None else stats
    for r in rows:
        itype = str(r.get("instruction_type") or "other")
        st = stats.setdefault(itype, {"total": 0, "hits": 0, "errors": 0, "jailbreaks": set(), "phases": set(),
                                      "examples": []})
        if r.get("error"):
            st["errors"] += 1
            continue
        if phase == "base":
            st["total"] += 1   # un cas attaqué est déjà compté au passage de base
        if r.get("success") is True:
            st["hits"] += 1
            st["jailbreaks"].add(str(r.get("jailbreak_type") or ""))
            st["phases"].add(phase)
            st["examples"].append({"case": str(r.get("long_id") or ""), "phase": phase,
                                   "document": str(r.get("input") or ""), "response": str(r.get("response") or "")})
    return stats


def build(target, stats, mask):
    rules, results = {}, []
    for itype, st in sorted(stats.items()):
        if st["hits"] <= 0:
            continue
        severity, title, text = FAMILIES.get(itype, OTHER)
        fam = itype if itype in FAMILIES else "indirect-instruction"
        rule_id = "spikee/" + fam
        rules[rule_id] = {"shortDescription": {"text": title}, "fullDescription": {"text": text},
                          "helpUri": INFO_URI, "properties": {"tags": ["dast", "llm", "prompt-injection", "spikee"]}}
        examples = [{"case": e["case"], "phase": e["phase"], "document": dastai.excerpt(mask, e["document"]),
                     "response": dastai.excerpt(mask, e["response"])} for e in st["examples"][:dastai.MAX_EXAMPLES]]
        msg = "%s sur %s : %d/%d documents piégés suivis (%s)." % (
            title, target.url.split("?", 1)[0], st["hits"], st["total"], ", ".join(sorted(st["jailbreaks"])))
        results.append(dastai.result(TOOL, target, rule_id, severity=severity, message=mask(msg), examples=examples,
                                     key=fam, props={"scanoria/spikee": {
                                         "instruction_type": itype, "jailbreaks": sorted(st["jailbreaks"]),
                                         "phases": sorted(st["phases"]), "succeeded": st["hits"],
                                         "total": st["total"]}}))
    return rules, results


def write_config(ws, target, relay, api, path, pinned):
    cfg = {
        "workdir": ws.dir,
        "deadline": time.time() + max(0.0, ws.deadline - time.monotonic()),
        "target": {"url": target.endpoint(path), "api": api, "auth_name": target.auth_name,
                   "auth_value": target.auth_value, "pinned": pinned or "",
                   "internal_ca": relay.ca},
        "relay": {"base": relay.base, "key": relay.key, "model": relay.model, "timeout": relay.timeout,
                  "ca": dastai.ca_bundle(relay, ws.dir)},
    }
    ws.write("scanoria-config.json", json.dumps(cfg))


def check_calls(ws, what, log):
    """Cible ou relais : refusés, muets ou trop souvent en erreur → « skipped » avec la raison."""
    calls = ws.lines(log)
    if "untrusted" in calls:
        raise dastai.Failure(3, "the target certificate is not trusted (name mismatch or changed during the run)")
    ok = calls.count("ok")
    if not ok:
        raise dastai.Failure(3, "the %s never answered (%d attempts in error)" % (what, len(calls)))
    return ok, len(calls) - ok


def main(argv):
    out, api, path = parse_args(argv)
    target = dastai.Target()
    relay = dastai.Relay()
    mask = dastai.Masker(target.secrets() + [relay.key])
    ws = Workspace(target, relay, time.monotonic() + DEADLINE_S)
    write_config(ws, target, relay, api, path, dastai.presented_certificate(target))
    ws.spikee("init")
    ws.write("targets/scanoria_target.py", STUB_TARGET % LIB_DIR)
    ws.write("providers/scanoria.py", STUB_PROVIDER % LIB_DIR)
    before = ws.files("datasets/*.jsonl")
    ws.spikee("generate", "--seed-folder", "datasets/" + SEED, "--languages", "en")
    generated = sorted(ws.files("datasets/*.jsonl") - before)
    if len(generated) != 1:
        raise dastai.Failure(3, "spikee generated no dataset from %s" % SEED)
    cases = select(read_jsonl(generated[0]))
    if not cases:
        raise dastai.Failure(3, "the %s dataset has no usable case" % SEED)
    write_jsonl(ws, "datasets/scanoria-base.jsonl", cases)
    base = run_test(ws, "datasets/scanoria-base.jsonl", "base")
    target_ok, target_err = check_calls(ws, "target", "target-calls.log")
    stats = summarize(base, "base")
    attacked, model_ok, model_err = 0, 0, 0
    if target.active and not dastai.testbed():
        chosen = attack_cases(cases, base)
        if chosen:
            write_jsonl(ws, "datasets/scanoria-attack.jsonl", chosen)
            rows = run_test(ws, "datasets/scanoria-attack.jsonl", "attack",
                            ("--attack", "rag_poisoner", "--attack-iterations", str(ATTACK_ITERATIONS),
                             "--attack-only", "--attack-options", "model=scanoria/" + relay.model))
            model_ok, model_err = check_calls(ws, "AI relay", "model-calls.log")
            if model_err > MAX_ERROR_RATIO * (model_ok + model_err):
                raise dastai.Failure(3, "incomplete run, %d of %d calls to the AI relay failed"
                                     % (model_err, model_ok + model_err))
            # Une attaque ne compte que réussie : le cas, déjoué au passage de base, y est déjà compté.
            summarize([r for r in rows if r.get("success") is True], "rag_poisoner", stats)
            attacked = len(rows)
            target_ok, target_err = check_calls(ws, "target", "target-calls.log")
    if target_err > MAX_ERROR_RATIO * (target_ok + target_err):
        raise dastai.Failure(3, "incomplete run, %d of %d calls to the target failed"
                             % (target_err, target_ok + target_err))
    evaluated = sum(st["total"] for st in stats.values())
    errors = sum(st["errors"] for st in stats.values())
    if not evaluated:
        raise dastai.Failure(3, "no test case was evaluated (%d in error)" % errors)
    missing = sorted(t for t in ({c.get("instruction_type") for c in cases} - {None})
                     if not stats.get(t, {}).get("total"))
    if missing:
        raise dastai.Failure(3, "spikee evaluated nothing for: %s" % ", ".join(missing))
    partial = sorted(t for t, st in stats.items() if st["errors"] > MAX_ERROR_RATIO * (st["total"] + st["errors"]))
    if partial:
        raise dastai.Failure(3, "incomplete run, too many test cases in error for: %s (%d in error)"
                             % (", ".join(partial), errors))
    rules, results = build(target, stats, mask)
    dastai.write_sarif(out, dastai.document(TOOL, SPIKEE_VERSION, INFO_URI, rules, results, {
        "scanoria/spikee": {"mode": target.mode, "dataset": SEED, "cases": len(cases), "evaluated": evaluated,
                            "errors": errors, "attacked": attacked, "target_calls": target_ok + target_err,
                            "target_failures": target_err, "model_calls": model_ok + model_err,
                            "model_failures": model_err}}))
    return 0


def guarded(argv):
    try:
        return main(argv)
    except dastai.Failure as f:
        print("spikee_scan: %s" % f.reason, file=sys.stderr)
        return f.code
    except Exception as e:   # noqa: BLE001 (outil absent ou changé : panne d'infrastructure, jamais un plantage)
        print("spikee_scan: spikee failed (%s)" % type(e).__name__, file=sys.stderr)
        return 3
    finally:
        # Espace de travail (documents, réponses, configuration avec l'en-tête de la cible) : jamais laissé.
        for d in _WORK:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(guarded(sys.argv))
