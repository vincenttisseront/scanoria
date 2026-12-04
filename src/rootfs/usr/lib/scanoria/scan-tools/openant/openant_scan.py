# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Module openant (K12) : recherche de failles par IA d'OpenAnt (Knostic), multi-langages.

Usage (sous le pont du relais IA) :
  python3 -I /scanoria/openant_scan.py /src /out/<nom>.sarif <unités max>
  python3 -I /scanoria/openant_scan.py --convert <répertoire de sortie d'OpenAnt> /src > sortie.sarif
    (conversion seule, pour les tests)

OpenAnt découpe le code en unités (fonctions, gestionnaires HTTP…) avec ses
analyseurs (Go : go/ast ; JavaScript/TypeScript : ts-morph ; Python, C/C++,
PHP, Ruby, Rust, Swift, Zig : tree-sitter), qui lisent le code sans jamais le
compiler ni l'exécuter. Il garde les unités atteignables depuis un point
d'entrée, demande au modèle si chacune est exploitable (étape 1), puis fait
relire chaque faille par une seconde passe qui cherche à la réfuter (étape 2).

Garde-fous, en plus de ceux du runner (réseau « ai-relay » seulement, /src en
lecture seule) :
  - le modèle est celui de l'appliance, joint par le relais (adaptateur
    « openai » d'OpenAnt pointé sur OPENAI_BASE_URL, modèle SCANORIA_AI_MODEL) ;
    les clés d'autres fournisseurs sont retirées de l'environnement et seul cet
    adaptateur est installé dans l'image ;
  - aucun outil n'est proposé au modèle (le relais les retire de toute façon,
    contrat 31) : la seconde passe répond sur le code fourni ;
  - jamais de test dynamique ni de correctif automatique : ces parties de
    l'amont sont retirées de l'image, et seuls les arguments ci-dessous sont
    passés à OpenAnt (niveau « reachable », jamais « codeql ») ;
  - travail borné : une requête à la fois, unités analysées limitées
    (<unités max>), délai propre sous celui du module. À l'échéance, les
    unités déjà jugées sont gardées (« partial ») au lieu de tout perdre ;
  - agnostique du modèle : délai d'appel de l'appliance (SCANORIA_AI_TIMEOUT_S)
    au lieu des 600 s de l'amont, pas de sonde « 1 jeton » au démarrage (un
    serveur sans GPU met parfois plus d'une minute à charger le modèle),
    réponse nettoyée avant lecture (blocs <think>, clôture Markdown), longueur
    de réponse bornée.

Résultats : une règle par CWE (openant/cwe-89…, sinon openant/finding), un
résultat par faille retenue (fichier et lignes de l'unité), gravité donnée
par le modèle, confiance 1 à 10, verdict de la seconde passe dans
properties.verification. Marqués « IA » par l'appliance (contrat 32) :
informatifs et hors verdict tant qu'une personne ne les a pas confirmés.

Codes de sortie : 0 (SARIF écrit ; « partial » si l'échéance a coupé
l'analyse ou si une partie des appels a échoué), 2 (usage), 3 (relais absent,
aucun appel au modèle réussi, ou aucun code pris en charge : module
« skipped », jamais une erreur G13).
"""

import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time

VERSION = "0.1.0+9143061"
TOOL = "openant"
INFO_URI = "https://github.com/knostic/openant"
CORE = os.environ.get("SCANORIA_OPENANT_CORE") or "/opt/openant/libs/openant-core"
MAX_RESULTS = 500
MAX_TEXT = 4000
MAX_TITLE = 200
MAX_TOKENS = 8192
DEFAULT_UNITS = 25
MAX_UNITS = 400
# Délai du module (scan.timeout_s) : 3600 s ; OpenAnt est arrêté avant, pour écrire ce qui est jugé.
DEADLINE_S = 3300
# Banc d'essai (délai du banc 600 s) : étape 1 seule, sans contexte, ni enrichissement, ni seconde passe.
TESTBED_DEADLINE_S = 480
TESTBED_UNITS = 6
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩﻿]")
THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
FENCE_RE = re.compile(r"\A\s*```[A-Za-z0-9_-]*\s*\n(.*?)\n?\s*```\s*\Z", re.DOTALL)
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}")
SEVERITIES = ("critical", "high", "medium", "low")
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
KEPT_VERDICTS = ("VULNERABLE", "BYPASSABLE")
# Verdict de la seconde passe qui réfute la faille (core/reporter.py de l'amont) : écartée.
REFUTED = ("rejected", "safe", "protected", "inconclusive")
FOREIGN_KEYS = ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "GOOGLE_API_KEY", "GEMINI_API_KEY",
                "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
                "OLLAMA_HOST", "GITHUB_TOKEN", "GH_TOKEN")
PHASES = ("app_context", "llm_reach", "enhance", "analyze", "verify", "dynamic_test", "report")
OUT_DIR = os.environ.get("SCANORIA_OUT_DIR") or "/out"
CALLS = {"ok": 0, "failed": 0}


def out_path(arg):
    """Sortie reconstruite sous OUT_DIR depuis un nom validé ; None si l'argument n'est pas <OUT_DIR>/<nom>.sarif."""
    if os.path.dirname(arg) != OUT_DIR.rstrip("/"):
        return None
    m = NAME_RE.fullmatch(os.path.basename(arg))
    if not m or not m.group(0).endswith(".sarif") or m.group(0) in (".", ".."):
        return None
    path = os.path.realpath(os.path.join(OUT_DIR, m.group(0)))
    return path if os.path.dirname(path) == os.path.realpath(OUT_DIR) else None


def text(v, limit=MAX_TEXT):
    if not isinstance(v, str):
        return ""
    return CTRL_RE.sub("", v.replace("\r\n", "\n")).strip()[:limit]


def rel_path(p):
    """Chemin relatif aux sources, ou None (absolu, « .. », vide)."""
    p = text(p, 1024)
    if p.startswith("./"):
        p = p[2:]
    if not p or p.startswith("/") or "\\" in p or any(s in ("", ".", "..") for s in p.split("/")):
        return None
    return p


def as_line(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 10_000_000 else None


def ai_timeout():
    """Délai d'un appel au modèle fixé par l'appliance (SCANORIA_AI_TIMEOUT_S)."""
    try:
        return max(60, min(7200, int(os.environ.get("SCANORIA_AI_TIMEOUT_S", "3600"))))
    except ValueError:
        return 3600


def repair_text(content):
    """Réponse rendue lisible quel que soit le modèle : blocs <think> et clôture Markdown retirés."""
    if not isinstance(content, str):
        return content
    t = THINK_RE.sub("", content).strip()
    m = FENCE_RE.match(t)
    return m.group(1).strip() if m else t


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# --- Conversion ---------------------------------------------------------------------------------

def unit_index(out):
    """{(fichier, fonction): (début, fin)} et {identifiant d'unité: (fichier, début, fin)} du jeu de données."""
    by_func, by_id = {}, {}
    for name in ("dataset_enhanced.json", "dataset.json"):
        doc = read_json(os.path.join(out, name))
        units = doc.get("units") if isinstance(doc, dict) else None
        for u in units if isinstance(units, list) else []:
            if not isinstance(u, dict):
                continue
            origin = (u.get("code") or {}).get("primary_origin") if isinstance(u.get("code"), dict) else None
            if not isinstance(origin, dict):
                continue
            path = rel_path(origin.get("file_path"))
            if not path:
                continue
            span = (as_line(origin.get("start_line")), as_line(origin.get("end_line")))
            fn = text(origin.get("function_name"), 300)
            by_func.setdefault((path, fn), span)
            if isinstance(u.get("id"), str):
                by_id.setdefault(u["id"], (path, span[0], span[1]))
        if by_id:
            break
    return by_func, by_id


def cwe_of(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, str) and v.strip().upper().removeprefix("CWE-").isdigit():
        v = int(v.strip().upper().removeprefix("CWE-"))
    return v if isinstance(v, int) and 1 <= v <= 99999 else None


def severity_of(v):
    v = v.strip().lower() if isinstance(v, str) else ""
    return v if v in SEVERITIES else "medium"


def confidence_of(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 1:
        return max(1, min(10, round(v * 10)))
    return None


def finding(path, func, start, end, cwe, cwe_name, severity, confidence, description, attack, verification, explanation):
    rule = "openant/cwe-%d" % cwe if cwe else "openant/finding"
    title = text(cwe_name, MAX_TITLE) or ("CWE-%d" % cwe if cwe else "Faille probable")
    msg = title + (" (%s)" % func if func else "")
    for part in (text(description), ("Attaque : " + text(attack)) if text(attack) else "",
                 ("Seconde passe : " + text(explanation)) if text(explanation) else ""):
        if part:
            msg += "\n\n" + part
    phys = {"artifactLocation": {"uri": path}}
    if start:
        phys["region"] = {"startLine": start, **({"endLine": end} if end and end >= start else {})}
    fp = hashlib.sha256(("%s\0%s\0%s\0%s" % (rule, path, func, text(attack, 500))).encode("utf-8")).hexdigest()
    props = {"severity": severity, "tags": ["ai", "openant"], "verification": verification}
    if confidence:
        props["confidence"] = confidence
    if cwe:
        props["cwe"] = "CWE-%d" % cwe
    return rule, title, cwe, {"ruleId": rule, "level": LEVELS[severity], "message": {"text": msg[:MAX_TEXT]},
                              "partialFingerprints": {"openant/v1": fp},
                              "locations": [{"physicalLocation": phys}], "properties": props}


def from_pipeline(doc, by_func):
    """Failles du rapport final d'OpenAnt (après la seconde passe)."""
    out = []
    for f in doc.get("findings") if isinstance(doc.get("findings"), list) else []:
        if not isinstance(f, dict):
            continue
        loc = f.get("location") if isinstance(f.get("location"), dict) else {}
        path = rel_path(loc.get("file"))
        if not path:
            continue
        func = text(loc.get("function"), 300)
        start, end = by_func.get((path, func), (None, None))
        verdict = text(f.get("stage2_verdict"), 40).lower() or "unverified"
        if verdict in REFUTED:
            continue
        out.append(finding(path, func, start, end, cwe_of(f.get("cwe_id")), f.get("cwe_name"),
                           severity_of(f.get("severity")), confidence_of(f.get("confidence")),
                           f.get("description"), f.get("impact"), verdict, f.get("verification_explanation")))
    return out


def from_checkpoints(out_dir, by_id):
    """Échéance atteinte : unités déjà jugées par l'étape 1 (non relues par la seconde passe)."""
    out = []
    ck = os.path.join(out_dir, "analyze_checkpoints")
    try:
        names = sorted(n for n in os.listdir(ck) if n.endswith(".json") and not n.startswith("_"))
    except OSError:
        return out
    for n in names:
        doc = read_json(os.path.join(ck, n))
        r = doc.get("result") if isinstance(doc, dict) else None
        if not isinstance(r, dict) or text(r.get("verdict"), 40).upper() not in KEPT_VERDICTS:
            continue
        uid = r.get("unit_id") or doc.get("route_key")
        if not isinstance(uid, str) or uid not in by_id:
            continue
        path, start, end = by_id[uid]
        func = text(uid.rsplit(":", 1)[-1], 300) if ":" in uid else ""
        out.append(finding(path, func, start, end, cwe_of(r.get("cwe_id")), r.get("cwe_name"),
                           severity_of(r.get("severity")), confidence_of(r.get("confidence")),
                           r.get("reasoning"), r.get("attack_vector"), "unverified", None))
    return out


def judged(out_dir):
    """Unités jugées par l'étape 1 (points de reprise de l'analyse)."""
    try:
        return sum(1 for n in os.listdir(os.path.join(out_dir, "analyze_checkpoints"))
                   if n.endswith(".json") and not n.startswith("_"))
    except OSError:
        return 0


def convert(out_dir, complete):
    """Répertoire de sortie d'OpenAnt → (résultats, règles, unités jugées, tronqué)."""
    by_func, by_id = unit_index(out_dir)
    doc = read_json(os.path.join(out_dir, "pipeline_output.json")) if complete else None
    found = from_pipeline(doc, by_func) if isinstance(doc, dict) else from_checkpoints(out_dir, by_id)
    results, rules, seen, truncated = [], {}, set(), False
    for rule, title, cwe, res in found:
        key = res["partialFingerprints"]["openant/v1"]
        if key in seen:
            continue
        if len(results) >= MAX_RESULTS:
            truncated = True
            break
        seen.add(key)
        results.append(res)
        tags = ["security", "ai"] + (["CWE-%d" % cwe] if cwe else [])
        rules.setdefault(rule, {"id": rule, "name": title, "shortDescription": {"text": title + " (OpenAnt)"},
                                "properties": {"tags": tags}})
    return results, [rules[k] for k in sorted(rules)], judged(out_dir), truncated


def document(results, rules, props):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL, "version": VERSION, "informationUri": INFO_URI, "rules": rules}},
            "results": results,
            "properties": {"scanoria/openant": props},
        }],
    }


# --- Exécution ----------------------------------------------------------------------------------

def write_config(work):
    """Configuration d'OpenAnt : un seul fournisseur, le relais de l'appliance, pour toutes les phases."""
    model = os.environ.get("SCANORIA_AI_MODEL") or "scanoria"
    provider = {"type": "openai", "base_url": os.environ["OPENAI_BASE_URL"],
                "api_key": os.environ.get("OPENAI_API_KEY") or "scanoria"}
    cfg = {"$schema_version": 2, "default_llm": "scanoria", "llm_providers": {"relay": provider},
           "llm_configs": {"scanoria": {p: {"provider": "relay", "model": model} for p in PHASES}}}
    d = os.path.join(work, "xdg", "openant")
    os.makedirs(d, mode=0o700)
    fd = os.open(os.path.join(d, "config.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    os.environ["XDG_CONFIG_HOME"] = os.path.join(work, "xdg")


def patch_client():
    """Client OpenAI d'OpenAnt réglé pour l'appliance : délai de l'appliance, une reprise, réponses
    comptées et nettoyées, aucun outil, longueur bornée, pas de sonde au démarrage."""
    import openai  # noqa: PLC0415
    from openai.resources.chat import completions  # noqa: PLC0415
    from utilities.llm.providers import openai as adapter  # noqa: PLC0415
    init = openai.OpenAI.__init__

    def init_patched(self, *a, **kw):
        kw["timeout"] = ai_timeout()
        kw["max_retries"] = 1
        init(self, *a, **kw)
    openai.OpenAI.__init__ = init_patched
    create = completions.Completions.create

    def create_patched(self, *a, **kw):
        for k in ("tools", "tool_choice", "parallel_tool_calls", "functions", "function_call"):
            kw.pop(k, None)
        for k in ("max_tokens", "max_completion_tokens"):
            if isinstance(kw.get(k), int):
                kw[k] = min(kw[k], MAX_TOKENS)
        try:
            res = create(self, *a, **kw)
        except BaseException:
            CALLS["failed"] += 1
            raise
        CALLS["ok"] += 1
        for choice in getattr(res, "choices", None) or []:
            msg = getattr(choice, "message", None)
            if msg is not None and isinstance(getattr(msg, "content", None), str):
                msg.content = repair_text(msg.content)
        return res
    completions.Completions.create = create_patched
    adapter.OpenAIAdapter.validate = lambda self, model: None


def scan_args(src, out, units, testbed):
    args = ["scan", src, "-o", out, "--level", "reachable", "--workers", "1", "--no-report",
            "--enhance-mode", "single-shot", "--limit", str(units), "--backoff", "30"]
    if testbed:
        return args + ["--no-context", "--no-enhance"]
    return args + ["--verify"]


def run_openant(argv, log):
    """OpenAnt dans un fil du processus ; {'rc': code} quand il a fini."""
    state = {}

    def target():
        from openant.cli import build_parser  # noqa: PLC0415
        old = sys.stdout
        sys.stdout = log
        try:
            args = build_parser().parse_args(argv)
            state["rc"] = args.func(args)
        except BaseException as e:  # noqa: BLE001 (l'échec est rapporté, jamais propagé hors du fil)
            state["error"] = e.__class__.__name__
        finally:
            sys.stdout = old
    th = threading.Thread(target=target, name="openant", daemon=True)
    th.start()
    return th, state


def deadline(testbed):
    """Délai propre d'OpenAnt ; SCANORIA_OPENANT_DEADLINE_S ne peut que le raccourcir (tests)."""
    limit = TESTBED_DEADLINE_S if testbed else DEADLINE_S
    try:
        return max(1, min(limit, int(os.environ.get("SCANORIA_OPENANT_DEADLINE_S", limit))))
    except ValueError:
        return limit


def units_arg(v):
    try:
        n = int(v)
    except ValueError:
        return None
    return n if 1 <= n <= MAX_UNITS else None


def main(argv):
    if len(argv) == 4 and argv[1] == "--convert":
        results, rules, _, _ = convert(argv[2], True)
        json.dump(document(results, rules, {"version": VERSION}), sys.stdout, ensure_ascii=False, separators=(",", ":"))
        return 0
    output = out_path(argv[2]) if len(argv) == 4 else None
    units = units_arg(argv[3]) if len(argv) == 4 else None
    if output is None or units is None or not os.path.isdir(argv[1]):
        sys.stderr.write("usage: openant_scan.py <sources> /out/<nom>.sarif <unités max 1..%d>\n" % MAX_UNITS)
        return 2
    if not os.environ.get("OPENAI_BASE_URL"):
        sys.stderr.write("openant: AI relay unavailable\n")
        return 3
    for k in FOREIGN_KEYS:
        os.environ.pop(k, None)
    testbed = os.environ.get("SCANORIA_TESTBED") == "1"
    if testbed:
        units = min(units, TESTBED_UNITS)
    work = tempfile.mkdtemp(prefix="openant-")   # TMPDIR du manifeste, privé (0700)
    os.chdir(work)
    write_config(work)
    sys.path.insert(0, CORE)
    patch_client()
    out_dir = os.path.join(work, "out")
    started = time.monotonic()
    # Journal laissé ouvert jusqu'à la sortie : un fil encore actif après l'échéance y écrit.
    log = open(os.path.join(work, "openant.json"), "w", encoding="utf-8")  # noqa: SIM115
    th, state = run_openant(scan_args(argv[1], out_dir, units, testbed), log)
    th.join(deadline(testbed))
    complete = not th.is_alive()
    if complete and "error" in state:
        sys.stderr.write("openant: run failed: %s\n" % state["error"])
    if not CALLS["ok"]:
        if CALLS["failed"]:
            why = "every call to the AI relay failed"
        elif "error" in state:
            why = "OpenAnt failed before any call to the model (%s)" % state["error"]
        elif not complete:
            why = "no answer from the AI relay before the deadline"
        else:
            why = "no supported source code to analyse"
        sys.stderr.write("openant: %s\n" % why)
        sys.stderr.flush()
        # Un fil d'OpenAnt encore actif (appel en attente) ne doit pas retenir le processus.
        os._exit(3)
    results, rules, analysed, truncated = convert(out_dir, complete and state.get("rc") in (0, 1))
    props = {"version": VERSION, "units": analysed, "max_units": units, "llm_calls": dict(CALLS),
             "duration_s": int(time.monotonic() - started),
             "partial": (not complete) or bool(CALLS["failed"]) or state.get("rc") not in (0, 1)}
    if not complete:
        props["stopped"] = "deadline"
    if truncated:
        props["truncated"] = True
    tmp = output + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(document(results, rules, props), f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, output)
    sys.stderr.write("openant: %d result(s), %d unit(s), %d call(s)%s\n" % (
        len(results), analysed, CALLS["ok"], ", partial" if props["partial"] else ""))
    sys.stderr.flush()
    # Un fil d'OpenAnt encore actif (échéance) ne doit pas retenir le processus.
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
