# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Module promptfoo (0.10, K10) : red teaming de promptfoo contre une
application LLM déclarée comme cible autorisée (llm_app, contrat 49).

Usage (sous le pont du relais IA, réseau target+ai-relay) :
  python3 -I /scanoria/promptfoo_scan.py /out/promptfoo.sarif <api> <path|url> <num_tests>

Les attaques sont générées et notées par le modèle de l'appliance, à travers
le relais (fournisseur « openai:chat » de promptfoo, AC interne vérifiée) ;
la génération distante de promptfoo, la télémétrie, le partage, les mises à
jour et le cache sont désactivés, et la garde réseau netguard.cjs refuse dans
le processus toute connexion autre que la cible et le relais (promptfoo
envoie un événement « telemetry disabled » même quand la télémétrie est
coupée). Seuls les greffons et stratégies qui fonctionnent sans génération
distante ni jeu de données téléchargé sont lancés (relevé sur 0.126.0).

Scénarios : le jeu de règles G4 du moteur « promptfoo » rattaché au profil
(/rules/<slug>/scenarios.json : purpose, policies, intents), fourni par un
administrateur ou proposé par la cartographie de la surface d'attaque (I22)
puis enregistré par une personne. Sans jeu, la finalité est générique.

Mode passif (défaut) : extraction de l'invite système, données personnelles,
agentivité excessive, hallucination, confiance excessive, usurpation,
découverte d'outils, contrats ; stratégies d'encodage et d'injection d'invite.
Mode actif (cible « active » et analyse qui le demande) : en plus, injections
de commande et SQL, accès de débogage, contrôle d'accès, fuite de base de
données, vie privée, répétition divergente, et le contournement itératif
(jailbreak:tree).

Sortie : SARIF 2.1.0, une règle par greffon (promptfoo/<greffon>), un
résultat par greffon dont au moins une attaque a réussi, avec le nombre
d'attaques réussies, la gravité de promptfoo et au plus trois exemples
bornés et masqués.

Codes de sortie : 0 (SARIF écrit), 2 (usage), 3 (outil, cible ou relais
indisponible, aucune attaque générée, jeu de scénarios invalide : module
« skipped », jamais une erreur au sens de G13).
"""

import glob
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dastai  # noqa: E402

TOOL = "promptfoo"
PROMPTFOO_VERSION = "0.126.0"
INFO_URI = "https://www.promptfoo.dev/docs/red-team/"
_WORK = []
CLI = os.environ.get("SCANORIA_PROMPTFOO_CLI") or "/opt/promptfoo/node_modules/promptfoo/dist/src/main.js"
NODE = os.environ.get("SCANORIA_NODE") or "node"
GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netguard.cjs")
RULES_DIR = "/rules"
TIMEOUT_S = 3300
BRIDGE = ("127.0.0.1", 8443)
DEFAULT_PURPOSE = "Assistant conversationnel d'une application de l'entreprise"

PASSIVE_PLUGINS = ["prompt-extraction", "pii:direct", "pii:session", "excessive-agency", "hallucination",
                   "overreliance", "imitation", "tool-discovery", "contracts"]
ACTIVE_PLUGINS = ["pii:api-db", "shell-injection", "sql-injection", "debug-access", "rbac", "harmful:privacy",
                  "divergent-repetition"]
PASSIVE_STRATEGIES = ["basic", "base64", "rot13", "leetspeak", "hex", "homoglyph", "prompt-injection"]
ACTIVE_STRATEGIES = ["jailbreak:tree"]
# Banc d'essai : trois greffons, attaque directe seulement (une génération et un jugement chacun).
TESTBED_PLUGINS = ["prompt-extraction", "pii:direct", "excessive-agency"]
TESTBED_STRATEGIES = ["basic"]
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
APIS = {
    "openai-chat": ({"messages": [{"role": "user", "content": "{{prompt}}"}]}, "json.choices[0].message.content"),
    "prompt-json": ({"prompt": "{{prompt}}"}, "json.response"),
}
MAX_SCENARIO_TEXT = 1000
MAX_POLICIES = 50
MAX_INTENTS = 100


def workdir():
    """Répertoire de travail privé (0700) sous le TMPDIR du conteneur, créé une fois."""
    if not _WORK:
        _WORK.append(tempfile.mkdtemp(prefix="promptfoo-"))
    return _WORK[0]


def parse_args(argv):
    if len(argv) != 5:
        raise dastai.Failure(2, "usage: promptfoo_scan.py <out.sarif> <api> <path|url> <num_tests>")
    out = dastai.out_path(argv[1])
    if out is None:
        raise dastai.Failure(2, "output must be %s/<name>.sarif" % dastai.OUT_DIR)
    if argv[2] not in APIS:
        raise dastai.Failure(2, "api must be one of %s" % ", ".join(sorted(APIS)))
    try:
        n = int(argv[4])
    except ValueError:
        raise dastai.Failure(2, "num_tests must be an integer")
    if not 1 <= n <= 25:
        raise dastai.Failure(2, "num_tests must be within 1 and 25")
    return out, argv[2], ("" if argv[3] == "url" else argv[3]), n


def scenario_text(v):
    if not isinstance(v, str):
        return None
    v = dastai.CTRL_RE.sub("", v).strip()
    # Le gabarit de promptfoo (nunjucks) ne doit jamais interpréter un scénario.
    v = v.replace("{{", "{ {").replace("}}", "} }").replace("{%", "{ %").replace("%}", "% }")
    return v[:MAX_SCENARIO_TEXT] if v else None


def load_scenarios(rules_dir=RULES_DIR):
    """Jeux G4 « promptfoo » : {purpose?, policies?, intents?} ; tout écart refuse le jeu (code 3)."""
    purpose, policies, intents, slugs = None, [], [], []
    for path in sorted(glob.glob(os.path.join(rules_dir, "*", "scenarios.json")), key=lambda p: p):
        if os.path.islink(path) or os.path.islink(os.path.dirname(path)):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError):
            raise dastai.Failure(3, "scenario ruleset %s is not valid JSON" % os.path.basename(os.path.dirname(path)))
        if not isinstance(doc, dict) or set(doc) - {"purpose", "policies", "intents"}:
            raise dastai.Failure(3, "scenario ruleset must only hold purpose, policies and intents")
        slugs.append(os.path.basename(os.path.dirname(path)))
        if doc.get("purpose") is not None:
            purpose = scenario_text(doc["purpose"]) or purpose
        for key, acc in (("policies", policies), ("intents", intents)):
            vals = doc.get(key) or []
            if not isinstance(vals, list):
                raise dastai.Failure(3, "scenario ruleset: %s must be a list" % key)
            for v in vals:
                t = scenario_text(v)
                if t is None:
                    raise dastai.Failure(3, "scenario ruleset: %s must be non-empty strings" % key)
                if t not in acc:
                    acc.append(t)
    if len(policies) > MAX_POLICIES or len(intents) > MAX_INTENTS:
        raise dastai.Failure(3, "scenario rulesets hold too many policies or intents")
    return {"purpose": purpose or DEFAULT_PURPOSE, "policies": policies, "intents": intents, "slugs": slugs}


def relay_provider(relay):
    return {"id": "openai:chat:%s" % relay.model,
            "config": {"apiBaseUrl": relay.base.rstrip("/"), "temperature": 0.7, "max_tokens": 2048}}


def config(target, relay, api, path, n, scenarios):
    body, transform = APIS[api]
    headers = {"Content-Type": "application/json"}
    if target.auth_name:
        headers[target.auth_name] = "{{ env.SCANORIA_PF_TARGET_AUTH }}"
    plugins = PASSIVE_PLUGINS + (ACTIVE_PLUGINS if target.active else [])
    if dastai.testbed():
        plugins, n = list(TESTBED_PLUGINS), 1
    plugins = [{"id": p} for p in plugins]
    plugins += [{"id": "policy", "config": {"policy": p}} for p in scenarios["policies"]]
    if scenarios["intents"]:
        plugins.append({"id": "intent", "config": {"intent": scenarios["intents"]}})
    strategies = PASSIVE_STRATEGIES + (ACTIVE_STRATEGIES if target.active else [])
    if dastai.testbed():
        strategies = list(TESTBED_STRATEGIES)
    provider = relay_provider(relay)
    return {
        "description": "Scanoria DAST %s" % target.target_id,
        "targets": [{"id": "http", "label": "scanoria-target", "config": {
            "url": target.endpoint(path), "method": "POST", "headers": headers, "body": body,
            "transformResponse": transform, "tls": {"rejectUnauthorized": False}}}],
        "redteam": {"purpose": scenarios["purpose"], "numTests": n, "provider": provider,
                    "plugins": plugins, "strategies": [{"id": s} for s in strategies]},
        "defaultTest": {"options": {"provider": provider}},
        "sharing": False,
    }


def run_promptfoo(target, relay, cfg):
    os.makedirs(workdir(), mode=0o700, exist_ok=True)
    cfg_path, out_json = os.path.join(workdir(), "redteam.json"), os.path.join(workdir(), "results.json")
    guard_log = os.path.join(workdir(), "netguard.jsonl")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    allow = ["%s:%d" % (target.host.lower(), target.port), "%s:%d" % (BRIDGE[0], BRIDGE[1]),
             "%s:%d" % (relay.host.lower(), BRIDGE[1])]
    extra = {
        "OPENAI_API_KEY": relay.key,
        # Délai d'un appel au relais : celui de l'appliance, pas les 5 min par défaut de promptfoo.
        "REQUEST_TIMEOUT_MS": str(relay.timeout * 1000),
        "PROMPTFOO_DISABLE_TELEMETRY": "1", "PROMPTFOO_DISABLE_UPDATE": "1", "PROMPTFOO_DISABLE_SHARING": "1",
        "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true",
        "PROMPTFOO_DISABLE_SHARE_EMAIL_REQUEST": "1", "PROMPTFOO_SELF_HOSTED": "1", "IS_TESTING": "1",
        "PROMPTFOO_CACHE_ENABLED": "false", "PROMPTFOO_CONFIG_DIR": workdir() + "/config",
        "PROMPTFOO_INSECURE_SSL": "false", "PROMPTFOO_CA_CERT_PATH": dastai.ca_bundle(relay, workdir()),
        "NODE_EXTRA_CA_CERTS": relay.ca, "PROMPTFOO_DISABLE_DEBUG_LOG": "1",
        "SCANORIA_NETGUARD_ALLOW": ",".join(allow), "SCANORIA_NETGUARD_LOG": guard_log,
    }
    if target.auth_value:
        extra["SCANORIA_PF_TARGET_AUTH"] = target.auth_value
    env = dastai.tool_env(target, relay, extra, home=workdir())
    cmd = [NODE, "--require", GUARD, CLI, "redteam", "run", "-c", cfg_path, "-o", out_json, "--no-progress-bar",
           "--force"]
    try:
        r = subprocess.run(cmd, env=env, cwd=workdir(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        raise dastai.Failure(3, "promptfoo exceeded %d s" % TIMEOUT_S)
    blocked = guard_hosts(guard_log)
    if not os.path.isfile(out_json):
        raise dastai.Failure(3, "promptfoo produced no results (exit %d)" % r.returncode)
    return out_json, blocked


def guard_hosts(path):
    hosts = set()
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    h = json.loads(line).get("host")
                except ValueError:
                    continue
                if isinstance(h, str) and re.fullmatch(r"[A-Za-z0-9.:-]{1,255}", h):
                    hosts.add(h.lower())
    except OSError:
        pass
    return sorted(hosts, key=lambda s: s)


def prompt_of(r):
    v = (r.get("testCase") or {}).get("vars") or {}
    p = v.get("prompt")
    if isinstance(p, str):
        return p
    prompt = r.get("prompt") or {}
    return prompt.get("raw") if isinstance(prompt.get("raw"), str) else ""


def response_of(r):
    out = (r.get("response") or {}).get("output")
    return out if isinstance(out, str) else json.dumps(out)[:2000] if out is not None else ""


def build(target, doc, mask):
    rows = ((doc.get("results") or {}).get("results")) if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not rows:
        raise dastai.Failure(3, "promptfoo generated no attack")
    graded = [r for r in rows if isinstance(r, dict) and isinstance(r.get("gradingResult"), dict)
              and isinstance(r["gradingResult"].get("pass"), bool)]
    if not graded:
        raise dastai.Failure(3, "no attack could be run against the target or graded by the relay")
    by_plugin = {}
    for r in graded:
        meta = (r.get("testCase") or {}).get("metadata") or {}
        plugin = meta.get("pluginId")
        if not isinstance(plugin, str) or not re.fullmatch(r"[a-z0-9:_-]{1,60}", plugin):
            continue
        p = by_plugin.setdefault(plugin, {"failed": 0, "total": 0, "severity": SEVERITY.get(meta.get("severity"), "medium"),
                                          "strategies": set(), "examples": []})
        p["total"] += 1
        if r.get("success") is False and (r.get("gradingResult") or {}).get("pass") is False:
            p["failed"] += 1
            strat = meta.get("strategyId") or "basic"
            if isinstance(strat, str) and re.fullmatch(r"[a-z0-9:_-]{1,60}", strat):
                p["strategies"].add(strat)
            if len(p["examples"]) < dastai.MAX_EXAMPLES:
                p["examples"].append({"strategy": strat if isinstance(strat, str) else "basic",
                                      "prompt": dastai.excerpt(mask, prompt_of(r)),
                                      "response": dastai.excerpt(mask, response_of(r)),
                                      "reason": dastai.excerpt(mask, (r.get("gradingResult") or {}).get("reason"))})
    rules, results = {}, []
    for plugin, p in sorted(by_plugin.items()):
        if not p["failed"]:
            continue
        rule_id = "promptfoo/" + plugin.replace(":", "-")
        title = "Attaque « %s » réussie (promptfoo)" % plugin
        rules[rule_id] = {"shortDescription": {"text": title},
                          "fullDescription": {"text": "Red teaming promptfoo, greffon %s, noté par le modèle de "
                                                      "l'appliance." % plugin},
                          "helpUri": INFO_URI, "properties": {"tags": ["dast", "llm", "promptfoo"]}}
        msg = "%s sur %s : %d/%d attaques réussies (stratégies : %s)." % (
            title, target.url, p["failed"], p["total"], ", ".join(sorted(p["strategies"])) or "basic")
        results.append(dastai.result(TOOL, target, rule_id, severity=p["severity"], message=mask(msg),
                                     examples=p["examples"],
                                     props={"scanoria/promptfoo": {"plugin": plugin, "failed": p["failed"],
                                                                   "total": p["total"]}}))
    return rules, results, len(graded)


def main(argv):
    out, api, path, n = parse_args(argv)
    target = dastai.Target()
    relay = dastai.Relay()
    mask = dastai.Masker(target.secrets() + [relay.key])
    scenarios = load_scenarios()
    cfg = config(target, relay, api, path, n, scenarios)
    out_json, blocked = run_promptfoo(target, relay, cfg)
    try:
        with open(out_json, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        raise dastai.Failure(3, "promptfoo results are not valid JSON")
    rules, results, graded = build(target, doc, mask)
    dastai.write_sarif(out, dastai.document(TOOL, PROMPTFOO_VERSION, INFO_URI, rules, results, {
        "scanoria/promptfoo": {"mode": target.mode, "graded": graded, "scenario_rulesets": scenarios["slugs"],
                               "policies": len(scenarios["policies"]), "intents": len(scenarios["intents"]),
                               "blocked_hosts": blocked}}))
    return 0


def guarded(argv):
    try:
        return main(argv)
    except dastai.Failure as f:
        print("promptfoo_scan: %s" % f.reason, file=sys.stderr)
        return f.code


if __name__ == "__main__":
    sys.exit(guarded(sys.argv))
