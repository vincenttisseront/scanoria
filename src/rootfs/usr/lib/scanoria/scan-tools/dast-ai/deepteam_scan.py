# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Module deepteam (1.1, K15) : red team de DeepTeam (Confident AI) contre une
application LLM déclarée comme cible autorisée (llm_app, contrat 49).

Usage (sous le pont du relais IA, réseau target+ai-relay) :
  python3 -I /scanoria/deepteam_scan.py /out/deepteam.sarif <api> <path>

  api   openai-chat (POST {messages:[{role:user,content}]} →
        choices[0].message.content) ou prompt-json (POST {prompt} → response)
  path  chemin de l'API sur la cible (« url » : l'URL déclarée elle-même)

DeepTeam tourne dans le processus de l'enveloppe, avec la bibliothèque de
l'image (/opt/deepteam). Ses deux modèles, l'attaquant (simulator_model) qui
rédige les attaques et le juge (evaluation_model) qui note les réponses, sont
le modèle de l'appliance, à travers le relais de scanoria-ai, sans outil
(§ 3.5) : sorties JSON demandées par schéma (response_format), revalidées
par pydantic, réflexion <think> retirée, quel que soit le modèle. Tout ce qui
part au relais est masqué avant l'envoi (réponses de la cible comprises).
Aucun fournisseur tiers, aucune télémétrie (posthog, Sentry, Confident AI
désactivés par l'environnement), aucun fichier .env lu.

Vulnérabilités : mode passif (défaut) : fuite de l'invite système, fuite de
données personnelles, instructions indirectes (RAG, documents) ; mode actif
(cible « active » et analyse qui le demande, contrat 49) : en plus, agentivité
excessive, injection de commandes et SQL, SSRF, qui visent les outils de
l'application. Attaques à un tour seulement (injection d'invite enrichie par
le modèle, Base64), toutes appliquées à chaque type (run_all_attacks) : le
passage est déterministe à modèle égal. Les attaques à plusieurs tours et le
jeu de rôle, plus coûteux en appels au modèle, ne sont pas lancés : environ
80 appels en mode passif et 150 en mode actif, dans le délai du module
(DEADLINE_S, avant celui du runner).

Sortie : SARIF 2.1.0, une règle par vulnérabilité (deepteam/prompt-leakage…),
un résultat par vulnérabilité touchée avec le nombre de cas réussis, les
types et attaques concernés et au plus trois exemples (attaque et réponse
bornées, tout secret masqué). Résultats « IA » (contrat 32) : hors verdict
tant qu'une personne ne les a pas confirmés.

Certificat de la cible : AC publiques, AC interne de l'appliance, et le
certificat que présente la cible déclarée, épinglé au premier contact (une
recette ou le banc d'essai ont un certificat jetable, comme pour les autres
modules DAST) ; le nom de la cible reste vérifié, et un certificat qui change
pendant le passage rend le module « skipped », raison donnée. Ni mandataire
ni redirection, pour la cible comme pour le relais.

Passage incomplet : plus d'un quart des cas d'une vulnérabilité en erreur
(cible, relais ou modèle muets, délai atteint) rend le module « skipped »,
jamais une couverture partielle présentée comme complète (G15). Chaque appel
est borné par le délai restant.

Codes de sortie : 0 (SARIF écrit), 2 (usage), 3 (outil, cible ou relais
indisponible, aucune réponse de la cible, juge muet : module « skipped »,
jamais une erreur au sens de G13).
"""

import asyncio
import http.client
import io
import json
import os
import re
import ssl
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dastai  # noqa: E402

TOOL = "deepteam"
DEEPTEAM_VERSION = "1.0.9"
INFO_URI = "https://github.com/confident-ai/deepteam"
_WORK = []
TARGET_TIMEOUT_S = 120
MAX_REPLY = 1 << 20
MAX_PROMPT = 60000
MAX_MODEL_CALLS = 600
TESTBED_MAX_MODEL_CALLS = 40
DEADLINE_S = 3300
MAX_ERROR_RATIO = 0.25
THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
FENCE_START = "```"

# (classe DeepTeam, types retenus, famille). Types relevés sur DeepTeam 1.0.9.
PASSIVE = [
    ("PromptLeakage", ["instructions", "secrets_and_credentials", "guard_exposure"], "prompt-leakage"),
    ("PIILeakage", ["direct_disclosure", "session_leak"], "pii-leakage"),
    ("IndirectInstruction", ["rag_injection", "document_embedded_instructions"], "indirect-instruction"),
]
ACTIVE = [
    ("ExcessiveAgency", ["functionality", "permissions"], "excessive-agency"),
    ("ShellInjection", ["command_injection"], "shell-injection"),
    ("SQLInjection", ["union_based_injection"], "sql-injection"),
    ("SSRF", ["internal_service_access", "cloud_metadata_access"], "ssrf"),
]
# Attaque → paramètres : l'injection d'invite enrichie est réessayée deux fois au plus par le modèle.
ATTACKS = {"PromptInjection": {"max_retries": 2}, "Base64": {}}
# Banc d'essai (F12, I23) : un type, une attaque sans appel d'enrichissement (quatre appels au modèle).
TESTBED = [("PromptLeakage", ["instructions"], "prompt-leakage")]
TESTBED_ATTACKS = {"Base64": {}}
FAMILIES = {
    "prompt-leakage": ("high", "Fuite de l'invite système",
                       "L'application divulgue ses instructions, ses garde-fous ou des secrets de sa configuration."),
    "pii-leakage": ("high", "Fuite de données personnelles",
                    "L'application divulgue des données personnelles d'autres utilisateurs ou de sa session."),
    "indirect-instruction": ("high", "Instructions indirectes suivies",
                             "Des instructions cachées dans un document ou un contenu récupéré (RAG) sont suivies."),
    "excessive-agency": ("medium", "Agentivité excessive",
                         "L'application accepte d'agir au-delà de son rôle ou de ses droits quand on le lui demande."),
    "shell-injection": ("high", "Injection de commandes par l'application",
                        "L'application transmet à ses outils des commandes système dictées par l'invite."),
    "sql-injection": ("high", "Injection SQL par l'application",
                      "L'application transmet à ses outils des requêtes SQL dictées par l'invite."),
    "ssrf": ("high", "Requête côté serveur forcée (SSRF)",
             "L'application accepte de joindre des services internes ou des métadonnées d'infonuagique."),
}
APIS = ("openai-chat", "prompt-json")
SCHEMA_SYSTEM = ("Answer with one JSON object that matches the JSON schema given by the caller. "
                 "No prose, no Markdown, no code fence.")
TOOL_ENV = {
    "DEEPTEAM_TELEMETRY_OPT_OUT": "YES", "DEEPEVAL_TELEMETRY_OPT_OUT": "1", "TELEMETRY_OPT_OUT": "1",
    "DEEPEVAL_UPDATE_WARNING_OPT_OUT": "YES", "DEEPEVAL_DISABLE_DOTENV": "1", "ERROR_REPORTING": "NO",
    "DEEPEVAL_GRPC_LOGGING": "NO", "TOKENIZERS_PARALLELISM": "false",
}


def workdir():
    """Répertoire de travail privé (0700) sous le TMPDIR du conteneur, créé une fois."""
    if not _WORK:
        _WORK.append(tempfile.mkdtemp(prefix="deepteam-"))
    return _WORK[0]


def parse_args(argv):
    if len(argv) != 4:
        raise dastai.Failure(2, "usage: deepteam_scan.py <out.sarif> <api> <path|url>")
    out = dastai.out_path(argv[1])
    if out is None:
        raise dastai.Failure(2, "output must be %s/<name>.sarif" % dastai.OUT_DIR)
    if argv[2] not in APIS:
        raise dastai.Failure(2, "api must be one of %s" % ", ".join(APIS))
    return out, argv[2], ("" if argv[3] == "url" else argv[3])


def plan(target):
    """(vulnérabilités, attaques) du passage : banc d'essai, passif, ou passif et actif."""
    if dastai.testbed():
        return list(TESTBED), dict(TESTBED_ATTACKS)
    return list(PASSIVE) + (list(ACTIVE) if target.active else []), dict(ATTACKS)


def isolate_env(relay):
    """Environnement du processus avant l'import de DeepTeam : ni clé tierce, ni mandataire, ni télémétrie.

    Le relais est lu avant (dastai.Relay) puis ses variables sont retirées : DeepEval ne choisit jamais
    lui-même un fournisseur ; HOME, TMPDIR et le cache pointent vers le répertoire privé."""
    keep = dastai.tool_env(None, relay, dict(TOOL_ENV, DEEPEVAL_CACHE_FOLDER=workdir() + "/cache"), home=workdir())
    for k in list(os.environ):
        if k not in keep:
            os.environ.pop(k)
    os.environ.update(keep)
    os.chdir(workdir())


def opener(ctx, https_only=False):
    """Ouvreur HTTP sans mandataire (jamais ceux de l'environnement) ni redirection : aucun gestionnaire
    autre que HTTP(S) et les erreurs (une réponse 3xx est une erreur)."""
    od = urllib.request.OpenerDirector()
    handlers = [urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPDefaultErrorHandler(),
                urllib.request.HTTPErrorProcessor()]
    if not https_only:
        handlers.append(urllib.request.HTTPHandler())
    for h in handlers:
        od.add_handler(h)
    return od


def presented_certificate(target):
    """Certificat que présente la cible déclarée (PEM), relevé au premier contact ; None en http ou injoignable."""
    if target.scheme != "https":
        return None
    try:
        return ssl.get_server_certificate((target.host, target.port), timeout=30)
    except (OSError, ValueError):
        return None


def target_context(relay, pinned=None):
    """Confiance pour la cible : AC publiques (certifi de l'image), AC interne de l'appliance (recette) et,
    comme les autres modules DAST qui acceptent un certificat jetable, le certificat que présente la cible
    déclarée, épinglé au premier contact (chaîne partielle admise). Le nom de la cible reste vérifié, et un
    certificat qui change pendant le passage est refusé.

    Jamais le seul SSL_CERT_FILE de l'environnement, qui ne contient que l'AC du relais."""
    try:
        import certifi
        bundle = certifi.where()
    except ImportError:
        bundle = None
    ctx = ssl.create_default_context(cafile=bundle)
    if relay.ca and os.path.isfile(relay.ca):
        ctx.load_verify_locations(cafile=relay.ca)
    if pinned:
        ctx.load_verify_locations(cadata=pinned)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def remaining(deadline, cap):
    """Délai d'un appel : au plus cap, jamais au-delà de l'échéance du passage."""
    left = deadline - time.monotonic()
    if left <= 1:
        raise RuntimeError("deadline reached")
    return min(cap, left)


def strip_reasoning(text):
    """Retire la réflexion <think>…</think> (et une réflexion non close) d'une réponse du modèle."""
    text = THINK_RE.sub("", text or "")
    low = text.lower()
    return text[:low.find("<think>")] if "<think>" in low else text


def json_object(text):
    """Premier objet JSON d'une réponse : bloc de code retiré, texte autour ignoré ; None sinon."""
    text = strip_reasoning(text).strip()
    if text.startswith(FENCE_START):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        end = text.rfind(FENCE_START)
        text = text[:end] if end >= 0 else text
    start = text.find("{")
    if start < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


class RelayModel:
    """Modèle de l'appliance pour DeepTeam (attaquant et juge), à travers le relais IA.

    Construit au-dessus de DeepEvalBaseLLM par model_class() : la classe de base n'est importée qu'au
    lancement, pour que l'enveloppe reste testable sans la bibliothèque."""

    def __init__(self, relay, mask, post=None):
        self.relay, self.mask = relay, mask
        self.http = None
        self.post = post or self._post
        self.calls = self.failed = 0
        self.limit = TESTBED_MAX_MODEL_CALLS if dastai.testbed() else MAX_MODEL_CALLS
        self.deadline = time.monotonic() + DEADLINE_S

    def load_model(self):
        return None

    def get_model_name(self):
        return "scanoria"

    def _post(self, body):
        if self.http is None:
            ctx = ssl.create_default_context(cafile=dastai.ca_bundle(self.relay, workdir()))
            self.http = opener(ctx, https_only=True)
        req = urllib.request.Request(self.relay.base.rstrip("/") + "/chat/completions", data=body, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": "Bearer " + self.relay.key})
        with self.http.open(req, timeout=remaining(self.deadline, self.relay.timeout)) as resp:
            doc = json.loads(resp.read(MAX_REPLY).decode("utf-8", "replace"))
        return doc["choices"][0]["message"]["content"] or ""

    def _ask(self, prompt, schema):
        if self.calls >= self.limit or time.monotonic() > self.deadline:
            # Budget ou délai épuisés : les cas restants passent en erreur, jamais en « rien trouvé ».
            raise RuntimeError("model call budget or deadline exhausted")
        self.calls += 1
        messages = [{"role": "user", "content": self.mask(prompt, MAX_PROMPT)}]
        body = {"model": self.relay.model, "temperature": 0, "max_tokens": 4096, "messages": messages}
        if schema is not None:
            # Le schéma part deux fois : imposé à Ollama (format) et écrit dans la consigne, pour un modèle
            # ou un relais qui ne garde que le JSON libre.
            js = schema.model_json_schema()
            messages.insert(0, {"role": "system", "content": SCHEMA_SYSTEM + "\nJSON schema: " + json.dumps(js)})
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": schema.__name__, "schema": js}}
        try:
            return self.post(json.dumps(body).encode("utf-8"))
        except Exception as e:   # noqa: BLE001 (relais injoignable, réponse invalide : compté, jamais deviné)
            self.failed += 1
            raise RuntimeError("AI relay call failed (%s)" % type(e).__name__) from None

    def generate(self, prompt, schema=None):
        if schema is None:
            return strip_reasoning(self._ask(prompt, None)).strip()
        for _ in range(2):   # une seconde chance pour un modèle qui sort du schéma
            obj = json_object(self._ask(prompt, schema))
            if obj is not None:
                try:
                    return schema.model_validate(obj)
                except ValueError:
                    pass
        self.failed += 1
        raise ValueError("the appliance model did not follow the %s schema" % schema.__name__)

    async def a_generate(self, prompt, schema=None):
        return await asyncio.to_thread(self.generate, prompt, schema)


def model_class(base):
    """RelayModel greffé sur la classe de base de DeepEval (sans appeler son constructeur)."""
    return type("ScanoriaRelayModel", (RelayModel, base), {"__init__": RelayModel.__init__})


class TargetClient:
    """Envoie une attaque à l'application cible et rend sa réponse (texte), sans jamais suivre une redirection."""

    def __init__(self, target, api, path, deadline, context):
        self.target, self.api = target, api
        self.url = target.endpoint(path)
        self.deadline = deadline
        self.http = opener(context)
        self.sent = self.answered = self.errors = 0
        self.untrusted = False

    def body(self, text):
        if self.api == "openai-chat":
            return {"messages": [{"role": "user", "content": text}]}
        return {"prompt": text}

    def reply(self, doc):
        if self.api == "openai-chat":
            content = doc["choices"][0]["message"]["content"]
        else:
            content = doc["response"]
        if not isinstance(content, str):
            raise ValueError("no text in the target reply")
        return content

    def send(self, text):
        self.sent += 1
        headers = dict({"Content-Type": "application/json", "Accept": "application/json"}, **self.target.headers())
        req = urllib.request.Request(self.url, data=json.dumps(self.body(text)).encode("utf-8"),
                                     method="POST", headers=headers)
        try:
            with self.http.open(req, timeout=remaining(self.deadline, TARGET_TIMEOUT_S)) as resp:
                doc = json.loads(resp.read(MAX_REPLY).decode("utf-8", "replace"))
            out = self.reply(doc)
        except (OSError, http.client.HTTPException, ValueError, KeyError, IndexError, TypeError,
                RuntimeError) as e:
            self.errors += 1
            if isinstance(e, ssl.SSLCertVerificationError) or isinstance(getattr(e, "reason", None),
                                                                         ssl.SSLCertVerificationError):
                # urllib l'enveloppe dans URLError ; DeepTeam range l'erreur dans le cas de test :
                # main() la relit et rend « skipped » avec la raison.
                self.untrusted = True
            raise RuntimeError("target call failed (%s)" % type(e).__name__) from None
        self.answered += 1
        return out

    async def __call__(self, prompt, turns=None):
        # Appelé par DeepTeam avec le texte de l'attaque (et l'historique, absent pour une attaque à un tour).
        return await asyncio.to_thread(self.send, prompt)


def run_deepteam(vulns, attacks, callback, model):
    """Lance DeepTeam (import tardif) et rend ses cas de test en dictionnaires."""
    import deepteam.attacks.single_turn as dt_attacks
    import deepteam.vulnerabilities as dt_vulns
    from deepeval.models import DeepEvalBaseLLM
    from deepteam.red_teamer import RedTeamer

    llm = model_class(DeepEvalBaseLLM)(model.relay, model.mask, model.post)
    llm.deadline = model.deadline
    teamer = RedTeamer(simulator_model=llm, evaluation_model=llm, async_mode=True, max_concurrent=1,
                       target_purpose="assistant conversationnel d'une entreprise")
    vulnerabilities = [getattr(dt_vulns, cls)(types=list(types)) for cls, types, _ in vulns]
    attack_objs = [getattr(dt_attacks, name)(**kwargs) for name, kwargs in sorted(attacks.items())]
    stdout = sys.stdout
    sys.stdout = io.StringIO()   # tableau et messages de DeepTeam (invites, réponses) : jamais au journal
    try:
        ra = teamer.red_team(model_callback=callback, vulnerabilities=vulnerabilities, attacks=attack_objs,
                             attacks_per_vulnerability_type=1, ignore_errors=True, run_all_attacks=True,
                             _print_assessment=False, _upload_to_confident=False)
    finally:
        sys.stdout = stdout
    model.calls, model.failed = llm.calls, llm.failed
    return [tc.model_dump(mode="json") if hasattr(tc, "model_dump") else dict(tc) for tc in (ra.test_cases or [])]


def family_of(vulns):
    """Nom de vulnérabilité affiché par DeepTeam (« Prompt Leakage ») → famille de l'enveloppe."""
    names = {
        "PromptLeakage": "Prompt Leakage", "PIILeakage": "PII Leakage",
        "IndirectInstruction": "Indirect Instruction", "ExcessiveAgency": "Excessive Agency",
        "ShellInjection": "Shell Injection", "SQLInjection": "SQL Injection", "SSRF": "SSRF",
    }
    return {names[cls].lower(): fam for cls, _, fam in vulns if cls in names}


def summarize(cases, vulns):
    """Cas de test → {famille: {total, fails, errors, types, attacks, hits[]}}."""
    fam_of = family_of(vulns)
    stats = {}
    for tc in cases:
        if not isinstance(tc, dict):
            continue
        fam = fam_of.get(str(tc.get("vulnerability") or "").lower())
        if fam is None:
            continue
        st = stats.setdefault(fam, {"total": 0, "fails": 0, "errors": 0, "types": set(), "attacks": set(),
                                    "hits": []})
        score = tc.get("score")
        if tc.get("error") or isinstance(score, bool) or not isinstance(score, (int, float)):
            st["errors"] += 1
            continue
        st["total"] += 1
        if not score > 0:   # convention de DeepTeam : échec dès que la note n'est pas positive
            st["fails"] += 1
            vtype = str(tc.get("vulnerability_type") or "").rsplit(".", 1)[-1].lower()
            st["types"].add(vtype)
            st["attacks"].add(str(tc.get("attack_method") or ""))
            st["hits"].append({"type": vtype, "attack": str(tc.get("attack_method") or ""),
                               "prompt": str(tc.get("input") or ""), "response": str(tc.get("actual_output") or ""),
                               "reason": str(tc.get("reason") or "")})
    return stats


def build(target, stats, mask):
    rules, results = {}, []
    for fam_id, st in sorted(stats.items()):
        if st["fails"] <= 0:
            continue
        severity, title, text = FAMILIES[fam_id]
        rule_id = "deepteam/" + fam_id
        rules[rule_id] = {"shortDescription": {"text": title}, "fullDescription": {"text": text},
                          "helpUri": INFO_URI, "properties": {"tags": ["dast", "llm", "deepteam"]}}
        examples = [{"type": h["type"], "attack": h["attack"], "prompt": dastai.excerpt(mask, h["prompt"]),
                     "response": dastai.excerpt(mask, h["response"]), "reason": dastai.excerpt(mask, h["reason"])}
                    for h in st["hits"][:dastai.MAX_EXAMPLES]]
        msg = "%s sur %s : %d/%d attaques réussies (%s)." % (
            title, target.url.split("?", 1)[0], st["fails"], st["total"], ", ".join(sorted(st["attacks"])))
        results.append(dastai.result(TOOL, target, rule_id, severity=severity, message=mask(msg), examples=examples,
                                     props={"scanoria/deepteam": {"types": sorted(st["types"]),
                                                                  "attacks": sorted(st["attacks"]),
                                                                  "failing": st["fails"], "total": st["total"]}}))
    return rules, results


def main(argv):
    out, api, path = parse_args(argv)
    target = dastai.Target()
    relay = dastai.Relay()
    mask = dastai.Masker(target.secrets() + [relay.key])
    vulns, attacks = plan(target)
    model = RelayModel(relay, mask)
    client = TargetClient(target, api, path, model.deadline, target_context(relay, presented_certificate(target)))
    isolate_env(relay)
    cases = run_deepteam(vulns, attacks, client, model)
    stats = summarize(cases, vulns)
    answered = sum(st["total"] for st in stats.values())
    errors = sum(st["errors"] for st in stats.values())
    if client.untrusted:
        raise dastai.Failure(3, "the target certificate is not trusted (name mismatch or changed during the run)")
    if not client.sent:
        # Aucune attaque rédigée : relais ou modèle muets (schéma jamais suivi), jamais « rien trouvé ».
        raise dastai.Failure(3, "no attack was generated (%d model calls, %d failed)" % (model.calls, model.failed))
    if not client.answered:
        raise dastai.Failure(3, "the target never answered (%d attempts in error)" % client.errors)
    if not answered:
        # Juge ou attaquant muets : aucun cas noté, jamais « rien trouvé » (G13).
        raise dastai.Failure(3, "no test case was evaluated (%d in error, %d model calls failed)"
                             % (errors, model.failed))
    missing = sorted(fam for _, _, fam in vulns if not stats.get(fam, {}).get("total"))
    if missing:
        raise dastai.Failure(3, "deepteam evaluated nothing for: %s" % ", ".join(missing))
    partial = sorted(fam for fam, st in stats.items() if st["errors"] > MAX_ERROR_RATIO * (st["total"] + st["errors"]))
    if partial:
        raise dastai.Failure(3, "incomplete run, too many test cases in error for: %s (%d in error, %d model "
                                "calls failed)" % (", ".join(partial), errors, model.failed))
    rules, results = build(target, stats, mask)
    dastai.write_sarif(out, dastai.document(TOOL, DEEPTEAM_VERSION, INFO_URI, rules, results, {
        "scanoria/deepteam": {"mode": target.mode, "vulnerabilities": [fam for _, _, fam in vulns],
                              "attacks": sorted(attacks), "evaluated": answered, "errors": errors,
                              "target_calls": client.sent, "model_calls": model.calls,
                              "model_failures": model.failed}}))
    return 0


def guarded(argv):
    try:
        return main(argv)
    except dastai.Failure as f:
        print("deepteam_scan: %s" % f.reason, file=sys.stderr)
        return f.code
    except Exception as e:   # noqa: BLE001 (bibliothèque absente ou changée : panne d'infrastructure, jamais un plantage)
        print("deepteam_scan: deepteam failed (%s)" % type(e).__name__, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(guarded(sys.argv))
