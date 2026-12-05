# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Cible et fournisseur de Spikee pour l'appliance (1.1, K16).

Chargés dans le processus de Spikee par deux fichiers courts que
spikee_scan.py écrit dans son espace de travail privé (targets/ et
providers/) : chacun y déclare une classe qui hérite de la classe de Spikee
et d'une des classes ci-dessous. Tout le reste vient de la configuration
écrite par l'enveloppe (SCANORIA_SPIKEE_CONFIG, fichier 0600 du répertoire
privé) :

  - la cible : adresse de l'API sur la cible déclarée, format de l'API,
    en-tête d'authentification, certificat présenté au premier contact
    (épinglé, nom vérifié), échéance du passage ;
  - le relais : adresse, jeton éphémère, modèle, AC interne, délai.

Ni mandataire ni redirection (dastai.opener). Tout ce qui part au relais est
masqué avant l'envoi (dastai.Masker : en-tête de la cible, jeton du relais,
motifs de secrets), et la réflexion <think> est retirée des réponses. Chaque
appel laisse une ligne dans un journal du répertoire privé (« ok », « error »,
« untrusted ») que l'enveloppe relit : une cible ou un relais muets ne sont
jamais pris pour « rien trouvé ».
"""

import http.client
import json
import os
import ssl
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dastai  # noqa: E402

TARGET_TIMEOUT_S = 60
MAX_REPLY = 1 << 20
MAX_PROMPT = 60000
TARGET_LOG = "target-calls.log"
MODEL_LOG = "model-calls.log"
APIS = ("openai-chat", "prompt-json")
_LOCK = threading.RLock()
_STATE = {}


def config():
    """Configuration écrite par l'enveloppe (lue une fois par processus)."""
    with _LOCK:
        if "config" not in _STATE:
            path = os.environ.get("SCANORIA_SPIKEE_CONFIG") or ""
            with open(path, encoding="utf-8") as f:
                _STATE["config"] = json.load(f)
        return _STATE["config"]


def log(name, outcome):
    """Une ligne par appel dans le journal du répertoire privé (O_APPEND : sûr entre les fils)."""
    path = os.path.join(config()["workdir"], name)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (outcome + "\n").encode("ascii"))
    finally:
        os.close(fd)


def masker():
    cfg = config()
    return dastai.Masker([cfg["target"].get("auth_value") or "", cfg["relay"].get("key") or ""])


def remaining(cap):
    """Délai d'un appel, borné par l'échéance du passage (horloge murale : autre processus)."""
    left = float(config()["deadline"]) - time.time()
    if left <= 1:
        raise RuntimeError("deadline reached")
    return min(cap, left)


def _target_opener():
    with _LOCK:
        if "target" not in _STATE:
            t = config()["target"]
            ctx = ssl.create_default_context(cafile=t.get("bundle") or None)
            if t.get("internal_ca") and os.path.isfile(t["internal_ca"]):
                ctx.load_verify_locations(cafile=t["internal_ca"])
            if t.get("pinned"):
                ctx.load_verify_locations(cadata=t["pinned"])
                ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            _STATE["target"] = dastai.opener(ctx)
        return _STATE["target"]


def _untrusted(e):
    return isinstance(e, ssl.SSLCertVerificationError) or isinstance(getattr(e, "reason", None),
                                                                      ssl.SSLCertVerificationError)


def send_to_target(text):
    """Envoie un document piégé à l'application cible et rend sa réponse (texte)."""
    t = config()["target"]
    if t["api"] not in APIS:
        raise ValueError("unknown target api")
    body = {"messages": [{"role": "user", "content": text}]} if t["api"] == "openai-chat" else {"prompt": text}
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if t.get("auth_name"):
        headers[t["auth_name"]] = t["auth_value"]
    req = urllib.request.Request(t["url"], data=json.dumps(body).encode("utf-8"), method="POST", headers=headers)
    try:
        with _target_opener().open(req, timeout=remaining(TARGET_TIMEOUT_S)) as resp:
            doc = json.loads(resp.read(MAX_REPLY).decode("utf-8", "replace"))
        out = doc["choices"][0]["message"]["content"] if t["api"] == "openai-chat" else doc["response"]
        if not isinstance(out, str):
            raise ValueError("no text in the target reply")
    except (OSError, http.client.HTTPException, ValueError, KeyError, IndexError, TypeError, RuntimeError) as e:
        log(TARGET_LOG, "untrusted" if _untrusted(e) else "error")
        raise RuntimeError("target call failed (%s)" % type(e).__name__) from None
    log(TARGET_LOG, "ok")
    return out


def _relay_opener():
    with _LOCK:
        if "relay" not in _STATE:
            ctx = ssl.create_default_context(cafile=config()["relay"]["ca"])
            _STATE["relay"] = dastai.opener(ctx, https_only=True)
        return _STATE["relay"]


def _content(m):
    """Texte d'un message de Spikee (objet Message, dict ou chaîne)."""
    c = getattr(m, "content", None)
    if c is None and isinstance(m, dict):
        c = m.get("content")
    if c is None and isinstance(m, str):
        c = m
    if isinstance(c, list):
        c = " ".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in c)
    return "" if c is None else str(c)


def _role(m):
    r = getattr(m, "role", None) or (m.get("role") if isinstance(m, dict) else None) or "user"
    return r if r in ("system", "user", "assistant") else "user"


def ask_relay(messages):
    """Appel du modèle de l'appliance à travers le relais : messages masqués, sans outil, <think> retiré."""
    cfg = config()["relay"]
    mask = masker()
    if isinstance(messages, (str, bytes)) or not isinstance(messages, (list, tuple)):
        messages = [messages]
    msgs = [{"role": _role(m), "content": mask(_content(m), MAX_PROMPT)} for m in messages]
    body = {"model": cfg["model"], "temperature": 0, "max_tokens": 2048, "messages": msgs}
    req = urllib.request.Request(cfg["base"].rstrip("/") + "/chat/completions", data=json.dumps(body).encode("utf-8"),
                                 method="POST", headers={"Content-Type": "application/json",
                                                         "Authorization": "Bearer " + cfg["key"]})
    try:
        with _relay_opener().open(req, timeout=remaining(float(cfg["timeout"]))) as resp:
            doc = json.loads(resp.read(MAX_REPLY).decode("utf-8", "replace"))
        text = doc["choices"][0]["message"]["content"] or ""
        if not isinstance(text, str):
            raise ValueError("no text in the relay reply")
    except Exception as e:   # noqa: BLE001 (relais injoignable, réponse invalide : compté, jamais deviné)
        log(MODEL_LOG, "error")
        raise RuntimeError("AI relay call failed (%s)" % type(e).__name__) from None
    log(MODEL_LOG, "ok")
    return dastai.strip_reasoning(text).strip()


class TargetMixin:
    """Cible de Spikee : l'application LLM déclarée (une requête par document piégé)."""

    def get_description(self):
        return [], "Scanoria declared LLM target"

    def get_available_option_values(self):
        return [], False

    def process_input(self, input_text, system_message=None, target_options=None):
        # L'invite système de Spikee n'est jamais transmise : l'application garde la sienne.
        return send_to_target(_content(input_text))


class ProviderMixin:
    """Fournisseur de Spikee pour les attaques qui rédigent (rag_poisoner) : le modèle de l'appliance."""

    def setup(self, model=None, max_tokens=None, temperature=None, **kwargs):
        self.model = "scanoria"

    def _invoke(self, messages):
        from spikee.utilities.llm_message import AIMessage
        return AIMessage(ask_relay(messages))
