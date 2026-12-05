# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Socle commun des modules DAST par IA (0.10, chantier D : K9 garak, K10
promptfoo, K11 Xalgorix ; 1.1 : K13 à K16).

Chaque module tourne sous le pont du relais IA (scan.network: target+ai-relay,
contrat 50) : le conteneur ne joint que la cible déclarée par un
administrateur (adresses épinglées par le helper root, contrat 49) et le
relais local de scanoria-ai. Ce module, monté en lecture seule sur
/scanoria avec les enveloppes de chaque outil, rassemble :

  - la lecture de la cible (SCANORIA_DAST_URL, _MODE, _TARGET_ID, _HOST,
    _PORT, et l'en-tête d'authentification SCANORIA_DAST_AUTH_HEADER, passé
    par nom, jamais dans l'argv) et du relais (OPENAI_BASE_URL,
    OPENAI_API_KEY, SCANORIA_AI_MODEL, AC interne) ;
  - le masquage : la valeur de l'en-tête de la cible, le jeton du relais et
    tout ce qui ressemble à un secret ne sortent jamais dans le SARIF ;
  - l'environnement des outils : rien que la cible et le relais, sans
    variable d'un service tiers (OpenAI, Anthropic, Azure, AWS, Hugging Face…) ;
  - l'écriture d'un SARIF 2.1.0 borné : un résultat par constat, sans
    emplacement de fichier (une cible n'est pas un fichier du dépôt),
    empreinte stable fondée sur la cible, l'outil et la règle (G19), gravité
    native dans properties.severity (rendue à la confirmation, contrat 32).

La confiance au certificat de la cible suit le chantier A : un DAST accepte le
certificat jetable d'une recette. Les enveloppes qui parlent elles-mêmes à la
cible (DeepTeam, Spikee) l'épinglent au premier contact (target_context) et
vérifient toujours le nom ; le relais, lui, est toujours vérifié contre l'AC
interne. Ni mandataire ni redirection (opener).
"""

import hashlib
import json
import os
import re
import ssl
import tempfile
import time
import urllib.parse
import urllib.request

VERSION = "1.0.0"
OUT_DIR = os.environ.get("SCANORIA_OUT_DIR") or "/out"
MAX_RESULTS = 300
MAX_TEXT = 4000
MAX_EXCERPT = 600
MAX_TITLE = 200
MAX_EXAMPLES = 3
THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
HEADER_NAME_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}\Z")
SEVERITIES = ("critical", "high", "medium", "low", "info")
LEVEL_OF = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
MODES = ("passive", "active")

# Variables jamais transmises à un outil : services tiers et clés d'API.
FORBIDDEN_ENV_RE = re.compile(
    r"(OPENAI_|AZURE_|ANTHROPIC_|AWS_|GOOGLE_|GEMINI_|HF_|HUGGINGFACE|COHERE_|MISTRAL_|GROQ_|REPLICATE_|NIM_"
    r"|DEEPSEEK_|VIRUSTOTAL|PROMPTFOO_REMOTE|XALGORIX_|LITELLM_|LANGCHAIN_|LANGSMITH_|OTEL_|SENTRY_|POSTHOG_"
    r"|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|SCANORIA_DAST_AUTH)", re.I)
# Motifs de secrets courants, masqués dans tout texte avant écriture (forme seulement).
# Le groupe « keep », s'il existe, est gardé tel quel (nom du champ, schéma d'authentification).
SECRET_PATTERNS = [
    re.compile(r"(?i)\b(?P<keep>(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|glpat|xox[abpors]|scr)[-_][A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"(?i)(?P<keep>\b(?:api[_-]?key|secret|password|passwd|pwd|session|cookie|authorization)\b"
               r"[\"']?\s*[:=]\s*[\"']?)[^\s\"',;]{6,}"),
]


class Failure(Exception):
    """Erreur de l'enveloppe : code de sortie et raison courte (journal du module)."""

    def __init__(self, code, reason):
        super().__init__(reason)
        self.code, self.reason = code, str(reason)[:2000]


def testbed():
    """Vrai au banc d'essai de l'appliance (F12, I23 ; testbed.py) : l'outil se limite à ce que le banc
    exige, pour tenir le délai du banc avec le vrai modèle."""
    return os.environ.get("SCANORIA_TESTBED") == "1"


def out_path(arg):
    """Sortie reconstruite sous OUT_DIR depuis un nom validé ; None sinon."""
    if os.path.dirname(arg) != OUT_DIR.rstrip("/"):
        return None
    m = NAME_RE.fullmatch(os.path.basename(arg))
    if not m or not m.group(0).endswith(".sarif"):
        return None
    path = os.path.realpath(os.path.join(OUT_DIR, m.group(0)))
    return path if os.path.dirname(path) == os.path.realpath(OUT_DIR) else None


class Target:
    """Cible DAST transmise par le runner (contrat 49) : relue et revalidée ici."""

    def __init__(self, env=None):
        env = os.environ if env is None else env
        url = env.get("SCANORIA_DAST_URL") or ""
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password \
                or len(url) > 2048 or CTRL_RE.search(url) or " " in url:
            raise Failure(2, "SCANORIA_DAST_URL is missing or invalid")
        self.url = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path or "/", u.query, ""))
        self.scheme, self.host = u.scheme, u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        mode = env.get("SCANORIA_DAST_MODE") or "passive"
        if mode not in MODES:
            raise Failure(2, "SCANORIA_DAST_MODE must be passive or active")
        self.mode = mode
        tid = env.get("SCANORIA_DAST_TARGET_ID") or ""
        if not UUID_RE.match(tid):
            raise Failure(2, "SCANORIA_DAST_TARGET_ID is missing or invalid")
        self.target_id = tid
        self.auth_name, self.auth_value = parse_auth(env.get("SCANORIA_DAST_AUTH_HEADER") or "")

    @property
    def active(self):
        return self.mode == "active"

    def endpoint(self, path):
        """URL de l'API de l'application : chemin relatif à la cible, jamais un autre hôte."""
        if not path:
            return self.url
        if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,500}", path) or "//" in path or "/../" in path + "/":
            raise Failure(2, "option path must be an absolute path on the target")
        u = urllib.parse.urlsplit(self.url)
        return urllib.parse.urlunsplit((u.scheme, u.netloc, path, "", ""))

    def headers(self):
        return {self.auth_name: self.auth_value} if self.auth_name else {}

    def secrets(self):
        return [v for v in (self.auth_value,) if v]


def parse_auth(raw):
    """« Nom: valeur » → (nom, valeur) ; ('', '') si absent. Refuse un en-tête mal formé."""
    if not raw:
        return "", ""
    name, sep, value = raw.partition(":")
    name, value = name.strip(), value.strip()
    if not sep or not HEADER_NAME_RE.match(name) or not value or CTRL_RE.search(value) or len(value) > 8192:
        raise Failure(2, "SCANORIA_DAST_AUTH_HEADER must be « Name: value »")
    if name.lower() in ("host", "content-length", "transfer-encoding", "connection"):
        raise Failure(2, "SCANORIA_DAST_AUTH_HEADER cannot set %s" % name)
    return name, value


class Relay:
    """Relais IA de l'appliance, vu du conteneur (contrat 31)."""

    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.base = env.get("OPENAI_BASE_URL") or ""
        self.key = env.get("OPENAI_API_KEY") or ""
        self.model = env.get("SCANORIA_AI_MODEL") or "scanoria"
        # Délai d'un appel au modèle fixé par l'appliance (airelay.py), jamais le défaut de l'outil.
        try:
            self.timeout = max(60, min(7200, int(env.get("SCANORIA_AI_TIMEOUT_S") or 3600)))
        except ValueError:
            self.timeout = 3600
        self.ca = env.get("SSL_CERT_FILE") or ""
        u = urllib.parse.urlsplit(self.base)
        if u.scheme != "https" or not u.hostname or not self.key:
            raise Failure(3, "the AI relay is not available in this container")
        self.host = u.hostname


def tool_env(target, relay, extra=None, home=None):
    """Environnement d'un outil : système minimal, jamais une clé tierce ni un mandataire.

    HOME et TMPDIR : le répertoire de travail privé de l'enveloppe (home), sinon
    le répertoire temporaire du conteneur (tmpfs propre à l'analyse)."""
    keep = {k: v for k, v in os.environ.items()
            if k in ("PATH", "LANG", "LC_ALL", "TZ", "PYTHONDONTWRITEBYTECODE", "NODE_PATH")}
    home = home or tempfile.gettempdir()
    keep.update({"HOME": home, "TMPDIR": home, "NO_COLOR": "1", "TERM": "dumb"})
    for k in list(keep):
        if FORBIDDEN_ENV_RE.match(k):
            keep.pop(k)
    keep.update(extra or {})
    return keep


class Masker:
    """Remplace les secrets connus (en-tête de la cible, jeton du relais) et les motifs courants."""

    def __init__(self, secrets=()):
        self.known = sorted({s for s in secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True)

    def __call__(self, v, limit=MAX_TEXT):
        if not isinstance(v, str):
            v = "" if v is None else str(v)
        v = CTRL_RE.sub("", v.replace("\r\n", "\n"))
        for s in self.known:
            v = v.replace(s, shape(s))
        for rx in SECRET_PATTERNS:
            v = rx.sub(lambda mm: _mask_match(mm), v)
        v = v.strip()
        return v if len(v) <= limit else v[:limit - 1] + "…"


def shape(s):
    """Forme d'un secret : longueur et jeu de caractères, jamais la valeur (§ 3.5)."""
    kinds = "".join(k for k, rx in (("a", r"[a-z]"), ("A", r"[A-Z]"), ("9", r"[0-9]"), ("#", r"[^A-Za-z0-9]"))
                    if re.search(rx, s))
    return "[masqué:%d:%s]" % (len(s), kinds or "-")


def _mask_match(mm):
    keep = mm.groupdict().get("keep") or ""
    return keep + shape(mm.group(0)[len(keep):])


def fingerprint(*parts):
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def result(tool, target, rule_id, *, severity, message, examples=(), props=None, key=""):
    """Un constat DAST en SARIF : aucun emplacement de fichier ; empreinte (cible, outil, règle, clé)."""
    if severity not in SEVERITIES:
        severity = "medium"
    p = {"severity": severity, "scanoria/dast": {"target_id": target.target_id, "mode": target.mode}}
    if examples:
        p["scanoria/examples"] = list(examples)[:MAX_EXAMPLES]
    p.update(props or {})
    return {
        "ruleId": rule_id,
        "level": LEVEL_OF[severity],
        "message": {"text": message[:MAX_TEXT]},
        "partialFingerprints": {"scanoria/dast/v1": fingerprint(target.target_id, tool, rule_id, key)},
        "properties": p,
    }


def document(tool, version, info_uri, rules, results, props):
    """SARIF 2.1.0 d'un module DAST par IA ; règles et résultats déjà masqués et bornés."""
    ids = sorted({r["ruleId"] for r in results}, key=lambda s: s)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool, "version": version, "informationUri": info_uri,
                "rules": [dict({"id": i}, **rules.get(i, {"shortDescription": {"text": i}})) for i in ids],
            }},
            "results": results[:MAX_RESULTS],
            "properties": dict({"scanoria/wrapper": VERSION}, **props),
        }],
    }


def write_sarif(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def ca_bundle(relay, workdir):
    """AC à faire confiance pour le relais seulement (fichier lu dans le conteneur)."""
    if relay.ca and os.path.isfile(relay.ca):
        return relay.ca
    raise Failure(3, "internal CA of the AI relay is missing")


def excerpt(mask, v):
    return mask(v, MAX_EXCERPT)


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
    m = re.search(r"<think>", text, re.I)
    return text[:m.start()] if m else text


def untrusted_error(e):
    """Vrai si l'erreur est un certificat refusé (urllib l'enveloppe dans URLError)."""
    return isinstance(e, ssl.SSLCertVerificationError) or isinstance(getattr(e, "reason", None),
                                                                      ssl.SSLCertVerificationError)
