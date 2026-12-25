# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Module xalgorix (0.10, K11, facultatif) : agent IA de test d'intrusion
Xalgorix contre l'environnement de recette éphémère déployé par la CD (J14).

Usage (sous le pont du relais IA, réseau target+ai-relay) :
  python3 -I /scanoria/xalgorix_scan.py /out/xalgorix.sarif <max_minutes>

Garde-fous, en plus de ceux du runner (cible `ephemeral` créée par la recette,
mode actif confirmé, contrat 49) :
  - l'enveloppe refuse toute cible dont SCANORIA_DAST_CREATED_VIA n'est pas
    « recette » ou dont SCANORIA_DAST_KIND n'est pas « ephemeral », et le mode
    passif : Xalgorix n'a pas de mode passif utile sans les sources publiques
    (recherche web, transparence des certificats) que le conteneur ne joint
    jamais ;
  - modèle : celui de l'appliance, à travers le relais (custom/scanoria,
    AC interne vérifiée) ; jamais un fournisseur public ;
  - aucun rappel hors bande : XALGORIX_OOB_DISABLE (les serveurs Interactsh
    publics ne sont jamais joints ; un serveur Interactsh interne à
    l'appliance n'est pas encore fourni, les failles aveugles ne sont donc pas
    confirmées) ;
  - aucune mise à jour automatique, aucun outil installé, aucun navigateur,
    aucune notification (Discord, Telegram, AgentMail) ;
  - l'en-tête d'authentification de la cible n'est **pas** transmis à
    Xalgorix : il le citerait au modèle ; l'analyse reste non authentifiée ;
  - le tableau de bord de Xalgorix n'écoute que sur 127.0.0.1 dans le
    conteneur, avec un jeton aléatoire propre à l'analyse.

Déroulé : le serveur de Xalgorix est lancé (--web), l'analyse est demandée
par son API (POST /api/scan, une cible, intensité et reconnaissance
actives), suivie (GET /api/status) jusqu'à sa fin ou au délai (POST
/api/stop), puis les constats sont lus (GET /api/findings) et convertis :
une règle par CWE (xalgorix/cwe-89…, sinon xalgorix/finding), un résultat par
constat et point d'accès, gravité de Xalgorix, étiquette de vérification
(verified, exploit-proven, needs-manual-verification), preuve et correction
bornées et masquées.

Codes de sortie : 0 (SARIF écrit), 2 (usage), 3 (cible refusée, outil ou
relais indisponible, analyse non démarrée : module « skipped », jamais une
erreur au sens de G13).
"""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dastai  # noqa: E402

TOOL = "xalgorix"
XALGORIX_VERSION = "4.6.194"
INFO_URI = "https://github.com/xalgorix/xalgorix"
BINARY = os.environ.get("SCANORIA_XALGORIX_BIN") or "/usr/local/bin/xalgorix"
_WORK = []
PORT = 9137
POLL_S = 10
START_TIMEOUT_S = 60
CWE_RE = re.compile(r"CWE-([0-9]{1,5})\Z")
SEVERITIES = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info",
              "none": "info"}
TAGS = ("verified", "exploit-proven", "needs-manual-verification")
# Proxys HTTP du projet (hors ligne) : direct seulement.
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# Banc d'essai (délai du banc 600 s) : l'agent est arrêté au bout de 7 minutes.
TESTBED_MINUTES = 7


def workdir():
    """Répertoire de travail privé (0700) sous le TMPDIR du conteneur, créé une fois."""
    if not _WORK:
        _WORK.append(tempfile.mkdtemp(prefix="xalgorix-"))
    return _WORK[0]


def parse_args(argv):
    if len(argv) != 3:
        raise dastai.Failure(2, "usage: xalgorix_scan.py <out.sarif> <max_minutes>")
    out = dastai.out_path(argv[1])
    if out is None:
        raise dastai.Failure(2, "output must be %s/<name>.sarif" % dastai.OUT_DIR)
    try:
        minutes = int(argv[2])
    except ValueError:
        raise dastai.Failure(2, "max_minutes must be an integer")
    if not 10 <= minutes <= 50:
        # Le délai du module (timeout_s 3600) couvre l'agent, le démarrage et l'arrêt.
        raise dastai.Failure(2, "max_minutes must be within 10 and 50")
    if dastai.testbed():
        minutes = TESTBED_MINUTES
    return out, minutes


def require_recette(target, env=None):
    """K11 ne vise que la recette éphémère J14, en mode actif confirmé (refus fermé)."""
    env = os.environ if env is None else env
    if env.get("SCANORIA_DAST_CREATED_VIA") != "recette" or env.get("SCANORIA_DAST_KIND") != "ephemeral":
        raise dastai.Failure(3, "Xalgorix only tests the ephemeral acceptance environment declared by the CD (J14)")
    if not target.active:
        raise dastai.Failure(3, "Xalgorix needs the confirmed active mode: passive mode would not touch the target")


def tool_environment(target, relay, token):
    return dastai.tool_env(target, relay, {
        "XALGORIX_LLM": "custom/" + relay.model, "XALGORIX_API_BASE": relay.base.rstrip("/"),
        "XALGORIX_API_KEY": relay.key, "XALGORIX_API_TOKEN": token, "XALGORIX_BIND": "127.0.0.1",
        "XALGORIX_DATA_DIR": workdir() + "/data", "XALGORIX_WORKSPACE": workdir() + "/workspace",
        "XALGORIX_NO_AUTO_UPDATE": "1", "XALGORIX_OOB_DISABLE": "true", "XALGORIX_TELEMETRY": "false",
        "XALGORIX_ALLOW_AUTO_INSTALL": "false", "XALGORIX_AUTO_INSTALL_SUDO": "false",
        "XALGORIX_DISABLE_BROWSER": "true", "XALGORIX_NOTIFY_SCAN_COMPLETE": "false",
        "XALGORIX_ALLOW_LOCAL_TARGETS": "true", "XALGORIX_TLS_SKIP_VERIFY": "true",
        "XALGORIX_USE_PROXY": "false", "XALGORIX_PROCESS_ISOLATION": "false",
        "XALGORIX_MAX_WILDCARD_SUBDOMAINS": "0", "XALGORIX_RATE_RPS": "5", "XALGORIX_RATE_BURST": "10",
        "SSL_CERT_FILE": dastai.ca_bundle(relay, workdir()),
    }, home=workdir())


class Api:
    """API du tableau de bord de Xalgorix, sur 127.0.0.1 dans le conteneur."""

    def __init__(self, token, port=PORT):
        self.base, self.token = "http://127.0.0.1:%d" % port, token   # boucle locale du conteneur seulement

    def call(self, method, path, body=None, timeout=60):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with _NO_PROXY.open(req, timeout=timeout) as r:
                raw = r.read(16 << 20)
        except urllib.error.HTTPError as e:
            raise dastai.Failure(3, "Xalgorix API %s %s answered %d" % (method, path, e.code))
        except (urllib.error.URLError, OSError):
            raise dastai.Failure(3, "Xalgorix API %s %s is unreachable" % (method, path))
        try:
            return json.loads(raw.decode("utf-8", "replace") or "null")
        except ValueError:
            raise dastai.Failure(3, "Xalgorix API %s %s did not answer JSON" % (method, path))


def wait_ready(api, proc, timeout=START_TIMEOUT_S):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise dastai.Failure(3, "Xalgorix stopped at startup (exit %d)" % proc.returncode)
        try:
            api.call("GET", "/api/version", timeout=5)
            return
        except dastai.Failure:
            time.sleep(1)
    raise dastai.Failure(3, "Xalgorix did not start within %d s" % timeout)


def run_scan(api, proc, target, minutes, sleep=time.sleep, clock=time.monotonic):
    started = api.call("POST", "/api/scan", {
        "targets": [target.url], "scan_mode": "single", "scan_intensity": "active", "recon_mode": "active",
        "name": "scanoria-" + target.target_id[:8], "severity_filter": [], "phases": []})
    if not isinstance(started, dict) or started.get("status") not in ("started", "queued", "running"):
        raise dastai.Failure(3, "Xalgorix refused the scan")
    deadline, seen_running, timed_out = clock() + minutes * 60, False, False
    while True:
        if proc.poll() is not None:
            raise dastai.Failure(3, "Xalgorix stopped during the scan (exit %d)" % proc.returncode)
        st = api.call("GET", "/api/status", timeout=30)
        running = isinstance(st, dict) and st.get("running") is True
        seen_running = seen_running or running
        if seen_running and not running:
            break
        if clock() >= deadline:
            timed_out = True
            api.call("POST", "/api/stop", {}, timeout=60)
            sleep(POLL_S)
            break
        sleep(POLL_S)
    findings = api.call("GET", "/api/findings", timeout=120)
    if not isinstance(findings, list):
        raise dastai.Failure(3, "Xalgorix findings are not a list")
    return findings, timed_out


def rule_of(f):
    m = CWE_RE.match(str(f.get("cwe_id") or "").strip().upper())
    return ("xalgorix/cwe-%s" % m.group(1)) if m else "xalgorix/finding"


def endpoint_path(target, endpoint):
    """Chemin du point d'accès sur la cible ; un autre hôte n'est jamais repris tel quel."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        return "/"
    e = endpoint.strip()
    default = (target.scheme == "https" and target.port == 443) or (target.scheme == "http" and target.port == 80)
    origins = ["%s://%s:%d" % (target.scheme, target.host, target.port)] + (
        ["%s://%s" % (target.scheme, target.host)] if default else [])
    for prefix in [target.url.rstrip("/")] + origins:
        if e.startswith(prefix):
            e = e[len(prefix):] or "/"
    if not e.startswith("/"):
        return "(hors cible)"
    return re.sub(r"[^A-Za-z0-9._~!$&'()*+,;=:@%/?-]", "", e)[:300] or "/"


def build(target, findings, mask):
    rules, results = {}, []
    for f in findings[:dastai.MAX_RESULTS]:
        if not isinstance(f, dict):
            continue
        rule_id = rule_of(f)
        severity = SEVERITIES.get(str(f.get("severity") or "").lower(), "medium")
        title = mask(f.get("title"), dastai.MAX_TITLE) or "Constat Xalgorix"
        path = endpoint_path(target, f.get("endpoint"))
        tags = [t for t in (f.get("tags") or []) if t in TAGS] if isinstance(f.get("tags"), list) else []
        rules.setdefault(rule_id, {
            "shortDescription": {"text": ("Faille %s relevée par Xalgorix" % rule_id[9:].upper())
                                 if rule_id != "xalgorix/finding" else "Constat de Xalgorix"},
            "helpUri": INFO_URI, "properties": {"tags": ["dast", "pentest", "xalgorix"]}})
        msg = "%s sur %s (%s %s)%s." % (title, target.url, mask(f.get("method"), 10) or "?", path,
                                         ", vérification : " + tags[0] if tags else "")
        cvss = f.get("cvss") if isinstance(f.get("cvss"), (int, float)) and 0 <= f.get("cvss") <= 10 else None
        props = {"scanoria/xalgorix": {"endpoint": path, "tags": tags, "cvss": cvss,
                                       "cwe": str(f.get("cwe_id") or "")[:12] or None}}
        if path.startswith("/"):
            # 1.6.14 (Q10) : déclaré par le modèle, donc une preuve seulement après confirmation par une personne.
            method = str(f.get("method") or "").upper()
            props["scanoria/endpoint"] = {"method": method if method.isalpha() and len(method) <= 16 else None,
                                          "path": path.split("?")[0], "param": None, "observed": False}
        if rule_id != "xalgorix/finding":
            props["cwe"] = rule_id[9:].upper()
        examples = [{"proof": dastai.excerpt(mask, f.get("exploitation_proof") or f.get("poc_description")),
                     "impact": dastai.excerpt(mask, f.get("impact")),
                     "remediation": dastai.excerpt(mask, f.get("remediation") or f.get("remediation_steps"))}]
        results.append(dastai.result(TOOL, target, rule_id, severity=severity, message=mask(msg), examples=examples,
                                     props=props, key=path))
    return rules, results


def main(argv):
    out, minutes = parse_args(argv)
    target = dastai.Target()
    require_recette(target)
    relay = dastai.Relay()
    mask = dastai.Masker(target.secrets() + [relay.key])
    token = secrets.token_urlsafe(32)
    mask.known.append(token)
    for d in ("data", "workspace"):
        os.makedirs(os.path.join(workdir(), d), mode=0o700, exist_ok=True)
    log = open(os.path.join(workdir(), "xalgorix.log"), "wb")
    proc = subprocess.Popen([BINARY, "--web", "--bind", "127.0.0.1", "--port", str(PORT)],
                            env=tool_environment(target, relay, token), cwd=workdir(), stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        api = Api(token)
        wait_ready(api, proc)
        findings, timed_out = run_scan(api, proc, target, minutes)
    finally:
        proc.terminate()
        try:
            proc.wait(20)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
    rules, results = build(target, findings, mask)
    dastai.write_sarif(out, dastai.document(TOOL, XALGORIX_VERSION, INFO_URI, rules, results, {
        "scanoria/xalgorix": {"mode": target.mode, "findings": len(findings), "timed_out": timed_out,
                              "max_minutes": minutes, "oob": False, "authenticated": False}}))
    return 0


def guarded(argv):
    try:
        return main(argv)
    except dastai.Failure as f:
        print("xalgorix_scan: %s" % f.reason, file=sys.stderr)
        return f.code


if __name__ == "__main__":
    sys.exit(guarded(sys.argv))
