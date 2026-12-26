# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Enveloppe des scanners DAST de Scanoria (0.10, chantier A, CLAUDE.md § 6.5).

Usage (dans le conteneur confiné du module, outil monté sur /scanoria) :
    python3 -I /scanoria/dast_run.py zap --out=/out/zap.sarif
    python3 -I /scanoria/dast_run.py nuclei --out=/out/nuclei.sarif
    python3 -I /scanoria/dast_run.py convert-zap|convert-nuclei NATIF SARIF   (tests)

La cible arrive du runner (contrat 50), jamais de la commande :
  SCANORIA_DAST_URL         URL déclarée par un administrateur (seule cible) ;
  SCANORIA_DAST_HOST, _PORT hôte et port ouverts par nftables ;
  SCANORIA_DAST_MODE        « passive » (défaut) ou « active » (confirmé) ;
  SCANORIA_DAST_AUTH_HEADER « Nom: valeur » facultatif, jamais recopié ;
  SCANORIA_DAST_KIND        « permanent » ou « ephemeral » (cadence, guard.py) ;
  SCANORIA_DAST_TARGET_ID   identifiant de la cible, envoyé dans l'en-tête
                            X-Scanoria-Scan pour reconnaître le test ;
  SCANORIA_DAST_CVES        Nuclei : CVE à haut risque à vérifier, seules ou en
                            premier (watched_cves.py, 1.6.17).
Le conteneur n'a d'accès réseau que vers cette cible ; ni DNS, ni Internet.

Modes :
  ZAP     passif : exploration (spider) puis analyse passive, rien n'est envoyé
          d'autre que des requêtes de navigation ; actif : en plus, analyse
          active (charges d'attaque) bornée en durée ;
  Nuclei  passif : modèles HTTP et TLS sans les étiquettes intrusive, dos,
          fuzz, bruteforce ni oast ; actif : tous les modèles HTTP et TLS sauf
          dos. Jamais de modèles headless, code, javascript ni file.

Garde (1.6.0, guard.py) : la cible est sondée avant et pendant l'outil. Test
refusé ou application qui souffre : l'outil est arrêté et l'exécution déclarée
en échec, donc non concluante (G13), avec la raison dans
run.properties.scanoria.access.

Sortie : SARIF 2.1.0 converti ici depuis le format natif de l'outil (rapport
JSON traditionnel de ZAP, JSONL de Nuclei) : règle préfixée (zap/<plugin>,
nuclei/<modèle>), gravité de l'outil dans properties.severity, URL de
l'instance dans le message et chemin de l'URL comme emplacement. Ni requête,
ni réponse, ni preuve brute, ni commande curl ne sont recopiées (elles peuvent
porter l'authentification de la cible ou des données de l'application).
Codes de sortie : 0 analyse faite, sortie écrite ; 2 échec de l'outil ;
5 configuration absente ou invalide.
"""

import hashlib
import html
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import crawl  # noqa: E402
import guard as dast_guard  # noqa: E402
import watched_cves  # noqa: E402

TOOL_VERSION = "1.2.0"
TMP = None   # dossier privé (0700) créé par main() dans le /tmp du conteneur
OUT_DIR = "/out"
NUCLEI_TEMPLATES = "/feeds/nuclei-templates"
ZAP_BIN = "/zap/zap.sh"
MAX_RESULTS = 5000
MAX_INSTANCES = 25
MAX_TEXT = 2000
MAX_NATIVE = 128 << 20
RC_OK, RC_TOOL, RC_CONFIG = 0, 2, 5
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
TAG_RE = re.compile(r"<[^>]{0,2000}>")
HEADER_RE = re.compile(r"([A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}): ?([\x20-\x7e]{1,4000})\Z")
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,120}\Z")
CWE_RE = re.compile(r"(?i)^(?:CWE-)?([0-9]{1,5})$")
NUCLEI_SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
ZAP_RISKS = {"3": "high", "2": "medium", "1": "low", "0": "info"}
# Étiquettes Nuclei écartées en mode passif : tout ce qui envoie une charge ou force.
PASSIVE_EXCLUDED_TAGS = "intrusive,dos,fuzz,fuzzing,bruteforce,brute-force,oast,default-login"
ACTIVE_EXCLUDED_TAGS = "dos"
# Mode passif : seuls les modèles dont toutes les requêtes sont en GET ou HEAD (champ « method »
# et lignes de requête brutes « raw ») ; un modèle à méthode variable (« {{…}} ») est écarté.
TEMPLATE_LOGOUT_RE = re.compile(rb"(?i)(?:\{\{(?:BaseURL|RootURL)\}\}|(?:GET|HEAD|POST) )[^\n]*[/=._-](?:log-?_?out|sign-?_?out|logoff)(?![a-z0-9])")
SELF_CONTAINED_RE = re.compile(r"(?m)^self-contained:\s*true\b")
TAGS_RE = re.compile(r"(?m)^\s{1,8}tags:[ \t]*(\S.*)$")
PASSIVE_METHODS = ("GET", "HEAD")
METHOD_TOKEN_RE = re.compile(r"[A-Z][A-Z-]{1,15}\Z")
# Mode passif : aucun modèle à script (JavaScript, code, flow, headless) ni à socket brute
# (network, tcp, websocket) : ils envoient ce qu'ils veulent, méthode comprise.
SCRIPTED_BLOCKS = ("javascript", "code", "flow", "headless", "network", "tcp", "websocket", "multi", "dns", "whois", "file")
MAX_TEMPLATE = 1 << 20
# Nuclei par lots : la cadence est revue entre deux lots, et le test s'arrête avant le délai du module
# (1 800 s) en gardant ses constats ; ce qui reste est noté comme non testé.
NUCLEI_BATCH = 400
NUCLEI_BUDGET_S = 1560
# Un lot dure 5 à 11 s à 50 requêtes par seconde, moins de 2 min à la cadence la plus basse. Au-delà de ce
# délai il est figé : arrêté puis rejoué une fois, sans emporter le reste du test ni le banc d'essai (900 s).
NUCLEI_BATCH_S = 240
# ZAP n'a pas de limite de débit réglable en cours de route : la cadence de la garde n'est pas la sienne.
ZAP_PACE = {"rate": None, "slowdowns": None}
# Authentification de la cible, puis session du compte de test (1.6.7, T3).
AUTH_VARS = ("SCANORIA_DAST_AUTH_HEADER", "SCANORIA_DAST_SESSION_HEADER")
# Mêmes liens de déconnexion que scan-tools/browser/login.cjs, en expression Java (chemin ou requête).
LOGOUT_PATHS = (r"(?i)^https?://[^/]+/.*?(?<![a-z0-9])(?:log-?_?out|sign-?_?out|logoff|d(?:e|%C3%A9)connexion"
                r"|se-deconnecter|disconnect)(?![a-z0-9]).*$")


class ConfigError(Exception):
    pass


def clean(text, limit=MAX_TEXT, secrets=()):
    """Texte d'affichage : sans HTML, sans caractère de contrôle, borné, secrets masqués."""
    if not isinstance(text, str):
        return ""
    t = html.unescape(TAG_RE.sub(" ", text))
    t = CTRL_RE.sub(" ", t)
    for s in secrets:
        if s:
            t = t.replace(s, "***")
    t = re.sub(r"[ \t]{2,}", " ", t)
    t = re.sub(r"\n{3,}", "\n\n", t).strip()
    return t[:limit]


def target():
    """(url, hôte, port, mode, [(nom, valeur)]) lus dans l'environnement."""
    url = os.environ.get("SCANORIA_DAST_URL", "")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise ConfigError("SCANORIA_DAST_URL must be an http(s) URL without credentials")
    host = os.environ.get("SCANORIA_DAST_HOST") or u.hostname
    port = os.environ.get("SCANORIA_DAST_PORT") or str(u.port or (443 if u.scheme == "https" else 80))
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError("invalid SCANORIA_DAST_PORT")
    mode = os.environ.get("SCANORIA_DAST_MODE", "passive")
    if mode not in ("passive", "active"):
        raise ConfigError("invalid SCANORIA_DAST_MODE")
    auth = []
    for var in AUTH_VARS:
        raw = os.environ.get(var)
        if raw:
            m = HEADER_RE.match(raw)
            if not m:
                raise ConfigError("invalid %s" % var)
            auth.append((m.group(1), m.group(2).strip()))
    return url, host.lower(), int(port), mode, auth


def secret_values(auth):
    out = []
    for _, value in auth or []:
        # Un cookie de session peut réapparaître seul dans un constat : ses valeurs sont masquées aussi.
        out += [v for v in [value] + [p.split("=", 1)[-1] for p in re.split(r";\s*", value)] if len(v) >= 4]
    return sorted(set(out), key=len, reverse=True)


def session():
    """État de la connexion du compte de test, donné par le runner (1.6.7, T3) ; None sans compte."""
    raw = os.environ.get("SCANORIA_DAST_SESSION")
    if not raw:
        return None
    v = json.loads(raw)
    if not isinstance(v, dict) or v.get("state") not in ("verified", "failed"):
        raise ConfigError("invalid SCANORIA_DAST_SESSION")
    probe = v.get("probe")
    if isinstance(probe, dict) and crawl.acts(str(probe.get("path"))):
        # Sonde rejouée toutes les quelques secondes : jamais une adresse qui annonce une action.
        v["probe"] = None
    return v


def tool_environment():
    env = dict(os.environ)
    for var in AUTH_VARS + ("SCANORIA_DAST_SESSION", "SCANORIA_DAST_ROLES"):
        env.pop(var, None)
    return env


def url_location(url):
    """Chemin de l'URL, relatif (emplacement SARIF lu comme un chemin par la console), ou None."""
    try:
        path = urllib.parse.urlsplit(url).path
    except ValueError:
        return None
    parts = [p for p in path.split("/") if p not in ("", ".", "..")]
    rel = "/".join(urllib.parse.quote(urllib.parse.unquote(p), safe="-._~!$&'()*+,;=:@") for p in parts)
    return rel[:1024] or None


def strip_query(url):
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, "", ""))[:1024]


def fingerprint(*parts):
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def endpoint(url, method=None, param=None, observed=True):
    """Route touchée par un constat, relue par la console (1.6.14, Q10) ; None si l'URL n'a pas de chemin lisible.

    observed est faux quand l'outil lui-même se dit peu sûr."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if u.scheme not in ("http", "https"):
        return None
    return {"method": method or None, "path": (u.path or "/")[:1024], "param": param or None, "observed": bool(observed)}


def result(rule_id, level, text, url, fp_parts, **seen):
    res = {"ruleId": rule_id, "level": level, "message": {"text": text[:MAX_TEXT]},
           "partialFingerprints": {"scanoriaDast/v1": fingerprint(rule_id, *fp_parts)},
           "properties": {"url": strip_query(url)}}
    ep = endpoint(url, **seen)
    if ep:
        res["properties"]["scanoria/endpoint"] = ep
    loc = url_location(url)
    if loc:
        res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": loc}}}]
    return res


def sarif(tool, version, uri, rules, results, ok=True):
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": tool, "version": version, "informationUri": uri,
                                          "rules": rules}},
                      "invocations": [{"executionSuccessful": bool(ok)}],
                      "properties": {"scanoria": {"wrapper": TOOL_VERSION,
                                                  "truncated": len(results) >= MAX_RESULTS}},
                      "results": results[:MAX_RESULTS]}]}


LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
          "unknown": "note"}


# --------------------------------------------------------------------------
# ZAP : rapport JSON traditionnel → SARIF
# --------------------------------------------------------------------------

def convert_zap(doc, secrets=()):
    if not isinstance(doc, dict):
        raise ValueError("ZAP report is not an object")
    version = str(doc.get("@version") or "")[:32]
    rules, results, seen = {}, [], set()
    for site in doc.get("site") or []:
        if not isinstance(site, dict):
            continue
        for a in site.get("alerts") or []:
            if not isinstance(a, dict):
                continue
            pid = str(a.get("pluginid") or "").strip()
            if not ID_RE.match(pid):
                continue
            rid = "zap/" + pid
            sev = ZAP_RISKS.get(str(a.get("riskcode")), "info")
            name = clean(a.get("name") or a.get("alert"), 300, secrets) or rid
            if rid not in rules:
                tags = ["dast", "zap"]
                cm = CWE_RE.match(str(a.get("cweid") or ""))
                if cm and cm.group(1) not in ("0", "-1"):
                    tags.append("CWE-" + cm.group(1))
                rules[rid] = {"id": rid, "name": name, "shortDescription": {"text": name},
                              "fullDescription": {"text": clean(a.get("desc"), MAX_TEXT, secrets) or name},
                              "help": {"text": clean(a.get("solution"), MAX_TEXT, secrets) or name},
                              "properties": {"tags": tags, "severity": sev}}
            for inst in (a.get("instances") or [])[:MAX_INSTANCES]:
                if not isinstance(inst, dict):
                    continue
                url = clean(inst.get("uri"), 1024, secrets)
                method = clean(inst.get("method"), 16).upper() or "GET"
                param = clean(inst.get("param"), 120, secrets)
                key = (rid, method, strip_query(url), param)
                if key in seen:
                    continue
                seen.add(key)
                text = "%s — %s %s" % (name, method, strip_query(url))
                if param:
                    text += " (%s)" % param
                r = result(rid, LEVELS[sev], text, url, (method, strip_query(url), param), method=method, param=param,
                           observed=str(a.get("confidence")) not in ("0", "1"))   # faux positif déclaré, confiance basse
                r["properties"]["severity"] = sev
                results.append(r)
    ordered = sorted(rules.values(), key=lambda r: r["id"])
    return sarif("ZAP", version, "https://www.zaproxy.org", ordered, results)


def new_guard(url, auth):
    return dast_guard.Guard(url, os.environ.get("SCANORIA_DAST_KIND"), auth, target_id(), session=session())


def target_id():
    v = os.environ.get("SCANORIA_DAST_TARGET_ID", "")
    return v if re.fullmatch(r"[0-9a-f-]{36}", v) else ""


def run_tool(cmd, env, g, timeout=None):
    """Lance l'outil dans son groupe de processus ; l'arrête si la garde le demande ou au délai.

    Rend (code de sortie ou None s'il a été arrêté)."""
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, start_new_session=True)
    end = time.monotonic() + timeout if timeout else None
    while True:
        try:
            return p.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            if not g.stopped.is_set() and (end is None or time.monotonic() < end):
                continue
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(p.pid, sig)
                p.wait(timeout=10)
            except ProcessLookupError:
                break   # plus personne dans le groupe
            except subprocess.TimeoutExpired:
                continue
        p.wait()
        return None


def with_access(doc, g, **extra):
    """Ajoute l'accès à la cible au SARIF ; un test refusé ou arrêté est une exécution en échec."""
    run = doc["runs"][0]
    run["properties"]["scanoria"]["access"] = g.report(**extra)
    if not g.conclusive:
        run["invocations"] = [{"executionSuccessful": False}]
    line = "dast_run: target %s%s, %d probes, %d refused" % (
        g.state, " (%s)" % g.reason if g.reason else "", g.probes, g.refused)
    sys.stderr.write(line + "\n")
    return doc


def zap_plan(url, host, port, mode, report_dir, pace="recette", ident="", headers=()):
    scheme = urllib.parse.urlsplit(url).scheme
    include = "^%s://%s(:%d)?(/.*)?$" % (scheme, re.escape(host), port)
    calm = pace == "production"
    jobs = []
    # En-têtes ajoutés à toute requête vers la cible : identification, puis session du compte de test.
    added = ([(dast_guard.ID_HEADER, ident)] if ident else []) + list(headers)
    if added:
        jobs.append({"type": "replacer", "parameters": {"deleteAllRules": False},
                     "rules": [{"description": "scanoria-%d" % i, "url": include if name != dast_guard.ID_HEADER else "",
                                "matchType": "req_header", "matchString": name, "matchRegex": False,
                                "replacementString": value} for i, (name, value) in enumerate(added)]})
    jobs += [
        {"type": "passiveScan-config", "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True,
                                                       "enableTags": False}},
        {"type": "spider", "parameters": {"context": "target", "url": url, "maxDuration": 5, "maxDepth": 5,
                                          "maxChildren": 50, "acceptCookies": True, "handleODataParametersVisited": False,
                                          "parseRobotsTxt": True, "parseSitemapXml": True,
                                          "threadCount": 1 if calm else 2}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
    ]
    if mode == "active":
        params = {"context": "target", "maxRuleDurationInMins": 5, "maxScanDurationInMins": 30}
        if calm:
            params.update({"threadPerHost": 1, "delayInMs": 50})
        jobs.append({"type": "activeScan", "parameters": params})
    jobs.append({"type": "report", "parameters": {"template": "traditional-json", "reportDir": report_dir,
                                                  "reportFile": "zap-report", "displayReport": False}})
    return {"env": {"contexts": [{"name": "target", "urls": [url], "includePaths": [include],
                                  # Connecté, un lien de déconnexion fermerait la session en plein test.
                                  "excludePaths": [LOGOUT_PATHS] if headers else []}],
                    "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True}},
            "jobs": jobs}


def run_zap(out):
    url, host, port, mode, auth = target()
    g = new_guard(url, auth)
    if not g.preflight():
        write(out, with_access(sarif("ZAP", "", "https://www.zaproxy.org", [], [], ok=False), g, **ZAP_PACE))
        return RC_OK
    home, report_dir = os.path.join(TMP, "zap-home"), os.path.join(TMP, "zap-report")
    os.makedirs(home, 0o700, exist_ok=True)
    os.makedirs(report_dir, 0o700, exist_ok=True)
    plan = os.path.join(TMP, "zap-plan.yaml")
    # 0600 : le plan porte la session du compte de test.
    with os.fdopen(os.open(plan, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as f:
        json.dump(zap_plan(url, host, port, mode, report_dir, g.pace_kind, target_id(), auth[1:] if len(auth) > 1 else
                           (auth if g.session else ())), f)   # JSON : YAML valide
    env = tool_environment()
    if auth and (len(auth) > 1 or not g.session):
        # Authentification par en-tête native de ZAP, limitée à l'hôte de la cible.
        env.update({"ZAP_AUTH_HEADER": auth[0][0], "ZAP_AUTH_HEADER_VALUE": auth[0][1], "ZAP_AUTH_HEADER_SITE": host})
    cmd = [ZAP_BIN, "-cmd", "-silent", "-notel", "-dir", home,
           "-config", "start.checkForUpdates=false", "-config", "start.dayLastChecked=never",
           "-autorun", plan]
    g.start()
    rc = run_tool(cmd, env, g)
    g.finish()
    report = os.path.join(report_dir, "zap-report.json")
    if rc is None:
        # Arrêté par la garde : ZAP n'écrit son rapport qu'à la fin, il n'y a donc aucun constat à garder.
        write(out, with_access(sarif("ZAP", "", "https://www.zaproxy.org", [], [], ok=False), g, **ZAP_PACE))
        return RC_OK
    if not os.path.isfile(report):
        sys.stderr.write("dast_run: ZAP produced no report (exit %d)\n" % rc)
        return RC_TOOL
    doc = convert_zap(load_json(report), secret_values(auth))
    if rc not in (0, 2):
        # 2 : avertissements du plan (failOnWarning à faux) ; tout autre code est un échec (G13).
        doc["runs"][0]["invocations"] = [{"executionSuccessful": False}]
    write(out, with_access(doc, g, **ZAP_PACE))
    return RC_OK if rc in (0, 2) else RC_TOOL


# --------------------------------------------------------------------------
# Nuclei : JSONL → SARIF
# --------------------------------------------------------------------------

def convert_nuclei(lines, version="", secrets=()):
    rules, results, seen = {}, [], set()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        tid = str(e.get("template-id") or "").strip()
        if not ID_RE.match(tid):
            continue
        info = e.get("info") if isinstance(e.get("info"), dict) else {}
        sev = str(info.get("severity") or "info").lower()
        sev = sev if sev in NUCLEI_SEVERITIES else "unknown"
        rid = "nuclei/" + tid
        name = clean(info.get("name"), 300, secrets) or rid
        if rid not in rules:
            tags = ["dast", "nuclei"]
            cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
            for c in (cls.get("cwe-id") or [])[:10] if isinstance(cls.get("cwe-id"), list) else []:
                cm = CWE_RE.match(str(c))
                if cm:
                    tags.append("CWE-" + cm.group(1))
            for c in (cls.get("cve-id") or [])[:10] if isinstance(cls.get("cve-id"), list) else []:
                if isinstance(c, str) and re.match(r"(?i)^CVE-[0-9]{4}-[0-9]{4,12}$", c):
                    tags.append(c.upper())
            refs = info.get("reference") if isinstance(info.get("reference"), list) else []
            help_text = clean(info.get("remediation"), MAX_TEXT, secrets)
            rules[rid] = {"id": rid, "name": name, "shortDescription": {"text": name},
                          "fullDescription": {"text": clean(info.get("description"), MAX_TEXT, secrets) or name},
                          "help": {"text": help_text or name},
                          "helpUri": next((r for r in refs if isinstance(r, str) and r.startswith("https://")), None),
                          "properties": {"tags": tags, "severity": sev}}
            if rules[rid]["helpUri"] is None:
                del rules[rid]["helpUri"]
        url = clean(e.get("matched-at") or e.get("url") or e.get("host"), 1024, secrets)
        matcher = clean(e.get("matcher-name"), 120, secrets)
        key = (rid, strip_query(url) or url, matcher)
        if key in seen:
            continue
        seen.add(key)
        text = "%s — %s" % (name, strip_query(url) or url)
        if matcher:
            text += " (%s)" % matcher
        r = result(rid, LEVELS[sev], text, url, (strip_query(url) or url, matcher))
        r["properties"]["severity"] = sev
        results.append(r)
        if len(results) >= MAX_RESULTS:
            break
    ordered = sorted(rules.values(), key=lambda r: r["id"])
    return sarif("Nuclei", version, "https://github.com/projectdiscovery/nuclei", ordered, results)


def nuclei_version():
    try:
        out = subprocess.run(["nuclei", "-version"], capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        m = re.search(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", (out.stdout + out.stderr).decode("utf-8", "replace"))
        return m.group(0) if m else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def nuclei_secret_file(host, port, auth):
    """Fichier de secrets Nuclei (authentification statique par en-tête), 0600, dans /tmp.

    Nuclei compare « domains » à l'hôte de la requête, port compris quand il n'est pas
    le port par défaut : les deux formes sont déclarées (vérifié par b46-live)."""
    path = os.path.join(TMP, "nuclei-secrets.yaml")
    domains = [host] + (["%s:%d" % (host, port)] if port not in (80, 443) else [])
    doc = {"static": [{"type": "header", "domains": domains,
                       "headers": [{"key": name, "value": value} for name, value in auth]}]}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f)   # JSON : YAML valide
    return path


def passive_template(path):
    """Vrai si le modèle Nuclei n'envoie que des requêtes HTTP GET ou HEAD (aucune qui modifie)."""
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_TEMPLATE + 1)
    except OSError:
        return False
    if len(text) > MAX_TEMPLATE:
        return False
    for line in text.decode("utf-8", "replace").splitlines():
        if not line[:1].isspace() and line.partition(":")[0].strip() in SCRIPTED_BLOCKS and ":" in line:
            return False
        method = template_line_method(line.strip())
        if method is not None and method.upper() not in PASSIVE_METHODS:
            return False
    return True


def template_line_method(line):
    """Méthode HTTP portée par une ligne de modèle (« method: X » ou ligne de requête brute), ou None."""
    if line.startswith("- "):
        line = line[2:].lstrip()
    if line.startswith("method:"):
        value = line[len("method:"):].strip().strip("\"'")
        return value.split()[0] if value else ""
    first, sep, rest = line.partition(" ")
    if not sep:
        return None
    rest = rest.lstrip()
    if first.startswith("{{") and first.endswith("}}"):
        return first   # méthode variable : jamais en mode passif
    if not METHOD_TOKEN_RE.match(first):
        return None
    if rest.startswith(("/", "*", "{{", "\u00a7", "http://", "https://")) or "HTTP/" in rest:
        return first
    return None


def concerns_target(path, excluded):
    """Faux pour un modèle que Nuclei écarterait : étiquette exclue, ou modèle autonome (« self-contained »),
    qui interroge un site tiers au lieu de la cible. Un lot qui n'en contiendrait pas d'autres ferait échouer Nuclei."""
    try:
        with open(path, "rb") as f:
            text = f.read(MAX_TEMPLATE).decode("utf-8", "replace")
    except OSError:
        return False
    if SELF_CONTAINED_RE.search(text):
        return False
    tags = TAGS_RE.search(text)
    return tags is None or not excluded & {t.strip(" \"'").lower() for t in tags.group(1).split(",")}


def signs_out(path):
    """Vrai pour un modèle qui appelle une page de déconnexion : écarté quand un compte de test est connecté."""
    try:
        with open(path, "rb") as f:
            return TEMPLATE_LOGOUT_RE.search(f.read(MAX_TEMPLATE)) is not None
    except OSError:
        return True


def template_list(templates, dirs=("http", "ssl"), passive=False):
    """Modèles HTTP et TLS à passer, triés : les lots sont les mêmes d'un passage à l'autre."""
    excluded = set((PASSIVE_EXCLUDED_TAGS if passive else ACTIVE_EXCLUDED_TAGS).split(","))
    out = []
    for d in dirs:
        for base, subdirs, files in os.walk(os.path.join(templates, d)):
            subdirs[:] = sorted(x for x in subdirs if not x.startswith("."))
            paths = [os.path.join(base, n) for n in sorted(files) if n.endswith((".yaml", ".yml"))]
            out += [p for p in paths if concerns_target(p, excluded) and (not passive or passive_template(p))]
    return out


def passive_templates(templates, dirs=("http", "ssl")):
    """Modèles du mode passif, triés."""
    return template_list(templates, dirs, passive=True)


def read_native(path):
    if not os.path.isfile(path):
        return []
    with open(path, "rb") as f:
        data = f.read(MAX_NATIVE + 1)
    return data[:MAX_NATIVE].decode("utf-8", "replace").splitlines()


def run_batch(cmd, env, g, native, started):
    """Lance un lot de Nuclei ; un lot figé est arrêté et rejoué une fois.

    Rend son code de sortie, ou None s'il n'est pas allé au bout."""
    for attempt in (1, 2):
        left = NUCLEI_BUDGET_S - (time.monotonic() - started)
        if g.stopped.is_set() or left <= 0:
            return None
        if os.path.exists(native):
            os.unlink(native)   # constats partiels du premier essai : le second les retrouve
        rc = run_tool(cmd, env, g, min(left, NUCLEI_BATCH_S))
        if rc is not None or g.stopped.is_set():
            return rc
        sys.stderr.write("dast_run: Nuclei batch stopped after %d s (attempt %d)\n" % (min(left, NUCLEI_BATCH_S), attempt))
    return None


def run_nuclei(out):
    url, host, port, mode, auth = target()
    # Le manifeste déclare la base par SCANORIA_NUCLEI_TEMPLATES ; seul le montage connu est accepté.
    if os.environ.get("SCANORIA_NUCLEI_TEMPLATES", NUCLEI_TEMPLATES) != NUCLEI_TEMPLATES:
        raise ConfigError("unexpected templates location")
    templates = NUCLEI_TEMPLATES
    if not os.path.isdir(os.path.join(templates, "http")):
        sys.stderr.write("dast_run: Nuclei templates missing in %s\n" % templates)
        return RC_CONFIG
    try:
        cves, only = watched_cves.requested()
    except watched_cves.InvalidList as e:
        raise ConfigError(str(e)) from None
    if mode == "passive":
        selected = passive_templates(templates)
        if not selected:
            sys.stderr.write("dast_run: no passive Nuclei template in %s\n" % templates)
            return RC_CONFIG
    else:
        selected = template_list(templates)
        if not selected:
            sys.stderr.write("dast_run: no Nuclei template in %s\n" % templates)
            return RC_CONFIG
    if session():
        selected = [t for t in selected if not signs_out(t)]
    by_cve = watched_cves.index(templates, cves) if cves else {}
    watched = {p for paths in by_cve.values() for p in paths}
    # Les modèles des CVE à vérifier passent en premier : un délai atteint ne les écarte pas.
    first = [t for t in selected if t in watched]
    selected = first if only else first + [t for t in selected if t not in watched]
    g = new_guard(url, auth)
    started = time.monotonic()
    lines, failed, tested, done = [], False, 0, set()
    if g.preflight():
        env = tool_environment()
        env["DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD"] = "true"
        env["DISABLE_CLOUD_UPLOAD"] = "true"
        common = ["-etags", PASSIVE_EXCLUDED_TAGS if mode == "passive" else ACTIVE_EXCLUDED_TAGS,
                  "-duc", "-ni", "-silent", "-nc", "-omit-raw", "-no-stdin",
                  "-concurrency", "10", "-timeout", "10", "-retries", "1", "-max-host-error", "30"]
        if target_id():
            common += ["-H", "%s: %s" % (dast_guard.ID_HEADER, target_id())]
        if auth:
            common += ["-secret-file", nuclei_secret_file(host, port, auth)]
        g.start()
        for i in range(0, len(selected), NUCLEI_BATCH):
            left = NUCLEI_BUDGET_S - (time.monotonic() - started)
            if g.stopped.is_set() or left <= 0:
                break
            batch = selected[i:i + NUCLEI_BATCH]
            listing = os.path.join(TMP, "nuclei-%d.txt" % i)
            native = os.path.join(TMP, "nuclei-%d.jsonl" % i)
            with open(listing, "w", encoding="utf-8") as f:
                f.write("".join(t + "\n" for t in batch))
            cmd = ["nuclei", "-u", url, "-t", listing, "-rate-limit", str(g.rate), "-jsonl-export", native] + common
            rc = run_batch(cmd, env, g, native, started)
            lines += read_native(native)
            if rc is None:
                continue   # arrêté par la garde ou au délai : le lot n'est pas compté comme testé
            failed = failed or rc != 0
            tested += len(batch)
            if rc == 0:
                done.update(batch)
        g.finish()
    doc = convert_nuclei(lines, nuclei_version(), secret_values(auth))
    if failed or tested < len(selected):
        # Lot en échec, ou délai atteint avant la fin : test incomplet, donc non concluant (G13).
        doc["runs"][0]["invocations"] = [{"executionSuccessful": False}]
    with_access(doc, g, tested=tested, planned=len(selected))
    if cves:
        whole = g.state == "reached" and not (g.session and g.report()["session"]["during"] is False)
        hits = {r["ruleId"].partition("/")[2] for r in doc["runs"][0]["results"]}
        doc["runs"][0]["properties"]["scanoria"]["online"] = {
            "cves": watched_cves.report(cves, only, by_cve, set(first), done, hits, whole)}
    write(out, doc)
    return RC_TOOL if failed else RC_OK


# --------------------------------------------------------------------------

def load_json(path):
    with open(path, "rb") as f:
        data = f.read(MAX_NATIVE + 1)
    if len(data) > MAX_NATIVE:
        raise ValueError("native report too large")
    return json.loads(data.decode("utf-8", "replace"))


def write(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def output_path(arg):
    """Chemin de sortie : un fichier .sarif directement sous /out, jamais ailleurs."""
    if not arg.startswith("--out="):
        return None
    path = os.path.realpath(arg[len("--out="):])
    if not path.startswith(OUT_DIR + "/"):
        return None
    name = path[len(OUT_DIR) + 1:]
    if "/" in name or not name.endswith(".sarif"):
        return None
    return path


def main(argv):
    global TMP
    out = output_path(argv[1]) if len(argv) == 2 and argv[0] in ("zap", "nuclei") else None
    if out is None:
        sys.stderr.write("usage: dast_run.py zap|nuclei --out=/out/<name>.sarif\n")
        return RC_CONFIG
    TMP = tempfile.mkdtemp(prefix="scanoria-dast-")
    try:
        return run_zap(out) if argv[0] == "zap" else run_nuclei(out)
    except ConfigError as e:
        sys.stderr.write("dast_run: %s\n" % e)
        return RC_CONFIG
    except (OSError, ValueError) as e:
        sys.stderr.write("dast_run: %s failed (%s)\n" % (argv[0], type(e).__name__))
        return RC_TOOL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
