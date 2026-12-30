# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Contexte d'un résultat dans le code analysé (1.4.19).

Certains outils jugent une ligne sans lire celles qui l'entourent : une adresse
http:// de boucle locale, des capacités rendues après « cap_drop: ALL », une
requête SQL dont la seule partie variable est une constante du fichier. Le
runner, seul à avoir encore les sources, relit ces lignes après l'outil et note
dans la sortie SARIF :

- result.suppressions (kind « inSource ») : la ligne porte « NOSONAR », relue
  par une personne pour l'analyse de code ou d'infrastructure ;
- properties["scanoria/not-applicable"] : raison pour laquelle la règle ne
  s'applique pas ici (REASONS).

La console s'en sert pour la vue « À corriger » seulement : le verdict, lui,
compte toujours ces résultats. Les sources sont une donnée hostile : lecture
bornée, aucun lien suivi, aucun analyseur YAML ou Python ; au moindre doute, rien
n'est noté.
"""

import ipaddress
import os
import re
import stat
import time
import urllib.parse

PROP = "scanoria/not-applicable"
SANITIZED = "project-sanitizer"
REASONS = ("loopback", "reduced-capabilities", "compose-overlay", "public-web-port",
           "docker-socket-proxy", "constant-sql", "tagged-base-image", "project-sanitizer")
# Un document modifié change la clé du cache de résultats (resultcache.key_for).
VERSION = 1

# Bornes : un fichier piégé ne doit ni ralentir ni remplir le runner. Au-delà, rien n'est noté.
MAX_SOURCE = 1 << 20
MAX_TOTAL = 64 << 20
MAX_LINES = 20000
MAX_LINE = 1000
MAX_BLOCK = 60
MAX_SECONDS = 30.0

# Modules dont un résultat peut être annoté « NOSONAR » : analyse de code et d'infrastructure.
ANNOTATED_TOOLS = ("bandit", "checkov", "hadolint", "kics", "opengrep", "semgrep", "trivy")
# Annotation nue ou suivie d'une explication ; « NOSONAR python:S5527 » vise une règle de SonarQube.
NOSONAR_RE = re.compile(r"(?:#|//|--|/\*|<!--)\s*NOSONAR\b(?!\s*(?:[:(]\s*)?[a-z]+:S\d)")

HTTP_RULES = {("checkov", "CKV2_ANSIBLE_1"), ("kics", "2e8d4922-8362-4606-8c14-aa10466a1ce3")}
TLS_RULES = {("checkov", "CKV_ANSIBLE_1")}
CAPS_RULE = ("kics", "ce76b7d0-9e77-464d-b86f-c5c48e03e22d")
SECURITY_OPT_RULE = ("kics", "610e266e-6c12-4bca-9925-1ed0cd29742b")
PORTS_RULE = ("kics", "451d79dc-0588-476a-ad03-3c7f0320abb3")
SOCKET_RULES = {("kics", "d6355c88-1e8d-49e9-b2f2-f8a1ca12c75b"), ("kics", "1c1325ff-831d-43a1-973e-839ae57dfcc0")}
SQL_RULES = {("bandit", "B608"), ("opengrep", "scanoria-python-sql-format"), ("semgrep", "scanoria-python-sql-format")}
BASE_IMAGE_RULE = ("checkov", "CKV_DOCKER_7")

# Capacités qu'un conteneur a déjà sans aucun réglage : en rendre quelques-unes après
# « cap_drop: ALL » donne moins de droits que le réglage par défaut.
DEFAULT_CAPS = frozenset("""AUDIT_WRITE CHOWN DAC_OVERRIDE FOWNER FSETID KILL MKNOD NET_BIND_SERVICE NET_RAW
SETFCAP SETGID SETPCAP SETUID SYS_CHROOT""".split())
# Mandataires dont le seul rôle est de filtrer l'API de Docker.
SOCKET_PROXIES = ("tecnativa/docker-socket-proxy", "ghcr.io/tecnativa/docker-socket-proxy",
                  "lscr.io/linuxserver/socket-proxy", "linuxserver/socket-proxy")
COMPOSE_BASES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")

URL_RE = re.compile(r"""^\s*(?:-\s+)?["']?url["']?\s*:\s*["']?(\S.*)""")
KEY_RE = re.compile(r"""^( *)(["']?)([A-Za-z0-9._-]+)\2 *:(?: (.*))?$""")


def relative(uri):
    """Chemin d'un résultat, en morceaux relatifs à la racine analysée ; None si illisible."""
    if not isinstance(uri, str) or not uri:
        return None
    rel = urllib.parse.unquote(uri.split("?", 1)[0].split("#", 1)[0])
    for prefix in ("file://", "/src/"):
        if rel.startswith(prefix):
            rel = rel[len(prefix):]
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or ".." in parts or "\0" in rel:
        return None
    return parts


class Sources:
    """Lignes des fichiers analysés, lues une fois ; None pour un fichier absent, trop gros ou lié.
    Une ligne trop longue est lue vide. Ce qui en est déduit est gardé avec le fichier."""

    def __init__(self, root):
        self.root = root
        self.files = {}
        self.parsed = {}
        self.left = MAX_TOTAL

    def lines(self, parts):
        key = "/".join(parts)
        if key not in self.files:
            self.files[key] = self._read(parts)
        return self.files[key]

    def once(self, parts, what, compute):
        key = ("/".join(parts), what)
        if key not in self.parsed:
            self.parsed[key] = compute()
        return self.parsed[key]

    def services(self, parts):
        lines = self.lines(parts)
        return self.once(parts, "services", lambda: services(lines)) if lines else {}

    def _read(self, parts):
        cur = self.root
        if self.left <= 0:
            return None
        try:
            for i, part in enumerate(parts):
                cur = os.path.join(cur, part)
                mode = os.lstat(cur).st_mode
                if not (stat.S_ISREG(mode) if i == len(parts) - 1 else stat.S_ISDIR(mode)):
                    return None
            fd = os.open(cur, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as f:
                data = f.read(MAX_SOURCE + 1)
        except (OSError, ValueError):
            return None
        self.left -= len(data)
        if len(data) > MAX_SOURCE or data.count(b"\n") > MAX_LINES:
            return None
        lines = data.decode("utf-8", "replace").replace("\r\n", "\n").split("\n")
        return [t if len(t) <= MAX_LINE else "" for t in lines]


def _indent(text):
    return len(text) - len(text.lstrip(" "))


def _blank(text):
    s = text.strip()
    return not s or s.startswith("#")


def _uncomment(value):
    return re.sub(r"(?:^|(?<=\s))#.*$", "", value)


def _scalar(value):
    """Valeur YAML simple, sans commentaire ni guillemets."""
    v = _uncomment(value or "").strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" else v


# -- Ansible ---------------------------------------------------------------

def _task(lines, n):
    """Lignes de la tâche qui commence à la ligne n (« - name: … »), ou la seule ligne n."""
    if not lines[n].lstrip(" ").startswith("- "):
        return [lines[n]]
    base, out = _indent(lines[n]), [lines[n]]
    for text in lines[n + 1:n + MAX_BLOCK]:
        if not _blank(text) and _indent(text) <= base:
            break
        out.append(text)
    return out


def _relevant(rule, lines, n):
    """Lignes que la règle juge : c'est là que se lit une annotation."""
    if rule in HTTP_RULES:
        return [t for t in _task(lines, n) if URL_RE.match(t)]
    if rule in TLS_RULES:
        return [t for t in _task(lines, n) if re.match(r"\s*validate_certs\s*:", t)]
    return [lines[n]]


def _is_loopback(value):
    """Adresse http:// de la machine elle-même. Seul le port peut être une variable Ansible."""
    url = re.split(r"[\s\"']", re.sub(r":\{\{[^{}@/]*\}\}", ":1", value), maxsplit=1)[0]
    try:
        parts = urllib.parse.urlsplit(url)
        host, _ = parts.hostname or "", parts.port    # port illisible : ValueError
        if parts.scheme != "http" or "@" in parts.netloc or "\\" in url:
            return False
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _loopback(rule, lines, n):
    urls = _relevant(rule, lines, n)
    return len(urls) > 0 and all(_is_loopback(URL_RE.match(t).group(1)) for t in urls)


# -- Compose ---------------------------------------------------------------

def services(lines):
    """Services d'un fichier Compose : {nom: (première ligne, dernière ligne exclue, {clé: [valeurs]})}.
    Lecture par indentation des formes courantes ; ancres, fusions et tabulations : {} (doute)."""
    if any("\t" in t or "<<" in t or re.search(r":\s+[&*]\w", t) for t in lines):
        return {}
    start = next((i for i, t in enumerate(lines) if re.match(r"services\s*:\s*(#.*)?$", t)), None)
    if start is None:
        return {}
    out, name, level, inner, key = {}, None, None, None, None
    end = len(lines)
    for i in range(start + 1, len(lines)):
        text = lines[i]
        if _blank(text):
            continue
        ind = _indent(text)
        if ind == 0:
            end = i
            break
        m = KEY_RE.match(text)
        if level is None:
            level = ind
        if ind < level:
            return {}
        if ind == level:
            if not m or m.group(3) in out:
                return {}
            if name:
                out[name][1] = i
            name, inner, key = m.group(3), None, None
            if _scalar(m.group(4)) and not (m.group(4) or "").startswith("#"):
                return {}
            out[name] = [i, end, {}]
            continue
        if inner is None:
            inner = ind
        item = text.strip()
        if ind == inner and m and not item.startswith("- "):
            key = m.group(3)
            if key in out[name][2]:
                return {}
            value = _uncomment(m.group(4) or "").strip()
            if value.startswith("[") and value.endswith("]"):
                out[name][2][key] = [_scalar(v) for v in value[1:-1].split(",") if v.strip()]
            else:
                out[name][2][key] = [_scalar(value)] if value else []
        elif key is not None and ind >= inner:
            out[name][2][key].append(_scalar(item[2:]) if item.startswith("- ") else item)
        else:
            return {}
    if name:
        out[name][1] = end
    return out


def _service_at(found, n):
    return next(((name, s[2]) for name, s in found.items() if s[0] <= n < s[1]), None)


def _caps(values):
    return {re.sub(r"^CAP_", "", v.upper()) for v in values}


def _overlay(src, parts, name, keys, wanted):
    """Le service complète celui d'un autre fichier du même dossier, qui porte déjà le réglage."""
    if "image" in keys or "build" in keys or wanted in keys:
        return False
    for base in COMPOSE_BASES:
        if base == parts[-1]:
            continue
        other = src.services(parts[:-1] + [base]).get(name)
        if other and other[2].get(wanted):
            if wanted == "cap_drop":
                return "ALL" in _caps(other[2]["cap_drop"]) and _caps(other[2].get("cap_add", [])) <= DEFAULT_CAPS \
                    and "cap_add" not in keys
            return any(v.replace("=", ":") in ("no-new-privileges:true", "no-new-privileges") for v in other[2][wanted])
    return False


def _host_ports(values):
    """Ports publiés sur toutes les interfaces ; None si une forme n'est pas reconnue."""
    out = set()
    for v in values:
        m = re.fullmatch(r"(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(\d{1,5}):\d{1,5}(?:/(?:tcp|udp))?", v)
        if not m:
            return None
        if m.group(1) in (None, "0.0.0.0"):  # nosec B104  # texte lu dans un fichier Compose, aucune écoute
            out.add(int(m.group(2)))
    return out


def _socket_proxy(keys):
    if any(k in keys for k in ("privileged", "cap_add", "pid", "ipc", "network_mode", "env_file", "command", "entrypoint")):
        return False
    image = (keys.get("image") or [""])[0].split("@", 1)[0]
    if re.sub(r":[\w.-]+$", "", image) not in SOCKET_PROXIES:
        return False
    env = {}
    for v in keys.get("environment", []):
        m = re.match(r"([A-Z_]+) ?[:=](.*)$", v)
        if m is None:
            return False
        env[m.group(1)] = _scalar(m.group(2).strip())
    # L'écriture (POST) et l'exécution (EXEC) sont fermées par défaut dans ces images.
    return all(env.get(k, "0") in ("0", "false") for k in ("POST", "EXEC"))


def _compose(rule, src, parts, lines, n):
    at = _service_at(src.services(parts), n)
    if at is None:
        return None
    name, keys = at
    if rule in SOCKET_RULES:
        mount = re.sub(r"^-\s*", "", lines[n].strip()).strip("\"'")
        return "docker-socket-proxy" if mount.startswith("/var/run/docker.sock:") and _socket_proxy(keys) else None
    if rule == PORTS_RULE:
        ports = _host_ports(keys.get("ports", []))
        return "public-web-port" if ports and ports <= {80, 443} else None
    if "privileged" in keys and keys["privileged"] != ["false"]:
        return None
    if rule == SECURITY_OPT_RULE:
        return "compose-overlay" if _overlay(src, parts, name, keys, "security_opt") else None
    if "ALL" in _caps(keys.get("cap_drop", [])) and _caps(keys.get("cap_add", [])) <= DEFAULT_CAPS:
        return "reduced-capabilities"
    return "compose-overlay" if _overlay(src, parts, name, keys, "cap_drop") else None


# -- Python ----------------------------------------------------------------

def _literal(lines, name):
    """Le nom reçoit une seule valeur dans tout le fichier : au premier niveau, une chaîne littérale sûre."""
    literal = 0
    for text in lines:
        if name not in text or not re.search(r"(?<![\w.])%s\b" % name, text):
            continue
        if re.match(r"%s\s*(?::\s*[\w.\[\]]{1,60}\s*)?=\s*([\"'])[\w. ]*\1\s*(?:#.*)?$" % name, text):
            literal += 1
            continue
        before = text[:text.rindex(name)]
        if re.search(r"\b(?:global|nonlocal|as|import|def|lambda|del|case)\b", before):
            return False
        if re.search(r"\bfor\b", before) and re.search(r"%s\b.*\bin\b" % name, text):
            return False
        # Affectation simple, annotée, augmentée ou de plusieurs noms à la fois ; dans le doute, refusée.
        if re.search(r"(?<![\w.])%s\s*(?::[^=]{0,200})?(?:[-+*/%%|&]?=(?!=)|:=)" % name, text):
            return False
        targets = re.split(r"(?<![=!<>])=(?!=)", text.rsplit(";", 1)[-1])[:-1]
        if any(re.search(r"(?<![\w.])%s\b" % name, t) and not re.search(r"\w\s*\(|[\"'{]", t) for t in targets):
            return False
    return literal == 1


def _constant_sql(src, parts, lines, n):
    """Requête dont toute partie variable est une constante du fichier, écrite en toutes lettres."""
    first = n
    if re.match(r"\s*[rf]{1,2}[\"']", lines[n], re.I):
        first = next((i for i in range(n - 1, max(-1, n - MAX_BLOCK), -1)
                      if lines[i].strip() and _indent(lines[i]) < _indent(lines[n])), None)
        if first is None:
            return False
    stmt, depth = [], 0
    for text in lines[first:first + MAX_BLOCK]:
        stmt.append(text)
        depth += text.count("(") - text.count(")")
        if depth <= 0:
            break
    else:
        return False
    body = "\n".join(stmt)
    if "(" not in body or re.search(r"\.format\b|\.join\b|\.replace\b|[\"']\s*%|%\s*[\"'(\w]|\+", body):
        return False
    names = re.findall(r"\{([^{}]*)\}", body)
    if not names or any(not re.fullmatch(r"_?[A-Z][A-Z0-9_]*", v) for v in names):
        return False
    return all(src.once(parts, "literal:" + v, lambda v=v: _literal(lines, v)) for v in sorted(set(names)))


# -- Dockerfile ------------------------------------------------------------

def _tagged_base(lines, n):
    """« FROM ${IMAGE} » dont la valeur par défaut porte une étiquette autre que latest, ou une empreinte."""
    m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?\$(?:\{(\w+)\}|(\w+))(?:\s|$)", lines[n], re.I)
    if not m:
        return False
    name = m.group(1) or m.group(2)
    values = [v for t in lines[:n] for v in re.findall(r"^\s*ARG\s+%s=(\S+)\s*$" % name, t, re.I)]
    if len(values) != 1:
        return False
    image = values[0].strip("\"'")
    if "$" in image:
        return False
    if re.search(r"@sha256:[0-9a-f]{64}$", image):
        return True
    tag = re.search(r":([\w][\w.-]*)$", image)
    return bool(tag) and tag.group(1).lower() != "latest"


# -- Document SARIF --------------------------------------------------------

def not_applicable(rule, src, parts, lines, n):
    """Raison (REASONS) pour laquelle la règle ne s'applique pas à cette ligne, sinon None."""
    if rule in HTTP_RULES:
        return "loopback" if _loopback(rule, lines, n) else None
    if rule in SOCKET_RULES or rule in (PORTS_RULE, CAPS_RULE, SECURITY_OPT_RULE):
        return _compose(rule, src, parts, lines, n)
    if rule in SQL_RULES:
        return "constant-sql" if parts[-1].endswith(".py") and _constant_sql(src, parts, lines, n) else None
    if rule == BASE_IMAGE_RULE:
        return "tagged-base-image" if _tagged_base(lines, n) else None
    return None


def _object(v):
    return v if isinstance(v, dict) else {}


def _rule_id(res):
    rid = res.get("ruleId")
    if not isinstance(rid, str):
        rid = _object(res.get("rule")).get("id")
    return rid if isinstance(rid, str) else ""


def _rule_key(tool, rid):
    """Identifiant court : Opengrep préfixe le sien du chemin du jeu de règles, Bandit parfois de son nom."""
    if tool in ("opengrep", "semgrep"):
        rid = rid.rsplit(".", 1)[-1]
    if tool == "bandit":
        rid = rid.rsplit("/", 1)[-1]
    return tool, rid


def annotate(doc, root, tool, sanitizers=False):
    """Note le contexte de chaque résultat dans doc ; rend le nombre de modifications.
    <sanitizers> (Q7) : cette tâche a transmis les fonctions de protection du projet à
    l'enveloppe d'Opengrep ; elle seule peut alors poser SANITIZED."""
    if tool not in ANNOTATED_TOOLS or not isinstance(doc, dict):
        return 0
    src, marked = Sources(root), 0
    deadline = time.monotonic() + MAX_SECONDS
    for run in doc.get("runs") if isinstance(doc.get("runs"), list) else []:
        results = _object(run).get("results")
        for res in results if isinstance(results, list) else []:
            if not isinstance(res, dict):
                continue
            # Une propriété déjà présente viendrait de l'outil, jamais du runner : retirée.
            props = res.get("properties")
            if isinstance(props, dict) and PROP in props and not (sanitizers and tool == "opengrep" and props[PROP] == SANITIZED):
                del props[PROP]
                marked += 1
            if time.monotonic() > deadline:
                continue
            rule = _rule_key(tool, _rule_id(res))
            if re.match(r"(?:CVE|GHSA|MAL)-", rule[1]):
                continue
            locs = res.get("locations")
            phys = _object(_object(locs[0] if isinstance(locs, list) and locs else None).get("physicalLocation"))
            parts = relative(_object(phys.get("artifactLocation")).get("uri"))
            line = _object(phys.get("region")).get("startLine")
            if parts is None or not isinstance(line, int) or isinstance(line, bool) or line < 1:
                continue
            lines = src.lines(parts)
            if lines is None or line > len(lines):
                continue
            n, noted = line - 1, False
            if any(NOSONAR_RE.search(t) for t in _relevant(rule, lines, n)) and not res.get("suppressions"):
                res["suppressions"] = [{"kind": "inSource", "justification": "NOSONAR"}]
                noted = True
            reason = not_applicable(rule, src, parts, lines, n)
            if reason:
                res["properties"] = dict(props if isinstance(props, dict) else {}, **{PROP: reason})
                noted = True
            marked += noted
    return marked
