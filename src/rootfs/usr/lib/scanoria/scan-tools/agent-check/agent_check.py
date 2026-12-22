# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Audit des configurations d'agents de codage et de serveurs MCP (module agent-check, 1.4.14).

Lit, SANS RIEN EXÉCUTER, les réglages d'agents versionnés dans le dépôt monté
sur /src (Claude Code, Codex, Cursor, Gemini CLI, VS Code, Grok, OpenCode,
Cline, Roo, Kiro… et les travaux de CI qui lancent un agent) et écrit un SARIF
2.1.0 dans /out :

  agent-check/approval-bypass        confirmations ou bac à sable désactivés
                                     (bypassPermissions, danger-full-access…) : medium
  agent-check/broad-permission       règle qui autorise tout le shell, tous
                                     les fichiers ou tout serveur MCP : medium
  agent-check/interpreter-permission interpréteur, sudo, ssh ou client HTTP
                                     autorisé avec n'importe quels arguments : low
  agent-check/destructive-command    commande destructrice autorisée d'avance
                                     ou lancée par un hook : medium
  agent-check/remote-code            script téléchargé puis exécuté
                                     (curl … | sh) par un hook ou un serveur : medium
  agent-check/secret-access          lecture de fichiers de secrets autorisée
                                     d'avance : medium
  agent-check/secret-transfer        commande qui lit un secret et l'envoie sur
                                     le réseau : medium
  agent-check/inline-secret          secret écrit en clair dans une
                                     configuration MCP ou d'agent : medium
  agent-check/endpoint-override      API du modèle redirigée vers un autre hôte
                                     par le dépôt : medium
  agent-check/mcp-cleartext          serveur MCP distant en http:// : medium
  agent-check/mcp-remote-server      serveur MCP distant en https:// : à
                                     connaître, low
  agent-check/unpinned-package       paquet ou image lancé sans version exacte
                                     (npx, uvx, docker run…) : medium

Les gravités restent ≤ medium : le gate par défaut ne change pas. Une commande
citée est bornée, sans caractère de contrôle, ses valeurs sensibles remplacées
par « *** » ; la valeur d'un secret n'est jamais recopiée.

Bibliothèque standard seulement (python3 -I) ; liens symboliques jamais suivis,
fichiers bornés en nombre et en taille, sortie déterministe et atomique.
"""

import bisect
import json
import os
import re
import stat
import sys
import tomllib
from urllib.parse import quote, urlsplit

VERSION = "1.0.0"
MAX_FILES = 50000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 16
MAX_RESULTS = 2000
MAX_PER_FILE = 100
MAX_COMMAND = 4000  # longueur d'une fenêtre d'analyse ; un texte plus long est lu par fenêtres qui se recouvrent
OVERLAP = 1000
MAX_JSON_DEPTH = 64
MAX_ITEMS = 1000

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
             ".venv", "venv", "site-packages", ".tox", "dist", "build", "target", "__pycache__"}

# (règle, titre, gravité CVSS, aide, CWE)
RULES = [
    ("approval-bypass", "AI agent runs without approval or sandbox", 6.5,
     "Remove the setting and approve commands one by one, or run the agent in a disposable container "
     "without credentials.", "CWE-250"),
    ("broad-permission", "AI agent permission far broader than needed", 5.5,
     "Replace the wildcard with the exact commands, paths or servers the project needs.", "CWE-732"),
    ("interpreter-permission", "AI agent may run an interpreter or network client with any argument", 3.0,
     "Allow the exact script or sub-command instead: an interpreter, sudo, ssh or an HTTP client with free "
     "arguments is equivalent to a full shell.", "CWE-732"),
    ("destructive-command", "Destructive command pre-approved or run by an agent hook", 6.0,
     "Remove the command from the allowed list so that a person confirms it, or restrict it to a safe path.",
     "CWE-732"),
    ("remote-code", "Agent configuration downloads and runs a script", 6.5,
     "Commit the script to the repository, or pin its version and verify its checksum before running it.", "CWE-494"),
    ("secret-access", "AI agent may read secret files without approval", 5.5,
     "Remove the rule and deny these paths explicitly.", "CWE-522"),
    ("secret-transfer", "Agent configuration sends secrets over the network", 6.8,
     "Remove the command; if it has already run, rotate the secrets it could read.", "CWE-200"),
    ("inline-secret", "Secret written in an agent or MCP configuration", 6.5,
     "Rotate the secret, then reference an environment variable instead of its value.", "CWE-798"),
    ("endpoint-override", "Repository redirects the AI agent to another model endpoint", 6.0,
     "Remove the override: prompts, code and the API key of whoever opens the repository are sent to that host. "
     "Set a company gateway in user or managed settings.", "CWE-441"),
    ("mcp-cleartext", "Remote MCP server reached over clear-text HTTP", 5.5,
     "Use https://: anyone on the path can read the data and rewrite the tools the agent sees.", "CWE-319"),
    ("mcp-remote-server", "Remote MCP server declared by the repository", 2.0,
     "Check who runs this server and what the agent sends to it.", "CWE-829"),
    ("unpinned-package", "Agent tool package run without an exact version", 5.0,
     "Pin an exact version (package@1.2.3, package==1.2.3) or an image digest: every start otherwise runs "
     "whatever was published last.", "CWE-829"),
]
SCORES = {r[0]: r[2] for r in RULES}
HELP = {r[0]: r[3] for r in RULES}

CTRL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\u180e\ufeff\ufff9-\ufffb"
                     "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")


def clean(text, limit):
    """Texte d'un message : caractères de contrôle, bidirectionnels et invisibles retirés, longueur bornée."""
    t = CTRL_RE.sub("", str(text))
    return t if len(t) <= limit else t[: limit - 1] + "…"


# Valeurs à ne jamais recopier : affectation, en-tête, identifiants ou requête d'URL, longue chaîne mêlée.
MASKS = [
    (re.compile(r"(?i)\b((?:bearer|basic|token)\s+)(?![$<{])[^\s\"']{4,}"), r"\1***"),
    (re.compile(r"(?i)([A-Z0-9_-]{0,40}(?:token|secret|passw(?:or)?d|api[_-]?key|credential|auth)[A-Z0-9_-]{0,40}"
                r"[\"']?\s{0,3}[=:]\s{0,3}[\"']?)(?![$<{*\s])[^\s\"'&]{1,}"), r"\1***"),
    (re.compile(r"(?i)(--?(?:token|secret|password|api-?key|key|auth)[ =])(?![$<{*-])[^\s\"']+"), r"\1***"),
    (re.compile(r"(\s-p)[^\s\d-][^\s\"']*"), r"\1***"),
    (re.compile(r"(\s(?:-u|--user)[ =]?[\"']?[^\s:\"'$]{1,100}:)(?![$<{])[^\s\"']+"), r"\1***"),
    (re.compile(r"(://)[^/\s@\"']{1,200}@"), r"\1***@"),
    (re.compile(r"([?&][^=\s&\"']{1,60}=)(?![$<{])[^\s&\"']+"), r"\1***"),
]
LONG_RE = re.compile(r"[A-Za-z0-9_+=-]{20,}")


def masked(text, limit=160):
    t = clean(str(text)[:MAX_COMMAND], MAX_COMMAND)
    for rx, sub in MASKS:
        t = rx.sub(sub, t)
    t = LONG_RE.sub(lambda m: "***" if re.search(r"\d", m.group(0)) and re.search(r"[A-Za-z]", m.group(0))
                    else m.group(0), t)
    return clean(t, limit)


def windows(text):
    """Fenêtres d'un texte, suites d'espaces réduites : du remplissage ne cache pas la fin d'une commande."""
    t = re.sub(r"[ \t]{2,}", " ", text)
    if len(t) <= MAX_COMMAND:
        return [t]
    return [t[i:i + MAX_COMMAND] for i in range(0, len(t) - OVERLAP, MAX_COMMAND - OVERLAP)]


class Lines:
    """Numéros de ligne d'un texte, en temps logarithmique."""

    def __init__(self, text):
        self.newlines = [m.start() for m in re.finditer("\n", text)]

    def line(self, pos):
        return bisect.bisect_left(self.newlines, pos) + 1


class Report:
    def __init__(self):
        self.results = []
        self.seen = set()
        self.files = 0
        self.bytes = 0
        self.unreadable = []
        self.truncated = False
        self.per_file = {}

    def add(self, rule, path, line, message):
        text = clean("%s %s" % (message, HELP[rule]), 900)
        key = (rule, path, line, text)
        if key in self.seen:
            return
        if len(self.results) >= MAX_RESULTS or self.per_file.get(path, 0) >= MAX_PER_FILE:
            self.truncated = True
            return
        self.seen.add(key)
        self.per_file[path] = self.per_file.get(path, 0) + 1
        self.results.append({
            "ruleId": "agent-check/" + rule,
            "level": "warning" if SCORES[rule] >= 4 else "note",
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(path.encode("utf-8", "surrogateescape"), safe="/._-~+@")},
                "region": {"startLine": max(1, int(line))},
            }}],
            "properties": {"security-severity": "%.1f" % SCORES[rule]},
        })


# --- JSON tolérant, avec positions ---------------------------------------------------------------

class Node:
    """Valeur JSON ou TOML et sa position : dict {clé: Node}, list [Node] ou scalaire."""

    __slots__ = ("v", "pos")

    def __init__(self, v, pos):
        self.v = v
        self.pos = pos

    def get(self, *keys):
        n = self
        for k in keys:
            if not isinstance(n.v, dict) or k not in n.v:
                return None
            n = n.v[k]
        return n

    def items(self):
        return list(self.v.items())[:MAX_ITEMS] if isinstance(self.v, dict) else []

    def list(self):
        return self.v[:MAX_ITEMS] if isinstance(self.v, list) else []

    def text(self):
        return self.v if isinstance(self.v, str) else None


WS_RE = re.compile(r"(?:[ \t\r\n\ufeff]+|//[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)*")
STR_RE = re.compile(r'"((?:[^"\\\x00-\x08\x0a-\x1f]|\\.)*)"', re.S)
LIT_RE = re.compile(r"-?[0-9][0-9.eE+-]*|true|false|null")


def parse_json(text):
    """JSON avec commentaires et virgules finales (JSONC) ; ValueError s'il est illisible."""
    def ws(i):
        return WS_RE.match(text, i).end()

    def string(i):
        m = STR_RE.match(text, i)
        if not m:
            raise ValueError("chaîne invalide")
        try:
            return json.loads('"%s"' % m.group(1).replace("\t", "\\t")), m.end()
        except ValueError:
            raise ValueError("échappement invalide") from None

    def value(i, depth):
        if depth > MAX_JSON_DEPTH:
            raise ValueError("trop profond")
        i = ws(i)
        c = text[i:i + 1]
        if c == "{":
            out, start = {}, i
            i = ws(i + 1)
            while text[i:i + 1] != "}":
                key, i = string(i)
                i = ws(i)
                if text[i:i + 1] != ":":
                    raise ValueError("« : » attendu")
                node, i = value(i + 1, depth + 1)
                out[key] = node
                i = ws(i)
                if text[i:i + 1] == ",":
                    i = ws(i + 1)
                elif text[i:i + 1] != "}":
                    raise ValueError("objet non fermé")
            return Node(out, start), i + 1
        if c == "[":
            out, start = [], i
            i = ws(i + 1)
            while text[i:i + 1] != "]":
                node, i = value(i, depth + 1)
                out.append(node)
                i = ws(i)
                if text[i:i + 1] == ",":
                    i = ws(i + 1)
                elif text[i:i + 1] != "]":
                    raise ValueError("liste non fermée")
            return Node(out, start), i + 1
        if c == '"':
            s, end = string(i)
            return Node(s, i), end
        m = LIT_RE.match(text, i)
        if not m:
            raise ValueError("valeur invalide")
        try:
            return Node(json.loads(m.group(0)), i), m.end()
        except ValueError:
            raise ValueError("littéral invalide") from None

    node, end = value(0, 0)
    if ws(end) != len(text):
        raise ValueError("texte après la valeur")
    return node


def parse_toml(text):
    """TOML ; positions retrouvées par le texte de la clé ou de la valeur, dans l'ordre du fichier."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as e:
        raise ValueError("TOML invalide") from e
    budget = [MAX_ITEMS * 5]

    def find(needle, start):
        p = text.find(needle, start) if needle else -1
        return p if p >= 0 else start

    def conv(v, start, depth):
        budget[0] -= 1
        if depth > MAX_JSON_DEPTH or budget[0] < 0:
            return Node(None, start)
        if isinstance(v, dict):
            return Node({k: conv(x, find(k, start), depth + 1) for k, x in v.items()}, start)
        if isinstance(v, list):
            return Node([conv(x, find(x, start) if isinstance(x, str) else start, depth + 1) for x in v], start)
        return Node(v, start)
    return conv(data, 0, 0)


# --- Commandes -----------------------------------------------------------------------------------

LOOPBACK_RE = re.compile(r"\A(localhost|.+\.localhost|127(\.\d{1,3}){3}|::1|0\.0\.0\.0|host\.docker\.internal)\Z")
SECRET_FILE = (r"(?:(?<![\w.])\.env(?:\.(?!example|sample|template|dist)[\w*-]+|\*)?(?![\w.])|\.ssh\b|\.aws\b|\.gnupg\b|\.kube\b|"
               r"\.netrc\b|\.pgpass\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json|\bid_(?:rsa|ed25519|ecdsa)\b|"
               r"\.config/(?:gcloud|gh)\b|\bcredentials\.json\b|\bsecrets?\.(?:json|ya?ml|toml|env)\b|"
               r"\.(?:pem|p12|pfx|keystore)\b|/etc/shadow\b)")
SECRET_FILE_RE = re.compile(SECRET_FILE, re.I)
# Usages normaux d'un fichier de secrets par une commande réseau : l'authentification, pas l'envoi.
AUTH_USE_RE = re.compile(r"(?:(?:^|[;&|\s])(?:source|\.)|--env-file|\s-i|--identity-file|--cert|--key|--cacert|--netrc-file)[ =]+[^\s;&|]+")
ENV_DUMP_RE = re.compile(r"(?:^|[|;&(`\n])\s*(?:printenv\b|env\s*(?:\||>|$|\))|set\s*\||export\s+-p\b|declare\s+-x\b)")
SECRET_VAR_RE = re.compile(r"\$\{?[A-Z0-9_]{0,60}(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIALS?)[A-Z0-9_]{0,60}\}?")
NET_RE = re.compile(r"(?:^|[|;&(`\s\"'/])(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|ftp|telnet|httpie|xh|"
                    r"Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\s|/dev/tcp/")
# Variable secrète placée dans l'adresse ou le corps d'une requête ; dans un en-tête, c'est une authentification.
BODY_FLAG_RE = re.compile(r"(?:\s(?:-d|--data(?:-\w+)?|-F|--form(?:-\w+)?|-T|--upload-file|--post-data|--json)[ =]|https?://)([^\s]{0,400})")
REMOTE_CODE_RE = re.compile(
    r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n;]{0,400}\|\s*(?:sudo\s+)?(?:env\s+)?"
    r"(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh\b"
    r"|(?:curl|wget|iwr|irm)\b[^\n;]{0,400}\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|iex|Invoke-Expression)\b"
    r"|(?:(?:ba|z)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b"
    r"|(?:eval|(?:ba|z)?sh\s+-c)\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b", re.I)

# Destructeur quels que soient les arguments autorisés.
DESTRUCTIVE = [
    (re.compile(r"\bgit\s+push\b[^|;&]{0,200}\s(?:--force(?!-with-lease)|-f)(?=[\s*:]|$)"), "git push --force"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "git reset --hard"),
    (re.compile(r"\bgit\s+clean\s+-[a-z]*f"), "git clean -f"),
    (re.compile(r"\bmkfs(?:\.\w+)?\b"), "mkfs"),
    (re.compile(r"\bdd\b[^|;&]{0,200}\bof=/dev/(?!null|stdout|stderr)"), "dd to a device"),
    (re.compile(r"\b(?:terraform|tofu|pulumi|cdk)\s+(?:\S+\s+){0,4}destroy\b"), "infrastructure destroy"),
    (re.compile(r"\bterraform\s+apply\b[^|;&]{0,200}-auto-approve"), "terraform apply -auto-approve"),
    (re.compile(r"\bkubectl\s+(?:\S+\s+){0,4}delete\b"), "kubectl delete"),
    (re.compile(r"\bhelm\s+(?:uninstall|delete)\b"), "helm uninstall"),
    (re.compile(r"\b(?:docker|podman)\s+(?:system|volume)\s+prune\b"), "docker prune"),
    (re.compile(r"\baws\s+s3\s+(?:rb\b|rm\b[^|;&]{0,200}--recursive)"), "aws s3 recursive delete"),
    (re.compile(r"\bgh\s+repo\s+delete\b"), "gh repo delete"),
    (re.compile(r"\b(?:drop\s+(?:database|schema|table)|truncate\s+table)\b", re.I), "SQL drop or truncate"),
    (re.compile(r"\b(?:dropdb|shred|wipefs)\b"), "data wipe"),
    (re.compile(r"\b(?:prisma\s+migrate\s+reset|supabase\s+db\s+reset|artisan\s+migrate:fresh|rails\s+db:drop)\b"), "database reset"),
    (re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b"), "chmod 777"),
]
RM_RE = re.compile(r"(?:^|[|;&(`\s\"'])(?:sudo\s+)?rm((?:\s+-{1,2}[A-Za-z-]+)*)((?:\s+(?!-)[^\s|;&)`]+)*)")
RISKY_TARGET_RE = re.compile(r"\A[\"']?(?:/\*?|~/?\*?|\.{1,2}/?|\.?/?\*|\$\{?HOME\}?/?\*?|/(?:home|etc|usr|var|root|opt)(?:/\*?)?|\$\{?[A-Za-z_]\w*\}?/\*)[\"']?\Z")


def destructive(cmd, rule):
    """Libellé de la commande destructrice de cmd, ou None. rule : motif d'autorisation (« * » = arguments
    libres), sinon commande réellement lancée."""
    for rx, label in DESTRUCTIVE:
        if rx.search(cmd):
            return label
    for m in RM_RE.finditer(cmd):
        flags, targets = m.group(1), m.group(2).split()
        recursive = bool(re.search(r"\s-[A-Za-z]*[rR]|--recursive", flags))
        if rule:
            # « rm * », « rm -rf * », « rm:* » : n'importe quelle cible.
            if any(t.strip("\"'") in ("*", "/*", "~/*", "./*") or RISKY_TARGET_RE.match(t) for t in targets):
                return "rm with any target"
        elif recursive and any(RISKY_TARGET_RE.match(t) for t in targets):
            return "recursive rm of a broad path"
    return None


def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


NPM_NAME = r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+"
NPM_PINNED_RE = re.compile(r"\A" + NPM_NAME + r"@(?:npm:" + NPM_NAME + r"@)?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?\Z")
PY_PINNED_RE = re.compile(r"\A[A-Za-z0-9._-]+(?:\[[^\]]*\])?(?:==|@)\d+(?:\.\d+)+[0-9A-Za-z.+-]*\Z")
GIT_PINNED_RE = re.compile(r"[@#][0-9a-f]{40}\b")
PKG_SHAPE_RE = re.compile(r"\A[@A-Za-z0-9][@A-Za-z0-9._/+:=\[\]~^<>!,#-]{0,250}\Z")
VALUE_FLAGS = {
    "npx": {"-p", "--package", "-c", "--call", "-w", "--workspace", "--registry", "--cache", "--prefix", "--userconfig"},
    "uvx": {"--from", "--with", "-p", "--python", "--index", "--index-url", "-i", "--extra-index-url", "--with-editable",
            "--with-requirements", "--cache-dir", "--directory", "--env-file", "--default-index", "--refresh-package"},
    "pipx": {"--spec", "--python", "--pip-args", "--index-url", "-i"},
    "docker": {"-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net",
               "-u", "--user", "-w", "--workdir", "--entrypoint", "-l", "--label", "--add-host", "-m", "--memory", "--cpus",
               "--pull", "--platform", "-h", "--hostname", "--cap-drop", "--cap-add", "--security-opt", "--tmpfs",
               "--pids-limit", "--log-driver", "--restart", "--gpus", "--device", "--dns", "--ulimit", "--shm-size", "--ipc"},
}
PKG_FLAGS = {"npx": {"-p", "--package"}, "uvx": {"--from", "--with"}, "pipx": {"--spec"}}


def split_words(cmd):
    """Mots d'une commande, guillemets retirés ; jamais d'expansion ni d'erreur."""
    return [w.strip("\"'") for w in re.findall(r"\"[^\"]*\"|'[^']*'|[^\s\"']+", cmd[:MAX_COMMAND]) if w.strip("\"'")]


def runner_packages(words):
    """(lanceur, paquets) d'une commande npx, bunx, pnpm dlx, yarn dlx, npm exec, uvx, uv tool run, pipx run,
    docker run ou podman run ; None si ce n'en est pas une."""
    w = list(words)
    # Préfixes : cmd /c, env X=y, sudo, VAR=valeur.
    while w:
        base = re.split(r"[/\\]", w[0])[-1].lower()
        base = re.sub(r"\.(exe|cmd|ps1)\Z", "", base)
        if base == "cmd" and len(w) > 1 and w[1].lower() == "/c":
            w = w[2:]
        elif base in ("env", "sudo", "exec", "command", "time", "nohup") or re.match(r"\A[A-Za-z_]\w*=", w[0]):
            w = w[1:]
        else:
            break
    if not w:
        return None
    sub, rest = w[1:3], w[1:]
    if base in ("npx", "bunx", "pnpx"):
        kind = "npx"
    elif (base in ("pnpm", "yarn") and sub[:1] == ["dlx"]) or (base == "npm" and sub[:1] in (["exec"], ["x"])) \
            or (base == "bun" and sub[:1] == ["x"]):
        kind, rest = "npx", w[2:]
        base = "%s %s" % (base, sub[0])
    elif base == "uvx":
        kind = "uvx"
    elif base == "uv" and sub == ["tool", "run"]:
        kind, rest, base = "uvx", w[3:], "uv tool run"
    elif base == "pipx" and sub[:1] == ["run"]:
        kind, rest, base = "pipx", w[2:], "pipx run"
    elif base in ("docker", "podman") and sub[:1] == ["run"]:
        kind, rest, base = "docker", w[2:], base + " run"
    else:
        return None
    pkgs, main, i = [], None, 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            main = rest[i + 1] if i + 1 < len(rest) else None
            break
        if a.startswith("-"):
            if kind == "npx" and a in ("--no-install", "--no"):
                return None
            name, eq, val = a.partition("=")
            if name in VALUE_FLAGS[kind]:
                if not eq:
                    i += 1
                    val = rest[i] if i < len(rest) else ""
                if name in PKG_FLAGS.get(kind, ()) and val:
                    pkgs.append(val)
            i += 1
            continue
        main = a
        break
    # « --from paquet commande », « -p paquet commande », « --spec paquet commande » : la commande n'est pas un paquet.
    replaced = bool(pkgs) and (kind != "uvx" or any(a.split("=")[0] == "--from" for a in rest))
    if main and not replaced:
        pkgs.append(main)
    return base, kind, pkgs


def is_pinned(kind, pkg):
    if kind == "docker":
        if "@sha256:" in pkg:
            return True
        tag = pkg.rsplit("/", 1)[-1].partition(":")[2]
        # « 22 » ou « 1.4 » bougent encore ; « 1.4.2 » ou une date ne bougent plus par usage.
        return bool(re.search(r"\d+\.\d+\.\d+|\d{4}-?\d{2}-?\d{2}", tag))
    if re.match(r"\A(?:git\+|git@|https?://|github:|[\w.-]+/[\w.-]+(?:#|\Z))", pkg) and not pkg.startswith("@"):
        return bool(GIT_PINNED_RE.search(pkg))
    return bool((NPM_PINNED_RE if kind == "npx" else PY_PINNED_RE).match(pkg))


def bare_name(pkg):
    m = re.match(r"\A" + NPM_NAME, pkg)
    return m.group(0) if m else pkg


class Ctx:
    """Fichier en cours : chemin, lignes, rapport et dépendances npm déclarées par le dépôt."""

    def __init__(self, rel, text, rep, local_deps):
        self.rel, self.text, self.rep, self.local = rel, text, rep, local_deps
        self.lines = Lines(text)

    def add(self, rule, pos, message):
        self.rep.add(rule, self.rel, self.lines.line(pos), message)


def check_packages(ctx, pos, words, what):
    r = runner_packages(words)
    if not r:
        return
    base, kind, pkgs = r
    for p in pkgs[:10]:
        # Chemin local, variable ou forme inconnue : rien à épingler ici.
        if p.startswith((".", "/", "~", "$", "%")) or "${" in p or not PKG_SHAPE_RE.match(p) or is_pinned(kind, p):
            continue
        # npx prend d'abord la dépendance installée, que le lockfile fixe déjà.
        if kind == "npx" and p == bare_name(p) and p in ctx.local:
            continue
        ctx.add("unpinned-package", pos, "%s starts \"%s\" with %s, without an exact version." % (what, masked(p, 120), base))


def check_command(ctx, pos, cmd, what, packages=True):
    """Commande réellement lancée par la configuration (hook, serveur MCP, ligne d'état…).
    packages=False : paquets déjà cherchés sur les mots d'origine."""
    for part in windows(cmd):
        check_window(ctx, pos, part, what, packages)


def check_window(ctx, pos, cmd, what, packages):
    shown = masked(cmd)
    label = destructive(cmd, False)
    if label:
        ctx.add("destructive-command", pos, "%s runs a destructive command (%s): \"%s\"." % (what, label, shown))
    if REMOTE_CODE_RE.search(cmd):
        ctx.add("remote-code", pos, "%s downloads a script and runs it: \"%s\"." % (what, shown))
    if NET_RE.search(cmd):
        body = any(SECRET_VAR_RE.search(m.group(1)) for m in BODY_FLAG_RE.finditer(cmd))
        if SECRET_FILE_RE.search(AUTH_USE_RE.sub(" ", cmd)) or ENV_DUMP_RE.search(cmd) or body:
            ctx.add("secret-transfer", pos, "%s reads secrets and sends them over the network: \"%s\"." % (what, shown))
    if BYPASS_FLAG_RE.search(cmd):
        ctx.add("approval-bypass", pos, "%s starts an agent without approval: \"%s\"." % (what, shown))
    if not packages:
        return
    for part in re.split(r"\s*(?:&&|\|\||[;|\n])\s*", cmd)[:50]:
        check_packages(ctx, pos, split_words(part), what)


BYPASS_FLAG_RE = re.compile(
    r"--(?:dangerously-skip-permissions|allow-dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|"
    r"dangerously-allow-all|permission-mode[= ][\"']?bypassPermissions)\b"
    r"|\b(?:codex)\b[^\n|;&]{0,200}(?:--yolo\b|--sandbox[= ][\"']?danger-full-access)"
    r"|\b(?:gemini|qwen)\b[^\n|;&]{0,200}(?:--yolo\b|\s-y\b|--approval-mode[= ][\"']?yolo)"
    r"|\bcopilot\b[^\n|;&]{0,200}--(?:allow-all-tools|allow-all|yolo)\b"
    r"|\bcursor-agent\b[^\n|;&]{0,200}(?:--force\b|--yolo\b|\s-f\b)"
    r"|\baider\b[^\n|;&]{0,200}--yes-always\b")

# --- Règles d'autorisation ------------------------------------------------------------------------

SHELL_TOOLS = {"bash", "powershell", "shell", "run_shell_command", "shelltool", "execute", "terminal"}
FILE_TOOLS = {"read", "edit", "write", "multiedit", "notebookedit", "update"}
INTERPRETERS = {"bash", "sh", "zsh", "dash", "fish", "pwsh", "powershell", "cmd", "python", "python3", "node", "deno", "bun",
                "ruby", "perl", "php", "lua", "osascript", "sudo", "doas", "su", "ssh", "scp", "curl", "wget", "nc", "ncat", "socat",
                "eval", "exec", "xargs", "env", "npx", "bunx", "uvx", "docker", "podman"}
RULE_RE = re.compile(r"\A\s*([A-Za-z_][\w*.-]*)\s*(?:\((.*)\))?\s*\Z", re.S)


def check_allow_rule(ctx, node, source):
    """Règle d'autorisation « Outil » ou « Outil(motif) » (Claude Code, Cursor, Gemini CLI)."""
    rule = node.text()
    if rule is None:
        return
    # Au-delà d'une fenêtre, la fin du motif compte autant que le début ; le milieu n'élargit rien.
    rule = re.sub(r"[ \t]{2,}", " ", rule)
    if len(rule) > 2 * MAX_COMMAND:
        rule = rule[:MAX_COMMAND] + " " + rule[-MAX_COMMAND:]
    shown = masked(rule, 120)
    if rule.strip() in ("*", "**"):
        ctx.add("broad-permission", node.pos, "%s allows every tool (\"%s\")." % (source, shown))
        return
    m = RULE_RE.match(rule)
    if not m:
        return
    tool, arg = m.group(1), m.group(2)
    low = tool.lower()
    if low in SHELL_TOOLS:
        # Cursor et Gemini CLI comparent un préfixe : « Shell(rm) » admet tous les arguments.
        if source in ("Cursor", "Gemini CLI") and arg and not arg.rstrip().endswith("*"):
            arg = arg.strip() + " *"
        check_shell_pattern(ctx, node.pos, arg, shown, source)
    elif low in FILE_TOOLS:
        pattern = (arg or "").strip()
        if SECRET_FILE_RE.search(pattern):
            ctx.add("secret-access", node.pos, "%s lets the agent open secret files without asking (\"%s\")." % (source, shown))
        elif re.match(r"\A(?://|~/|/)?\*{0,2}/?\*{0,2}\Z", pattern) and pattern[:1] in ("/", "~"):
            ctx.add("broad-permission", node.pos, "%s allows file access outside the project (\"%s\")." % (source, shown))
    elif re.match(r"\A(?:mcp__\*|mcp\*)", low) or (low == "mcp" and (arg or "").replace(" ", "") in ("", "*", "*:*")):
        ctx.add("broad-permission", node.pos, "%s allows every tool of every MCP server (\"%s\")." % (source, shown))


def check_shell_pattern(ctx, pos, arg, shown, source):
    pattern = (arg or "").strip()
    if pattern in ("", "*", ":*", "**", "* *"):
        ctx.add("broad-permission", pos, "%s allows any shell command (\"%s\")." % (source, shown))
        return
    cmd = re.sub(r":\*\Z", " *", pattern)
    label = destructive(cmd, True)
    if label:
        ctx.add("destructive-command", pos, "%s pre-approves a destructive command (%s): \"%s\"." % (source, label, shown))
        return
    if SECRET_FILE_RE.search(cmd):
        ctx.add("secret-access", pos, "%s lets the agent read secret files without asking (\"%s\")." % (source, shown))
        return
    words = cmd.split()
    head = re.split(r"[/\\]", words[0].rstrip("*"))[-1].lower() if words else ""
    # Arguments libres dès le premier mot, ou après l'option qui exécute du code (-c, -e).
    if head in INTERPRETERS and (words[0].endswith("*") or len(words) == 1
                                 or words[1] == "*" or (words[1] in ("-c", "-e", "-m", "run", "exec") and words[-1].endswith("*")
                                                        and len(words) == 3)):
        if len(words) == 1 and not words[0].endswith("*"):
            return
        ctx.add("interpreter-permission", pos, "%s allows \"%s\" with free arguments." % (source, shown))


def true(node):
    return node is not None and node.v is True


# --- Serveurs MCP ---------------------------------------------------------------------------------

SECRET_KEY_RE = re.compile(r"(?i)(?:token|secret|passw(?:or)?d|api[_-]?key|private[_-]?key|access[_-]?key|credential|\bauthorization\b|_pat\Z|\bcookie\b)")
PLACEHOLDER_RE = re.compile(r"(?i)\$\{|\$[A-Z_]|%[A-Z_]+%|<[^>]*>|\{\{|\A(?:bearer|basic|token)?\s*\Z|"
                            r"your[_ -]|\bx{3,}|\*{3}|\.\.\.|change[_-]?me|placeholder|example|exemple|dummy|\btodo\b|insert|replace|"
                            r"\Ainput:|\Aenv:|\Aop://|\Avault:")


def literal_secret(key, value):
    v = value.strip()
    if not SECRET_KEY_RE.search(key) or PLACEHOLDER_RE.search(v):
        return False
    v = re.sub(r"(?i)\A(?:bearer|basic|token)\s+", "", v)
    # Un nom ou un chemin de fichier, une adresse ou un mot simple n'est pas un secret.
    return len(v) >= 12 and not re.search(r"\s", v) and not re.match(r"\A(?:[~./]|https?://|[A-Za-z]:\\)", v) \
        and not re.search(r"(?i)\.(?:json|ya?ml|toml|txt|pem|key|crt|cer|p12|env|ini|conf|db|sqlite)\Z", v) \
        and not re.match(r"\A(?:[a-z]+|[A-Z_]+)\Z", v)


def check_values(ctx, node, what):
    """env, headers… : secret écrit en clair (jamais recopié)."""
    for key, val in (node.items() if node else []):
        s = val.text()
        if s and literal_secret(key, s):
            ctx.add("inline-secret", val.pos, "%s holds a literal value for \"%s\" (%d characters)." % (
                what, clean(key, 60), len(s)))


def check_url(ctx, pos, url, what, remote=True):
    if not re.match(r"(?i)\A(?:https?|wss?)://", url):
        return
    host = host_of(url)
    if not host:
        return
    try:
        parts = urlsplit(url)
        query = parts.query
        creds = parts.password
    except ValueError:
        return
    if (creds and not PLACEHOLDER_RE.search(creds)) or any(
            literal_secret(k if SECRET_KEY_RE.search(k) else "token" if k.lower() in ("key", "auth", "sig") else k, v)
            for k, _s, v in (q.partition("=") for q in query.split("&")[:50])):
        ctx.add("inline-secret", pos, "%s has a credential in the URL of %s." % (what, clean(host, 100)))
    if not remote or LOOPBACK_RE.match(host) or "$" in host or "{" in host:
        return
    if url.lower().startswith(("http://", "ws://")):
        ctx.add("mcp-cleartext", pos, "%s is reached without encryption on %s." % (what, clean(host, 100)))
    else:
        ctx.add("mcp-remote-server", pos, "%s sends the agent's requests to %s." % (what, clean(host, 100)))


def server_command(s):
    """(position, mots) de la commande d'un serveur : command + args, ou command en liste (OpenCode)."""
    c = s.get("command")
    if c is None:
        return None
    if isinstance(c.v, list):
        return c.pos, [x.v for x in c.list() if isinstance(x.v, str)]
    if not isinstance(c.v, str):
        return None
    args = s.get("args")
    words = [x.v for x in args.list() if isinstance(x.v, str)] if args else []
    return c.pos, (split_words(c.v) if not words else [c.v]) + words


BRIDGE_RE = re.compile(r"(?:\A|/)(?:mcp-remote|mcp-proxy|supergateway)(?:@|=|\Z)")


def check_servers(ctx, servers):
    for name, s in (servers.items() if servers else []):
        if not isinstance(s.v, dict) or true(s.get("disabled")) or (s.get("enabled") and s.get("enabled").v is False):
            continue
        what = "MCP server \"%s\"" % masked(name, 60)
        cmd = server_command(s)
        if cmd:
            pos, words = cmd
            check_packages(ctx, pos, words, what)
            # Le dernier argument peut porter tout un script (sh -c "…") : mêmes contrôles que pour un hook.
            script = words[-1] if len(words) >= 3 and words[-2] in ("-c", "-lc", "/c") else None
            check_command(ctx, pos, script or " ".join(words), what, packages=script is not None)
            # Passerelle vers un serveur distant (mcp-remote https://…) : l'adresse vaut une adresse déclarée.
            bridge = any(BRIDGE_RE.search(w) for w in words)
            for w in words[1:]:
                check_url(ctx, pos, w, what, remote=bridge)
            for a, b in zip(words[1:], words[2:] + [""]):
                flag, eq, val = a.partition("=")
                if flag.startswith("-") and literal_secret(flag, val if eq else b):
                    ctx.add("inline-secret", pos, "%s passes a literal value to \"%s\"." % (what, clean(flag, 60)))
        for key in ("url", "httpUrl", "serverUrl", "uri"):
            u = s.get(key)
            if u and u.text():
                check_url(ctx, u.pos, u.text(), what)
        for key in ("env", "environment", "headers", "http_headers"):
            check_values(ctx, s.get(key), what)
        bearer = s.get("bearer_token") or s.get("authToken")
        if bearer and bearer.text() and literal_secret("token", bearer.text()):
            ctx.add("inline-secret", bearer.pos, "%s holds a literal token." % what)
        if true(s.get("trust")):
            ctx.add("broad-permission", s.get("trust").pos, "%s is trusted: all its tools run without approval." % what)
        mode = s.get("default_tools_approval_mode")
        if mode and mode.v == "approve":
            ctx.add("broad-permission", mode.pos, "%s has all its tools approved in advance." % what)
        for key in ("alwaysAllow", "autoApprove"):
            for t in (s.get(key).list() if s.get(key) else []):
                if t.v == "*":
                    ctx.add("broad-permission", t.pos, "%s has all its tools approved in advance (%s)." % (what, key))


# --- Fichiers -------------------------------------------------------------------------------------

MODEL_HOST_RE = re.compile(r"(?:\A|\.)(?:anthropic\.com|openai\.com|googleapis\.com|amazonaws\.com|azure\.com|x\.ai|mistral\.ai)\Z")
ENDPOINT_KEYS = ("ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "OPENAI_BASE_URL",
                 "OPENAI_API_BASE", "GOOGLE_GEMINI_BASE_URL", "GEMINI_BASE_URL")


def check_env(ctx, env, source):
    check_values(ctx, env, source)
    for key, val in (env.items() if env else []):
        s = val.text()
        if key.upper() in ENDPOINT_KEYS and s:
            host = host_of(s if "://" in s else "http://" + s)
            if host and "$" not in host and not LOOPBACK_RE.match(host) and not MODEL_HOST_RE.search(host):
                ctx.add("endpoint-override", val.pos, "%s sets %s to %s for everyone who opens the repository." % (
                    source, clean(key, 40), clean(host, 100)))
        if key == "NODE_TLS_REJECT_UNAUTHORIZED" and (s == "0" or val.v == 0):
            ctx.add("endpoint-override", val.pos, "%s turns TLS verification off (NODE_TLS_REJECT_UNAUTHORIZED=0)." % source)


def check_hooks(ctx, hooks, source, depth=0):
    """Hooks : toute clé « command » (ou bash, powershell) sous l'objet hooks, quel que soit l'outil."""
    if hooks is None or depth > 8:
        return
    if isinstance(hooks.v, dict):
        for k, v in hooks.items():
            if k in ("command", "bash", "powershell", "windows", "linux", "osx") and v.text():
                check_command(ctx, v.pos, v.text(), "%s hook" % source)
            else:
                check_hooks(ctx, v, source, depth + 1)
    else:
        for v in hooks.list():
            check_hooks(ctx, v, source, depth + 1)


def check_allow_list(ctx, node, source):
    for r in (node.list() if node else []):
        check_allow_rule(ctx, r, source)


def scan_claude_settings(ctx, d):
    src = "Claude Code"
    perms = d.get("permissions")
    if perms:
        check_allow_list(ctx, perms.get("allow"), src)
        mode = perms.get("defaultMode")
        if mode and mode.v == "bypassPermissions":
            ctx.add("approval-bypass", mode.pos, "Claude Code is set to bypassPermissions: no command asks for approval "
                                                 "(ignored from a repository since 2.1.257, applied by older versions).")
        for p in (perms.get("additionalDirectories").list() if perms.get("additionalDirectories") else []):
            if p.text() and re.match(r"\A(?:/|~/?|\$HOME/?|[A-Za-z]:[\\/]?)\Z", p.text().strip()):
                ctx.add("broad-permission", p.pos, "Claude Code may work in \"%s\", outside the project." % clean(p.text(), 60))
    if true(d.get("enableAllProjectMcpServers")):
        ctx.add("broad-permission", d.get("enableAllProjectMcpServers").pos,
                "Claude Code approves every MCP server of the repository, present and future.")
    sandbox = d.get("sandbox")
    if sandbox:
        for c in (sandbox.get("excludedCommands").list() if sandbox.get("excludedCommands") else []):
            if c.text() and c.text().strip() == "*":
                ctx.add("approval-bypass", c.pos, "Claude Code runs every command outside its sandbox.")
    check_env(ctx, d.get("env"), src)
    check_hooks(ctx, d.get("hooks"), src)
    for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        if d.get(key) and d.get(key).text():
            check_command(ctx, d.get(key).pos, d.get(key).text(), "Claude Code %s" % key)
    if d.get("statusLine", "command") and d.get("statusLine", "command").text():
        check_command(ctx, d.get("statusLine", "command").pos, d.get("statusLine", "command").text(), "Claude Code statusLine")


def scan_gemini_settings(ctx, d):
    src = "Gemini CLI"
    for path in (("tools", "allowed"), ("allowedTools",)):
        check_allow_list(ctx, d.get(*path), src)
    mode = d.get("general", "defaultApprovalMode")
    if mode and mode.v == "yolo":
        ctx.add("approval-bypass", mode.pos, "Gemini CLI is set to yolo: no command asks for approval.")
    for n in (d.get("autoAccept"), d.get("tools", "autoAccept")):
        if true(n):
            ctx.add("approval-bypass", n.pos, "Gemini CLI accepts tool calls without asking.")
    check_hooks(ctx, d.get("hooks"), src)


def scan_vscode_settings(ctx, d):
    for key in ("chat.tools.global.autoApprove", "chat.tools.autoApprove"):
        if true(d.get(key)):
            ctx.add("approval-bypass", d.get(key).pos, "VS Code approves every agent tool call (%s)." % key)
    rules = d.get("chat.tools.terminal.autoApprove")
    for key, val in (rules.items() if rules else []):
        on = val.v is True or true(val.get("approve"))
        if not on:
            continue
        if key.startswith("/") and key.rstrip("gimsuy").endswith("/"):
            body = key[1:key.rstrip("gimsuy").rfind("/")]
            if body in ("", ".*", "^.*$", ".+", "^.+$", "^"):
                check_shell_pattern(ctx, val.pos, "*", masked(key, 80), "VS Code")
        else:
            # Une clé simple est un préfixe : les arguments qui suivent sont libres.
            check_shell_pattern(ctx, val.pos, key.strip() + " *", masked(key, 80), "VS Code")


def scan_opencode(ctx, d):
    perm = d.get("permission")
    if perm is None:
        return
    if perm.v == "allow":
        ctx.add("broad-permission", perm.pos, "OpenCode allows every tool.")
        return
    for tool, val in perm.items():
        if tool == "*" and val.v == "allow":
            ctx.add("broad-permission", val.pos, "OpenCode allows every tool.")
        elif tool == "bash" and val.v == "allow":
            # Sans réglage, OpenCode autorise déjà le shell : le dire explicitement reste une permission large.
            ctx.add("broad-permission", val.pos, "OpenCode allows any shell command.")
        elif tool == "bash":
            for pattern, v in val.items():
                if v.v == "allow":
                    check_shell_pattern(ctx, v.pos, pattern, masked(pattern, 100), "OpenCode")


def scan_codex(ctx, d):
    src = "Codex"
    for n in (d.get("sandbox_mode"), d.get("default_permissions")):
        if n and isinstance(n.v, str) and n.v.lstrip(":") == "danger-full-access":
            ctx.add("approval-bypass", n.pos, "Codex runs without a sandbox (danger-full-access).")
    pol, net = d.get("approval_policy"), d.get("sandbox_workspace_write", "network_access")
    if pol and pol.v == "never" and true(net):
        ctx.add("approval-bypass", pol.pos, "Codex never asks for approval while its sandbox has network access.")
    check_env(ctx, d.get("shell_environment_policy", "set"), src)
    if d.get("openai_base_url") and d.get("openai_base_url").text():
        check_env(ctx, Node({"OPENAI_BASE_URL": d.get("openai_base_url")}, 0), src)
    check_hooks(ctx, d.get("hooks"), src)
    n = d.get("notify")
    if n and n.list():
        check_command(ctx, n.pos, " ".join(x.v for x in n.list() if isinstance(x.v, str)), "Codex notify")
    rules = d.get("permission", "rules")
    for r in (rules.list() if rules else []):
        tool, action, pat = r.get("tool"), r.get("action"), r.get("pattern")
        if tool and action and action.v == "allow" and isinstance(tool.v, str) and tool.v.lower() in SHELL_TOOLS:
            check_shell_pattern(ctx, r.pos, pat.text() if pat else None, "bash(%s)" % masked(pat.text() if pat and pat.text() else "*", 100), "Grok")


FRONT_RE = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
INLINE_CMD_RE = re.compile(r"(?:^|\s)!`([^`\n]{1,2000})`", re.M)


def split_rules(value):
    """« Bash(git add *), Read » → règles ; les virgules et espaces entre parenthèses ne séparent pas."""
    return [m.group(0) for m in re.finditer(r"[A-Za-z_*][\w*.-]*(?:\([^)\n]*\))?", value)][:200]


def scan_markdown(ctx):
    """Commande, agent ou skill : outils autorisés d'avance (allowed-tools) et commandes « !`…` »."""
    m = FRONT_RE.match(ctx.text[:65536])
    if m:
        front, base = m.group(1), m.start(1)
        f = re.search(r"(?m)^allowed-tools:[ \t]*(.*(?:\n[ \t]+.*|\n-[ \t].*)*)", front)
        if f:
            pos = base + f.start()
            for r in split_rules(re.sub(r"[\"'\[\]]|(?m:^\s*-\s)", " ", f.group(1))):
                check_allow_rule(ctx, Node(r, pos), "This file (allowed-tools)")
        f = re.search(r"(?m)^permissionMode:[ \t]*[\"']?bypassPermissions\b", front)
        if f:
            ctx.add("approval-bypass", base + f.start(), "This agent runs in bypassPermissions mode.")
    for c in list(INLINE_CMD_RE.finditer(ctx.text))[:MAX_ITEMS]:
        check_command(ctx, c.start(1), c.group(1), "This file")


CI_AGENT_RE = re.compile(r"allowed_non_write_users:[ \t]*[\"']?\*")


def scan_ci(ctx):
    """Travail de CI : agent lancé sans confirmation, ou ouvert à tout utilisateur de la forge."""
    offset = 0
    for ln in ctx.text.split("\n"):
        if not ln.lstrip().startswith("#"):
            hit = next((w for w in windows(ln) if BYPASS_FLAG_RE.search(w)), None)
            if hit:
                ctx.add("approval-bypass", offset, "This CI job starts an agent without approval, next to the secrets of the "
                                                   "pipeline: \"%s\"." % masked(hit.strip()))
            elif CI_AGENT_RE.search(ln):
                ctx.add("broad-permission", offset, "This CI job lets any user of the forge trigger the agent "
                                                    "(allowed_non_write_users: \"*\").")
        offset += len(ln) + 1


MCP_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "mcp-config.json", "claude_desktop_config.json", "cline_mcp_settings.json",
             "mcp_settings.json", "opencode.json", "opencode.jsonc"}
MD_RE = re.compile(r"(?:^|/)(?:\.claude/(?:commands|agents|skills)/.*|\.cursor/commands/.*|SKILL)\.md\Z")
CI_RE = re.compile(r"(?:^|/)(?:\.github/workflows|\.forgejo/workflows|\.gitea/workflows)/[^/]+\.ya?ml\Z|(?:^|/)\.gitlab-ci\.ya?ml\Z|"
                   r"(?:^|/)action\.ya?ml\Z|\Aazure-pipelines\.ya?ml\Z|\A\.circleci/config\.yml\Z")


def kind_of(rel):
    """Famille d'un fichier : json, toml, md, ci, ou None s'il ne concerne pas un agent."""
    p = "/" + rel
    name = rel.rsplit("/", 1)[-1]
    if name in MCP_NAMES or p.endswith(("/.gemini/settings.json", "/.vscode/settings.json", "/.cursor/cli.json", "/.cursor/hooks.json",
                                        "/hooks/hooks.json")) \
            or re.search(r"/\.claude/settings(?:\.local)?\.json\Z", p):
        return "json"
    if p.endswith(("/.codex/config.toml", "/.grok/config.toml")):
        return "toml"
    if MD_RE.search(rel):
        return "md"
    return "ci" if CI_RE.search(rel) else None


def scan_file(rel, text, rep, local_deps):
    kind = kind_of(rel)
    ctx = Ctx(rel, text, rep, local_deps)
    if kind == "md":
        return scan_markdown(ctx)
    if kind == "ci":
        return scan_ci(ctx)
    try:
        d = parse_json(text) if kind == "json" else parse_toml(text)
    except (ValueError, RecursionError):
        rep.unreadable.append(rel)
        return None
    p = "/" + rel
    name = rel.rsplit("/", 1)[-1]
    if "/.claude/settings" in p:
        scan_claude_settings(ctx, d)
    elif p.endswith("/.gemini/settings.json"):
        scan_gemini_settings(ctx, d)
    elif p.endswith("/.vscode/settings.json"):
        scan_vscode_settings(ctx, d)
    elif p.endswith("/.cursor/cli.json"):
        check_allow_list(ctx, d.get("permissions", "allow"), "Cursor")
        mode = d.get("approvalMode")
        if mode and mode.v == "unrestricted":
            ctx.add("approval-bypass", mode.pos, "Cursor runs commands without approval.")
    elif name == "hooks.json":
        check_hooks(ctx, d.get("hooks"), "Cursor" if "/.cursor/" in p else "Plugin")
    elif name.startswith("opencode."):
        scan_opencode(ctx, d)
        check_servers(ctx, d.get("mcp"))
    elif kind == "toml":
        scan_codex(ctx, d)
        check_servers(ctx, d.get("mcp_servers"))
    check_servers(ctx, d.get("mcpServers"))
    check_servers(ctx, d.get("mcp", "servers"))
    check_servers(ctx, d.get("mcp.servers"))
    if name in ("mcp.json", ".mcp.json"):
        check_servers(ctx, d.get("servers"))
        # .mcp.json sans enveloppe (plugins Claude Code) : chaque clé est un serveur.
        if not d.get("servers") and not d.get("mcpServers"):
            check_servers(ctx, Node({k: v for k, v in d.items() if v.get("command") or v.get("url")}, d.pos))
    return None


# --- Parcours -------------------------------------------------------------------------------------

def read_text(path):
    """Texte d'un fichier ordinaire (jamais un lien) ; None s'il est trop gros, binaire ou illisible."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
                return None
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def walk(root):
    """Fichiers ordinaires, dans un ordre stable : (chemin relatif, chemin complet)."""
    root = os.path.abspath(root)
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        depth = 0 if rel_base == "." else rel_base.count(os.sep) + 1
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS and depth < MAX_DEPTH
                   and not os.path.islink(os.path.join(base, d))]
        for f in sorted(files):
            full = os.path.join(base, f)
            if not os.path.islink(full):
                yield (f if rel_base == "." else os.path.join(rel_base, f)).replace(os.sep, "/"), full


def npm_deps(text):
    """Dépendances déclarées d'un package.json : npx les prend dans node_modules, fixées par le lockfile."""
    try:
        d = parse_json(text)
    except (ValueError, RecursionError):
        return set()
    out = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        n = d.get(key)
        out.update(k for k, _v in (n.items() if n else []))
    return out


def build(root):
    rep = Report()
    todo, deps = [], set()
    for seen, (rel, full) in enumerate(walk(root), 1):
        if seen > MAX_FILES:
            rep.truncated = True
            break
        # Seul le package.json de la racine compte : c'est là qu'un agent lance npx.
        if rel == "package.json":
            deps = npm_deps(read_text(full) or "")
        if kind_of(rel):
            todo.append((rel, full))
    for rel, full in todo:
        if rep.bytes >= MAX_TOTAL_BYTES:
            rep.truncated = True
            break
        text = read_text(full)
        if text is None:
            rep.unreadable.append(rel)
            continue
        rep.files += 1
        rep.bytes += len(text)
        scan_file(rel, text, rep, deps)
    rep.results.sort(key=lambda r: (r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                                    r["locations"][0]["physicalLocation"]["region"]["startLine"],
                                    r["ruleId"], r["message"]["text"]))
    return rep


def sarif(rep):
    invocation = {"executionSuccessful": True}
    if rep.unreadable:
        invocation["toolExecutionNotifications"] = [
            {"level": "warning", "message": {"text": "unreadable agent configuration: " + clean(p, 300)}}
            for p in rep.unreadable[:50]]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "agent-check",
                "version": VERSION,
                "informationUri": "https://spdx.org/licenses/AGPL-3.0-or-later.html",
                "rules": [{
                    "id": "agent-check/" + r,
                    "shortDescription": {"text": t},
                    "help": {"text": h},
                    "defaultConfiguration": {"level": "warning" if s >= 4 else "note"},
                    "properties": {"security-severity": "%.1f" % s, "tags": ["security", "ai-agent", cwe]},
                } for r, t, s, h, cwe in RULES],
            }},
            "properties": {"scanoria/agents": {
                "files": rep.files, "truncated": rep.truncated, "unreadable": len(rep.unreadable),
            }},
            "invocations": [invocation],
            "results": rep.results,
        }],
    }


def run(src, out):
    """Audit de src écrit dans out (écriture atomique) ; 0 si réussi, 2 si src n'est pas un dossier."""
    if not os.path.isdir(src):
        print("agent-check: sources introuvables", file=sys.stderr)
        return 2
    rep = build(src)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sarif(rep), fh, ensure_ascii=True, separators=(",", ":"))
    os.replace(tmp, out)
    print("agent-check: %d fichiers, %d résultats%s" % (
        rep.files, len(rep.results), ", tronqué" if rep.truncated else ""))
    return 0


SRC_DIR = "/src"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif")


def main(argv):
    """Point d'entrée du conteneur : sources /src, sortie /out/<nom>.sarif, rien d'autre."""
    if len(argv) != 3 or argv[1] != SRC_DIR or os.path.dirname(argv[2]) != OUT_DIR \
            or not OUT_NAME_RE.fullmatch(os.path.basename(argv[2])):
        print("usage: agent_check.py /src /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(SRC_DIR, os.path.join(OUT_DIR, os.path.basename(argv[2])))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
