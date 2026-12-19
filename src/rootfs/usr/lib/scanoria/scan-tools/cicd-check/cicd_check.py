# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Contrôles CI/CD sans réseau (module cicd-check, P5, 1.2.12).

Lit, SANS RIEN EXÉCUTER, les fichiers du dépôt monté sur /src et écrit un
SARIF 2.1.0 dans /out :

  cicd-check/oidc-trust-broad-subject   politique de confiance OIDC d'un cloud
                                        (AWS, Terraform, CloudFormation) dont
                                        le sujet admis couvre tout dépôt ou
                                        tout projet de la forge (« * »,
                                        « repo:org/* ») : medium
  cicd-check/oidc-trust-missing-subject confiance OIDC envers une forge sans
                                        aucune condition de sujet (AWS) ou
                                        sans attribute_condition (GCP) :
                                        n'importe quel dépôt de la forge peut
                                        endosser le rôle : medium
  cicd-check/oidc-trust-any-ref         sujet qui fixe le dépôt mais admet
                                        toute branche, tout tag ou toute PR : low
  cicd-check/bidi-control               caractère de contrôle bidirectionnel
                                        (« Trojan Source », CVE-2021-42574) : medium
  cicd-check/invisible-unicode-agent    caractère invisible (espace sans
                                        chasse, étiquettes Unicode, sélecteurs
                                        de variante supplémentaires…) dans un
                                        fichier d'instructions d'agent ou une
                                        configuration MCP : instructions
                                        cachées au relecteur : medium
  cicd-check/invisible-unicode          même chose dans un autre fichier : low

Les gravités restent ≤ medium : le gate par défaut (sast_block_from: high) ne
change pas, conformément à la décision P1–P7. Les caractères trouvés sont
nommés par leur code (U+202E…), jamais recopiés ; une valeur de sujet est
recopiée bornée, sans caractère de contrôle.

Bibliothèque standard seulement (python3 -I) ; liens symboliques jamais suivis,
fichiers bornés en nombre et en taille, sortie déterministe et écrite de façon
atomique.
"""

import bisect
import json
import os
import re
import stat
import sys
from urllib.parse import quote

VERSION = "1.0.0"
MAX_FILES = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_DEPTH = 16
MAX_RESULTS = 2000
MAX_PER_FILE = 50

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
             ".venv", "venv", "site-packages", ".tox", "dist", "build", "target", "__pycache__"}

RULES = [
    ("oidc-trust-broad-subject", "Cloud OIDC trust policy accepts any repository of the forge", 5.5,
     "Restrict the subject to one repository and, ideally, one branch or environment "
     "(repo:OWNER/REPO:ref:refs/heads/main, repo:OWNER/REPO:environment:prod)."),
    ("oidc-trust-missing-subject", "Cloud OIDC trust policy without any subject condition", 5.5,
     "Add a subject condition (AWS: <issuer>:sub; GCP: attribute_condition) that names the repository, "
     "otherwise any repository of the forge can assume the role."),
    ("oidc-trust-any-ref", "Cloud OIDC trust policy accepts any branch, tag or pull request of the repository", 3.0,
     "Pin the subject to the branch, tag or environment that deploys (for instance :ref:refs/heads/main)."),
    ("bidi-control", "Bidirectional control character (Trojan Source)", 5.5,
     "Remove the character: it makes the code read differently from what is executed or reviewed."),
    ("invisible-unicode-agent", "Invisible characters in an AI agent instruction or MCP file", 5.5,
     "Remove the characters: they can carry instructions that the model reads and the reviewer does not see."),
    ("invisible-unicode", "Invisible characters in a file", 3.0,
     "Remove the characters unless they are intended; invisible text can hide content from review."),
]
SCORES = {r[0]: r[2] for r in RULES}

CTRL_RE = re.compile("[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\u180e\ufeff\ufff9-\ufffb"
                     "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")


def clean(text, limit):
    """Texte d'un message : caractères de contrôle, bidirectionnels et invisibles retirés, longueur bornée."""
    t = CTRL_RE.sub("", str(text))
    return t if len(t) <= limit else t[: limit - 1] + "…"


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
        self.skipped = 0
        self.truncated = False
        self.per_file = {}

    def add(self, rule, path, line, message, props=None):
        key = (rule, path, line, message)
        if key in self.seen:
            return
        if len(self.results) >= MAX_RESULTS or self.per_file.get(path, 0) >= MAX_PER_FILE:
            self.truncated = True
            return
        self.seen.add(key)
        self.per_file[path] = self.per_file.get(path, 0) + 1
        self.results.append({
            "ruleId": "cicd-check/" + rule,
            "level": "warning" if SCORES[rule] >= 4 else "note",
            "message": {"text": clean(message, 600)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(path, safe="/._-~+@")},
                "region": {"startLine": max(1, int(line))},
            }}],
            "properties": dict({k: clean(v, 200) for k, v in (props or {}).items()},
                               **{"security-severity": "%.1f" % SCORES[rule]}),
        })


# --- Caractères invisibles et bidirectionnels ---------------------------------------------------

BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
# Invisibles sans usage légitime dans du code ou des instructions : espace sans chasse, joints de mot,
# opérateurs invisibles, séparateur mongol, BOM hors début de fichier, annotations interlinéaires, étiquettes Unicode (« ASCII smuggling ») et sélecteurs de
# variante supplémentaires (données cachées). ZWJ et ZWNJ (U+200C, U+200D), utiles aux émojis et à
# plusieurs écritures, ne sont pas retenus.
INVISIBLE_RE = re.compile("[\u200b\u2060-\u2064\u180e\ufeff\ufff9-\ufffb"
                          "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
# Drapeaux de subdivision Unicode recommandés (Angleterre, Écosse, Pays de Galles) : seuls usages
# légitimes des étiquettes ; toute autre suite d'étiquettes peut cacher du texte.
FLAG_TAG_RE = re.compile("\U0001f3f4(?:" + "|".join(
    "".join(chr(0xE0000 + ord(c)) for c in code) for code in ("gbeng", "gbsct", "gbwls")) + ")\U000e007f")

# Fichiers d'instructions d'agents et configurations MCP (zone Z8).
AGENT_NAMES = {"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
               "copilot-instructions.md", "skill.md", ".mcp.json", "mcp.json", "llms.txt", ".goosehints",
               "conventions.md", ".aider.conf.yml"}
AGENT_DIRS_RE = re.compile(r"(^|/)(\.cursor/rules|\.claude|\.github/(prompts|instructions|chatmodes|agents)|"
                           r"\.continue|\.roo|\.kiro|\.windsurf|\.clinerules|\.gemini|skills/[^/]+)/")
AGENT_SUFFIX_RE = re.compile(r"\.(prompt|instructions|chatmode|agent)\.md\Z|\.mdc\Z")
# Traductions : le texte de droite à gauche y emploie légitimement les contrôles bidirectionnels.
LOCALE_RE = re.compile(r"(\.(po|pot|xliff|xlf|resx|strings|arb)\Z)|((^|/)(locales?|i18n|l10n|lang|translations)/)", re.I)


def is_agent_file(rel):
    name = rel.rsplit("/", 1)[-1].lower()
    return name in AGENT_NAMES or bool(AGENT_DIRS_RE.search(rel)) or bool(AGENT_SUFFIX_RE.search(name))


def codes(chars):
    """Codes distincts, triés, bornés : « U+202E, U+2066 »."""
    seen = sorted({ord(c) for c in chars})
    shown = ", ".join("U+%04X" % c for c in seen[:6])
    return shown + (", …" if len(seen) > 6 else "")


def scan_unicode(rel, text, rep):
    lines = None
    if not LOCALE_RE.search(rel):
        found = list(BIDI_RE.finditer(text))
        if found:
            lines = lines or Lines(text)
            rep.add("bidi-control", rel, lines.line(found[0].start()),
                    "%d bidirectional control character(s) (%s): the text may read differently from what "
                    "the tool or the compiler sees." % (len(found), codes(m.group(0) for m in found)),
                    {"characters": codes(m.group(0) for m in found)})
    masked = FLAG_TAG_RE.sub("", text) if "\U0001f3f4" in text else text
    found = [m for m in INVISIBLE_RE.finditer(masked) if not (m.group(0) == "\ufeff" and m.start() == 0)]
    if not found:
        return
    # Positions de masked : la ligne reste juste, les drapeaux retirés ne contiennent pas de saut de ligne.
    ln = Lines(masked).line(found[0].start())
    agent = is_agent_file(rel)
    tags = sum(1 for m in found if 0xE0000 <= ord(m.group(0)) <= 0xE007F)
    detail = " including %d Unicode tag character(s) that can spell hidden text" % tags if tags else ""
    rep.add("invisible-unicode-agent" if agent else "invisible-unicode", rel, ln,
            "%d invisible character(s) (%s)%s%s." % (
                len(found), codes(m.group(0) for m in found), detail,
                " in a file read by an AI agent" if agent else ""),
            {"characters": codes(m.group(0) for m in found)})


# --- Politiques de confiance OIDC des clouds ---------------------------------------------------

# Émetteurs OIDC des forges et des CI : GitHub Actions (et GHES), GitLab (et ses instances), Forgejo,
# Gitea, Codeberg, Terraform Cloud, CircleCI, Bitbucket Pipelines, Azure DevOps.
# Bornes de répétition partout : un fichier hostile (longue suite de lettres sans point) ne doit pas
# rendre la recherche quadratique.
CI_ISSUER = (r"(?:token\.actions\.githubusercontent\.com(?:/[A-Za-z0-9._-]{1,100})?"
             r"|(?:[a-z0-9-]{1,63}\.){0,5}(?:gitlab|forgejo|gitea|codeberg)(?:\.[a-z0-9-]{1,63}){1,4}"
             r"|app\.terraform\.io|oidc\.circleci\.com/org/[A-Za-z0-9-]{1,64}"
             r"|api\.bitbucket\.org/2\.0/workspaces/[^\s\"'/]{1,100}/pipelines-config/identity/oidc"
             r"|vstoken\.dev\.azure\.com/[A-Za-z0-9-]{1,64})")
# Émetteur collé à la fin d'une fenêtre qui précède « :sub » (premier départ = émetteur le plus long).
SUB_TAIL_RE = re.compile(r"(?<![A-Za-z0-9.-])(" + CI_ISSUER + r")\Z")
WEB_IDENTITY_RE = re.compile(r"AssumeRoleWithWebIdentity")
FEDERATED_RE = re.compile(r"oidc-provider/(" + CI_ISSUER + r")")
QUOTED_VALUE_RE = re.compile(r"\"((?:[^\"\\\n]|\\.){0,300})\"|'([^'\n]{0,300})'")
GCP_PROVIDER_RE = re.compile(r"resource\s+\"google_iam_workload_identity_pool_provider\"\s+\"[^\"\n]{1,100}\"\s*\{")
GCP_ISSUER_RE = re.compile(r"issuer_uri\s*=\s*\"https://(" + CI_ISSUER + r")")
OIDC_SUFFIXES = (".json", ".tf", ".tf.json", ".hcl", ".yaml", ".yml", ".template", ".tpl", ".j2")


def subject_values(text, end):
    """Valeurs du sujet qui suivent une clé « <émetteur>:sub » : chaîne ou liste JSON, values = [...]
    d'un aws_iam_policy_document (Terraform), valeur ou liste YAML (CloudFormation)."""
    seg = text[end:end + 800]
    m = re.match(r"[ \t]*[\"']?[ \t]*[:=][ \t]*", seg)
    if m:
        rest = seg[m.end():]
        # JSON ou HCL : valeur à la ligne suivante.
        ahead = rest.lstrip(" \t\r\n")
        if ahead[:1] in ("[", "\"") and rest[:1] in ("\n", "\r"):
            rest = ahead
        if rest.startswith("["):
            close = rest.find("]")
            return [a or b for a, b in QUOTED_VALUE_RE.findall(rest[: close if close >= 0 else len(rest)])]
        q = QUOTED_VALUE_RE.match(rest)
        if q:
            return [q.group(1) or q.group(2) or ""]
        line = rest.split("\n", 1)[0].strip()
        if line and not line.startswith(("{", "#")):
            return [line.split(" #", 1)[0].strip()]
        # YAML : liste en dessous (« - repo:org/* »).
        vals = []
        for ln in rest.split("\n")[1:12]:
            item = re.match(r"[ \t]+-[ \t]+[\"']?([^\"'\n#]{1,300}?)[\"']?[ \t]*(#.*)?$", ln)
            if not item:
                break
            vals.append(item.group(1).strip())
        return vals
    # Terraform : variable = "…:sub" puis values = [...] dans le même bloc condition.
    close = seg.find("}")
    block = seg[: close if close >= 0 else len(seg)]
    v = re.search(r"values\s*=\s*\[([^\]]{0,1200})\]", block)
    if v:
        return [a or b for a, b in QUOTED_VALUE_RE.findall(v.group(1))]
    return []


def subject_scope(value):
    """« broad » si le sujet couvre tout dépôt ou tout projet, « any-ref » s'il fixe le dépôt mais pas
    la branche, None s'il est précis. Formats : repo:OWNER/REPO:…, project_path:GROUP/PROJECT:…,
    organization:…:project:…:workspace:… (Terraform Cloud) ; autre format avec « * » = broad."""
    if "*" not in value and "?" not in value:
        return None
    parts = value.split(":")
    if len(parts) >= 2 and parts[0] in ("repo", "project_path"):
        ident = parts[1]
        if "*" in ident or "?" in ident or not ident or "/" not in ident:
            return "broad"
        owner, _, name = ident.partition("/")
        if not owner or not name:
            return "broad"
        return "any-ref"
    if len(parts) >= 4 and parts[0] == "organization" and parts[2] == "project":
        return "broad" if any(c in parts[1] + parts[3] for c in "*?") else "any-ref"
    return "broad"


MAX_KEYS = 2000


def sub_keys(text):
    """Clés « <émetteur>:sub » du texte, cherchées seulement devant chaque « :sub » (fenêtre bornée)."""
    out, pos = [], text.find(":sub")
    while pos >= 0 and len(out) < MAX_KEYS:
        lo = max(0, pos - 220)
        m = SUB_TAIL_RE.search(text, lo, pos)
        if m:
            end = pos + 4
            if text[end:end + 1] in ("\"", "'"):
                end += 1
            out.append((m.start(), end, m.group(1)))
        pos = text.find(":sub", pos + 4)
    return out


def named_providers(text):
    """Fournisseurs OIDC nommés dans un ARN (…:oidc-provider/<émetteur>) : (position, émetteur)."""
    out, pos = [], text.find("oidc-provider/")
    while pos >= 0 and len(out) < MAX_KEYS:
        m = FEDERATED_RE.match(text, pos)
        if m:
            out.append((pos, m.group(1)))
        pos = text.find("oidc-provider/", pos + 14)
    return out


def scan_oidc(rel, text, rep):
    lines = None
    keys = sub_keys(text)
    for start, end, host in keys:
        for value in subject_values(text, end):
            scope = subject_scope(value)
            if not scope:
                continue
            lines = lines or Lines(text)
            if scope == "broad":
                rep.add("oidc-trust-broad-subject", rel, lines.line(start),
                        "OIDC subject \"%s\" for %s matches any repository or project: any workflow "
                        "of the forge can obtain these cloud credentials." % (clean(value, 120), host),
                        {"issuer": host, "subject": value})
            else:
                rep.add("oidc-trust-any-ref", rel, lines.line(start),
                        "OIDC subject \"%s\" for %s accepts any branch, tag or pull request of the "
                        "repository." % (clean(value, 120), host), {"issuer": host, "subject": value})
    web = WEB_IDENTITY_RE.search(text)
    if web:
        # Fournisseur nommé (…:oidc-provider/<émetteur>) : chaque déclaration est jugée dans sa part du
        # fichier (à mi-chemin des fournisseurs nommés voisins) ; sans clé « <émetteur>:sub » dans cette
        # part, aucun sujet n'est exigé.
        named = named_providers(text)
        missing = []
        for i, (pos, host) in enumerate(named):
            lo = (named[i - 1][0] + pos) // 2 if i else 0
            hi = (pos + named[i + 1][0]) // 2 if i + 1 < len(named) else len(text)
            if not any(h == host and lo <= k < hi for k, _e, h in keys):
                missing.append((pos, host))
        if not named and not keys and not re.search(r":sub[\"'\s]", text):
            # Fournisseur désigné indirectement (aws_iam_openid_connect_provider.x.arn) : l'émetteur cité
            # ailleurs dans le fichier, et aucune clé « :sub » du tout.
            for host in ("token.actions.githubusercontent.com", "app.terraform.io", "gitlab.com"):
                if host in text:
                    missing.append((web.start(), host))
                    break
        for pos, host in missing[:5]:
            lines = lines or Lines(text)
            rep.add("oidc-trust-missing-subject", rel, lines.line(pos),
                    "Role assumable with an OIDC token from %s without any subject condition: any "
                    "repository of that forge can assume it." % host, {"issuer": host})
    found = list(GCP_PROVIDER_RE.finditer(text))[:MAX_KEYS]
    for i, m in enumerate(found):
        # Bloc borné au fournisseur suivant : un fichier de blocs non fermés reste linéaire.
        stop = found[i + 1].start() if i + 1 < len(found) else len(text)
        block = brace_block(text, m.end() - 1, stop)
        iss = GCP_ISSUER_RE.search(block)
        if iss and not re.search(r"(^|\n)[ \t]*attribute_condition[ \t]*=", block):
            lines = lines or Lines(text)
            rep.add("oidc-trust-missing-subject", rel, lines.line(m.start()),
                    "Workload identity provider for %s without attribute_condition: any repository of "
                    "that forge can impersonate the bound service accounts." % iss.group(1),
                    {"issuer": iss.group(1)})


def brace_block(text, start, stop, limit=20000):
    """Bloc HCL qui commence à l'accolade text[start] (chaînes entre guillemets sautées), borné."""
    depth, i, end = 0, start, min(len(text), start + limit, stop)
    while i < end:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < end and text[j] != '"' and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = j
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    return text[start:end]


# --- Parcours -----------------------------------------------------------------------------------

def read_text(path):
    """Texte d'un fichier ordinaire (jamais un lien) ; None s'il est trop gros, binaire ou illisible."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        head = os.read(fd, 8192)
        # Binaire reconnu sur les 8 premiers Kio, sans lire la suite.
        if b"\x00" in head:
            return None
        chunks, size = [head], len(head)
        while head and size <= MAX_FILE_BYTES:
            data = os.read(fd, 1 << 20)
            if not data:
                break
            chunks.append(data)
            size += len(data)
    except OSError:
        return None
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if size > MAX_FILE_BYTES:
        return None
    return raw.decode("utf-8", errors="replace")


def walk(root, rep):
    root = os.path.abspath(root)
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        depth = 0 if rel_base == "." else rel_base.count(os.sep) + 1
        keep = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                if d not in (".git", ".hg", ".svn", "__pycache__"):
                    rep.skipped += 1
                continue
            if os.path.islink(os.path.join(base, d)) or depth >= MAX_DEPTH:
                rep.skipped += 1
                continue
            keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            full = os.path.join(base, f)
            if os.path.islink(full):
                rep.skipped += 1
                continue
            yield (f if rel_base == "." else os.path.join(rel_base, f)).replace(os.sep, "/"), full


def build(root):
    rep = Report()
    seen = 0
    for rel, full in walk(root, rep):
        # Budget compté sur tous les fichiers rencontrés, lisibles ou non.
        seen += 1
        if seen > MAX_FILES or rep.bytes >= MAX_TOTAL_BYTES:
            rep.truncated = True
            break
        text = read_text(full)
        if text is None:
            rep.skipped += 1
            continue
        rep.files += 1
        rep.bytes += len(text)
        scan_unicode(rel, text, rep)
        if rel.lower().endswith(OIDC_SUFFIXES) and (":sub" in text or "AssumeRoleWithWebIdentity" in text
                                                    or "google_iam_workload_identity_pool_provider" in text):
            scan_oidc(rel, text, rep)
    rep.results.sort(key=lambda r: (r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                                    r["locations"][0]["physicalLocation"]["region"]["startLine"],
                                    r["ruleId"], r["message"]["text"]))
    return rep


def sarif(rep):
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "cicd-check",
                "version": VERSION,
                "informationUri": "https://spdx.org/licenses/AGPL-3.0-or-later.html",
                "rules": [{
                    "id": "cicd-check/" + r,
                    "shortDescription": {"text": t},
                    "help": {"text": h},
                    "defaultConfiguration": {"level": "warning" if s >= 4 else "note"},
                    "properties": {"security-severity": "%.1f" % s, "tags": ["security", "ci"]},
                } for r, t, s, h in RULES],
            }},
            "properties": {"scanoria/cicd": {
                "files": rep.files, "truncated": rep.truncated, "skipped": rep.skipped,
            }},
            "invocations": [{"executionSuccessful": True}],
            "results": rep.results,
        }],
    }


def run(src, out):
    """Contrôles de src écrits dans out (écriture atomique) ; 0 si réussi, 2 si src n'est pas un dossier."""
    if not os.path.isdir(src):
        print("cicd-check: sources introuvables", file=sys.stderr)
        return 2
    rep = build(src)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sarif(rep), fh, ensure_ascii=True, separators=(",", ":"))
    os.replace(tmp, out)
    print("cicd-check: %d fichiers, %d résultats%s" % (
        rep.files, len(rep.results), ", tronqué" if rep.truncated else ""))
    return 0


SRC_DIR = "/src"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif")


def main(argv):
    """Point d'entrée du conteneur : sources /src, sortie /out/<nom>.sarif, rien d'autre."""
    if len(argv) != 3 or argv[1] != SRC_DIR or os.path.dirname(argv[2]) != OUT_DIR \
            or not OUT_NAME_RE.fullmatch(os.path.basename(argv[2])):
        print("usage: cicd_check.py /src /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(SRC_DIR, os.path.join(OUT_DIR, os.path.basename(argv[2])))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
