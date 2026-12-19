# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Contenu de /src et outils lancés selon le contenu (0.6, V6, contrat 23).

Après la récupération de la source, le runner parcourt une fois /src (déjà
borné par fetch.bound_tree : fichiers réguliers et répertoires seulement) et
en tire :
  - l'empreinte du contenu (« tree ») : SHA-256 de la liste triée des
    chemins, modes et SHA-256 des fichiers, telle que les modules la voient.
    Elle entre dans la clé du cache de résultats (V4, contrat 21) ; le .git de
    la racine n'y entre pas (ses paquets varient d'une récupération à l'autre,
    et les modules qui lisent l'historique ne sont jamais réutilisés) ;
  - la détection : nombre de fichiers par clé de la détection F1, calculée sur
    les chemins seuls, rangée par la console dans content_detection. Seule
    exception, la clé « llm » (1.1.19, K13, K15, K16) : nombre de manifestes
    de dépendances du dépôt (package.json, requirements*.txt, pyproject.toml,
    go.mod, pom.xml…) qui déclarent directement un SDK d'application LLM ou
    d'agent (openai, anthropic, langchain, llama-index, ollama…). Seuls ces
    manifestes sont lus, bornés en taille, hors répertoires de dépendances
    (node_modules, vendor, .venv…) et jamais les fichiers de verrouillage :
    une dépendance indirecte ne fait pas d'un dépôt une application LLM ;
  - l'applicabilité : un module qui déclare scan.applies_to ne tourne que si
    au moins un fichier correspond à une de ses clés ou à un de ses motifs.
    Sinon il est « not-applicable » (couverture G15, jamais absent pour G13).
    Les répertoires de dépendances (node_modules, vendor…) comptent : dans le
    doute, le module tourne. Un module sans applies_to tourne toujours, et un
    applies_to mal formé fait tourner le module.
"""

import hashlib
import json
import os
import re
import stat

# Clés de la détection F1 (webui/server/projects/detect.ts), sur les chemins seuls.
_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
              "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "go.sum", "gradle.lockfile",
              "Cargo.lock", "composer.lock", "Gemfile.lock", "packages.lock.json"}
_MANIFEST_RE = re.compile(r"(package\.json|pyproject\.toml|requirements(-[a-z0-9_-]+)?\.txt|Pipfile|go\.mod|pom\.xml"
                          r"|build\.gradle(\.kts)?|Cargo\.toml|composer\.json|Gemfile|.+\.csproj)\Z")
_EXT = {
    "python": {"py", "pyi"},
    "javascript": {"js", "mjs", "cjs", "jsx", "vue", "svelte", "ts", "tsx", "mts", "cts"},
    "go": {"go"},
    "java": {"java"},
    "shell": {"sh", "bash", "zsh", "ksh"},
    "terraform": {"tf"},
}
_CONTAINER_RE = re.compile(r"(Dockerfile|Containerfile)(\..+)?\Z")
_ANSIBLE_RE = re.compile(r"(^|/)(roles/[^/]+/tasks/main\.ya?ml|(playbooks?/.+|site|playbook)\.ya?ml)\Z")
# 1.2.12 (P5) : Azure Pipelines aussi (poutine).
_CI_RE = re.compile(r"(\.(github|forgejo|gitea)/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|azure-pipelines[^/]*\.ya?ml)\Z")

DETECT_KEYS = ("containers", "terraform", "helm", "ansible", "ci", "shell", "python", "javascript", "go", "java",
               "lockfiles", "manifests", "llm")
CHUNK = 1 << 20

# 1.1.19 (K13, K15, K16) : SDK qui font d'un dépôt une application LLM, un agent ou un RAG, déclarés
# directement dans un manifeste. Noms comparés exactement (normalisés comme PyPI : minuscules, « _ » et
# « . » → « - ») ; un préfixe se termine par « / » ou « - » et ne couvre que les paquets de la même famille.
_LLM_PY = {"openai", "anthropic", "ollama", "litellm", "mistralai", "cohere", "groq", "google-generativeai",
           "google-genai", "langchain", "langgraph", "llama-index", "llama-index-core", "llamaindex", "crewai",
           "pyautogen", "autogen-agentchat", "ag2", "semantic-kernel", "haystack-ai", "farm-haystack", "dspy",
           "dspy-ai", "smolagents", "pydantic-ai", "pydantic-ai-slim", "openai-agents", "instructor", "guidance",
           "langroid", "agno", "phidata", "letta", "mem0ai"}
_LLM_PY_PREFIX = ("langchain-", "llama-index-llms-", "llama-index-embeddings-", "autogen-")
_LLM_JS = {"openai", "@anthropic-ai/sdk", "langchain", "ollama", "llamaindex", "ai", "@google/generative-ai",
           "@google/genai", "@mistralai/mistralai", "cohere-ai", "groq-sdk", "@openai/agents", "@mastra/core"}
_LLM_JS_PREFIX = ("@langchain/", "@ai-sdk/", "@llamaindex/")
_LLM_GO_PREFIX = ("github.com/sashabaranov/go-openai", "github.com/openai/openai-go", "github.com/anthropics/anthropic-sdk-go",
                  "github.com/tmc/langchaingo", "github.com/ollama/ollama", "github.com/cloudwego/eino",
                  "github.com/firebase/genkit", "google.golang.org/genai", "github.com/google/generative-ai-go")
_LLM_TEXT_RE = {
    # Java (Maven, Gradle) : groupes des SDK.
    "java": re.compile(r"(?<![\w.-])(dev\.langchain4j|org\.springframework\.ai|com\.openai|com\.anthropic"
                       r"|io\.github\.ollama4j|com\.theokanning\.openai-gpt3-java)(?![\w-])"),
    # .NET : PackageReference.
    "dotnet": re.compile(r"Include\s*=\s*[\"'](Microsoft\.SemanticKernel[\w.]*|OpenAI|Azure\.AI\.OpenAI|Anthropic\.SDK"
                         r"|OllamaSharp|LangChain[\w.]*|Microsoft\.Extensions\.AI[\w.]*)[\"']", re.I),
    # Ruby (Gemfile).
    "ruby": re.compile(r"^[ \t]*gem[ \t]+[\"'](ruby-openai|openai|anthropic|langchainrb|ollama-ai|ruby_llm)[\"']", re.M),
}
_LLM_RUST = {"async-openai", "openai-api-rs", "ollama-rs", "rig-core", "anthropic-sdk", "langchain-rust"}
_LLM_MANIFESTS = re.compile(r"(package\.json|composer\.json|pyproject\.toml|requirements(-[a-z0-9_-]+)?\.(txt|in)|Pipfile"
                            r"|setup\.cfg|go\.mod|pom\.xml|build\.gradle(\.kts)?|Gemfile|Cargo\.toml|.+\.csproj)\Z")
_DEP_DIRS = {"node_modules", "vendor", ".venv", "venv", "site-packages", "dist-packages", "bower_components",
             "third_party", "third-party", ".tox", ".git", "target", "Pods"}
LLM_MAX_BYTES = 512 * 1024
LLM_MAX_FILES = 400


def keys_of(rel):
    """Clés de détection d'un chemin relatif (séparateur « / »)."""
    name = rel.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    out = [k for k, exts in _EXT.items() if ext in exts]
    if _CONTAINER_RE.match(name) or re.search(r"\.(dockerfile|containerfile)\Z", name, re.I):
        out.append("containers")
    if name == "Chart.yaml":
        out.append("helm")
    if name == "ansible.cfg" or _ANSIBLE_RE.search(rel):
        out.append("ansible")
    if _CI_RE.match(rel) or name == "Jenkinsfile":
        out.append("ci")
    if name in _LOCKFILES:
        out.append("lockfiles")
    if _MANIFEST_RE.match(name):
        out.append("manifests")
    return out


def _py_name(raw):
    return re.sub(r"[-_.]+", "-", raw.strip().lower())


def _py_llm(name):
    n = _py_name(name)
    return n in _LLM_PY or n.startswith(_LLM_PY_PREFIX)


def _js_llm(name):
    return isinstance(name, str) and (name in _LLM_JS or name.startswith(_LLM_JS_PREFIX))


_REQ_RE = re.compile(r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@(,]|$)")


def _toml(text):
    try:
        import tomllib
        doc = tomllib.loads(text)
    except (ImportError, ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _dig(doc, *path):
    for k in path:
        doc = doc.get(k) if isinstance(doc, dict) else None
    return doc


def _pyproject_names(doc):
    """Noms des dépendances directes d'un pyproject.toml (PEP 621, PEP 735, Poetry) ou d'un Pipfile."""
    reqs, names = [], []
    deps = _dig(doc, "project", "dependencies")
    reqs += deps if isinstance(deps, list) else []
    for table in (_dig(doc, "project", "optional-dependencies"), doc.get("dependency-groups")):
        for v in table.values() if isinstance(table, dict) else ():
            reqs += v if isinstance(v, list) else []
    for r in reqs:
        m = _REQ_RE.match(r) if isinstance(r, str) else None
        if m:
            names.append(m.group(1))
    tables = [_dig(doc, "tool", "poetry", "dependencies"), _dig(doc, "tool", "poetry", "dev-dependencies"),
              doc.get("packages"), doc.get("dev-packages")]
    groups = _dig(doc, "tool", "poetry", "group")
    tables += [g.get("dependencies") for g in (groups.values() if isinstance(groups, dict) else ()) if isinstance(g, dict)]
    for t in tables:
        if isinstance(t, dict):
            names += list(t)
    return names


def llm_manifest(name, text):
    """Vrai si le manifeste « name » (nom de fichier) déclare directement un SDK d'application LLM.

    Le contenu vient du dépôt analysé (donnée hostile) : toute erreur de lecture donne False, jamais une
    exception qui ferait perdre l'inspection de la source."""
    try:
        return _llm_manifest(name, text)
    except Exception:   # noqa: BLE001 (JSON ou TOML hostile, imbrication profonde, types inattendus)
        return False


def _llm_manifest(name, text):
    if name in ("package.json", "composer.json"):
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return False
        if not isinstance(doc, dict):
            return False
        sections = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies") \
            if name == "package.json" else ("require", "require-dev")
        for sec in sections:
            deps = doc.get(sec)
            if isinstance(deps, dict):
                if name == "package.json" and any(_js_llm(k) for k in deps):
                    return True
                if name == "composer.json" and any(k in ("openai-php/client", "theodo-group/llphant",
                                                         "probots-io/ollama-php") for k in deps):
                    return True
        return False
    if name.startswith("requirements") or name == "setup.cfg":
        for line in text.splitlines():
            line = line.split("#", 1)[0]
            if line.lstrip().startswith("-"):
                continue
            m = _REQ_RE.match(line)
            if m and _py_llm(m.group(1)):
                return True
        return False
    if name in ("pyproject.toml", "Pipfile"):
        return any(isinstance(n, str) and _py_llm(n) for n in _pyproject_names(_toml(text)))
    if name == "go.mod":
        mods = re.findall(r"(?m)^[ \t]*(?:require[ \t]+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)[ \t]+v", text)
        return any(m == p or m.startswith(p + "/") for m in mods for p in _LLM_GO_PREFIX)
    if name in ("pom.xml",) or name.startswith("build.gradle"):
        return bool(_LLM_TEXT_RE["java"].search(text))
    if name.endswith(".csproj"):
        return bool(_LLM_TEXT_RE["dotnet"].search(text))
    if name == "Gemfile":
        return bool(_LLM_TEXT_RE["ruby"].search(text))
    if name == "Cargo.toml":
        doc = _toml(text)
        deps = [_dig(doc, "dependencies"), _dig(doc, "dev-dependencies"), _dig(doc, "workspace", "dependencies")]
        return any(k in _LLM_RUST for t in deps if isinstance(t, dict) for k in t)
    return False


def _llm_candidate(rel):
    parts = rel.split("/")
    return bool(_LLM_MANIFESTS.match(parts[-1])) and not any(p in _DEP_DIRS for p in parts[:-1])


def _read_small(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        data = f.read(LLM_MAX_BYTES + 1)
    return None if len(data) > LLM_MAX_BYTES else data.decode("utf-8", "replace")


def _file_sha256(path):
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError("not a regular file")
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def inspect(root):
    """(tree, detection, chemins) de root, parcouru sans suivre de lien.

    tree : empreinte hexadécimale du contenu (None si un fichier est illisible) ; detection : {clé: nombre} des
    clés présentes ; chemins : liste triée des fichiers (relatifs, « / »)."""
    entries, detection, unknown, llm_read = [], {}, False, 0
    for d, dirs, names in os.walk(root, topdown=True, followlinks=False):
        reld = os.path.relpath(d, root)
        if reld == ".":
            dirs[:] = [n for n in dirs if n != ".git"]
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(d, n)
            rel = n if reld == "." else "%s/%s" % (reld.replace(os.sep, "/"), n)
            if reld == "." and n == ".git":
                continue
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                digest = _file_sha256(p) if unknown is False else ""
            except OSError:
                unknown = True     # fichier illisible : empreinte inconnue, aucune réutilisation (V4)
                digest = ""
            entries.append((rel, "x" if st.st_mode & 0o111 else "f", digest))
            for k in keys_of(rel):
                detection[k] = detection.get(k, 0) + 1
            if llm_read < LLM_MAX_FILES and _llm_candidate(rel):
                llm_read += 1
                try:
                    text = _read_small(p)
                except OSError:
                    text = None
                if text is not None and llm_manifest(n, text):
                    detection["llm"] = detection.get("llm", 0) + 1
    entries.sort()
    if unknown:
        return None, detection, [e[0] for e in entries]
    h = hashlib.sha256(b"scanoria-tree-v1\n")
    for rel, mode, digest in entries:
        h.update(("%s %s %s\n" % (mode, digest, rel)).encode("utf-8", "surrogateescape"))
    return h.hexdigest(), detection, [e[0] for e in entries]


def glob_re(pattern):
    """Expression régulière d'un motif : « ** » tout chemin, « * » un segment,
    « ? » un caractère, {a,b} une alternative, [..] une classe. Un motif sans
    « / » porte sur le nom du fichier, à toute profondeur."""
    if "/" not in pattern:
        pattern = "**/" + pattern
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            j = pattern.find("}", i)
            if j < 0:
                raise ValueError("unbalanced brace")
            out.append("(?:%s)" % "|".join(re.escape(a) for a in pattern[i + 1:j].split(",")))
            i = j + 1
            continue
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j < 0:
                raise ValueError("unbalanced bracket")
            body = pattern[i + 1:j].replace("\\", "\\\\")
            out.append("[%s]" % (("^" + body[1:]) if body.startswith("!") else body))
            i = j + 1
            continue
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


def applies(manifest, detection, paths):
    """None si le module tourne, sinon la raison « no-matching-files »."""
    spec = (manifest.get("scan") or {}).get("applies_to")
    if spec is None:
        return None
    if not isinstance(spec, dict):
        return None
    keys = spec.get("detect") or []
    pats = spec.get("paths") or []
    if not isinstance(keys, list) or not isinstance(pats, list) or (not keys and not pats):
        return None
    if any(isinstance(k, str) and detection.get(k) for k in keys):
        return None
    try:
        res = [glob_re(p) for p in pats if isinstance(p, str) and p and ".." not in p and not p.startswith("/")]
    except (ValueError, re.error):
        return None
    if len(res) != len(pats):
        return None
    for rel in paths:
        if any(r.match(rel) for r in res):
            return None
    return "no-matching-files"
