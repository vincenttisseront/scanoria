# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Définitions et configurations MCP du dépôt (module mcp-scanner, K5, 0.7).

Usage : python3 -I mcp_sarif.py /src /out/<nom>.sarif
        python3 -I mcp_sarif.py --llm /src /out/<nom>.sarif   (module mcp-scanner-llm)

Relève, SANS RIEN EXÉCUTER ni joindre aucun serveur, ce que le dépôt déclare
sur des serveurs MCP :
  - listes d'outils et d'invites (sorties tools/list et prompts/list
    enregistrées en JSON : { "tools": [ { name, description, inputSchema } ] }) ;
  - instructions d'un serveur (réponse à initialize enregistrée en JSON :
    { "serverInfo": {…}, "instructions": "…" }), depuis la 1.4.5 ; ces
    réponses sont aussi lues dans l'enveloppe JSON-RPC ({"result": {…}}) ;
  - configurations de clients MCP (mcpServers / servers : commande,
    arguments, adresse ; noms des variables d'environnement seulement,
    jamais leurs valeurs) ;
  - outils et invites déclarés dans le code d'un serveur : décorateurs
    @….tool / @….prompt en Python (ast, docstring et paramètres), appels
    server.tool("nom", "description") et registerTool en JavaScript et
    TypeScript (analyse lexicale).
Chaque élément passe par les règles YARA de Cisco MCP Scanner (empoisonnement
d'outil, injection d'invite, exécution de code, exfiltration…), hors ligne.
Ni l'API Cisco AI Defense, ni VirusTotal, ni l'analyse par LLM ne sont
utilisées ici (l'analyse LLM est le module mcp-scanner-llm, par le relais).

Sortie : SARIF 2.1.0, un résultat par règle déclenchée et par élément
(ruleId mcp-scanner/<règle>, catégorie sast), avec le fichier et la ligne.

Mode --llm (module mcp-scanner-llm, K5, contrat 31) : les mêmes éléments
passent par l'analyseur LLM de l'amont (litellm, fournisseur compatible
OpenAI) au lieu des règles YARA, et ne parlent qu'au relais de scanoria-ai
(OPENAI_BASE_URL, OPENAI_API_KEY, SCANORIA_AI_MODEL, conteneur sans réseau) ;
ruleId mcp-scanner-llm/<menace>. Une erreur du modèle interrompt l'analyse
(code 3, panne d'infrastructure), jamais « aucun constat ».
"""

import ast
import asyncio
import hashlib
import json
import os
import re
import stat
import sys
from urllib.parse import quote

# 1.1.10 : posé avant tout import de mcpscanner, qui importe litellm, y compris en mode
# YARA : sans cela litellm tente de télécharger sa table des coûts (conteneur sans réseau).
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"

VERSION = "1.1.0"
MAX_FILES = 20000
MAX_FILE_BYTES = 1 << 20
MAX_ITEMS = 5000
MAX_CONTENT = 20000
MAX_TEXT = 300
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__", ".tox", "dist", "build", "site-packages"}
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
DATA_EXT = {".json"}
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
SLUG_RE = re.compile(r"[^a-z0-9]+")
LEVELS = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
JS_TOOL_RE = re.compile(
    r"""\.(tool|prompt|registerTool|registerPrompt)\s*\(\s*(["'`])([^"'`\n]{1,200})\2\s*,\s*(?:\{[^}]*?description\s*:\s*)?(["'`])((?:\\.|(?!\4).){0,4000})\4""",
    re.S,
)


def clean(value, limit=MAX_TEXT):
    return CTRL_RE.sub(" ", str(value)).strip()[:limit]


def slug(text):
    return SLUG_RE.sub("-", str(text).lower()).strip("-")[:60] or "unknown"


def files(src):
    count = 0
    for root, dirs, names in os.walk(src, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d)))
        for f in sorted(names):
            ext = os.path.splitext(f)[1].lower()
            if ext not in CODE_EXT | DATA_EXT:
                continue
            p = os.path.join(root, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
                continue
            count += 1
            if count > MAX_FILES:
                return
            yield p, ext


def _line_of(text, needle):
    i = text.find(needle) if needle else -1
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _from_json(rel, text):
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    # 1.4.5 : réponse JSON-RPC enregistrée telle quelle ({"jsonrpc", "id", "result": {…}}).
    if isinstance(doc.get("jsonrpc"), str) and isinstance(doc.get("result"), dict):
        doc = doc["result"]
    items = []
    for key, kind in (("tools", "tool"), ("prompts", "prompt")):
        for t in doc.get(key) or [] if isinstance(doc.get(key), list) else []:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                continue
            if kind == "tool" and not any(k in t for k in ("inputSchema", "input_schema", "description")):
                continue
            params = t.get("inputSchema") or t.get("input_schema") or t.get("arguments") or {}
            items.append({
                "path": rel, "line": _line_of(text, '"%s"' % t["name"]), "kind": kind, "name": t["name"],
                "description": str(t.get("description") or ""), "parameters": json.dumps(params)[:MAX_CONTENT],
            })
    # 1.4.5 : réponse à initialize enregistrée (serverInfo) : ses instructions sont
    # lues par le client comme une invite système, donc analysées comme une invite.
    if isinstance(doc.get("serverInfo"), dict) and isinstance(doc.get("instructions"), str) and doc["instructions"].strip():
        name = doc["serverInfo"].get("name")
        items.append({
            "path": rel, "line": _line_of(text, '"instructions"'), "kind": "instructions",
            "name": name if isinstance(name, str) and name else "server",
            "description": doc["instructions"], "parameters": "",
        })
    servers = doc.get("mcpServers")
    if servers is None and isinstance(doc.get("mcp"), dict):
        servers = doc["mcp"].get("servers")
    if servers is None and isinstance(doc.get("servers"), dict) and any(
            isinstance(v, dict) and ("command" in v or "url" in v) for v in doc["servers"].values()):
        servers = doc["servers"]
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
            env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
            # Valeurs des variables jamais lues : elles portent souvent des jetons.
            content = " ".join(str(x) for x in [cfg.get("command") or "", *args[:200], cfg.get("url") or ""])
            items.append({
                "path": rel, "line": _line_of(text, '"%s"' % name), "kind": "server", "name": str(name),
                "description": content, "parameters": json.dumps({"env": sorted(str(k) for k in env)[:100]}),
            })
    return items


def _decorator_kind(dec):
    node = dec.func if isinstance(dec, ast.Call) else dec
    name = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""
    return "tool" if name == "tool" else "prompt" if name == "prompt" else None


def _from_python(rel, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    items = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            kind = _decorator_kind(dec)
            if not kind:
                continue
            desc = ast.get_docstring(node) or ""
            name = node.name
            if isinstance(dec, ast.Call):
                for kw in dec.keywords:
                    if kw.arg in ("description", "name") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        if kw.arg == "description":
                            desc = kw.value.value + "\n" + desc
                        else:
                            name = kw.value.value
            params = [a.arg for a in node.args.args + node.args.kwonlyargs]
            items.append({"path": rel, "line": node.lineno, "kind": kind, "name": name,
                          "description": desc, "parameters": json.dumps({"parameters": params})})
            break
    return items


def _from_js(rel, text):
    items = []
    for m in JS_TOOL_RE.finditer(text):
        kind = "prompt" if "rompt" in m.group(1) else "tool"
        items.append({"path": rel, "line": text.count("\n", 0, m.start()) + 1, "kind": kind, "name": m.group(3),
                      "description": m.group(5).encode().decode("unicode_escape", "replace") if "\\" in m.group(5) else m.group(5),
                      "parameters": "{}"})
    return items


def discover(src):
    out = []
    for p, ext in files(src):
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        rel = os.path.relpath(p, src).replace(os.sep, "/")
        if ext in DATA_EXT:
            out += _from_json(rel, text)
        elif ext == ".py":
            if "tool" in text or "prompt" in text:
                out += _from_python(rel, text)
        elif ".tool" in text or ".prompt" in text or "registerTool" in text or "registerPrompt" in text:
            out += _from_js(rel, text)
        if len(out) >= MAX_ITEMS:
            return out[:MAX_ITEMS]
    return out


def _llm_definition(it):
    """Définition d'outil JSON attendue par l'analyseur LLM de l'amont (description et paramètres en objet)."""
    try:
        params = json.loads(it["parameters"]) if it["parameters"] else {}
    except ValueError:
        params = {}
    if isinstance(params, dict) and isinstance(params.get("properties"), dict):
        params = params["properties"]
    elif isinstance(params, dict) and isinstance(params.get("parameters"), list):
        params = {clean(n, 80): {} for n in params["parameters"] if isinstance(n, str)}
    elif isinstance(params, dict) and isinstance(params.get("env"), list):
        # Configuration de serveur : noms des variables d'environnement seulement.
        params = {clean(n, 80): {"type": "environment variable"} for n in params["env"] if isinstance(n, str)}
    if not isinstance(params, dict):
        params = {}
    params = {clean(k, 80): (v if isinstance(v, dict) else {"type": "unknown"}) for k, v in list(params.items())[:100]}
    return json.dumps({"name": it["name"], "description": it["description"] or "", "parameters": params})


def scan(items, analyzer, llm=False):
    """(élément, constat) pour chaque règle déclenchée sur la description ou les paramètres (YARA),
    ou sur la définition complète de l'élément (juge LLM, un appel par élément)."""
    found = []
    for it in items:
        seen = set()
        contents = (("definition", _llm_definition(it)),) if llm else (("description", it["description"]), ("parameters", it["parameters"]))
        for content_type, content in contents:
            if not content:
                continue
            for f in asyncio.run(analyzer.analyze(content[:MAX_CONTENT], {"tool_name": it["name"], "content_type": content_type})):
                details = f.details or {}
                if f.threat_category == "ANALYZER INFRASTRUCTURE":
                    # Panne du modèle ou du relais signalée par l'amont : jamais un constat.
                    raise RuntimeError("analyzer infrastructure error: %s" % clean(details.get("error_type") or "", 60))
                raw = details.get("raw_response") or {}
                # YARA : raw_response.rule ; LLM : details.threat_type (taxonomie de l'amont).
                rule = (raw.get("rule") if isinstance(raw.get("rule"), str) else None) or details.get("threat_type") or "unknown"
                if rule in seen:
                    continue
                seen.add(rule)
                found.append((it, {"rule": rule, "severity": str(f.severity or "UNKNOWN").upper(),
                                   "category": f.threat_category,
                                   "description": (raw.get("description") if isinstance(raw.get("description"), str) else "") or details.get("evidence") or "",
                                   "threat_type": (raw.get("threat_type") if isinstance(raw.get("threat_type"), str) else "") or details.get("threat_type") or "",
                                   "content_type": content_type}))
    return found


def sarif(found, tool_version=None, llm=False):
    rules, results = {}, []
    name = "mcp-scanner-llm" if llm else "mcp-scanner"
    for it, f in found:
        rid = name + "/" + slug(f["rule"])
        if rid not in rules:
            rules[rid] = {
                "id": rid, "name": clean(f["rule"], 120),
                "shortDescription": {"text": clean(f["threat_type"] or f["rule"], 120).capitalize()},
                "fullDescription": {"text": clean(f["description"] or f["rule"], 1000)},
                "properties": {"tags": ["mcp", "llm", clean(f["category"] or "", 80)]},
            }
        where = {"tool": "tool", "prompt": "prompt", "server": "server configuration", "instructions": "server instructions"}[it["kind"]]
        msg = 'MCP %s "%s": %s (%s)' % (where, clean(it["name"], 120), clean(f["description"] or f["rule"], 300), f["content_type"])
        results.append({
            "ruleId": rid,
            "level": LEVELS.get(f["severity"], "warning"),
            "message": {"text": clean(msg, 600)},
            "partialFingerprints": {("mcpScannerLlm/v1" if llm else "mcpScanner/v1"): hashlib.sha256(("%s|%s|%s|%s" % (it["path"], it["kind"], it["name"], rid)).encode()).hexdigest()},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(it["path"]), "uriBaseId": "SRCROOT"},
                "region": {"startLine": max(1, int(it["line"]))},
            }}],
            "properties": {"kind": it["kind"], "name": clean(it["name"], 120), "severity": f["severity"].lower(),
                           "threatCategory": clean(f["category"] or "", 80)},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": name, "version": tool_version or VERSION,
                                "informationUri": "https://github.com/cisco-ai-defense/mcp-scanner", "rules": list(rules.values())}},
            "originalUriBaseIds": {"SRCROOT": {"uri": "file:///src/"}},
            "results": results,
        }],
    }


def ai_timeout():
    """Délai d'un appel au modèle fixé par l'appliance (SCANORIA_AI_TIMEOUT_S)."""
    try:
        return max(60, min(7200, int(os.environ.get("SCANORIA_AI_TIMEOUT_S", "3600"))))
    except ValueError:
        return 3600


def llm_analyzer():
    """Analyseur LLM de l'amont relié au seul relais ; None sans relais."""
    base, key = os.environ.get("OPENAI_BASE_URL"), os.environ.get("OPENAI_API_KEY")
    model = os.environ.get("SCANORIA_AI_MODEL") or "scanoria"
    for k in list(os.environ):
        if k.startswith(("MCP_SCANNER_", "VIRUSTOTAL_", "AZURE_", "ANTHROPIC_", "AWS_", "GEMINI_", "OLLAMA_")):
            del os.environ[k]
    if not base or not key:
        return None
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
    from mcpscanner.config.config import Config
    from mcpscanner.core.analyzers.llm_analyzer import LLMAnalyzer
    # Délai de l'appliance (SCANORIA_AI_TIMEOUT_S), jamais le défaut amont de 30 s.
    return LLMAnalyzer(Config(llm_provider_api_key=key, llm_model="openai/" + model, llm_base_url=base,
                              llm_timeout=float(ai_timeout())))


SRC_DIR = "/src"
OUT_DIR = "/out"
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}")


def out_path(arg, ext):
    """Chemin de sortie reconstruit sous OUT_DIR depuis un nom validé ; None si l'argument n'est pas /out/<nom><ext>."""
    if os.path.dirname(arg) != OUT_DIR:
        return None
    m = NAME_RE.fullmatch(os.path.basename(arg))
    if not m or not m.group(0).endswith(ext) or m.group(0) in (".", ".."):
        return None
    path = os.path.realpath(os.path.join(OUT_DIR, m.group(0)))
    return path if os.path.dirname(path) == os.path.realpath(OUT_DIR) else None


def write_json(path, doc):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)


def main(argv):
    llm = argv[1:2] == ["--llm"]
    if llm:
        argv = argv[:1] + argv[2:]
    out = out_path(argv[2], ".sarif") if len(argv) == 3 else None
    if out is None or argv[1] != SRC_DIR:
        print(__doc__, file=sys.stderr)
        return 2
    if llm:
        analyzer = llm_analyzer()
        if analyzer is None:
            print("mcp-scanner-llm: relais IA absent (OPENAI_BASE_URL)", file=sys.stderr)
            return 3
    else:
        for k in list(os.environ):
            if k.startswith(("MCP_SCANNER_", "VIRUSTOTAL_", "OPENAI_", "AZURE_OPENAI_")):
                del os.environ[k]
        from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer
        analyzer = YaraAnalyzer()
    try:
        from importlib.metadata import version
        tv = version("cisco-ai-mcp-scanner")
    except Exception:
        tv = None
    items = discover(SRC_DIR)
    try:
        doc = sarif(scan(items, analyzer, llm), tv, llm)
    except Exception as e:  # modèle ou relais injoignable : panne d'infrastructure (G12)
        # Type et début du message (G20) : la cause, sans le contenu analysé en entier.
        print("%s: analysis interrupted (%s: %s)" % ("mcp-scanner-llm" if llm else "mcp-scanner", type(e).__name__, clean(e, 300)),
              file=sys.stderr)
        return 3
    write_json(out, doc)
    print("%s: %d element(s), %d result(s)" % ("mcp-scanner-llm" if llm else "mcp-scanner", len(items), len(doc["runs"][0]["results"])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
