# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Enveloppe des scanners SAST, IaC et CI de Scanoria (0.7, chantier A).

Usage (dans le conteneur confiné du module, outil monté sur /scanoria) :
    python3 -I /scanoria/sast_run.py <moteur> [options]

Moteurs : opengrep, semgrep, checkov, bandit, zizmor, poutine, scorecard ;
lint : shellcheck, hadolint, actionlint (1.0.5).

Disposition (CLAUDE.md § 6.4, contrat 34) :
  /src    sources, lecture seule ;
  /out    sorties du module ;
  /rules  jeux de règles G4 retenus par le plan, un dossier par jeu
          (/rules/<slug>/rules.yaml, policies.yaml…), lecture seule, monté
          par le runner seulement quand le profil en rattache ;
  /scanoria  cet outil et les règles maison (rules/opengrep/scanoria-base.yaml).

Sortie : SARIF 2.1.0 dans /out/<moteur>.sarif. Codes de sortie :
  0  analyse faite, sortie écrite ;
  2  échec de l'outil (le runner le classe E_TOOL_EXIT) ;
  3  jeu de règles refusé par le moteur (E_RULESET_INVALID, classe input) ;
  4  aucun jeu de règles pour un moteur qui en exige un (Semgrep CE).

Aucun appel réseau (le conteneur n'en a pas) ; aucune valeur de secret
recopiée : l'extrait de code d'un résultat de type « secret » est remplacé.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

TOOL_VERSION = "1.0.0"
SRC = "/src"
OUT = "/out"
RULES = "/rules"
HERE = os.path.dirname(os.path.abspath(__file__))
BUILTIN_OPENGREP = os.path.join(HERE, "rules", "opengrep", "scanoria-base.yaml")
MAX_RESULTS = 20000
MAX_TEXT = 1000
MAX_SNIPPET = 400
MAX_NATIVE = 256 << 20
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
REDACTED = "[valeur masquée par Scanoria]"
# Règle qui vise un secret écrit en dur : son extrait n'est jamais recopié.
SECRET_RULE_RE = re.compile(r"(?i)(secret|password|passw|pwd|token|api[-_]?key|credential|private[-_]?key|hardcoded)")
SECRET_CWES = {"CWE-259", "CWE-321", "CWE-798", "CWE-547"}

RC_OK, RC_TOOL, RC_RULESET, RC_NO_RULES = 0, 2, 3, 4
# 1.1.13 : outil tué par le noyau (SIGKILL, limite mémoire du conteneur atteinte) ;
# même code qu'un conteneur tué pour mémoire, lu par le runner (E_MODULE_OOM).
RC_KILLED = 137


class ToolError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code


def killed_error(name, rc, what=""):
    """Erreur lisible d'un outil arrêté par un signal (code de retour négatif de subprocess)."""
    sig = -rc
    if sig == 9:
        return ToolError(RC_KILLED, "%s was killed by the kernel (SIGKILL)%s: the memory limit of the module's "
                                    "container was most likely reached" % (name, what))
    return ToolError(RC_TOOL, "%s was stopped by signal %d%s" % (name, sig, what))


def log(msg):
    sys.stderr.write("sast_run: %s\n" % msg)


def clean(value, limit=MAX_TEXT):
    if not isinstance(value, str):
        return ""
    return CTRL_RE.sub(" ", value)[:limit]


def read_json(path, limit=MAX_NATIVE):
    if not os.path.isfile(path) or os.path.islink(path):
        raise ToolError(RC_TOOL, "%s missing" % os.path.basename(path))
    if os.path.getsize(path) > limit:
        raise ToolError(RC_TOOL, "%s too large" % os.path.basename(path))
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8", "replace"))


def write_json(path, doc):
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def ruleset_dirs(root=None):
    """Dossiers /rules/<slug> retenus par le plan, triés ; jamais un lien."""
    root = root or RULES
    if not os.path.isdir(root) or os.path.islink(root):
        return []
    out = []
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        if SLUG_RE.match(name) and os.path.isdir(p) and not os.path.islink(p):
            out.append((name, p))
    return out


def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def ruleset_files(name, root=None):
    """Fichiers <name> des jeux de règles montés : [(slug, chemin)]."""
    res = []
    for slug, d in ruleset_dirs(root):
        p = os.path.join(d, name)
        if os.path.isfile(p) and not os.path.islink(p):
            res.append((slug, p))
    return res


def run(argv, timeout=None, stdout=None, cwd=None):
    try:
        rc = subprocess.run(argv, stdout=stdout, stderr=None, timeout=timeout, cwd=cwd, check=False).returncode
    except FileNotFoundError:
        raise ToolError(RC_TOOL, "%s not found in the image" % argv[0])
    if rc < 0:
        # Tué par un signal : jamais confondu avec un code de sortie de l'outil.
        raise killed_error(os.path.basename(argv[0]), rc)
    return rc


# --------------------------------------------------------------------------
# SARIF : mise en forme commune
# --------------------------------------------------------------------------

def rel_uri(uri):
    """Chemin relatif à /src (les outils écrivent /src/a.py, file:///src/a.py ou a.py)."""
    if not isinstance(uri, str):
        return None
    u = uri
    if u.startswith("file://"):
        u = u[len("file://"):]
    if u.startswith(SRC + "/"):
        u = u[len(SRC) + 1:]
    while u.startswith("./"):
        u = u[2:]
    if not u or u.startswith("/") or "\x00" in u or any(p == ".." for p in u.split("/")):
        return None
    return u


def is_secret_rule(rule_id, rule):
    if SECRET_RULE_RE.search(rule_id or ""):
        return True
    props = (rule or {}).get("properties") or {}
    tags = [t for t in (props.get("tags") or []) if isinstance(t, str)]
    if any(t.upper().split(":")[0].strip() in SECRET_CWES for t in tags):
        return True
    return any("secret" in t.lower() for t in tags)


MAX_FLOW_STEPS = 40
FLOW_KINDS = (("Source", "source"), ("Sink", "sink"), ("Call", "call"))


CALL_RE = re.compile(r"([A-Za-z_$][\w$]*(?:(?:\.|::|->)[A-Za-z_$][\w$]*){0,4})\s*\($")
MAX_CALLS = 8
# Sources hostiles : lecture et calcul bornés pour toute l'analyse, au-delà rien n'est relevé.
MAX_SOURCE = 1_000_000
MAX_SOURCES = 20_000_000
CALLS_BUDGET = 20


def enclosing_calls(line, at):
    """{position de la parenthèse: fonction} des appels encore ouverts à la colonne <at>."""
    stack = []
    for i, c in enumerate(line[:at]):
        if c == "(":
            m = CALL_RE.search(line[max(0, i - 200):i + 1])
            stack.append((i, m.group(1) if m else None))
        elif c == ")" and stack:
            stack.pop()
    return {i: name for i, name in stack if name}


def source_line(uri, n, cache):
    if uri not in cache:
        cache[uri] = []
        path = os.path.join(SRC, uri)
        real = os.path.realpath(path)
        size = os.path.getsize(real) if real.startswith(os.path.realpath(SRC) + os.sep) and os.path.isfile(real) else None
        if size is not None and size <= MAX_SOURCE and cache.get("bytes", 0) + size <= MAX_SOURCES:
            cache["bytes"] = cache.get("bytes", 0) + size
            cache[uri] = read_text(real).split("\n")
    lines = cache[uri]
    return lines[n - 1][:1000] if 0 < n <= len(lines) else ""


def flow_calls(locs, cache):
    """1.6.5 (Q7) : fonctions que traverse la valeur, étape par étape. Sert à proposer des
    fonctions de protection ; l'appel dangereux lui-même (qui entoure le puits) est écarté."""
    began = time.monotonic()
    if len(locs) > MAX_FLOW_STEPS or cache.get("seconds", 0) > CALLS_BUDGET:
        return [[] for _ in locs]
    regions = [(rel_uri(p["artifactLocation"]["uri"]), p["region"]) for p in (i["location"]["physicalLocation"] for i in locs)]
    end_uri, end = regions[-1]
    end_col = int(end.get("startColumn") or 1) - 1
    around = enclosing_calls(source_line(end_uri, end["startLine"], cache), end_col)
    out, previous = [], None
    for uri, reg in regions:
        line, col, found = source_line(uri, reg["startLine"], cache), int(reg.get("startColumn") or 1) - 1, {}
        text = str((reg.get("snippet") or {}).get("text") or "").strip()
        if reg is end:
            stop = len(line) if int(reg.get("endLine") or reg["startLine"]) > reg["startLine"] else int(reg.get("endColumn") or 1) - 1
            found = {i: m.group(1) for i in range(col, min(stop, len(line))) if line[i] == "(" for m in [CALL_RE.search(line[max(col, i - 200):i + 1])] if m}
        else:
            found = enclosing_calls(line, col)
            if previous and re.match(r"[\w$]{1,100}$", previous):
                # « v = f(x) » : l'étape est v, la fonction entoure la valeur précédente.
                for m in re.finditer(r"(?<![\w$.])%s(?![\w$])" % re.escape(previous), line[col + len(text):]):
                    found.update(enclosing_calls(line, col + len(text) + m.start()))
            if (uri, reg["startLine"]) == (end_uri, end["startLine"]):
                found = {i: n for i, n in found.items() if i not in around}
        previous = text.lstrip("$") if text else None
        out.append([n for _, n in sorted(found.items())][:MAX_CALLS])
    cache["seconds"] = cache.get("seconds", 0) + time.monotonic() - began
    return out


def tidy_flow(res, cache=None):
    """1.6.1 (Q1) : chemin de la donnée, de l'entrée au puits. Un seul chemin, au plus
    MAX_FLOW_STEPS étapes (l'entrée et le puits toujours gardés), chemins relatifs,
    extraits bornés. Une étape hors de /src rend le chemin faux : il est retiré."""
    steps = []
    try:
        native = res["codeFlows"][0]["threadFlows"][0]["locations"]
        calls = flow_calls(native, {} if cache is None else cache)
        for item, through in zip(native, calls):
            loc = item["location"]
            phys = loc["physicalLocation"]
            uri, line = rel_uri(phys["artifactLocation"]["uri"]), phys["region"]["startLine"]
            if uri is None or not isinstance(line, int) or line < 1:
                raise ValueError("step outside the sources")
            label = str((loc.get("message") or {}).get("text") or "")
            kind = next((k for prefix, k in FLOW_KINDS if label.startswith(prefix)), "step")
            text = clean((phys["region"].get("snippet") or {}).get("text"), 200)
            step = {"kinds": [kind], "location": {
                "message": {"text": "%s: %s" % (kind, text)},
                "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line, "snippet": {"text": text}}}}}
            if through:
                step["properties"] = {"calls": [clean(n, 200) for n in through]}
            if not steps or steps[-1] != step:
                steps.append(step)
    except (KeyError, IndexError, TypeError, ValueError):
        steps = []
    if len(steps) < 2:
        res.pop("codeFlows", None)
        return
    if len(steps) > MAX_FLOW_STEPS:
        steps = steps[:MAX_FLOW_STEPS - 1] + steps[-1:]
    res["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]


def tidy_sarif(doc, tool_name):
    """Revoit une sortie SARIF native : chemins sous /src, extraits bornés,
    extraits des règles de secrets masqués, nombre de résultats borné."""
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise ToolError(RC_TOOL, "native output is not SARIF")
    doc["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json"
    doc["version"] = "2.1.0"
    kept, cache = 0, {}
    for run_ in doc["runs"]:
        if not isinstance(run_, dict):
            continue
        rules = ((run_.get("tool") or {}).get("driver") or {}).get("rules") or []
        by_id = {r.get("id"): r for r in rules if isinstance(r, dict)}
        results = run_.get("results") if isinstance(run_.get("results"), list) else []
        out = []
        for res in results:
            if not isinstance(res, dict):
                continue
            if kept >= MAX_RESULTS:
                props = run_.setdefault("properties", {})
                props.setdefault("scanoria", {})["truncated"] = True
                break
            rid = res.get("ruleId") if isinstance(res.get("ruleId"), str) else ""
            secret = is_secret_rule(rid, by_id.get(rid))
            for loc in res.get("locations") or []:
                phys = (loc or {}).get("physicalLocation") or {}
                art = phys.get("artifactLocation") or {}
                if "uri" in art:
                    rel = rel_uri(art.get("uri"))
                    if rel is None:
                        art.pop("uri", None)
                    else:
                        art["uri"] = rel
                    art.pop("uriBaseId", None)
                for key in ("region", "contextRegion"):
                    reg = phys.get(key)
                    if isinstance(reg, dict) and isinstance(reg.get("snippet"), dict):
                        if secret:
                            reg["snippet"] = {"text": REDACTED}
                        else:
                            reg["snippet"]["text"] = clean(reg["snippet"].get("text"), MAX_SNIPPET)
            # Une correction proposée par l'outil peut citer le secret : jamais recopiée.
            # Le message peut interpoler la valeur (métavariables) : texte de la règle à la place.
            if secret:
                res.pop("fixes", None)
                res.pop("codeFlows", None)
                desc = ((by_id.get(rid) or {}).get("shortDescription") or {}).get("text")
                res["message"] = {"text": clean(desc, 300) if isinstance(desc, str) and desc else "Possible hardcoded secret (%s)" % clean(rid, 120)}
            elif "codeFlows" in res:
                tidy_flow(res, cache)
            out.append(res)
            kept += 1
        run_["results"] = out
        run_.pop("originalUriBaseIds", None)
        props = run_.setdefault("properties", {})
        props.setdefault("scanoria", {}).update({"wrapper": "sast_run", "wrapper_version": TOOL_VERSION, "tool": tool_name})
    return doc


def new_sarif(name, version, uri, rules, results, props=None):
    run_ = {
        "tool": {"driver": {"name": name, "version": version, "informationUri": uri, "rules": rules}},
        "results": results,
        "properties": {"scanoria": dict({"wrapper": "sast_run", "wrapper_version": TOOL_VERSION}, **(props or {}))},
    }
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run_]}


# --------------------------------------------------------------------------
# Opengrep et Semgrep CE (même syntaxe de règles)
# --------------------------------------------------------------------------

def grep_configs(engine, builtin):
    """Fichiers de règles : jeux G4 montés, plus les règles maison (Opengrep, option).
    [(nom, chemin)] ; le nom sert de fichier dans le répertoire de travail."""
    files = [(slug, p) for slug, p in ruleset_files("rules.yaml") if slug != SANITIZERS_SLUG]
    # Semgrep CE : ses règles viennent des jeux G4 (règles officielles importées par
    # l'administrateur) ; les règles maison ne servent qu'à défaut, au banc d'essai,
    # car le plan n'en lance pas l'analyse sans jeu de règles rattaché.
    use_builtin = builtin if engine == "opengrep" else not files
    if use_builtin and os.path.isfile(BUILTIN_OPENGREP):
        files.insert(0, ("scanoria-base", BUILTIN_OPENGREP))
    return files


GREP_WORK = os.path.join(tempfile.gettempdir(), "sast-rules")


def stage_configs(configs, work=None):
    """Copie chaque fichier de règles en <work>/<nom>.yaml : lancé depuis work,
    le moteur ne préfixe pas les identifiants de règle par le chemin du fichier."""
    work = work or GREP_WORK
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    names = []
    for name, path in configs:
        dst = os.path.join(work, name + ".yaml")
        shutil.copyfile(path, dst)
        names.append(name + ".yaml")
    return names


# 1.6.1 (Q1) : suivi de la donnée entre fichiers, en plus de la passe principale.
# (profondeur d'appels, délai par règle, délai de la passe) : la seconde passe ne
# sert que si une règle a dépassé son délai, à une profondeur moindre.
INTERFILE_PASSES = ((3, 15, 240), (1, 30, 180))
# Le module a 1800 s (module.yaml) : rien de facultatif ne commence s'il ne finit pas avant ce repère.
MODULE_BUDGET = 1500
INTERFILE_RE = re.compile(r"(?m)\binterfile\s*:\s*true\b")
RULE_TIMEOUT_RE = re.compile(r"^Timeout when running (\S+?):")
CGROUP_MEMORY = "/sys/fs/cgroup/memory.max"


def memory_limit_mb():
    """70 % de la mémoire du conteneur, pour que le moteur s'arrête avant le noyau ; None si inconnue."""
    try:
        with open(CGROUP_MEMORY, encoding="ascii") as f:
            v = f.read().strip()
        return max(512, int(v) * 7 // 10 >> 20) if v != "max" else None
    except (OSError, ValueError):
        return None


def result_place(res):
    """(fichier, première ligne, dernière ligne) d'un résultat, ou None."""
    try:
        phys = res["locations"][0]["physicalLocation"]
        reg = phys["region"]
        return phys["artifactLocation"]["uri"], int(reg["startLine"]), int(reg.get("endLine") or reg["startLine"])
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def first_run(doc):
    runs = doc.get("runs") if isinstance(doc, dict) else None
    run_ = runs[0] if isinstance(runs, list) and runs and isinstance(runs[0], dict) else {}
    for key, kind in (("results", list), ("tool", dict)):
        if not isinstance(run_.get(key), kind):
            run_[key] = kind()
    return run_


def add_flows(doc, extra):
    """Ajoute au document les résultats de la passe entre fichiers qui n'y sont pas."""
    run_, more = first_run(doc), first_run(extra)
    seen = {}
    for res in run_["results"]:
        seen.setdefault((res.get("ruleId"), result_place(res)), res)
    for res in more["results"]:
        if not isinstance(res, dict) or not res.get("codeFlows"):
            continue
        old = seen.get((res.get("ruleId"), result_place(res)))
        if old is None:
            run_["results"].append(res)
            seen[(res.get("ruleId"), result_place(res))] = res
        elif not old.get("codeFlows"):
            old["codeFlows"] = res["codeFlows"]


def cwes_of(rule):
    tags = ((rule or {}).get("properties") or {}).get("tags") or []
    return {t.upper().split(":")[0].strip() for t in tags if isinstance(t, str) and t.upper().startswith("CWE-")}


def level_rank(res, rule):
    level = res.get("level") or ((rule or {}).get("defaultConfiguration") or {}).get("level") or "warning"
    return {"none": 0, "note": 1, "warning": 2, "error": 3}.get(level, 2)


def join_flows(doc):
    """Une règle de teinte et une règle de forme sur la même ligne pour le même CWE sont le
    même défaut. Le résultat de la règle de forme reste (son tri, ses exceptions, ses
    annotations nosemgrep le visent) et reçoit le chemin de la donnée. Jamais dans un résultat
    moins grave : la gravité du défaut serait perdue."""
    run_ = first_run(doc)
    rules = {r.get("id"): r for r in (run_["tool"].get("driver") or {}).get("rules") or [] if isinstance(r, dict)}
    shapes = {}
    for res in run_["results"]:
        place = result_place(res)
        if place and not res.get("codeFlows"):
            for cwe in cwes_of(rules.get(res.get("ruleId"))):
                shapes.setdefault((place[0], cwe), []).append((place, res))
    out = []
    for res in run_["results"]:
        place, host = result_place(res), None
        if place and res.get("codeFlows"):
            for cwe in sorted(cwes_of(rules.get(res.get("ruleId")))):
                host = host or next((h for (_, first, last), h in shapes.get((place[0], cwe), [])
                                     if first <= place[2] and place[1] <= last
                                     and level_rank(h, rules.get(h.get("ruleId"))) >= level_rank(res, rules.get(res.get("ruleId")))), None)
        if host is None:
            out.append(res)
        elif not host.get("codeFlows"):
            host["codeFlows"] = res["codeFlows"]
            host.setdefault("properties", {})["scanoria/flow-rule"] = res.get("ruleId")
            if (res.get("properties") or {}).get("scanoria/only-protected"):
                host["properties"]["scanoria/not-applicable"] = res["properties"]["scanoria/not-applicable"]
        elif not (res.get("properties") or {}).get("scanoria/only-protected"):
            # Un second chemin, sans protection, mène au même endroit.
            (host.get("properties") or {}).pop("scanoria/not-applicable", None)
    for res in out:
        if isinstance(res.get("properties"), dict):
            res["properties"].pop("scanoria/only-protected", None)
    run_["results"] = out


# 1.6.5 (Q7) : fonctions de protection du projet, validées par une personne dans la console.
# Le jeu réservé SANITIZERS_SLUG en porte la liste (« - langue CWE fonction »), jamais une
# règle. Chaque règle de suivi concernée tourne deux fois, telle quelle et avec ces fonctions :
# un résultat que seule la première trouve passe par l'une d'elles. Il est gardé et annoté.
SANITIZERS_SLUG = "scanoria-sanitizers"
SANITIZED_SUFFIX = "--projet"
SANITIZED_REASON = "project-sanitizer"
SANITIZER_RE = re.compile(r"  - (javascript|python|java|go|php) (CWE-[0-9]{1,5}) ([A-Za-z_][A-Za-z0-9_]{0,99}(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]{0,99}){0,3})")
MAX_SANITIZERS = 200
# Un mot réservé donnerait un motif illisible, et tout le module en échec.
KEYWORDS = frozenset("""and array as assert async await break case catch class clone const continue def default defer
del delete do echo elif else empty enum eval except exec exit export extends finally fn for foreach from func function
global go goto if implements import in include instanceof interface is isset lambda list match new nonlocal not or package
pass print raise range require return select self static struct super switch synchronized this throw try type typeof
unset use var void while with xor yield""".split())


def project_sanitizers(root=None):
    """{(langue, CWE): [fonction]} du jeu réservé ; une ligne douteuse est ignorée."""
    out, path = {}, next((p for slug, p in ruleset_files("rules.yaml", root) if slug == SANITIZERS_SLUG), None)
    lines = read_text(path).splitlines() if path else []
    for m in [m for m in map(SANITIZER_RE.fullmatch, lines) if m][:MAX_SANITIZERS]:
        lang, cwe, name = m.groups()
        if ("." in name if lang == "php" else "::" in name) or KEYWORDS & set(re.split(r"\.|::", name.lower())):
            continue
        out.setdefault((lang, cwe), []).append(name)
    return out


def sanitizer_patterns(lang, name):
    pats = [name + "(...)"]
    if "." not in name and "::" not in name:
        pats += ["$OBJ->%s(...)" % name, "$CLS::%s(...)" % name] if lang == "php" else ["$OBJ.%s(...)" % name]
    return pats


def sanitized_rules(text, sanitizers):
    """Copies des règles de teinte du jeu de l'appliance (format fixe, tests/b31-sast.sh), avec
    les fonctions du projet en plus. Rend (texte, {règle: [fonctions]})."""
    blocks, names = [], {}
    for block in re.split(r"(?m)^(?=  - id: )", text)[1:]:
        cwe = re.search(r'cwe: "(CWE-\d+)', block)
        langs = re.search(r"(?m)^    languages: \[([a-z, ]+)\]$", block)
        if "\n    mode: taint\n" not in block or not cwe or not langs:
            continue
        funcs = [(lang, f) for lang in langs.group(1).split(", ") for f in sanitizers.get((lang, cwe.group(1)), [])]
        if not funcs:
            continue
        rid = block.split("\n", 1)[0][len("  - id: "):].strip()
        extra = "    pattern-sanitizers:\n" + "".join("      - pattern: %s\n" % p for lang, f in funcs for p in sanitizer_patterns(lang, f))
        # Clé déjà présente dans la règle : complétée, jamais répétée.
        at = "    pattern-sanitizers:\n" if "\n    pattern-sanitizers:\n" in block else "    pattern-sinks:\n"
        block = block.replace(at, extra if at in extra else extra + at, 1)
        blocks.append(block.replace("  - id: " + rid, "  - id: " + rid + SANITIZED_SUFFIX, 1))
        names[rid] = [f for _, f in funcs]
    return "rules:\n" + "".join(blocks) if blocks else "", names


STRING_RE = re.compile(r"""\"(?:[^"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`""")
STRING_PREFIXES = frozenset(("f", "r", "b", "u", "rb", "br", "fr", "rf"))


def only_protected(res, funcs):
    """Le point dangereux ne contient que des constantes, les variables du chemin et des
    fonctions du projet. Une règle de forme vise toute valeur : une autre variable au même
    endroit garde son résultat à corriger."""
    try:
        steps = res["codeFlows"][0]["threadFlows"][0]["locations"]
        texts = [str(i["location"]["physicalLocation"]["region"]["snippet"]["text"]) for i in steps]
    except (KeyError, IndexError, TypeError):
        return False
    if len(texts) < 2:
        return False
    known = {t.strip().lstrip("$") for t in texts[:-1]}
    # Une chaîne ne laisse que ses valeurs interpolées ({x}, ${x}, $x).
    rest = STRING_RE.sub(lambda m: " " + " ".join(a or b for a, b in re.findall(r"\$?\{([^{}]*)\}|\$(\w+)", m.group(0))) + " ", texts[-1][:2000])
    last = {f.replace("::", ".").split(".")[-1] for f in funcs}
    while True:
        # De l'intérieur vers l'extérieur : l'appel protégé disparaît avec ses arguments.
        m = next((m for m in re.finditer(r"([$\w.:>-]*?)([A-Za-z_]\w*)\s*\(([^()]*)\)", rest)), None)
        if m is None:
            break
        if m.group(2) not in last:
            return False
        rest = rest[:m.start()] + " " + rest[m.end():]
    words = re.findall(r"[$\w.]*[A-Za-z_][$\w.]*", rest)
    return all(w.lstrip("$") in known or w.lower() in STRING_PREFIXES for w in words)


def mark_sanitized(doc, names, late):
    """Annote les résultats qui disparaissent avec les fonctions du projet et retire les
    copies de règles. Une copie que le moteur n'a pas finie (délai, erreur, dans n'importe
    quelle passe) ne prouve rien."""
    run_ = first_run(doc)
    notes = json.dumps([run_.get("invocations") or [], sorted(late)])
    if "memory" in notes.lower():
        names = {}
    short = lambda rid: str(rid or "").rsplit(".", 1)[-1]
    still, kept = set(), []
    for res in run_["results"]:
        if short(res.get("ruleId")).endswith(SANITIZED_SUFFIX):
            still.add((short(res.get("ruleId"))[:-len(SANITIZED_SUFFIX)], result_place(res)))
        else:
            kept.append(res)
    for res in kept:
        rid = short(res.get("ruleId"))
        if rid in names and rid + SANITIZED_SUFFIX not in notes and result_place(res) and (rid, result_place(res)) not in still:
            props = res.setdefault("properties", {})
            props["scanoria/not-applicable"] = SANITIZED_REASON
            props["scanoria/only-protected"] = only_protected(res, names[rid])
    run_["results"] = kept
    driver = run_["tool"].get("driver")
    if isinstance(driver, dict) and isinstance(driver.get("rules"), list):
        driver["rules"] = [r for r in driver["rules"] if not (isinstance(r, dict) and short(r.get("id")).endswith(SANITIZED_SUFFIX))]


def rule_timeouts(doc):
    out = set()
    for inv in first_run(doc).get("invocations") or []:
        for n in (inv or {}).get("toolExecutionNotifications") or []:
            m = RULE_TIMEOUT_RE.match(str(((n or {}).get("message") or {}).get("text") or ""))
            if m:
                out.add(m.group(1).rsplit(".", 1)[-1][:120])
    return sorted(out)


def interfile_pass(argv, doc, started, ever_late):
    """Passe(s) entre fichiers. Un échec ne fait jamais échouer l'analyse : la passe
    principale est déjà complète, et l'état est noté pour la couverture (G15)."""
    late, done = [], False
    for n, (depth, per_rule, total) in enumerate(INTERFILE_PASSES, 1):
        total = min(total, MODULE_BUDGET - int(time.monotonic() - started))
        if total < 10:
            break
        native = os.path.join(OUT, "opengrep.interfile-%d.sarif" % n)
        cmd = argv[:-1] + ["--sarif-output", native, "--enable-interfile", "--interfile-depth", str(depth), "--interfile-timeout", str(per_rule)]
        mem = memory_limit_mb()
        if mem:
            cmd += ["--max-memory", str(mem)]
        try:
            rc = run(cmd + argv[-1:], cwd=GREP_WORK, timeout=total, stdout=subprocess.DEVNULL)
            extra = read_json(native) if rc in (0, 1) and os.path.isfile(native) else None
        except (ToolError, subprocess.TimeoutExpired, ValueError):
            extra = None
        finally:
            if os.path.lexists(native):
                os.unlink(native)
        if extra is None:
            # Délai ou mémoire : la passe suivante, moins profonde, peut encore aboutir.
            continue
        add_flows(doc, extra)
        done, now = True, rule_timeouts(extra)
        ever_late.update(json.dumps(i) for i in first_run(extra).get("invocations") or [])
        if not now:
            # Après une première passe incomplète, le suivi s'est arrêté à un appel de distance.
            return "partial" if n > 1 else "complete", late
        late = now
    return "partial" if done else "failed", late


# 1.6.6 (Q2) : ce que les règles réellement chargées savent chercher, par langage, et la
# preuve qu'elles le trouvent avec les réglages du projet (défauts témoins).
RULE_LANGUAGES = {
    "py": "python", "python2": "python", "python3": "python", "js": "javascript", "ts": "typescript", "golang": "go", "kt": "kotlin", "rb": "ruby",
    "c#": "csharp", "cs": "csharp", "c++": "cpp", "rs": "rust", "ex": "elixir", "sh": "shell", "bash": "shell", "tf": "hcl", "terraform": "hcl",
}
RULE_LANGUAGE_RE = re.compile(r"[a-z][a-z0-9+#_-]{0,31}")
WITNESSES = os.path.join(HERE, "rules", "opengrep", "witnesses.json")
WITNESS_TIMEOUT = 90
WITNESS_EXT = {"javascript": ("js", "jsx", "mjs", "cjs"), "typescript": ("ts", "tsx", "mts", "cts")}
TEST_DIR_RE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|examples?)(/|$)", re.I)
WITNESS_NAME = "scanoria_temoin_"


def rule_language(item):
    """Élément d'une liste « languages: », sans tiret, commentaire ni guillemets. En YAML, « # »
    n'ouvre un commentaire qu'après une espace : « c# » est un langage."""
    item = " " + item.replace("\t", " ")
    item = item.split(" #", 1)[0].strip()
    return item.removeprefix("-").strip(" \"'").lower()


def rule_languages(text):
    """({langage: {"rules": n, "cwes": {CWE: n}}}, règles illisibles). Lecture ligne à ligne :
    l'image du moteur n'a pas d'analyseur YAML. Une règle dont le langage n'est pas compris est
    comptée à part, jamais supposée couvrir quoi que ce soit."""
    out, unread = {}, 0
    head = re.search(r"(?m)^rules:[ \t]*(#.*)?$", text)
    body = text[head.end():] if head else ""
    first = re.search(r"(?m)^([ \t]*)-[ \t]", body)
    if not first:
        return out, int(bool(re.sub(r"#.*", "", body).strip()) or bool(re.search(r"(?m)^rules:[ \t]*\[[ \t]*[^\]\s]", text)))
    for block in re.split(r"(?m)^(?=%s-[ \t])" % re.escape(first.group(1)), body)[1:]:
        # Clés de la règle seulement, à leur retrait exact : un « languages: » recopié dans un
        # message ou un motif sur plusieurs lignes est toujours plus en retrait.
        block = block.replace("-", " ", 1)
        key = re.match(r"[ \t]*", block).group(0)
        m = re.search(r"(?m)^" + key + r"languages:[ \t]*(?:\[([^\]]*)\]|(?:#.*)?\n((?:[ \t]*[-#][^\n]*(?:\n|\Z))+))", block)
        raw = re.split(r"[,\n]", (m.group(1) or m.group(2)) if m else "")
        langs = {RULE_LANGUAGES.get(x, x) for x in map(rule_language, raw) if RULE_LANGUAGE_RE.fullmatch(x)}
        if not langs:
            unread += 1
        # Métadonnées : la ligne « metadata: » et celles qui sont plus en retrait qu'elle.
        meta = re.search(r"(?m)^" + key + r"metadata:(.*(?:\n(?:[ \t]*$|" + key + r"[ \t]+).*)*)", block)
        cwes = sorted(set(re.findall(r"CWE-[0-9]{1,5}", meta.group(1) if meta else "")))
        # « generic » et « regex » lisent tout fichier : elles ne couvrent aucun langage.
        for lang in langs - {"generic", "regex"}:
            entry = out.setdefault(lang, {"rules": 0, "cwes": {}})
            entry["rules"] += 1
            for cwe in cwes:
                entry["cwes"][cwe] = entry["cwes"].get(cwe, 0) + 1
    return out, unread


def witness_dirs(witnesses):
    """{langage: dossier} : celui qui contient le plus de fichiers du langage, hors tests."""
    exts = {e: lang for lang, w in witnesses.items() for e in WITNESS_EXT.get(lang, (w["ext"],))}
    counts = {}
    for rel in lint_walk():
        lang = exts.get(rel.rsplit(".", 1)[-1].lower())
        if lang:
            d = os.path.dirname(rel)
            by = counts.setdefault(lang, {})
            by[d] = by.get(d, 0) + 1
    return {lang: sorted(by, key=lambda d: (bool(TEST_DIR_RE.search(d)), -by[d], d))[0] for lang, by in counts.items()}


def run_witnesses(argv, expected, timeout=WITNESS_TIMEOUT):
    """Pose les défauts témoins dans une arborescence temporaire : les noms des dossiers principaux
    du projet, son fichier .semgrepignore et rien d'autre. `argv` : le moteur de l'analyse avec les
    seules règles maison. Rien n'est exécuté,
    et aucun résultat ne rejoint ceux du projet. `expected` : {langage: CWE cherchées par les
    règles maison}, les seules dont le témoin est connu. Rend {langage: {"dir": …, "found":
    {CWE: bool}}}, ou None si le moteur a échoué."""
    witnesses = read_json(WITNESSES)["languages"]
    places = {lang: d for lang, d in witness_dirs(witnesses).items() if lang in expected}
    root = tempfile.mkdtemp(prefix="temoins-")
    native = os.path.join(OUT, "witness.native.sarif")
    try:
        files, out = {}, {}
        for lang, d in places.items():
            for cwe, lines in witnesses[lang]["cases"].items():
                if cwe not in expected[lang]:
                    continue
                rel = os.path.join(d, "%s%s.%s" % (WITNESS_NAME, cwe.lower().replace("-", "_"), witnesses[lang]["ext"]))
                os.makedirs(os.path.join(root, d), exist_ok=True)
                with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                files[rel.replace(os.sep, "/")] = (lang, cwe)
                out.setdefault(lang, {"dir": d or ".", "found": {}})["found"][cwe] = False
        if not files:
            return {}
        ignore = os.path.join(SRC, ".semgrepignore")
        if os.path.isfile(ignore) and not os.path.islink(ignore) and os.path.getsize(ignore) <= 1 << 20:
            shutil.copyfile(ignore, os.path.join(root, ".semgrepignore"))
        mem = memory_limit_mb()
        limit = ["--max-memory", str(mem)] if mem else []
        rc = run(argv[:-1] + limit + ["--sarif-output", native, root], cwd=GREP_WORK, timeout=timeout, stdout=subprocess.DEVNULL)
        if rc not in (0, 1):
            return None
        doc = read_json(native)
        tags = {r.get("id"): cwes_of(r) for r in (first_run(doc)["tool"].get("driver") or {}).get("rules") or [] if isinstance(r, dict)}
        for res in first_run(doc)["results"]:
            place = result_place(res)
            hit = next((files[f] for f in files if place and place[0].endswith("/" + f)), None) if place else None
            if hit and hit[1] in tags.get(res.get("ruleId"), ()):
                out[hit[0]]["found"][hit[1]] = True
        return out
    except (ToolError, subprocess.TimeoutExpired, OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    finally:
        shutil.rmtree(root, ignore_errors=True)
        if os.path.lexists(native):
            os.unlink(native)


def code_coverage(argv, configs, started):
    """Règles par langage et type de faille (toutes) et défauts témoins (règles maison)."""
    languages, unread, expected = {}, 0, {}
    for _, path in configs:
        found, bad = rule_languages(read_text(path))
        unread += bad
        if path == BUILTIN_OPENGREP:
            expected = {lang: entry["cwes"] for lang, entry in found.items()}
        for lang, entry in found.items():
            total = languages.setdefault(lang, {"rules": 0, "cwes": {}})
            total["rules"] += entry["rules"]
            for cwe, n in entry["cwes"].items():
                total["cwes"][cwe] = total["cwes"].get(cwe, 0) + n
    left = MODULE_BUDGET - int(time.monotonic() - started)
    if not expected:
        seen = {}
    elif left < 10:
        seen = None     # facultatif : ne met jamais en danger une analyse déjà longue
    else:
        seen = run_witnesses(argv, expected, min(WITNESS_TIMEOUT, left))
    for lang, w in (seen or {}).items():
        languages[lang]["witness"] = w
    return {"languages": languages, "unread_rules": unread, "witness": "failed" if seen is None else "done"}


def run_grep(engine, args):
    builtin = "--builtin=false" not in args
    configs = grep_configs(engine, builtin)
    if not configs:
        raise ToolError(RC_NO_RULES, "no rules for %s: attach a ruleset to the profile" % engine)
    names = stage_configs(configs)
    sanitized = {}
    if engine == "opengrep" and any(p == BUILTIN_OPENGREP for _, p in configs):
        extra, sanitized = sanitized_rules(read_text(BUILTIN_OPENGREP), project_sanitizers())
        if extra:
            names.append("scanoria-projet.yaml")
            with open(os.path.join(GREP_WORK, names[-1]), "w", encoding="utf-8") as f:
                f.write(extra)
    native = os.path.join(OUT, engine + ".native.sarif")
    binary = os.environ.get("SCANORIA_%s_BIN" % engine.upper()) or engine
    argv = [binary, "scan"]
    for c in names:
        argv += ["--config", c]
    argv += ["--quiet", "--disable-version-check", "--no-git-ignore", "--timeout", "60", "--max-target-bytes", "5000000"]
    if engine == "semgrep":
        argv += ["--metrics", "off", "--oss-only"]
    else:
        argv += ["--taint-intrafile", "--dataflow-traces"]
    argv.append(SRC)
    started = time.monotonic()
    # Sortie texte écartée : elle recopie des lignes de code, secrets compris, dans le journal.
    rc = run(argv[:-1] + ["--sarif-output", native, SRC], cwd=GREP_WORK, stdout=subprocess.DEVNULL)
    if sanitized and rc in (2, 4, 5, 7):
        # Une fonction que le moteur refuse ne doit jamais priver le projet de son analyse.
        print("project sanitizers left out: %s exited with code %d" % (engine, rc), file=sys.stderr)
        at = argv.index(names.pop())
        del argv[at - 1:at + 1]
        sanitized = {}
        rc = run(argv[:-1] + ["--sarif-output", native, SRC], cwd=GREP_WORK, stdout=subprocess.DEVNULL)
    # 0 : rien ; 1 : résultats (--error) ; autre : règles invalides ou échec.
    if rc not in (0, 1) or not os.path.isfile(native):
        uses_rulesets = any(p != BUILTIN_OPENGREP for _, p in configs)
        raise ToolError(RC_RULESET if uses_rulesets and rc in (2, 4, 5, 7) else RC_TOOL,
                        "%s exited with code %d" % (engine, rc))
    doc = read_json(native)
    os.unlink(native)
    state, ever_late = None, set()
    if engine == "opengrep":
        if any(INTERFILE_RE.search(read_text(os.path.join(GREP_WORK, c))) for c in names):
            state = interfile_pass(argv, doc, started, ever_late)
        if sanitized:
            mark_sanitized(doc, sanitized, ever_late)
        join_flows(doc)
    doc = tidy_sarif(doc, engine)
    if doc.get("runs"):
        # Règles maison seules : ni jeux de règles, ni copies des fonctions de protection (Q7).
        left_out = [c for c, (_, p) in zip(names, configs) if p != BUILTIN_OPENGREP] + ["scanoria-projet.yaml"]
        plain = [a for i, a in enumerate(argv) if not any(x in left_out for x in argv[i:i + 2])]
        try:
            first_run(doc)["properties"]["scanoria"]["code_coverage"] = code_coverage(plain, configs, started)
        except Exception as e:      # noqa: BLE001 — l'analyse est complète : la mesure ne la perd jamais
            print("code coverage not measured: %s" % type(e).__name__, file=sys.stderr)
    if state and doc.get("runs"):
        props = first_run(doc)["properties"]["scanoria"]
        props["interfile"] = state[0]
        if state[1]:
            props["interfile_late_rules"] = [r for r in state[1] if not r.endswith(SANITIZED_SUFFIX)][:50]
    write_json(os.path.join(OUT, engine + ".sarif"), doc)


# --------------------------------------------------------------------------
# Checkov
# --------------------------------------------------------------------------

CHECKOV_COND_TYPES = {"attribute", "connection", "filter"}


def checkov_definition_error(node, depth=0):
    """Première erreur de forme d'une définition de politique YAML Checkov, ou None."""
    if depth > 20:
        return "definition is nested too deeply"
    if isinstance(node, list):
        if not node:
            return "empty condition list"
        for n in node:
            e = checkov_definition_error(n, depth + 1)
            if e:
                return e
        return None
    if not isinstance(node, dict):
        return "condition must be a mapping"
    ops = [k for k in ("and", "or", "not") if k in node]
    if ops:
        return checkov_definition_error(node[ops[0]], depth + 1)
    ct = node.get("cond_type")
    if ct not in CHECKOV_COND_TYPES:
        return "unknown cond_type %r" % (str(ct)[:40],)
    if not isinstance(node.get("operator"), str):
        return "condition needs an operator"
    return None


def checkov_external_dirs(work):
    """policies.yaml d'un jeu de règles : une politique ou une liste de
    politiques YAML Checkov ; chacune devient un fichier de work/<slug>/."""
    import yaml  # présent dans l'image de Checkov
    dirs, ids = [], []
    for slug, path in ruleset_files("policies.yaml"):
        with open(path, "rb") as f:
            raw = f.read((1 << 20) + 1)
        try:
            docs = yaml.safe_load(raw.decode("utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError) as e:
            raise ToolError(RC_RULESET, "ruleset %s: invalid YAML (%s)" % (slug, type(e).__name__))
        policies = docs if isinstance(docs, list) else [docs]
        d = os.path.join(work, slug)
        os.makedirs(d, exist_ok=True)
        for i, p in enumerate(policies):
            if not isinstance(p, dict) or not isinstance(p.get("metadata"), dict) \
                    or not isinstance(p.get("definition"), (dict, list)) \
                    or not isinstance(p["metadata"].get("id"), str):
                raise ToolError(RC_RULESET, "ruleset %s: policy %d needs metadata.id and definition" % (slug, i + 1))
            # Checkov ignore en silence une condition qu'il ne comprend pas : elle est refusée ici.
            bad = checkov_definition_error(p["definition"])
            if bad:
                raise ToolError(RC_RULESET, "ruleset %s: policy %d: %s" % (slug, i + 1, bad))
            with open(os.path.join(d, "policy-%03d.yaml" % i), "w", encoding="utf-8") as f:
                yaml.safe_dump(p, f)
            ids.append(str(p["metadata"]["id"]))
        dirs.append(d)
    return dirs, ids


CHECKOV_WORK = os.path.join(tempfile.gettempdir(), "checkov-rules")


def checkov_rooted_uris(doc):
    """1.4.7 : avec --directory /src, Checkov écrit « src/infra/main.tf » (chemin
    absolu sans sa barre initiale) ; remis sous /src pour rel_uri. Sans cela, le
    chemin rangé gardait « src/ » : lien de fichier faux, recoupement avec KICS
    manqué, règles de tri par chemin (modules/*/testbed/**) sans effet."""
    prefix = SRC.lstrip("/") + "/"
    for run_ in doc.get("runs") or [] if isinstance(doc, dict) else []:
        for res in (run_ or {}).get("results") or [] if isinstance(run_, dict) else []:
            for loc in (res or {}).get("locations") or [] if isinstance(res, dict) else []:
                art = ((loc or {}).get("physicalLocation") or {}).get("artifactLocation") if isinstance(loc, dict) else None
                if isinstance(art, dict) and isinstance(art.get("uri"), str) and art["uri"].startswith(prefix):
                    art["uri"] = "/" + art["uri"]
    return doc


def run_checkov(args):
    work = CHECKOV_WORK
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    ext, ids = checkov_external_dirs(work)
    odir = os.path.join(OUT, "checkov.d")
    os.makedirs(odir, exist_ok=True)
    binary = os.environ.get("SCANORIA_CHECKOV_BIN") or "checkov"
    argv = [binary, "--directory", SRC, "--output", "sarif", "--output-file-path", odir,
            "--soft-fail", "--skip-download", "--quiet", "--compact",
            "--skip-framework", "secrets", "sca_package", "sca_image", "--skip-results-upload"]
    for d in ext:
        argv += ["--external-checks-dir", d]
    if "--external-only" in args:
        # Validation d'un jeu de règles (demande validate-ruleset) : ses seules politiques.
        if not ids:
            raise ToolError(RC_NO_RULES, "no checkov policy to validate")
        argv += ["--check", ",".join(ids)]
    rc = run(argv)
    native = os.path.join(odir, "results_sarif.sarif")
    if rc != 0 or not os.path.isfile(native):
        raise ToolError(RC_RULESET if ext and rc != 0 else RC_TOOL, "checkov exited with code %d" % rc)
    doc = tidy_sarif(checkov_rooted_uris(read_json(native)), "checkov")
    shutil.rmtree(odir, ignore_errors=True)
    write_json(os.path.join(OUT, "checkov.sarif"), doc)


# --------------------------------------------------------------------------
# Bandit (JSON natif → SARIF)
# --------------------------------------------------------------------------

# Tests de Bandit qui visent un secret écrit en dur : extrait jamais recopié.
BANDIT_SECRET_TESTS = {"B105", "B106", "B107"}
BANDIT_CONFIDENCE_DOWN = {"high": "medium", "medium": "low", "low": "low"}


def bandit_severity(sev, conf):
    """Gravité Bandit (HIGH/MEDIUM/LOW), abaissée d'un cran si la confiance est faible."""
    s = (sev or "").strip().lower()
    if s not in ("high", "medium", "low"):
        s = "low"
    if (conf or "").strip().lower() == "low":
        s = BANDIT_CONFIDENCE_DOWN[s]
    return s


def convert_bandit(report):
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ToolError(RC_TOOL, "bandit report is malformed")
    rules, index, results = [], {}, []
    for r in report["results"][:MAX_RESULTS]:
        if not isinstance(r, dict):
            continue
        tid = clean(r.get("test_id"), 16) or "B000"
        rid = "bandit/%s" % tid
        cwe = r.get("issue_cwe") or {}
        cwe_id = "CWE-%d" % cwe["id"] if isinstance(cwe.get("id"), int) else None
        if rid not in index:
            index[rid] = len(rules)
            tags = ["security"] + ([cwe_id] if cwe_id else [])
            rules.append({
                "id": rid,
                "name": clean(r.get("test_name"), 120) or tid,
                "shortDescription": {"text": clean(r.get("test_name"), 200) or tid},
                "helpUri": clean(r.get("more_info"), 300) or "https://bandit.readthedocs.io/",
                "properties": {"tags": tags},
            })
        path = rel_uri(r.get("filename"))
        line = r.get("line_number") if isinstance(r.get("line_number"), int) and r.get("line_number") > 0 else 1
        snippet = REDACTED if tid in BANDIT_SECRET_TESTS else clean(r.get("code"), MAX_SNIPPET)
        sev = bandit_severity(r.get("issue_severity"), r.get("issue_confidence"))
        res = {
            "ruleId": rid,
            "ruleIndex": index[rid],
            "level": {"high": "error", "medium": "warning", "low": "note"}[sev],
            # B105–B107 : le message de Bandit recopie la valeur trouvée ; jamais transmis.
            "message": {"text": ("Possible hardcoded password (%s)" % tid) if tid in BANDIT_SECRET_TESTS
                        else (clean(r.get("issue_text")) or tid)},
            "properties": {
                "severity": sev,
                "bandit_severity": clean(r.get("issue_severity"), 16),
                "bandit_confidence": clean(r.get("issue_confidence"), 16),
            },
        }
        if path:
            res["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": path},
                "region": {"startLine": line, "snippet": {"text": snippet}},
            }}]
        results.append(res)
    errors = [e for e in (report.get("errors") or []) if isinstance(e, dict)]
    doc = new_sarif("Bandit", clean(report.get("generated_by"), 40) or "unknown",
                    "https://github.com/PyCQA/bandit", rules, results)
    if errors:
        doc["runs"][0]["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications": [
            {"level": "warning", "message": {"text": clean("%s: %s" % (rel_uri(e.get("filename")) or "?", e.get("reason")), 300)}}
            for e in errors[:100]]}]
    return doc


def run_bandit(args):
    native = os.path.join(OUT, "bandit.json")
    binary = os.environ.get("SCANORIA_BANDIT_BIN") or "bandit"
    rc = run([binary, "--recursive", SRC, "--format", "json", "--output", native, "--exit-zero", "--quiet"])
    if rc != 0 or not os.path.isfile(native):
        raise ToolError(RC_TOOL, "bandit exited with code %d" % rc)
    doc = convert_bandit(read_json(native))
    os.unlink(native)
    write_json(os.path.join(OUT, "bandit.sarif"), doc)


# --------------------------------------------------------------------------
# zizmor (SARIF natif sur la sortie standard)
# --------------------------------------------------------------------------

# Code de sortie de zizmor quand aucun fichier n'a pu être audité (« no inputs collected »).
ZIZMOR_NO_INPUT = 3
ZIZMOR_EXPLICIT_DIRS = (".forgejo/workflows", ".gitea/workflows")
ACTION_RE = re.compile(r"(?m)^[\"']?runs[\"']?[ \t]*:")


def workflow_files(dirs):
    """Workflows (chemins relatifs à /src, triés) des dossiers donnés, sans lien."""
    out = []
    for d in dirs:
        full = os.path.join(SRC, d)
        if not os.path.isdir(full) or os.path.islink(full):
            continue
        for name in sorted(os.listdir(full)):
            p = os.path.join(full, name)
            if name.endswith((".yml", ".yaml")) and os.path.isfile(p) and not os.path.islink(p):
                out.append("%s/%s" % (d, name))
    return out


def action_files():
    """Définitions d'actions : action.yml avec une clé « runs » (un fichier de tâches
    Ansible peut porter le même nom)."""
    out = []
    for rel in lint_walk():
        if rel.rsplit("/", 1)[-1] in ("action.yml", "action.yaml"):
            with open(os.path.join(SRC, rel), encoding="utf-8", errors="replace") as f:
                if ACTION_RE.search(f.read()):
                    out.append(rel)
    return out


def run_zizmor(args):
    native = os.path.join(OUT, "zizmor.native.sarif")
    binary = os.environ.get("SCANORIA_ZIZMOR_BIN") or "zizmor"
    # 1.4.20 : zizmor ne cherche les workflows que sous .github ; ceux de Forgejo et de
    # Gitea lui sont nommés un par un. --collect=all : un .gitignore du dépôt analysé ne
    # soustrait jamais un workflow à l'audit.
    explicit = workflow_files(ZIZMOR_EXPLICIT_DIRS)[:LINT_MAX_FILES]
    with open(native, "wb") as f:
        rc = run([binary, "--format", "sarif", "--offline", "--no-progress", "--color", "never", "--collect=all", SRC]
                 + [os.path.join(SRC, rel) for rel in explicit], stdout=f)
    if rc == ZIZMOR_NO_INPUT:
        files = workflow_files(WORKFLOW_DIRS) + action_files()
        if files:
            # Des workflows existent et aucun n'a été lu : analyse incomplète (G13), jamais « aucun résultat ».
            raise ToolError(RC_TOOL, "zizmor could not read any of the %d workflow or action file(s), first: %s"
                            % (len(files), clean(files[0], 300)))
        log("zizmor: no GitHub, Forgejo or Gitea workflow and no action in this repository, nothing to audit")
        version = tool_version([binary, "--version"], r"zizmor\s+([0-9][0-9A-Za-z.+-]*)")
        doc = new_sarif("zizmor", clean(version, 40), "https://docs.zizmor.sh", [], [], {"tool": "zizmor", "files": 0})
    elif rc != 0:
        raise ToolError(RC_TOOL, "zizmor exited with code %d" % rc)
    else:
        doc = tidy_sarif(read_json(native), "zizmor")
    os.unlink(native)
    write_json(os.path.join(OUT, "zizmor.sarif"), doc)


# --------------------------------------------------------------------------
# poutine (1.2.12, P5) : pipelines GitHub Actions, GitLab CI, Azure Pipelines,
# Tekton ; SARIF natif sur la sortie standard, aucun réseau
# --------------------------------------------------------------------------

# Configuration vide passée explicitement : poutine lit sinon .poutine.yml ou
# .github/poutine.yml du répertoire courant, et un dépôt analysé ne doit jamais
# pouvoir écarter des règles ni en ajouter.
POUTINE_CONFIG = "skip: []\n"


def poutine_tidy(doc):
    """Règles préfixées « poutine/ » ; provenance et purl retirés (ils citent
    le chemin local et l'origine du dépôt, sans intérêt pour un résultat)."""
    for run_ in doc.get("runs") or []:
        if not isinstance(run_, dict):
            continue
        run_.pop("versionControlProvenance", None)
        run_.pop("artifacts", None)
        props = run_.get("properties")
        if isinstance(props, dict):
            props.pop("purl", None)
        driver = (run_.get("tool") or {}).get("driver") or {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and isinstance(rule.get("id"), str) and not rule["id"].startswith("poutine/"):
                rule["id"] = "poutine/" + rule["id"]
        for res in run_.get("results") or []:
            if isinstance(res, dict) and isinstance(res.get("ruleId"), str) and not res["ruleId"].startswith("poutine/"):
                res["ruleId"] = "poutine/" + res["ruleId"]
        # Gravité prise du seul « level » (table severity_map du manifeste, ≤ medium) : une
        # security-severity amont passerait avant elle et pourrait bloquer le gate par défaut.
        for obj in list(driver.get("rules") or []) + list(run_.get("results") or []):
            if isinstance(obj, dict) and isinstance(obj.get("properties"), dict):
                obj["properties"].pop("security-severity", None)
        if not driver.get("version"):
            version = os.environ.get("SCANORIA_POUTINE_VERSION") or ""
            if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                driver["version"] = version
    return doc


def run_poutine(args):
    binary = os.environ.get("SCANORIA_POUTINE_BIN") or "poutine"
    work = tempfile.mkdtemp(prefix="poutine-")
    try:
        config = os.path.join(work, "poutine.yml")
        with open(config, "w", encoding="utf-8") as f:
            f.write(POUTINE_CONFIG)
        # Sortie native dans le dossier de travail, jamais dans /out : seule la version assainie y arrive.
        native = os.path.join(work, "poutine.native.sarif")
        env = dict(os.environ, POUTINE_DISABLE_VERSION_CHECK="1")
        with open(native, "wb") as f:
            try:
                rc = subprocess.run(
                    [binary, "analyze_local", SRC, "--format", "sarif", "--quiet",
                     "--disable-version-check", "--config", config],
                    stdout=f, stderr=None, cwd=work, env=env, check=False).returncode
            except FileNotFoundError:
                raise ToolError(RC_TOOL, "%s not found in the image" % binary)
        if rc < 0:
            raise killed_error("poutine", rc)
        if rc != 0:
            raise ToolError(RC_TOOL, "poutine exited with code %d" % rc)
        doc = tidy_sarif(poutine_tidy(read_json(native)), "poutine")
        write_json(os.path.join(OUT, "poutine.sarif"), doc)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------------------
# OpenSSF Scorecard (mode --local, JSON natif → SARIF)
# --------------------------------------------------------------------------

SCORECARD_URI = "https://github.com/ossf/scorecard/blob/main/docs/checks.md"
# Risque déclaré par Scorecard pour chaque contrôle → gravité d'un contrôle
# faible. Volontairement non bloquant : seul le score global sous le seuil
# l'est (règle scorecard/score-below-threshold), pour ne pas doubler zizmor.
SCORECARD_RISK = {
    "Dangerous-Workflow": "medium",
    "Binary-Artifacts": "low", "Branch-Protection": "low", "Code-Review": "low",
    "Dependency-Update-Tool": "low", "Signed-Releases": "low", "Token-Permissions": "low",
    "Vulnerabilities": "low", "Webhooks": "low",
    "Fuzzing": "info", "Maintained": "info", "Packaging": "info", "Pinned-Dependencies": "info",
    "SAST": "info", "Security-Policy": "info", "CI-Tests": "info", "CII-Best-Practices": "info",
    "Contributors": "info", "License": "info", "SBOM": "info",
}
# Contrôles qui se jugent sur les seuls fichiers du dépôt (--local) : les autres
# interrogent l'API de la forge ou des services en ligne (Fuzzing : OSS-Fuzz),
# impossibles et interdits dans un conteneur sans réseau.
SCORECARD_LOCAL_CHECKS = ("Binary-Artifacts", "Dangerous-Workflow", "Dependency-Update-Tool", "License",
                          "Pinned-Dependencies", "Security-Policy", "Token-Permissions")
THRESHOLD_RULE = "scorecard/score-below-threshold"
SEV_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
DETAIL_PREFIXES = ("Warn: ", "Info: ", "Debug: ")
DETAIL_PATH_RE = re.compile(r"([A-Za-z0-9._/@+-]{1,300}):(\d{1,7})")


def parse_min_score(args):
    for a in args:
        if a.startswith("--min-score="):
            try:
                v = float(a.split("=", 1)[1])
            except ValueError:
                raise ToolError(RC_TOOL, "invalid --min-score")
            if not 0 <= v <= 10:
                raise ToolError(RC_TOOL, "--min-score must be within 0..10")
            return v
    return 4.0


def check_location(details):
    """Premier fichier cité par un détail « Warn: … chemin:ligne », s'il y en a un."""
    for d in details or []:
        if not isinstance(d, str) or not d.startswith(DETAIL_PREFIXES):
            continue
        for m in DETAIL_PATH_RE.finditer(d[:2000]):
            path = m.group(1)
            ext = path.rsplit("/", 1)[-1].rpartition(".")
            if not ext[1] or not ext[0] or not ext[2].isalnum():
                continue
            rel = rel_uri(path)
            if rel:
                return rel, int(m.group(2)) or 1
            break
    return None


def convert_scorecard(report, min_score):
    if not isinstance(report, dict) or not isinstance(report.get("checks"), list):
        raise ToolError(RC_TOOL, "scorecard report is malformed")
    sc = report.get("scorecard") or {}
    rules, results, scores = [], [], {}
    rules.append({
        "id": THRESHOLD_RULE,
        "name": "ScoreBelowThreshold",
        "shortDescription": {"text": "OpenSSF Scorecard: aggregate score below the appliance threshold"},
        "helpUri": SCORECARD_URI,
        "properties": {"tags": ["supply-chain", "posture"]},
    })
    for c in report["checks"][:64]:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            continue
        name = clean(c["name"], 60)
        score = c.get("score")
        if not isinstance(score, (int, float)):
            continue
        scores[name] = score
        # -1 : contrôle non concluant ou non applicable en mode local ; 10 : rien à dire.
        if score < 0 or score >= 10:
            continue
        rid = "scorecard/%s" % name
        doc_ = c.get("documentation") or {}
        rules.append({
            "id": rid,
            "name": name.replace("-", ""),
            "shortDescription": {"text": clean(doc_.get("short"), 300) or name},
            "helpUri": clean(doc_.get("url"), 300) or SCORECARD_URI,
            "properties": {"tags": ["supply-chain", "posture"]},
        })
        sev = SCORECARD_RISK.get(name, "info")
        details = [clean(d, 300) for d in (c.get("details") or [])[:20] if isinstance(d, str)]
        res = {
            "ruleId": rid,
            "ruleIndex": len(rules) - 1,
            "level": SEV_LEVEL[sev],
            "message": {"text": clean("%s: %s/10. %s" % (name, score, c.get("reason") or ""))},
            "partialFingerprints": {"scorecardCheck/v1": name},
            "properties": {"severity": sev, "score": score, "details": details},
        }
        loc = check_location(c.get("details"))
        if loc:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": loc[0]},
                                                      "region": {"startLine": loc[1]}}}]
        results.append(res)
    aggregate = report.get("score")
    if isinstance(aggregate, (int, float)) and 0 <= aggregate < min_score:
        results.insert(0, {
            "ruleId": THRESHOLD_RULE,
            "ruleIndex": 0,
            "level": "error",
            "message": {"text": "OpenSSF Scorecard aggregate score %.1f/10 is below the threshold %.1f (local checks only)."
                        % (aggregate, min_score)},
            "partialFingerprints": {"scorecardCheck/v1": "aggregate"},
            "properties": {"severity": "high", "score": aggregate, "threshold": min_score},
        })
    return new_sarif("OpenSSF Scorecard", clean(sc.get("version"), 40) or "unknown",
                     "https://github.com/ossf/scorecard", rules, results,
                     {"score": aggregate if isinstance(aggregate, (int, float)) else None,
                      "threshold": min_score, "mode": "local", "checks": scores})


def run_scorecard(args):
    min_score = parse_min_score(args)
    native = os.path.join(OUT, "scorecard.json")
    binary = os.environ.get("SCANORIA_SCORECARD_BIN") or "scorecard"
    rc = run([binary, "--local", SRC, "--checks", ",".join(SCORECARD_LOCAL_CHECKS),
              "--format", "json", "--show-details", "--output", native])
    # 1.1.10 : code 1 = un ou plusieurs contrôles en erreur interne (fichier illisible…),
    # rapport écrit quand même avec un score -1 pour ces contrôles, déjà traités comme
    # non concluants en mode local. Le rapport est gardé ; tout autre code reste une erreur.
    if rc not in (0, 1) or not os.path.isfile(native):
        raise ToolError(RC_TOOL, "scorecard exited with code %d" % rc)
    report = read_json(native)
    if not isinstance(report, dict) or not isinstance(report.get("checks"), list):
        raise ToolError(RC_TOOL, "scorecard report is malformed")
    if rc == 1:
        failed = [clean(c.get("name"), 60) for c in report["checks"][:64]
                  if isinstance(c, dict) and c.get("score") == -1]
        print("sast_run: scorecard: %d check(s) not concluded (internal error), kept as -1: %s"
              % (len(failed), ", ".join(failed) or "-"), file=sys.stderr)
    doc = convert_scorecard(report, min_score)
    os.unlink(native)
    write_json(os.path.join(OUT, "scorecard.sarif"), doc)


# --------------------------------------------------------------------------
# Lint : ShellCheck, hadolint, actionlint (catégorie « lint »)
# --------------------------------------------------------------------------
# Les trois outils prennent une liste de fichiers : l'enveloppe les cherche dans
# /src (sans suivre de lien, dossiers de dépendances écartés), les passe par
# lots en chemins relatifs depuis /src, puis convertit leur JSON natif en SARIF.
# Aucun extrait de code n'est recopié : les messages ne citent que des noms.

LINT_SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".terraform", ".tox"}
LINT_MAX_FILES = 5000
LINT_MAX_BYTES = 1 << 20
LINT_BATCH = 200
# 1.1.13 : ShellCheck garde en mémoire tous les fichiers d'un appel et leurs
# analyses ; par petits lots, sa mémoire reste bornée sur un dépôt riche en scripts.
SHELLCHECK_BATCH = 20
SHELL_EXTS = (".sh", ".bash", ".ksh", ".dash", ".bats")
SHEBANG_RE = re.compile(rb"^#![ \t]*\S*/(?:env[ \t]+(?:-\S+[ \t]+)*)?(?:ba|da|k|)sh(?:\s|$)")
DOCKERFILE_RE = re.compile(r"^(?:(?:Docker|Container)file(?:\..+)?|.+\.(?:[Dd]ockerfile|[Cc]ontainerfile))$")
# « Dockerfile.md » et semblables : documentation, pas un Dockerfile.
DOCKERFILE_NOT = (".md", ".txt", ".rst", ".adoc", ".html", ".json", ".yml", ".yaml", ".sh", ".orig", ".bak", ".swp")
WORKFLOW_DIRS = (".github/workflows", ".forgejo/workflows", ".gitea/workflows")
# Gravité de la catégorie lint : jamais bloquante dans le quality gate (famille « other »).
LINT_LEVEL_SEV = {"error": "medium", "warning": "low", "info": "info", "style": "info"}
SARIF_LEVEL = {"medium": "warning", "low": "note", "info": "note"}


def lint_walk(root=None):
    """Fichiers ordinaires de /src (chemins relatifs, triés), sans lien ni dossier ignoré."""
    root = root or SRC
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in LINT_SKIP_DIRS and not os.path.islink(os.path.join(d, x)))
        for name in sorted(files):
            p = os.path.join(d, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if rel_uri(rel) and os.path.getsize(p) <= LINT_MAX_BYTES:
                found.append(rel)
            if len(found) >= 20 * LINT_MAX_FILES:
                return found
    return found


def is_shell_script(root, rel):
    if rel.endswith(SHELL_EXTS):
        return True
    if "." in rel.rsplit("/", 1)[-1]:
        return False
    try:
        with open(os.path.join(root, rel), "rb") as f:
            return bool(SHEBANG_RE.match(f.read(128)))
    except OSError:
        return False


def lint_targets(kind, root=None):
    root = root or SRC
    files = lint_walk(root)
    if kind == "shellcheck":
        out = [f for f in files if is_shell_script(root, f)]
    elif kind == "hadolint":
        out = [f for f in files if DOCKERFILE_RE.match(f.rsplit("/", 1)[-1]) and not f.lower().endswith(DOCKERFILE_NOT)]
    else:
        out = [f for f in files if f.rsplit("/", 1)[0] in WORKFLOW_DIRS and f.endswith((".yml", ".yaml"))]
    return out


def lint_batches(files, size=LINT_BATCH):
    for i in range(0, len(files), size):
        yield files[i:i + size]


def run_capture(argv, ok_codes, kind, allow_null=False):
    """Lance l'outil depuis /src, sortie standard en JSON du type attendu (kind) ;
    une sortie vide ou d'un autre type est un échec de l'outil (G2, G13)."""
    with tempfile.TemporaryFile() as f:
        rc = run(argv, stdout=f, cwd=SRC)
        if rc not in ok_codes:
            raise ToolError(RC_TOOL, "%s exited with code %d" % (os.path.basename(argv[0]), rc))
        if f.tell() > MAX_NATIVE:
            raise ToolError(RC_TOOL, "%s output too large" % os.path.basename(argv[0]))
        f.seek(0)
        raw = f.read().decode("utf-8", "replace").strip()
    name = os.path.basename(argv[0])
    if not raw:
        raise ToolError(RC_TOOL, "%s wrote no output" % name)
    try:
        doc = json.loads(raw)
    except ValueError:
        raise ToolError(RC_TOOL, "%s output is not JSON" % name)
    if doc is None and allow_null:
        return kind()
    if not isinstance(doc, kind):
        raise ToolError(RC_TOOL, "%s output has an unexpected type" % name)
    return doc


def pos_int(v, default=1):
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else default


def lint_result(rule_id, index, sev, message, path, line, col=None, end_line=None, end_col=None, props=None):
    res = {
        "ruleId": rule_id,
        "ruleIndex": index,
        "level": SARIF_LEVEL[sev],
        "message": {"text": clean(message) or rule_id},
        "properties": dict({"severity": sev}, **(props or {})),
    }
    if path:
        region = {"startLine": pos_int(line)}
        if col is not None:
            region["startColumn"] = pos_int(col)
        if end_line is not None and pos_int(end_line) >= region["startLine"]:
            region["endLine"] = pos_int(end_line)
            if end_col is not None:
                region["endColumn"] = pos_int(end_col)
        res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": region}}]
    return res


class LintRules:
    def __init__(self):
        self.rules, self.index = [], {}

    def get(self, rule_id, name, text, help_uri, tags):
        if rule_id not in self.index:
            self.index[rule_id] = len(self.rules)
            self.rules.append({"id": rule_id, "name": name, "shortDescription": {"text": clean(text, 200) or rule_id},
                               "helpUri": help_uri, "properties": {"tags": tags}})
        return self.index[rule_id]


SC_CODE_RE = re.compile(r"^(?:SC|DL)\d{4}$")


def lint_code(value, prefix):
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 100000:
        return "%s%04d" % (prefix, value)
    if isinstance(value, str) and SC_CODE_RE.match(value):
        return value
    return None


def shellcheck_uri(code):
    return "https://www.shellcheck.net/wiki/%s" % code


def convert_shellcheck(report, version="unknown"):
    """Sortie « json1 » de ShellCheck ({"comments": [...]}), un ou plusieurs lots."""
    reports = report if isinstance(report, list) else [report]
    rules, results = LintRules(), []
    for rep in reports:
        if not isinstance(rep, dict) or not isinstance(rep.get("comments"), list):
            raise ToolError(RC_TOOL, "shellcheck report is malformed")
        for c in rep["comments"]:
            if not isinstance(c, dict) or len(results) >= MAX_RESULTS:
                continue
            code = lint_code(c.get("code"), "SC")
            if not code:
                continue
            rid = "shellcheck/%s" % code
            msg = clean(c.get("message"))
            idx = rules.get(rid, code, msg, shellcheck_uri(code), ["lint", "shell"])
            sev = LINT_LEVEL_SEV.get(c.get("level"), "info")
            results.append(lint_result(rid, idx, sev, "%s: %s" % (code, msg), rel_uri(c.get("file")),
                                       c.get("line"), c.get("column"), c.get("endLine"), c.get("endColumn"),
                                       {"shellcheck_level": clean(c.get("level"), 16)}))
    return new_sarif("ShellCheck", clean(version, 40) or "unknown", "https://www.shellcheck.net",
                     rules.rules, results, {"tool": "shellcheck"})


def convert_hadolint(report, version="unknown"):
    """Sortie JSON de hadolint (liste de résultats), un ou plusieurs lots."""
    if not isinstance(report, list):
        raise ToolError(RC_TOOL, "hadolint report is malformed")
    rules, results = LintRules(), []
    for r in report:
        if not isinstance(r, dict) or len(results) >= MAX_RESULTS:
            continue
        code = lint_code(r.get("code"), "DL")
        if not code:
            continue
        rid = "hadolint/%s" % code
        msg = clean(r.get("message"))
        uri = shellcheck_uri(code) if code.startswith("SC") else "https://github.com/hadolint/hadolint/wiki/%s" % code
        idx = rules.get(rid, code, msg, uri, ["lint", "dockerfile"])
        sev = LINT_LEVEL_SEV.get(r.get("level"), "info")
        results.append(lint_result(rid, idx, sev, "%s: %s" % (code, msg), rel_uri(r.get("file")),
                                   r.get("line"), r.get("column"), props={"hadolint_level": clean(r.get("level"), 16)}))
    return new_sarif("hadolint", clean(version, 40) or "unknown", "https://github.com/hadolint/hadolint",
                     rules.rules, results, {"tool": "hadolint"})


ACTIONLINT_KIND_RE = re.compile(r"^[a-z][a-z0-9-]{0,40}$")
# Forgejo et Gitea Actions acceptent des clés, étiquettes et un contexte « forge »
# que actionlint (GitHub) refuse : écartés pour ces dossiers seulement.
FORGEJO_NOISE_RE = re.compile(r"enable-openid-connect|label \"[^\"]*\" is unknown|undefined variable \"forge\"")


def convert_actionlint(report, version="unknown"):
    """Sortie « {{json .}} » d'actionlint (liste d'erreurs), un ou plusieurs lots."""
    if not isinstance(report, list):
        raise ToolError(RC_TOOL, "actionlint report is malformed")
    rules, results = LintRules(), []
    for e in report:
        if not isinstance(e, dict) or len(results) >= MAX_RESULTS:
            continue
        kind = e.get("kind") if isinstance(e.get("kind"), str) and ACTIONLINT_KIND_RE.match(e.get("kind")) else "syntax-check"
        path = rel_uri(e.get("filepath"))
        msg = clean(e.get("message"))
        if path and path.startswith((".forgejo/", ".gitea/")) and (kind == "runner-label" or FORGEJO_NOISE_RE.search(msg)):
            continue
        rid = "actionlint/%s" % kind
        idx = rules.get(rid, kind, "actionlint: %s" % kind,
                        "https://github.com/rhysd/actionlint/blob/main/docs/checks.md", ["lint", "ci"])
        # actionlint ne relève que des erreurs ; les remarques de ShellCheck sur un
        # script « run: » gardent leur niveau quand le message le porte.
        m = re.search(r"\bSC\d{4}:(error|warning|info|style):", msg)
        sev = LINT_LEVEL_SEV[m.group(1)] if m else "medium"
        results.append(lint_result(rid, idx, sev, msg, path, e.get("line"), e.get("column"),
                                   props={"actionlint_kind": kind}))
    return new_sarif("actionlint", clean(version, 40) or "unknown", "https://github.com/rhysd/actionlint",
                     rules.rules, results, {"tool": "actionlint"})


def tool_version(argv, pattern):
    try:
        out = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    m = re.search(pattern, out.decode("utf-8", "replace"))
    return m.group(1) if m else "unknown"


def lint_write(engine, doc, files, total):
    # Couverture (G15) : fichiers analysés, et ceux laissés au-delà du plafond.
    doc["runs"][0]["properties"]["scanoria"].update({"files": len(files), "files_skipped": total - len(files),
                                                     "truncated": total > len(files)})
    write_json(os.path.join(OUT, engine + ".sarif"), doc)


def shellcheck_batch(argv, batch, reports, killed):
    """Un lot de fichiers ; lot tué faute de mémoire : coupé en deux et relancé. Un
    fichier qui tue encore ShellCheck seul est écarté et noté dans la couverture
    (G15) : un dépôt ne fait jamais échouer, ni relancer, toute l'analyse ainsi."""
    try:
        reports.append(run_capture(argv + batch, (0, 1), dict))
    except ToolError as e:
        if e.code != RC_KILLED:
            raise
        if len(batch) == 1:
            log("shellcheck: %s not analysed, ShellCheck killed even on this file alone (memory limit)"
                % clean(batch[0], 300))
            killed.append(batch[0])
            return
        half = len(batch) // 2
        log("shellcheck: batch of %d file(s) killed, retried in two halves" % len(batch))
        shellcheck_batch(argv, batch[:half], reports, killed)
        shellcheck_batch(argv, batch[half:], reports, killed)


def run_shellcheck(args):
    binary = os.environ.get("SCANORIA_SHELLCHECK_BIN") or "shellcheck"
    found = lint_targets("shellcheck")
    files = found[:LINT_MAX_FILES]
    reports, killed = [], []
    # 0 : rien ; 1 : remarques ; 2 : un fichier illisible ; 3 et 4 : options refusées.
    for batch in lint_batches(files, SHELLCHECK_BATCH):
        shellcheck_batch([binary, "--format=json1", "--severity=style", "--color=never", "--"], batch, reports, killed)
    version = tool_version([binary, "--version"], r"version:\s*([0-9][0-9A-Za-z.+-]*)")
    doc = convert_shellcheck(reports, version)
    if killed:
        doc["runs"][0]["properties"]["scanoria"]["files_killed"] = [clean(f, 300) for f in killed[:50]]
    lint_write("shellcheck", doc, [f for f in files if f not in set(killed)], len(found))


def run_hadolint(args):
    binary = os.environ.get("SCANORIA_HADOLINT_BIN") or "hadolint"
    found = lint_targets("hadolint")
    files = found[:LINT_MAX_FILES]
    report = []
    for batch in lint_batches(files):
        report.extend(run_capture([binary, "--no-fail", "--no-color", "--format", "json", "--"] + batch, (0,), list))
    version = tool_version([binary, "--version"], r"Linter\s+v?([0-9][0-9A-Za-z.+-]*)")
    lint_write("hadolint", convert_hadolint(report, version), files, len(found))


def run_actionlint(args):
    binary = os.environ.get("SCANORIA_ACTIONLINT_BIN") or "actionlint"
    # ShellCheck est livré dans l'image : sans lui, les scripts « run: » ne
    # seraient plus vérifiés sans que rien ne le dise.
    sc = os.environ.get("SCANORIA_SHELLCHECK_BIN") or shutil.which("shellcheck")
    if not sc:
        raise ToolError(RC_TOOL, "shellcheck not found in the image (needed by actionlint for run: scripts)")
    found = lint_targets("actionlint")
    files = found[:LINT_MAX_FILES]
    report = []
    # 0 : rien ; 1 : erreurs trouvées ; 2 : ligne de commande ; 3 : erreur fatale.
    for batch in lint_batches(files):
        report.extend(run_capture([binary, "-format", "{{json .}}", "-no-color", "-shellcheck=" + sc, "-pyflakes=", "--"] + batch,
                                  (0, 1), list, allow_null=True))
    version = tool_version([binary, "--version"], r"^\s*v?([0-9][0-9A-Za-z.+-]*)")
    lint_write("actionlint", convert_actionlint(report, version), files, len(found))


ENGINES = {
    "opengrep": lambda a: run_grep("opengrep", a),
    "semgrep": lambda a: run_grep("semgrep", a),
    "checkov": run_checkov,
    "bandit": run_bandit,
    "zizmor": run_zizmor,
    "poutine": run_poutine,
    "scorecard": run_scorecard,
    "shellcheck": run_shellcheck,
    "hadolint": run_hadolint,
    "actionlint": run_actionlint,
}


def main(argv):
    if len(argv) < 2 or argv[1] not in ENGINES:
        sys.stderr.write("usage: sast_run.py {%s} [options]\n" % "|".join(sorted(ENGINES)))
        return RC_TOOL
    # --out= : sortie déclarée dans le manifeste (contrat de sortie G2) ; une seule valeur admise.
    outs = [a.split("=", 1)[1] for a in argv[2:] if a.startswith("--out=")]
    if any(o != os.path.join(OUT, argv[1] + ".sarif") for o in outs):
        log("--out must be %s" % os.path.join(OUT, argv[1] + ".sarif"))
        return RC_TOOL
    try:
        ENGINES[argv[1]](argv[2:])
    except ToolError as e:
        log(str(e))
        return e.code
    return RC_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
