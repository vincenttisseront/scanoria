# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Tests d'une API à partir de sa description (module schemathesis, 1.6.16, T5).

Usage : api_check.py --out=/out/<nom>.sarif

La description OpenAPI vient de l'application si elle la publie, sinon du dépôt.
Elle est réécrite ici avant d'être donnée à Schemathesis : seules y restent les
opérations permises, sans serveur, sans référence externe ni schéma de
sécurité. L'outil ne peut donc appeler que ce que ce module a choisi.

  Lecture seule (par défaut, et toujours sur une application permanente) :
    opérations GET dont ni l'adresse ni les valeurs n'annoncent une action,
    appelées avec des valeurs conformes à la description ;
  Complet (recette éphémère, mode actif confirmé) : toutes les opérations, avec
    aussi des valeurs non conformes ; GraphQL compris.

Les deux sondes que Schemathesis enverrait hors de la description (octet nul
dans un en-tête, caractères de contrôle dans l'adresse) sont retirées.

Une opération qui n'a répondu que « connexion demandée » ou « introuvable »
n'est pas comptée comme testée. Aucun corps de réponse n'est recopié.
"""

import json
import os
import re
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import crawl  # noqa: E402
import dast_run  # noqa: E402
import guard  # noqa: E402

VERSION = "1.0.0"
SRC = "/src"
BUDGET_S = 1500
MAX_OPS = {"production": 150, "recette": 400}
EXAMPLES = {"production": 5, "recette": 20}
BATCH = 20
MAX_DOC = 8 << 20
MAX_NODES = 400_000
MAX_DECLARED = 5000
MAX_LINE = 32 << 20
MAX_REPO_DOCS, MAX_REPO_FILES = 5, 50_000
MAX_ITEMS, MAX_ANONYMOUS = 200, 30
METHODS = ("get", "head", "post", "put", "patch", "delete", "options")
NAME_RE = re.compile(r"(?i)(?:openapi|swagger)[\w.-]{0,60}\.(?:json|ya?ml)\Z|api-docs\.json\Z")
GRAPHQL_NAME_RE = re.compile(r"(?i)schema\.(?:graphqls?|gql)\Z")
SKIPPED_DIRS = {"node_modules", "vendor", "dist", "build", "target", "test", "tests", "testdata", "fixtures", "examples"}
ONLINE = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs", "/api/openapi.json", "/api/swagger.json",
          "/api/v1/openapi.json", "/swagger/v1/swagger.json", "/openapi.yaml", "/swagger.yaml", "/api/openapi.yaml", "/api/schema/")
GRAPHQL = ("/graphql", "/api/graphql", "/graphql/", "/query")
# Paramètre dont une valeur choisit l'action : « ?action=delete ».
VERB_PARAM_RE = re.compile(r"(?i)\A(?:_?method|action|act|do|op|operation|cmd|command|task|event)\Z")
NOT_SIGNED_RE = re.compile(r"auth|logged|sign|connect|session|success|\Aok\Z")
REQUIRED_RE = re.compile(r"'?\"?([\w.$-]{1,60})'?\"? is a required property")
READ_VERBS = {"get", "list", "read", "find", "fetch", "search", "show", "count", "view", "describe", "query", "head", "index", "retrieve", "load"}
CLEAR_ACTIONS = {"delete", "remove", "destroy", "purge", "reset", "logout", "signout", "revoke", "confirm", "send", "cancel"}
# Lancement de l'outil sans ses sondes ; la version est figée par l'image du module.
LAUNCH = ("from schemathesis.engine.run import probes; probes.PROBES = (); "
          "from schemathesis.cli import schemathesis; schemathesis()")
GRAPHQL_LABEL_RE = re.compile(r"(?:Query|Mutation)\.[A-Za-z_][A-Za-z0-9_]{0,99}\Z")
CHECKS = {"not_a_server_error": "server-error", "response_schema_conformance": "response-mismatch",
          "content_type_conformance": "content-type", "status_code_conformance": "undocumented-status"}
ACTIVE_CHECKS = {"negative_data_rejection": "invalid-accepted"}
RULES = {
    "server-error": ("medium", "CWE-755", "The API answers with a server error",
                     "A request that follows the description of the API makes the server fail (5xx). Handle the case and answer with a 4xx error; read the server log for the cause."),
    "auth-not-enforced": ("medium", "CWE-306", "An operation described as protected answers without signing in",
                          "The description of the API says that this operation needs authentication, but it returned data to a request without any. Check the authentication guard of the route, or fix the description if the data is public."),
    "invalid-accepted": ("low", "CWE-20", "The API accepts values that its description forbids",
                         "A request that breaks the described constraints was accepted. Validate the input on the server with the same constraints as the description."),
    "response-mismatch": ("low", "CWE-1059", "A response does not follow the description of the API",
                          "The body returned by the API does not match the described schema. Fix the response or the description: clients rely on it."),
    "graphql-introspection": ("low", "CWE-200", "GraphQL introspection is open without signing in",
                              "Anyone can read the full schema of the GraphQL API, including the operations that no screen uses. Turn introspection off in production."),
    "undocumented-status": ("info", "CWE-1059", "The API answers with a status code that is not described",
                            "Add this status code to the description of the API, or fix the answer."),
    "content-type": ("info", "CWE-1059", "The API answers with a content type that is not described",
                     "Fix the Content-Type header or the description of the API."),
    "description-public": ("info", "CWE-200", "The description of the API can be read without signing in",
                           "This is expected for a public API. Otherwise, protect this address: it lists every operation and its parameters."),
}


class Unreadable(Exception):
    pass


# --------------------------------------------------------------------------
# Description
# --------------------------------------------------------------------------

def parse(body):
    """Document OpenAPI ou Swagger, ou Unreadable. Bornes : taille, nombre de nœuds (alias YAML compris)."""
    if len(body) > MAX_DOC:
        raise Unreadable("too large")
    try:
        try:
            doc = json.loads(body.decode("utf-8-sig"))
        except ValueError:
            import yaml   # livré avec Schemathesis, dans l'image du module
            loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            # Des clés de fusion en cascade grossissent sans borne pendant la lecture même.
            if any(isinstance(e, yaml.ScalarEvent) and e.value == "<<" for e in yaml.parse(body, Loader=loader)):
                raise Unreadable("YAML merge keys")
            # nosemgrep: scanoria-python-yaml-load -- « loader » est CSafeLoader ou SafeLoader, jamais un autre
            doc = yaml.load(body, Loader=loader)  # nosec B506  # chargeur sûr
        if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict) or not (doc.get("openapi") or doc.get("swagger")):
            raise Unreadable("not an OpenAPI description")
        left, stack = MAX_NODES, [doc]
        while stack:
            v = stack.pop()
            left -= 1
            if left < 0:
                raise Unreadable("too many nodes")
            stack += v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()
        # Dates YAML et clés numériques (codes « 200: ») rendues comme en JSON.
        return json.loads(json.dumps(doc, default=str))
    except Unreadable:
        raise
    except Exception as e:  # noqa: BLE001 — document hostile : analyseur YAML, récursion, encodage
        raise Unreadable(type(e).__name__) from None


def pointer(doc, ref):
    """Valeur d'une référence interne, ou None."""
    node = doc
    for part in ref[2:].split("/"):
        key = urllib.parse.unquote(part).replace("~1", "/").replace("~0", "~")
        node = node.get(key) if isinstance(node, dict) else None
        if node is None:
            return None
    return node


def scan(node):
    """(références, faux si ce nœud fait charger un exemple d'une autre adresse) sans suivre les références."""
    refs, stack = set(), [node]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            if isinstance(v.get("externalValue"), str):
                return refs, False
            if isinstance(v.get("$ref"), str):
                refs.add(v["$ref"])
            stack += v.values()
        elif isinstance(v, list):
            stack += v
    return refs, True


def closed(doc, node, known):
    """Vrai si tout ce que ce nœud atteint est dans le document : aucun fichier ni adresse à charger.

    known : références déjà lues ; un gros schéma partagé n'est parcouru qu'une fois."""
    seen, (todo, ok) = set(), scan(node)
    while ok and todo:
        ref = todo.pop()
        if ref in seen:
            continue
        seen.add(ref)
        if ref not in known:
            target = pointer(doc, ref) if ref.startswith("#/") else None
            known[ref] = (set(), False) if target is None else scan(target)
        more, ok = known[ref]
        todo |= more - seen
    return ok


def deref(doc, node):
    for _ in range(10):
        if not (isinstance(node, dict) and isinstance(node.get("$ref"), str) and node["$ref"].startswith("#/")):
            return node
        node = pointer(doc, node["$ref"])
    return None


def server_paths(doc, at):
    """Chemins de base possibles, sans barre finale : celui de la description, puis la racine."""
    out = []
    if doc.get("swagger"):
        out.append(str(doc.get("basePath") or "/"))
    for s in (doc.get("servers") or [])[:5] if isinstance(doc.get("servers"), list) else []:
        url = str(s.get("url") or "/") if isinstance(s, dict) else "/"
        variables = s.get("variables") if isinstance(s, dict) and isinstance(s.get("variables"), dict) else {}
        for name, v in variables.items():
            url = url.replace("{%s}" % name, str(v.get("default", "")) if isinstance(v, dict) else "")
        try:
            out.append(urllib.parse.urlsplit(urllib.parse.urljoin("http://x" + at, url)).path)
        except ValueError:
            continue
    clean = [p.rstrip("/") for p in out + ["/"] if re.fullmatch(r"/?[A-Za-z0-9._~/-]{0,200}", p) and not p.startswith("//")]
    return list(dict.fromkeys(clean))


class Operation:
    __slots__ = ("method", "path", "state", "secured", "plain", "failures")

    def __init__(self, method, path, state, secured=False, plain=False):
        self.method, self.path, self.state, self.secured, self.plain = method, path, state, secured, plain
        self.failures = {}   # règle : (code HTTP, exemple, détail)

    @property
    def label(self):
        return "%s %s" % (self.method, self.path)


def chooses_action(doc, params):
    """Un paramètre qui choisit une action, par son nom ou par une valeur que la description propose."""
    for p in params:
        if VERB_PARAM_RE.match(str(p.get("name"))):
            return True
        schema = deref(doc, p.get("schema"))
        values = []
        for v in (p, schema if isinstance(schema, dict) else {}, schema.get("items") if isinstance(schema, dict) else None):
            v = deref(doc, v)
            if isinstance(v, dict):
                more = v.get("examples")
                values += [v.get(k) for k in ("example", "default", "const", "x-example")]
                values += more if isinstance(more, list) else [deref(doc, e).get("value") for e in more.values() if isinstance(deref(doc, e), dict)] if isinstance(more, dict) else []
                values += v["enum"][:500] if isinstance(v.get("enum"), list) else []
        if any(isinstance(v, str) and crawl.acts(v[:500]) for v in values):
            return True
    return False


def named_action(operation_id):
    """Le nom de l'opération annonce une action. « getOrder » et « listUpdates » restent des lectures."""
    found = crawl.WORD_RE.findall(str(operation_id or "")[:200])
    if found and found[0].lower() in READ_VERBS:
        return bool({w.lower() for w in found} & CLEAR_ACTIONS)
    return crawl.acts(" ".join(found))


def operations(doc, full):
    """Opérations de la description et ce qui sera fait de chacune."""
    out, known = [], {}
    for path, raw in doc["paths"].items():
        item = deref(doc, raw)
        if len(out) >= MAX_DECLARED:
            raise Unreadable("too many operations")
        if not str(path).startswith("/") or not isinstance(item, dict):
            continue
        for m in METHODS:
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            params = [deref(doc, p) for p in [*(item.get("parameters") or []), *(op.get("parameters") or [])]]
            params = [p for p in params if isinstance(p, dict)]
            security = op.get("security", doc.get("security"))
            secured = isinstance(security, list) and bool(security) and all(security)
            if len(str(path)) > 300 or not closed(doc, [op, item.get("parameters")], known):
                state = "unreadable"
            elif crawl.words(path) & {"logout", "logoff", "signout", "deconnexion"}:
                state = "action"   # même en recette : la session du compte de test y passerait
            elif full:
                state = "ready"
            elif m != "get":
                state = "write"
            elif crawl.acts(path) or named_action(op.get("operationId")) or chooses_action(doc, params):
                state = "action"
            else:
                state = "ready"
            plain = m == "get" and "{" not in path and not any(p.get("required") for p in params)
            out.append(Operation(m.upper(), str(path), state, secured, plain))
    return out


def rewritten(doc, ops):
    """Description réduite à ces opérations, sans serveur ni sécurité : tout ce que l'outil saura de l'API."""
    kept = {(o.method.lower(), o.path) for o in ops}
    out = {k: v for k, v in doc.items() if k in ("openapi", "swagger", "info", "components", "definitions", "parameters", "responses",
                                                  "consumes", "produces")}
    if isinstance(out.get("components"), dict):
        out["components"] = {k: v for k, v in out["components"].items() if k not in ("securitySchemes", "callbacks", "links")}
    paths = {}
    for path, raw in doc["paths"].items():
        item = deref(doc, raw)
        chosen = {m: {k: v for k, v in item[m].items() if k not in ("security", "servers", "callbacks")}
                  for m in METHODS if (m, path) in kept} if isinstance(item, dict) else {}
        if chosen:
            if item.get("parameters"):
                chosen["parameters"] = item["parameters"]
            paths[path] = chosen
    out["paths"] = paths
    return out


def repo_files(root, pattern):
    """Fichiers du dépôt dont le nom correspond, les moins profonds d'abord ; aucun lien suivi."""
    found, left = [], MAX_REPO_FILES
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIPPED_DIRS and not d.startswith("."))
        for name in files:
            left -= 1
            if pattern.match(name):
                found.append(os.path.join(base, name))
        if left < 0:
            break
    return sorted(found, key=lambda p: (p.count(os.sep), p))[:MAX_REPO_DOCS]


def read_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            return f.read(MAX_DOC + 1)
    except OSError:
        return b""


# --------------------------------------------------------------------------
# Repérage en ligne
# --------------------------------------------------------------------------

def is_data(page):
    return page is not None and page.status is not None and page.status < 300 and "html" not in page.ctype and page.size > 0


def published(site, full):
    """(chemin, document, opérations) de la première description que l'application publie, ou None."""
    for path in ONLINE:
        page = site.get(path, keep=True, limit=MAX_DOC + 1)
        if page is None:
            return None
        if is_data(page):
            try:
                doc = parse(page.body)
                return path, doc, operations(doc, full)
            except Unreadable:
                continue
    return None


def locate(site, doc, ops, at):
    """(chemin de base, servie ?) : la description correspond-elle à cette application ?

    Vrai dès qu'une opération sans paramètre répond autre chose que « introuvable » ou une page web ; faux si
    aucune ne répond ; None quand aucune ne permet de le vérifier."""
    bases = server_paths(doc, at)
    plain = [o for o in ops if o.plain and o.state == "ready"][:5]
    if not plain:
        return bases[0], None
    for base in bases:
        for o in plain:
            page = site.get(base + urllib.parse.quote(o.path, safe="/%:@!$&'()*+,;=~._-"))
            if page is None:
                return bases[0], None
            if page.status is not None and page.status != 404 and not ("html" in page.ctype and page.status < 400):
                return base, True
    return bases[0], False


def graphql(site):
    """Point GraphQL reconnu et introspection ouverte à tous, lus en GET ; None sinon."""
    kept, site.auth = site.auth, []
    try:
        for path in GRAPHQL:
            page = site.get(path + "?query=%7B__typename%7D", keep=True)
            if page is None:
                return None
            text = page.body[:4096].decode("utf-8", "replace")
            if "json" not in page.ctype or not re.search(r'"__typename"|graphql', text, re.I) and '"errors"' not in text:
                continue
            page = site.get(path + "?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D", keep=True)
            opened = page is not None and page.status == 200 and b'"queryType"' in page.body and b'"__schema"' in page.body
            return {"path": path, "introspection": bool(opened), "tested": False}
    finally:
        site.auth = kept
    return None


def tells(data):
    """La réponse porte-t-elle une vraie donnée ? Faux pour une liste vide, un compteur, un message d'erreur ou un
    « vous n'êtes pas connecté » rendus avec un code 200 : on ne sait pas, donc rien n'est dit."""
    if isinstance(data, dict):
        keys = {str(k).lower(): v for k, v in data.items()}
        if keys.keys() & {"error", "errors", "message", "detail", "code"} or any(v is False for k, v in keys.items() if NOT_SIGNED_RE.search(k)):
            return False
        return any(tells(v) for v in data.values())
    return any(tells(v) for v in data) if isinstance(data, list) else isinstance(data, str) and bool(data.strip())


def unguarded(site, base, ops):
    """Opérations dites protégées qui rendent des données sans connexion."""
    kept, site.auth = site.auth, []
    try:
        for o in [o for o in ops if o.secured and o.plain and o.state in ("ready", "tested")][:MAX_ANONYMOUS]:
            page = site.get(base + urllib.parse.quote(o.path, safe="/%:@!$&'()*+,;=~._-"), keep=True)
            if page is None:
                return
            if page.status != 200 or "json" not in page.ctype:
                continue
            try:
                data = json.loads(page.body.decode("utf-8"))
            except ValueError:
                continue
            if tells(data):
                o.failures["auth-not-enforced"] = (200, None, "")
    finally:
        site.auth = kept


# --------------------------------------------------------------------------
# Outil
# --------------------------------------------------------------------------

def site_root(g):
    return g.url[:len(g.url) - len(g.path)]


def write_private(path, text):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as f:
        f.write(text)


def settings(g, workdir):
    """Réglages de l'outil dans un fichier 0600 : l'authentification n'est jamais sur sa ligne de commande."""
    headers = {k: v for k, v in g.headers().items() if k not in ("Accept", "Connection")}
    path = os.path.join(workdir, "scanoria.toml")
    # Une chaîne JSON en ASCII est aussi une chaîne TOML.
    write_private(path, "headers = { %s }\n" % ", ".join("%s = %s" % (json.dumps(k), json.dumps(v)) for k, v in headers.items()))
    return path


def command(config, location, base_url, rate, examples, full, report):
    checks = list(CHECKS) + (list(ACTIVE_CHECKS) if full else [])
    cmd = [sys.executable, "-I", "-c", LAUNCH, "--config-file", config, "run", location, "--url", base_url,
           "--phases", "examples,coverage,fuzzing", "--mode", "all" if full else "positive", "--max-examples", str(examples),
           "--checks", ",".join(checks), "--rate-limit", "%d/s" % rate, "--workers", "1", "--continue-on-failure", "--no-shrink", "--max-redirects", "0",
           "--generation-deterministic", "--generation-allow-x00", "false", "--request-timeout", "10", "--tls-verify", "false",
           "--warnings", "off", "--no-color", "--output-sanitize", "true", "--report", "ndjson", "--report-ndjson-path", report]
    return cmd if full else cmd + ["--generation-codec", "ascii"]


def example(case, base):
    """Requête qui a montré le défaut, sans aucune valeur reprise d'une réponse de l'application."""
    drawn = {(d.get("location"), d.get("parameter_name")) for d in (case.get("meta") or {}).get("pool_draws") or [] if isinstance(d, dict)}
    path = str(case.get("path") or "")
    for k, v in (case.get("path_parameters") or {}).items():
        if ("path", k) not in drawn:
            path = path.replace("{%s}" % k, urllib.parse.quote(str(v), safe=""))
    query = case.get("query") if isinstance(case.get("query"), dict) else {}
    pairs = [(k, "…" if ("query", k) in drawn else str(v)) for k, v in query.items()]
    text = base + path + ("?" + "&".join("%s=%s" % (urllib.parse.quote(k, safe=""), v if v == "…" else urllib.parse.quote(v, safe="", errors="replace")) for k, v in pairs) if pairs else "")
    return dast_run.clean(text, 300)


def note(op, name, case, status, failure, base):
    rule = {**CHECKS, **ACTIVE_CHECKS}.get(name)
    if rule is None or rule in op.failures:
        return
    if rule == "undocumented-status" and (status is None or status >= 300 and status not in (402, 405, 406, 409, 410, 415)):
        return   # erreur serveur déjà dite ; renvois et refus que toute API peut rendre
    detail = ""
    if rule == "response-mismatch":
        m = REQUIRED_RE.match(str(failure.get("message") or ""))
        # Le reste du message de l'outil cite la réponse : il n'est pas repris.
        detail = "missing property %s" % m.group(1) if m else ""
    op.failures[rule] = (status, example(case, base), detail)


def answer(x):
    """Code HTTP d'une réponse du rapport ; un renvoi vers une page de connexion vaut 401."""
    status, response = x.get("status_code"), x.get("response") or {}
    where = ((response.get("headers") or {}).get("location") or [""])[0]
    return 401 if status in range(300, 400) and guard.LOGIN_RE.search(str(where).lower()) else status


def read_report(path, ops, base, graphql_ops=None):
    """Verse le rapport de l'outil dans ces opérations ; rend celles qu'il a menées à leur fin.

    graphql_ops : liste où ajouter les opérations GraphQL, que seul l'outil connaît (« Query.nom »)."""
    by_label, codes, ended = {o.label: o for o in ops}, {}, set()
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return ended
    with f:
        for line in iter(lambda: f.readline(MAX_LINE), ""):
            try:
                event = json.loads(line).get("ScenarioFinished")
            except (ValueError, AttributeError):
                continue
            rec = event.get("recorder") if isinstance(event, dict) else None
            label = rec.get("label") if isinstance(rec, dict) else None
            if graphql_ops is not None and label not in by_label and GRAPHQL_LABEL_RE.match(str(label)):
                by_label[label] = Operation(*label.split(".", 1), "ready")
                graphql_ops.append(by_label[label])
            op = by_label.get(label)
            if op is None:
                continue
            if event.get("phase") == "fuzzing" and event.get("status") in ("success", "failure"):
                ended.add(op)
            seen = {k: answer(x) for k, x in (rec.get("interactions") or {}).items()}
            codes.setdefault(op, set()).update(seen.values())
            for cid, checks in (rec.get("checks") or {}).items():
                case = ((rec.get("cases") or {}).get(cid) or {}).get("value") or {}
                for c in checks:
                    if c.get("status") == "failure":
                        note(op, c.get("name"), case, seen.get(cid), (c.get("failure_info") or {}).get("failure") or {}, base)
    for op in ended:
        got = codes.get(op, set()) - {None}
        if any(200 <= c < 300 or c >= 500 for c in got):
            op.state = "tested"
        elif got & {401, 407}:
            op.state = "auth"
        else:
            op.state = "refused" if got else "unanswered"   # 403, 404, 400, renvoi… : aucune valeur n'a mené jusqu'au code
    return ended


def test(g, doc, ops, base, full, workdir, end, run_tool):
    """Passe l'outil par lots ; rend le nombre de lots qu'il n'a pas pu mener."""
    config, failed, env = settings(g, workdir), 0, {**dast_run.tool_environment(), "HOME": workdir}
    ready = [o for o in ops if o.state == "ready"][:MAX_OPS[g.pace_kind]]
    for i in range(0, len(ready), BATCH):
        left = end - time.monotonic()
        if g.stopped.is_set() or left <= 0:
            break
        batch = ready[i:i + BATCH]
        spec, report = os.path.join(workdir, "api-%d.json" % i), os.path.join(workdir, "api-%d.ndjson" % i)
        write_private(spec, json.dumps(rewritten(doc, batch)))
        rc = run_tool(command(config, spec, site_root(g) + (base or "/"), g.rate, EXAMPLES[g.pace_kind], full, report), env, g, left)
        ended = read_report(report, batch, base)
        if rc is None:
            break
        if not ended:
            failed += 1
            for o in batch:
                o.state = "unreadable"
    return failed


def test_graphql(g, found, schema, workdir, end, run_tool):
    """Recette en mode actif : requêtes et mutations GraphQL, en POST. Rend les opérations relevées."""
    report, url = os.path.join(workdir, "graphql.ndjson"), site_root(g) + found["path"]
    location = url if found["introspection"] else schema
    if not location or end <= time.monotonic():
        return []
    run_tool(command(settings(g, workdir), location, url, g.rate, EXAMPLES[g.pace_kind], True, report),
             {**dast_run.tool_environment(), "HOME": workdir}, g, end - time.monotonic())
    ops = []
    read_report(report, [], found["path"], ops)
    found["tested"] = any(o.state == "tested" for o in ops)
    return ops


# --------------------------------------------------------------------------
# Sortie
# --------------------------------------------------------------------------

def to_sarif(found, version):
    used = {k for k, *_ in found}
    rules = [{"id": "schemathesis/" + k, "name": RULES[k][2], "shortDescription": {"text": RULES[k][2]}, "fullDescription": {"text": RULES[k][3]},
              "help": {"text": RULES[k][3]}, "properties": {"severity": RULES[k][0], "tags": ["dast", RULES[k][1]]}} for k in RULES if k in used]
    results = []
    for k, url, key, detail in found:
        r = dast_run.result("schemathesis/" + k, dast_run.LEVELS[RULES[k][0]], "%s: %s" % (RULES[k][2], dast_run.clean(detail, 700)), url, (key,))
        r["properties"]["severity"] = RULES[k][0]
        results.append(r)
    return dast_run.sarif("Schemathesis", version, "https://github.com/schemathesis/schemathesis", rules, results)


def tool_version():
    try:
        from importlib import metadata
        return metadata.version("schemathesis")
    except Exception:  # noqa: BLE001 — l'outil n'est pas là (batterie sans l'image) : version inconnue
        return ""


STATES = ("tested", "auth", "refused", "unanswered", "write", "action", "unreadable", "ready")


def report_of(source, served, ops, full, complete, gql):
    """Relevé pour l'écran ; « ready » : prévue mais jamais appelée (test arrêté, limite atteinte)."""
    order = {s: i for i, s in enumerate(("tested", "auth", "refused", "unanswered", "ready", "unreadable", "action", "write"))}
    shown = sorted(ops, key=lambda o: (not o.failures, order[o.state], o.path, o.method))
    return {"source": source, "served": served, "mode": "full" if full else "read-only", "complete": complete, "total": len(ops),
            "states": {s: sum(o.state == s for o in ops) for s in STATES},
            "items": [{"method": o.method, "path": o.path[:300], "state": o.state, "failures": [r for r in RULES if r in o.failures]}
                      for o in shown[:MAX_ITEMS]],
            "graphql": gql}


def choose(site, src, full):
    """(source, document, opérations, chemin de base, servie ?, publiée à tous ?) ; source None : aucune description."""
    online = published(site, full)
    if online:
        path, doc, ops = online
        kept, site.auth = site.auth, []
        page = site.get(path, keep=True, limit=MAX_DOC + 1)
        site.auth = kept
        public = is_data(page) and b"paths" in page.body
        base, served = locate(site, doc, ops, path)
        return {"kind": "online", "path": path}, doc, ops, base, served, public
    best = None
    for name in repo_files(src, NAME_RE):
        try:
            doc = parse(read_file(name))
            ops = operations(doc, full)
        except Unreadable:
            continue
        base, served = locate(site, doc, ops, "/")
        found = ({"kind": "repo", "path": "/" + os.path.relpath(name, src)[:299]}, doc, ops, base, served, False)
        if served:
            return found
        # À défaut d'une description vérifiée : celle qu'on n'a pas pu vérifier, puis une qui ne répond pas.
        if best is None or (served is None and best[4] is False):
            best = found
    return best or (None, None, [], "", None, False)


def run(out, src=SRC, run_tool=dast_run.run_tool, version=None):
    url, _, _, mode, auth = dast_run.target()
    g = dast_run.new_guard(url, auth)
    full = mode == "active" and g.pace_kind == "recette"
    findings, report, broken = [], None, False
    if g.preflight():
        g.start()
        try:
            end = time.monotonic() + BUDGET_S
            site = crawl.Site(g, BUDGET_S, 300)
            source, doc, ops, base, served, public = choose(site, src, full)
            gql = graphql(site)
            if public:
                findings.append(("description-public", g.url, "description", source["path"]))
            if gql and gql["introspection"]:
                findings.append(("graphql-introspection", site_root(g) + gql["path"], "graphql", gql["path"]))
            failed = batches = 0
            if served is not False and doc is not None:
                batches = any(o.state == "ready" for o in ops)
                failed = test(g, doc, ops, base, full, dast_run.TMP, end, run_tool)
                unguarded(site, base, ops)
            gql_ops = []
            if gql and full and not g.stopped.is_set():
                schema = next(iter(repo_files(src, GRAPHQL_NAME_RE)), None)
                gql_ops = test_graphql(g, gql, schema, dast_run.TMP, end, run_tool)
            for o in ops + gql_ops:
                at = site_root(g) + (gql["path"] if o.method in ("Query", "Mutation") else base + o.path)
                for rule, (status, sample, detail) in o.failures.items():
                    text = ", ".join(x for x in ("%s %s" % (o.method, o.path), "answered %d" % status if status else "",
                                                 "example: %s" % sample if sample and o.method == "GET" else "", detail) if x)
                    findings.append((rule, at, "%s %s" % (o.method, o.path), text))
            complete = not g.stopped.is_set() and not any(o.state in ("ready", "unreadable") for o in ops)
            report = report_of(source, served, ops + gql_ops, full, complete and served is not False, gql)
            # Aucun lot mené à bien : l'outil est en cause, le test n'a pas eu lieu.
            broken = bool(batches) and failed > 0 and not any(o.state in ("tested", "auth", "refused", "unanswered") for o in ops)
        finally:
            g.finish()
    if broken and g.conclusive:
        sys.stderr.write("api_check: the tool could not test any operation\n")
        return dast_run.RC_TOOL
    doc = to_sarif(findings, version if version is not None else tool_version())
    if report:
        doc["runs"][0]["properties"]["scanoria"]["online"] = {"api": report}
    dast_run.write(out, dast_run.with_access(doc, g))
    return dast_run.RC_OK


def main(argv):
    out = dast_run.output_path(argv[0]) if len(argv) == 1 else None
    if out is None:
        sys.stderr.write("usage: api_check.py --out=/out/<name>.sarif\n")
        return dast_run.RC_CONFIG
    try:
        with tempfile.TemporaryDirectory(prefix="scanoria-api-") as work:
            dast_run.TMP = work
            os.chdir(work)   # l'outil lirait un fichier de réglages du dossier courant
            return run(out)
    except dast_run.ConfigError as e:
        sys.stderr.write("api_check: %s\n" % e)
        return dast_run.RC_CONFIG
    except Exception as e:  # noqa: BLE001 — description ou réponse hostile : non concluant, jamais « sain »
        sys.stderr.write("api_check: failed (%s)\n" % type(e).__name__)
        return dast_run.RC_TOOL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
