#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b76-api — module schemathesis, tests d'API (1.6.16, T5), sans root, sans
# conteneur ni Internet : description lue et réécrite (écritures, actions,
# références externes jamais transmises à l'outil), API reconnue ou non, relevé
# honnête, GraphQL, gravités. L'outil est simulé ; vrai outil avec
# SCANORIA_SCHEMATHESIS_PYTHON=<python qui a schemathesis> (et RECORD=1 pour
# refaire recorded.sarif).
# Dépendances : bash, python3, jq.

# shellcheck disable=SC2015,SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
LIB="$ROOT/src/rootfs/usr/lib/scanoria"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
ok() { echo + >> "$TMP/tally"; printf 'ok   %s\n' "$1"; }
ko() { echo - >> "$TMP/tally"; printf 'FAIL %s\n' "$1"; }
for t in python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
report() {
	while IFS= read -r line; do
		case "$line" in
			"ok "*) ok "${line#ok }" ;;
			"ko "*) ko "${line#ko }" ;;
			*) printf '     %s\n' "$line" ;;
		esac
	done
}

cat > "$TMP/commun.py" << 'PYEOF'
import http.server, json, os, sys, threading
lib, tmp, root = sys.argv[1:4]
sys.path[:0] = [lib + "/scan-tools/dast", lib + "/py"]
import dast_run, api_check as a
os.makedirs(tmp + "/out", exist_ok=True); dast_run.OUT_DIR = tmp + "/out"

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)), flush=True)

asked = []
def serve(answer, kind="permanent", mode="passive"):
    """Application locale : answer(méthode, chemin, connecté ?) rend (code, type, corps)."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n)
            asked.append((self.command, self.path, body.decode("utf-8", "replace")))
            code, ctype, out = answer(self.command, self.path, "sid=1" in (self.headers.get("Cookie") or ""))
            out = out if isinstance(out, bytes) else json.dumps(out).encode()
            self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(out)))
            if code == 302:
                self.send_header("Location", "/login")
            self.end_headers(); self.wfile.write(out)
        do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_GET
        def log_message(self, *x):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    os.environ.update(SCANORIA_DAST_URL="http://127.0.0.1:%d/" % s.server_address[1], SCANORIA_DAST_KIND=kind, SCANORIA_DAST_MODE=mode)
    asked.clear()

def go(name, src=None, **kw):
    path = "%s/out/%s.sarif" % (tmp, name)
    work = "%s/work-%s" % (tmp, name); os.makedirs(work); os.chdir(work); dast_run.TMP = work
    os.makedirs(tmp + "/vide", exist_ok=True)
    rc = a.run(path, src=src or tmp + "/vide", **kw)
    run = json.load(open(path))["runs"][0] if os.path.exists(path) else None
    return rc, run, run and run["properties"]["scanoria"].get("online", {}).get("api")
rules = lambda run: sorted((x["ruleId"], x["properties"]["severity"]) for x in run["results"])
PYEOF

python3 -B - "$LIB" "$TMP" "$ROOT" << 'PYEOF' 2>&1 | report || ko "bloc Python interrompu"
import sys
exec(open(sys.argv[2] + "/commun.py").read())
from scanoria import dastsession

# --- Description ------------------------------------------------------------------------------------
R = {"responses": {"200": {"description": "ok"}}}
q = lambda name, **s: {"name": name, "in": "query", "schema": dict({"type": "string"}, **s)}
SPEC = {"openapi": "3.0.3", "info": {"title": "x", "version": "1"}, "servers": [{"url": "https://api.exemple.test/{v}", "variables": {"v": {"default": "v1"}}}],
        "security": [{"jeton": []}],
        "components": {"securitySchemes": {"jeton": {"type": "http", "scheme": "bearer"}},
                       "schemas": {"Boucle": {"properties": {"fils": {"$ref": "#/components/schemas/Boucle"}}}, "Dehors": {"$ref": "https://ailleurs.exemple.test/s.json"}}},
        "paths": {"/items": {"get": dict(R, operationId="listItems"), "post": R},
                  "/items/{id}": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}], "get": R, "delete": R},
                  "/items/{id}/delete": {"get": R}, "/vider": {"get": dict(R, operationId="purgeAll")}, "/outil": {"get": dict(R, parameters=[q("action")])},
                  "/etat": {"get": dict(R, parameters=[q("vers", enum=["open", "disable"])])}, "/tri": {"get": dict(R, security=[], parameters=[q("sens", enum=["asc", "desc"])])},
                  "/logout": {"get": R}, "/boucle": {"get": {"responses": {"200": {"description": "", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Boucle"}}}}}}},
                  "/dehors": {"get": {"responses": {"200": {"description": "", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Dehors"}}}}}}},
                  "/fichier": {"get": {"responses": {"200": {"$ref": "../secret.yaml#/x"}}}}, "/perdu": {"get": {"responses": {"200": {"$ref": "#/components/responses/Absente"}}}}}}
doc = a.parse(json.dumps(SPEC).encode())
state = {o.label: o.state for o in a.operations(doc, False)}
check("lecture seule : seules les lectures sans action sont prévues", sorted(k for k, v in state.items() if v == "ready") == ["GET /boucle", "GET /items", "GET /items/{id}", "GET /tri"], state)
check("écritures écartées et dites", sorted(k for k, v in state.items() if v == "write") == ["DELETE /items/{id}", "POST /items"])
check("actions en GET écartées : adresse, nom de l'opération, paramètre, valeurs", sorted(k for k, v in state.items() if v == "action") == ["GET /etat", "GET /items/{id}/delete", "GET /logout", "GET /outil", "GET /vider"])
check("références vers un fichier, une adresse ou rien : illisible, jamais chargées", sorted(k for k, v in state.items() if v == "unreadable") == ["GET /dehors", "GET /fichier", "GET /perdu"])
full = {o.label: o.state for o in a.operations(doc, True)}
check("recette en mode actif : tout est prévu, sauf la déconnexion et l'illisible", full["DELETE /items/{id}"] == full["GET /items/{id}/delete"] == "ready" and full["GET /logout"] == "action" and full["GET /dehors"] == "unreadable")
ops = [o for o in a.operations(doc, False) if o.state == "ready"]
out = a.rewritten(doc, ops)
check("description transmise : ni écriture, ni serveur, ni schéma de sécurité", {p: sorted(m for m in v if m != "parameters") for p, v in out["paths"].items()} == {p: ["get"] for p in ("/items", "/items/{id}", "/tri", "/boucle")}
      and "exemple.test" not in json.dumps(out["paths"]) and "servers" not in out and "security" not in out and "securitySchemes" not in out["components"])
check("sécurité déclarée : globale, levée par opération", {o.label: o.secured for o in ops}["GET /items"] and not {o.label: o.secured for o in ops}["GET /tri"])
check("chemin de base : celui de la description, puis la racine", a.server_paths(doc, "/openapi.json") == ["/v1", ""] and a.server_paths({"swagger": "2.0", "basePath": "/api"}, "/s") == ["/api", ""]
      and a.server_paths({"servers": [{"url": "../b"}, {"url": "//autre.exemple.test/c"}, {"url": "/a b"}]}, "/x/y/openapi.json") == ["/x/b", "/c", ""], a.server_paths({"servers": [{"url": "../b"}, {"url": "//autre.exemple.test/c"}, {"url": "/a b"}]}, "/x/y/openapi.json"))
def reads(path, op):
    d = a.parse(json.dumps({"openapi": "3.0.3", "paths": {path: {"get": dict(R, **op)}}}).encode())
    return a.operations(d, False)[0].state
ex = lambda where, **k: {"parameters": [dict({"name": "vue", "in": where, "schema": {"type": "string"}}, **k)]}
check("action cachée : mots collés, nom d'opération, valeur par défaut, exemples", {reads("/resetpassword", {}), reads("/sendmail", {}), reads("/u", {"operationId": "user_delete"}), reads("/u", {"operationId": "sessionLogout"}),
      reads("/u", ex("query", schema={"default": "purge"})), reads("/u", ex("query", example="delete")), reads("/u/{vue}", ex("path", examples={"a": {"value": "remove"}})), reads("/u", ex("query", schema={"type": "array", "items": {"enum": ["reset"]}}))} == {"action"})
check("vraies lectures gardées", {reads("/updates", {}), reads("/orders", {"operationId": "getOrder"}), reads("/senders", {"operationId": "listUpdates"}), reads("/u", ex("query", schema={"default": "asc"}))} == {"ready"})
check("exemple à charger d'une autre adresse : opération écartée", reads("/u", ex("query", examples={"a": {"externalValue": "https://ailleurs.exemple.test/e.txt"}})) == "unreadable")
def refused(body):
    try:
        a.parse(body); return False
    except a.Unreadable:
        return True
check("documents refusés : autre JSON, texte, imbrication, trop gros", all(refused(b) for b in (b'{"paths": []}', b"[1]", b"\xff\xfe", b"[" * 100000, b" " * (a.MAX_DOC + 1))))

check("réponse sans vraie donnée : jamais « ouverte sans connexion »", not any(a.tells(v) for v in ([], {}, {"items": [], "total": 0}, {"authenticated": False, "user": "x"}, {"message": "non"}, [{"id": 1}])) and a.tells([{"nom": "Dupont"}]) and a.tells({"items": [{"nom": "x"}]}))
# --- Outil simulé ------------------------------------------------------------------------------------
class Tool:
    """Rend un rapport à la façon de Schemathesis ; codes : opération → (code, contrôles en échec, valeurs tirées de l'application)."""
    def __init__(self, codes, rc=1):
        self.codes, self.rc, self.cmds, self.specs, self.envs = codes, rc, [], [], []
    def __call__(self, cmd, env, g, left):
        self.cmds.append(cmd); self.envs.append(env)
        spec = json.load(open(cmd[cmd.index("run") + 1])); self.specs.append(spec)
        with open(cmd[cmd.index("--report-ndjson-path") + 1], "w") as f:
            f.write("pas du JSON\n")
            for p, item in spec["paths"].items():
                for m in item:
                    label = "%s %s" % (m.upper(), p)
                    if m == "parameters" or label not in self.codes:
                        continue
                    code, failed, drawn = self.codes[label]
                    case = {"method": m.upper(), "path": p, "path_parameters": {"id": 7}, "query": {"q": "x y"},
                            "meta": {"pool_draws": [{"location": "path", "parameter_name": "id"}] if drawn else []}}
                    x = {"status_code": code, "response": {"headers": {"location": ["/login?next=/"]} if code == 302 else {}, "content": {"$base64": "U0VDUkVU"}}}
                    checks = [{"name": c, "status": "failure", "failure_info": {"failure": {"message": msg}}} for c, msg in failed]
                    f.write(json.dumps({"ScenarioFinished": {"phase": "fuzzing", "status": "failure" if failed else "success",
                                                             "recorder": {"label": label, "cases": {"c": {"value": case}}, "interactions": {"c": x}, "checks": {"c": checks}}}}) + "\n")
        return self.rc

API = {"openapi": "3.0.3", "info": {"title": "x", "version": "1"}, "components": {"securitySchemes": {"j": {"type": "http", "scheme": "bearer"}}}, "servers": [{"url": "/v1"}],
       "paths": {"/etat": {"get": R}, "/items/{id}": {"get": dict(R, parameters=[{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}])},
                 "/comptes": {"get": dict(R, security=[{"j": []}]), "post": R}, "/vide": {"get": dict(R, security=[{"j": []}])}, "/cache": {"get": R}, "/prive": {"get": R}}}
def app(m, path, logged):
    p = path.split("?")[0]
    if p == "/openapi.json": return 200, "application/json", API
    if p == "/v1/comptes": return 200, "application/json", [{"nom": "Dupont"}]
    if p == "/v1/fantome": return 404, "application/json", {}
    if p == "/v1/vide": return 200, "application/json", []
    if p.startswith("/v1/"): return 200, "application/json", {"a": 1}
    return (200, "text/html", b"<title>Accueil</title>") if p == "/" else (404, "text/html", b"non")
serve(app)
tool = Tool({"GET /etat": (200, [("response_schema_conformance", "'version' is a required property\n\nValue: SECRET")], False),
             "GET /items/{id}": (500, [("not_a_server_error", "SECRET"), ("status_code_conformance", "x")], True),
             "GET /comptes": (200, [], False), "GET /vide": (404, [("status_code_conformance", "x")], False), "GET /cache": (302, [("status_code_conformance", "x")], False)})
rc, run, r = go("prod", run_tool=tool, version="4.36.5")
check("résultats et gravités (medium au plus)", rc == 0 and rules(run) == [("schemathesis/auth-not-enforced", "medium"), ("schemathesis/description-public", "info"), ("schemathesis/response-mismatch", "low"), ("schemathesis/server-error", "medium")], rules(run))
check("état de chaque opération, jamais « testée » sans réponse utile", {i["method"] + " " + i["path"]: i["state"] for i in r["items"]} == {"GET /etat": "tested", "GET /items/{id}": "tested", "GET /comptes": "tested",
      "GET /vide": "refused", "GET /cache": "auth", "GET /prive": "ready", "POST /comptes": "write"} and not r["complete"], r["items"])
texts = " ".join(x["message"]["text"] for x in run["results"])
check("valeur tirée d'une réponse jamais recopiée, propriété manquante nommée", "/v1/items/{id}?q=x%20y" in texts and "missing property version" in texts and "SECRET" not in json.dumps(run) and "Dupont" not in json.dumps(run), texts)
check("production : GET seulement, dans la description comme sur le réseau", {m for m, *_ in asked} == {"GET"} and all(set(v) <= {"get", "parameters"} for s in tool.specs for v in s["paths"].values()))
cmd = tool.cmds[0]
check("valeurs conformes, texte simple, cadence de la garde, sondes retirées, adresse de la cible", cmd[cmd.index("--mode") + 1] == "positive" and cmd[cmd.index("--generation-codec") + 1] == "ascii" and cmd[cmd.index("--rate-limit") + 1] == "15/s"
      and cmd[cmd.index("--url") + 1] == os.environ["SCANORIA_DAST_URL"][:-1] + "/v1" and "probes.PROBES = ()" in cmd[3])
check("source et correspondance dites", r["source"] == {"kind": "online", "path": "/openapi.json"} and r["served"] is True and r["mode"] == "read-only")
os.environ["SCANORIA_DAST_SESSION_HEADER"] = "Cookie: sid=1"
tool = Tool({"GET /etat": (200, [], False)})
go("session", run_tool=tool, version="")
conf = tmp + "/work-session/scanoria.toml"
import tomllib
check("session : dans un fichier 0600, jamais sur la ligne de commande ni dans l'environnement de l'outil", os.stat(conf).st_mode & 0o777 == 0o600 and tomllib.load(open(conf, "rb"))["headers"]["Cookie"] == "sid=1"
      and "sid=1" not in " ".join(tool.cmds[0]) and "sid=1" not in json.dumps(tool.envs[0]))
del os.environ["SCANORIA_DAST_SESSION_HEADER"]
check("outil incapable de tester quoi que ce soit : échec, jamais « sain »", go("casse", run_tool=Tool({}, rc=2), version="")[0] == dast_run.RC_TOOL)

# --- Mode complet ----------------------------------------------------------------------------------
for kind, mode, want in (("ephemeral", "active", {"get", "post"}), ("permanent", "active", {"get"}), ("ephemeral", "passive", {"get"})):
    serve(app, kind, mode)
    tool = Tool({"GET /etat": (200, [], False)})
    _, _, r = go("%s-%s" % (kind, mode), run_tool=tool, version="")
    check("%s, %s : %s" % (kind, mode, "tout" if "post" in want else "lecture seule"), {m for s in tool.specs for v in s["paths"].values() for m in v} == want and r["mode"] == ("full" if "post" in want else "read-only")
          and ("negative_data_rejection" in " ".join(tool.cmds[0])) == ("post" in want))

# --- Description du dépôt -----------------------------------------------------------------------------
repo = tmp + "/depot"; os.makedirs(repo + "/docs"); os.makedirs(repo + "/node_modules/x"); os.makedirs(repo + "/api")
json.dump(dict(API, paths={"/fantome": {"get": R}}), open(repo + "/openapi.json", "w"))
json.dump(API, open(repo + "/api/openapi.v1.json", "w")); json.dump(API, open(repo + "/node_modules/x/openapi.json", "w"))
os.symlink("/etc/passwd", repo + "/docs/swagger.json")
bare = lambda m, path, logged: (404, "text/html", b"non") if path.startswith("/openapi.json") else app(m, path, logged)
serve(bare)
_, run, r = go("depot", src=repo, run_tool=Tool({"GET /etat": (200, [], False)}), version="")
check("description du dépôt : celle à laquelle l'application répond", r["source"] == {"kind": "repo", "path": "/api/openapi.v1.json"} and r["served"] and "schemathesis/description-public" not in [x for x, _ in rules(run)], r["source"])
os.remove(repo + "/api/openapi.v1.json")
tool = Tool({})
_, run, r = go("fantome", src=repo, run_tool=tool, version="")
check("description qui ne correspond pas : rien testé, et dit", r["served"] is False and tool.cmds == [] and not r["complete"] and run["results"] == [])
spa = lambda m, path, logged: (200, "text/html", b"<title>App</title><div id=root></div>")
serve(spa)
check("application qui rend la même page partout : description dite sans correspondance", go("spa", src=repo, run_tool=Tool({}), version="")[2]["served"] is False)
rc, run, r = go("rien", run_tool=Tool({}), version="")
check("aucune description : relevé vide et dit", rc == 0 and r["source"] is None and r["total"] == 0 and run["results"] == [])

# --- GraphQL ------------------------------------------------------------------------------------------
def gql(opened):
    def f(m, path, logged):
        if not path.startswith("/graphql"): return 404, "text/plain", b"non"
        if "__schema" in path: return (200, "application/json", {"data": {"__schema": {"queryType": {"name": "Query"}}}}) if opened else (400, "application/json", {"errors": [{"message": "introspection disabled"}]})
        return 200, "application/json", {"data": {"__typename": "Query"}}
    return f
serve(gql(True)); tool = Tool({})
_, run, r = go("gql", run_tool=tool, version="")
check("GraphQL en production : introspection signalée, rien testé, GET seulement", rules(run) == [("schemathesis/graphql-introspection", "low")] and r["graphql"] == {"path": "/graphql", "introspection": True, "tested": False} and tool.cmds == [] and {m for m, *_ in asked} == {"GET"})
serve(gql(False))
_, run, r = go("gql-ferme", run_tool=tool, version="")
check("introspection fermée : pas un résultat", run["results"] == [] and r["graphql"]["introspection"] is False)

# --- Garde --------------------------------------------------------------------------------------------
serve(lambda m, path, logged: (403, "text/html", b"non"))
rc, run, r = go("bloque", run_tool=Tool({}), version="")
check("test refusé : non concluant, aucun relevé inventé", rc == 0 and r is None and run["invocations"] == [{"executionSuccessful": False}] and run["properties"]["scanoria"]["access"]["state"] == "blocked")
check("compte de test : transmis à ce module", dastsession.wanted({"dast": {"login": {"username": "u", "password": "p", "path": "/", "marker": "abc"}}}, {"id": "schemathesis", "scan": {"network": "target"}}))
check("arguments : sortie sous /out seulement", a.main(["--out=/tmp/x.sarif"]) == dast_run.RC_CONFIG and a.main([]) == dast_run.RC_CONFIG)
check("gravités au plus « medium »", {r[0] for r in a.RULES.values()} == {"medium", "low", "info"})
PYEOF

# --- Vrai outil ------------------------------------------------------------------------------------------
if [[ -n "${SCANORIA_SCHEMATHESIS_PYTHON:-}" ]]; then
	"$SCANORIA_SCHEMATHESIS_PYTHON" -B - "$LIB" "$TMP" "$ROOT" << 'PYEOF' 2> "$TMP/err" | grep -aE '^(ok|ko) ' | report || ko "vrai outil interrompu"
import sys
exec(open(sys.argv[2] + "/commun.py").read())
bed = root + "/modules/schemathesis/testbed/site"
def static(m, path, logged):
    p = bed + path.split("?")[0]
    p += "index.html" if p.endswith("/") else ""
    if m != "GET" or not os.path.isfile(p): return 404, "text/html", b"non"
    return 200, "application/json" if p.endswith(".json") else "text/html", open(p, "rb").read()
import time
bomb = "openapi: 3.0.3\nm0: &m0 {a: 1}\n" + "".join("m%d: &m%d\n  <<: [*m%d, *m%d]\n" % (i, i, i - 1, i - 1) for i in range(1, 40)) + "paths: {}\n"
t0 = time.monotonic()
try:
    a.parse(bomb.encode()); lu = True
except a.Unreadable:
    lu = False
check("YAML : bombe de fusion refusée aussitôt, description ordinaire lue", not lu and time.monotonic() - t0 < 2 and a.parse(b"openapi: 3.0.3\npaths:\n  /a:\n    get: {responses: {200: {description: ok}}}\n")["paths"]["/a"]["get"]["responses"]["200"])
big = {"openapi": "3.0.3", "components": {"schemas": {"G": {"enum": list(range(150000))}}}, "paths": {"/p%d" % i: {"get": {"responses": {"200": {"$ref": "#/components/schemas/G"}}}} for i in range(1000)}}
t0 = time.monotonic(); a.operations(big, False)
check("gros schéma partagé lu une seule fois", time.monotonic() - t0 < 3)
serve(static, "ephemeral")
rc, run, r = go("banc")
json.dump(json.load(open(tmp + "/out/banc.sarif")), open(tmp + "/banc.json", "w"), indent=2, ensure_ascii=False)
check("vrai outil, banc d'essai : résultats attendus, aucune écriture", rc == 0 and [x for x, _ in rules(run)] == ["schemathesis/auth-not-enforced", "schemathesis/description-public", "schemathesis/response-mismatch"] and {m for m, *_ in asked} == {"GET"} and r["complete"], (rc, r))
check("aucune sonde hors de la description", not any("probe" in p or "%1B" in p for _, p, _ in asked))
open(tmp + "/url", "w").write(os.environ["SCANORIA_DAST_URL"][7:-1])

S = {"openapi": "3.0.3", "info": {"title": "x", "version": "1"}, "paths": {
    "/bug": {"get": {"parameters": [{"name": "n", "in": "query", "required": True, "schema": {"type": "integer"}}], "responses": {"200": {"description": "ok"}}}},
    "/etat": {"get": {"responses": {"200": {"description": "ok"}}}},
    "/porte": {"get": {"responses": {"200": {"description": "ok"}}}},
    "/things": {"post": {"requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}}}}}}, "responses": {"201": {"description": "ok"}}}}}}
def bug(m, path, logged):
    p = path.split("?")[0]
    if p == "/openapi.json": return 200, "application/json", S
    if p == "/bug": return (500 if "-" in path or "n=0" in path else 200), "application/json", {}
    if p == "/porte": return 302, "text/html", b""
    if p == "/things" and m == "POST": return 201, "application/json", {}
    return (200, "application/json", {}) if p in ("/", "/etat") else (404, "text/html", b"non")
serve(bug)
rc, run, r = go("bug")
states = {i["path"]: (i["state"], i["failures"]) for i in r["items"]}
check("erreur serveur trouvée avec son exemple, connexion demandée reconnue, écriture jamais appelée", states == {"/bug": ("tested", ["server-error"]), "/etat": ("tested", []), "/porte": ("auth", []), "/things": ("write", [])}
      and any("example: /bug?n=" in x["message"]["text"] for x in run["results"]) and {m for m, *_ in asked} == {"GET"}, states)
serve(bug, "ephemeral", "active")
rc, run, r = go("bug-actif")
check("recette en mode actif : écriture appelée, valeurs interdites acceptées signalées", any(m == "POST" for m, *_ in asked) and "invalid-accepted" in next(i["failures"] for i in r["items"] if i["path"] == "/things"), r["items"])

from graphql import build_schema, graphql_sync
import urllib.parse
schema = build_schema("type Query { livres(n: Int): String panne: String } type Mutation { ajoute(t: String!): String }")
class Root:
    def livres(self, info, n=None): return "x"
    def panne(self, info): raise ValueError("SECRET")
    def ajoute(self, info, t): return t
def graph(m, path, logged):
    if not path.startswith("/graphql"): return 404, "text/plain", b"non"
    if m == "POST":
        body = json.loads(asked[-1][2]); query, v = body["query"], body.get("variables")
    else:
        query, v = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["query"][0], None
    return 200, "application/json", graphql_sync(schema, query, Root(), variable_values=v).formatted
serve(graph, "ephemeral", "active")
rc, run, r = go("graphql")
check("GraphQL en recette : opérations testées, erreur signalée sans son message", r["graphql"]["tested"] and {(i["method"], i["path"]): i["state"] for i in r["items"]} == {("Query", "panne"): "tested", ("Query", "livres"): "tested", ("Mutation", "ajoute"): "tested"}
      and ("schemathesis/server-error", "medium") in rules(run) and "SECRET" not in json.dumps(run), (r, rules(run)))
PYEOF
	[[ -n "${RECORD:-}" ]] && sed "s#[a-z]*://$(cat "$TMP/url")#https://192.0.2.10:8443#g; s#$(cat "$TMP/url")#192.0.2.10:8443#g" "$TMP/banc.json" > "$ROOT/modules/schemathesis/tests/recorded.sarif"
	key='[.runs[0].results[] | [.ruleId, .properties.severity]] | sort'
	[[ "$(jq -c "$key" "$TMP/banc.json")" == "$(jq -c "$key" "$ROOT/modules/schemathesis/tests/recorded.sarif")" ]] && ok "banc d'essai : résultats de recorded.sarif" || ko "banc d'essai : résultats de recorded.sarif"
	[[ ! -s "$TMP/err" ]] || tail -n 15 "$TMP/err"
fi

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
printf '\nb76 : %s réussis, %s échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
