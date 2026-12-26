#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b71 — parcours connecté vérifié (1.6.7, T3), sans root. Couvre :
#   - connexion rejouée par le courtier (scan-tools/browser/login.cjs) avec un
#     vrai Chromium contre de petites applications locales : formulaire simple,
#     en deux étapes, application monopage à jeton ; échecs dits avec leur
#     raison (mot de passe refusé, captcha, second facteur, autre origine,
#     repère absent ou visible sans connexion), un seul envoi du mot de passe ;
#   - session rendue au runner et revalidée, jamais les identifiants ;
#   - agent navigateur : état de la connexion rendu, identifiants masqués,
#     lien de déconnexion jamais suivi ;
#   - garde de ZAP et Nuclei : session perdue pendant le test reconnue, arrêt ;
#     connexion impossible : l'outil n'est jamais lancé ;
#   - plan ZAP : en-tête de session limité à la cible, déconnexion exclue.
# Dépendances : bash, python3, jq, node, playwright-core (ou playwright) et un
# Chromium (SCANORIA_BROWSER_EXECUTABLE, sinon celui de Playwright).

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
LIB="$ROOT/src/rootfs/usr/lib/scanoria"
BROKER="$LIB/scan-tools/browser/broker.cjs"
TMP=$(mktemp -d)
PIDS=()
cleanup() {
	local rc=$?
	for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null || true; done
	for p in "${PIDS[@]}"; do wait "$p" 2> /dev/null || true; done
	rm -rf "$TMP" 2> /dev/null || rm -rf "$TMP" 2> /dev/null || true
	exit "$rc"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq node; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
node -e "try { require('playwright-core') } catch { require('playwright') }" 2> /dev/null ||
	{ echo "playwright-core introuvable (NODE_PATH)" >&2; exit 2; }

# --- Application d'essai : un préfixe par façon de se connecter ---------------------------------
cat > "$TMP/app.py" <<'EOF'
import http.server, json, sys, threading, urllib.parse
port, hits = int(sys.argv[1]), sys.argv[2]
USER, PASSWORD = "essai@exemple.test", "mot-de-passe-factice-b71"
SESSION = "session-ouverte-b71"
state = {"open": True}
FORM = "<h1>Connexion</h1><form method=post action='%s'><input name=email type=email><input name=pass type=password><button>Entrer</button></form>"
SPA = """<button type=button onclick="document.title='non';this.remove();document.body.innerText='Bandeau'">Tout refuser</button><div id=r>Connexion</div><div><input id=u name=username><input id=p type=password><button id=b type=button>Entrer</button></div><script>
b.onclick = async () => {
  const a = await fetch('/spa/api/login', {method: 'POST', body: JSON.stringify({u: u.value, p: p.value})})
  if (!a.ok) { r.innerText = 'Refus'; return }
  const j = (await a.json()).jeton
  await fetch('/spa/api/logout?essai')
  const m = await fetch('/spa/api/moi', {headers: {authorization: 'Bearer ' + j}})
  document.body.innerText = 'Bonjour ' + (await m.json()).nom
}</script>"""

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body="", ctype="text/html; charset=utf-8", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        path = urllib.parse.urlsplit(self.path).path
        with open(hits, "a") as f:
            f.write(json.dumps({"m": self.command, "p": path, "b": body, "c": self.headers.get("Cookie") or ""}) + "\n")
        kind, _, rest = path.strip("/").partition("/")
        given = dict(urllib.parse.parse_qsl(body))
        good = given.get("email") == USER and given.get("pass") == PASSWORD
        inside = SESSION in (self.headers.get("Cookie") or "") and state["open"]
        if path == "/_perdre":
            state["open"] = False
            return self.send(200, "perdu")
        if path == "/_ouvrir":
            state["open"] = True
            return self.send(200, "ouvert")
        if kind == "simple":
            if rest == "logout":
                return self.send(200, "au revoir")
            if rest == "login" and self.command == "POST":
                if good:
                    return self.send(302, "", extra=[("Location", "/simple/compte"), ("Set-Cookie", "sid=%s; HttpOnly; Path=/" % SESSION)])
                return self.send(200, "Identifiants refusés" + FORM % "/simple/login")
            if rest == "compte":
                return self.send(200, "<p>Mon compte de test</p><a href=/simple/logout>Quitter</a>") if inside \
                    else self.send(302, "", extra=[("Location", "/simple/login")])
            return self.send(200, FORM % "/simple/login")
        if kind == "etapes":
            if rest == "suite":
                return self.send(200, "<form method=post action=/simple/login><input type=hidden name=email value='%s'><input name=pass type=password></form>" % given.get("email", ""))
            return self.send(200, "<form method=post action=/etapes/suite><input name=email type=text></form>")
        if kind == "spa":
            if rest == "api/login":
                j = json.loads(body)
                return self.send(200, json.dumps({"jeton": "jeton-" + SESSION}), "application/json") if (j["u"], j["p"]) == (USER, PASSWORD) \
                    else self.send(403, "{}", "application/json")
            if rest == "api/logout":
                return self.send(200 if self.headers.get("Authorization") else 401, "{}", "application/json")
            if rest == "api/moi":
                return self.send(200, '{"nom": "Compte Essai"}', "application/json") if SESSION in (self.headers.get("Authorization") or "") and state["open"] \
                    else self.send(401, "{}", "application/json")
            return self.send(200, SPA)
        if kind == "captcha":
            return self.send(200, FORM % "/simple/login" + "<div class=g-recaptcha style='width:9em;height:3em'>robot ?</div>")
        if kind == "code":
            if self.command == "POST":
                return self.send(200, "Code reçu par SMS <input autocomplete=one-time-code>")
            return self.send(200, FORM % "/code/login")
        if kind == "ailleurs":
            return self.send(302, "", extra=[("Location", "http://127.0.0.1:1/sso")])
        if kind == "public":
            return self.send(200, "Mon compte de test" + FORM % "/simple/login")
        return self.send(200, "Accueil") if not kind else self.send(404, "absente")

    do_POST = do_GET

srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), App)
threading.Thread(target=srv.serve_forever, daemon=True).start()
threading.Event().wait()
EOF
PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
URL="http://127.0.0.1:$PORT/"
python3 -I "$TMP/app.py" "$PORT" "$TMP/hits.log" &
PIDS+=($!)
for _ in $(seq 50); do curl -s "$URL" > /dev/null && break; sleep 0.1; done
PW="mot-de-passe-factice-b71"

login() { # nom chemin repère [mot de passe] → $TMP/<nom>.json
	mkdir -p "$TMP/$1"
	(cd "$TMP" && SCANORIA_BROWSER_LOGIN_ONLY=1 SCANORIA_BROWSER_DIR="$TMP/$1" SCANORIA_BROWSER_LOG_DIR="$TMP/$1" \
		SCANORIA_DAST_URL="$URL" HOME="$TMP/$1" TMPDIR="$TMP/$1" \
		SCANORIA_DAST_LOGIN="$(jq -cn --arg p "$2" --arg m "$3" --arg w "${4:-$PW}" '{username: "essai@exemple.test", password: $w, path: $p, marker: $m}')" \
		node "$BROKER" 2> "$TMP/$1.err") || true
	grep "scanoria login" "$TMP/$1.err" >&2 || true
	mv "$TMP/$1/session.json" "$TMP/$1.json" 2> /dev/null || echo '{"state":"absente"}' > "$TMP/$1.json"
}
r() { jq -r '[.state, .reason // "-"] | join(" ")' "$TMP/$1.json"; }

login simple /simple/login "Mon compte de test" &
login etapes /etapes/ "mon compte  de test" &
wait %2 %3 2> /dev/null || wait -n 2> /dev/null || true
for _ in $(seq 100); do [[ -s "$TMP/simple.json" && -s "$TMP/etapes.json" ]] && break; sleep 0.2; done
login spa /spa/ "Bonjour Compte Essai"
expect "formulaire simple : connecté, session en cookie" "$(jq -c '[.state, .header.name, .header.value]' "$TMP/simple.json")" '["verified","Cookie","sid=session-ouverte-b71"]'
expect "formulaire simple : sonde de session par le repère" "$(jq -c .probe "$TMP/simple.json")" '{"path":"/simple/compte","kind":"marker"}'
expect "attributs du cookie et adresses, jamais la valeur" "$(jq -c '[.cookies, .paths]' "$TMP/simple.json")" '[[{"name":"sid","secure":false,"http_only":true,"same_site":"Lax","days":null}],["/simple/compte"]]'
expect "identifiant puis mot de passe : connecté, espaces du repère réduits" "$(r etapes)" "verified -"
expect "application monopage : jeton relevé dans ses propres requêtes" "$(jq -c '[.state, .header.name, .probe]' "$TMP/spa.json")" \
	'["verified","Authorization",{"path":"/spa/api/moi","kind":"status"}]'

: > "$TMP/hits.log"
login refuse /simple/login "Mon compte de test" "mauvais-factice"
expect "mot de passe refusé : dit" "$(r refuse)" "failed login-refused"
expect "mot de passe refusé : envoyé une seule fois" "$(jq -s '[.[] | select(.m == "POST")] | length' "$TMP/hits.log")" 1
login captcha /captcha/ "Mon compte de test"
expect "captcha : jamais contourné" "$(r captcha)" "failed captcha"
login code /code/ "Mon compte de test"
expect "second facteur : dit" "$(r code)" "failed second-factor"
login ailleurs /ailleurs/ "Mon compte de test"
expect "connexion chez un autre fournisseur : dite, rien n'en sort" "$(r ailleurs)" "failed other-origin"
login public /public/ "Mon compte de test"
expect "repère visible sans connexion : refusé" "$(r public)" "failed marker-public"
login absent /absente/ "Mon compte de test"
expect "page de connexion absente : dite" "$(r absent)" "failed page-error"
login repere /simple/login "Texte introuvable"
expect "repère jamais visible : dit" "$(r repere)" "failed marker-missing"

# --- Agent navigateur : session ouverte par le courtier, invisible de l'agent -------------------
mkdir -p "$TMP/ag" "$TMP/aglog"
(cd "$TMP" && SCANORIA_BROWSER_DIR="$TMP/ag" SCANORIA_BROWSER_LOG_DIR="$TMP/aglog" SCANORIA_DAST_URL="$URL" HOME="$TMP/ag" TMPDIR="$TMP/ag" \
	SCANORIA_DAST_LOGIN="$(jq -cn --arg w "$PW" '{username: "essai@exemple.test", password: $w, path: "/simple/login", marker: "Mon compte de test"}')" \
	exec node "$BROKER" 2> "$TMP/ag.err") &
PIDS+=($!)
for _ in $(seq 150); do [[ -S "$TMP/ag/broker.sock" ]] && break; sleep 0.2; done
: > "$TMP/hits.log"
python3 -I - "$LIB/scan-tools/dast-ai" "$TMP/ag/broker.sock" "$URL" > "$TMP/ag.json" <<'EOF'
import json, sys, urllib.request
sys.path.insert(0, sys.argv[1])
import browserclient as bc
b = bc.Browser(sys.argv[2], timeout=60)
out = {"session": b.call("session")["session"]}
b.call("goto", url="/simple/compte")
out["page"] = b.call("read")
for name, action in (("clic", "goto"), ("http", "http")):
    try:
        b.call(action, url="/simple/logout")
        out[name] = True
    except bc.BrowserError as e:
        out[name] = False
urllib.request.urlopen(sys.argv[3] + "_perdre").read()
out["perdue"] = b.call("session")["session"]
urllib.request.urlopen(sys.argv[3] + "_ouvrir").read()
print(json.dumps(out))
EOF
expect "agent : connecté, état de la session rendu" "$(jq -c '[.session.state, .session.during, (.page.snapshot | test("Mon compte"))]' "$TMP/ag.json")" '["verified",true,true]'
expect "agent : lien de déconnexion jamais suivi" "$(jq -c '[.clic, .http]' "$TMP/ag.json") $(jq -s '[.[] | select(.p == "/simple/logout")] | length' "$TMP/hits.log")" "[false,false] 0"
expect "agent : session perdue reconnue" "$(jq -c '[.perdue.state, .perdue.reason]' "$TMP/ag.json")" '["lost","session-lost"]'
expect "ni identifiant, ni mot de passe, ni session vers l'agent ou le journal" \
	"$(grep -cE "$PW|essai@exemple|session-ouverte" "$TMP/ag.json" "$TMP/aglog/broker.log" | cut -d: -f2 | sort -u)" 0

# --- Runner : session revalidée, variables de l'outil ; garde des outils --------------------------
python3 -I - "$LIB" "$URL" "$TMP" > "$TMP/py.log" <<'EOF' || ko "scénario Python interrompu"
import json, os, sys, threading, time, urllib.request
lib, url, tmp = sys.argv[1:4]
sys.path[:0] = [lib + "/py", lib + "/scan-tools/dast"]
from scanoria import dastsession as ds
import guard, dast_run

def check(name, cond):
    print("%s %s" % ("ok  " if cond else "FAIL", name))

s = ds.parse(open(tmp + "/simple.json", "rb").read())
check("session relue champ par champ", s["state"] == "verified" and s["header"] == ("Cookie", "sid=session-ouverte-b71"))
bad = [b"x" * 70000, b"[]", b"{", b'{"state":"verified"}', b'{"state":"verified","header":{"name":"X-Autre","value":"a"}}',
       b'{"state":"verified","header":{"name":"Cookie","value":"a\\nb"}}', b'{"state":"failed","reason":"<b>x</b>"}']
check("session mal formée : jamais acceptée", all(ds.parse(b) == {"state": "failed", "reason": "page-error"} for b in bad))
odd = ds.parse(b'{"state":"verified","header":{"name":"Cookie","value":"a=1"},"probe":{"path":"//autre exemple","kind":"marker"}}')
check("sonde mal formée ignorée", odd["probe"] is None)
probe = lambda p: ds.parse(json.dumps({"state": "verified", "header": {"name": "Cookie", "value": "a=1"}, "probe": {"path": p, "kind": "marker"}}).encode())["probe"]
check("sonde vers un autre hôte ou une déconnexion : ignorée", not any(map(probe, ("//autre.exemple.test/x", "/logout", "/api/sign-out?a=1", "/compte/deconnexion"))) and probe("/blogouts"))
secret = os.urandom(12).hex()
job = {"dast": {"login": {"username": "essai@exemple.test", "password": secret, "path": "/", "marker": "Mon compte de test"}}}
env = ds.tool_env(job, s, {})
check("outil : session et sonde seulement, sans identifiants", sorted(env) == ["SCANORIA_DAST_SESSION", "SCANORIA_DAST_SESSION_HEADER"]
      and "session-ouverte" not in env["SCANORIA_DAST_SESSION"] and secret not in json.dumps(env) and "essai@" not in json.dumps(env))
only = lambda e: {k: v for k, v in e.items() if k != "SCANORIA_DAST_SESSION"}
both = ds.tool_env(job, s, {"SCANORIA_DAST_AUTH_HEADER": "Cookie: portail=1"})
check("cookies de la cible et de la session réunis", only(both) == {"SCANORIA_DAST_AUTH_HEADER": "Cookie: portail=1; sid=session-ouverte-b71"})
two = ds.tool_env(job, s, {"SCANORIA_DAST_AUTH_HEADER": "X-Portail: abc"})
check("deux en-têtes différents gardés", only(two) == {"SCANORIA_DAST_SESSION_HEADER": "Cookie: sid=session-ouverte-b71"})
check("sans compte : rien ne change", ds.login_of({"dast": {}}) is None and ds.companion_env({"dast": {}}) == {})

with open(tmp + "/m.yaml", "w") as f:
    f.write("id: x\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/admin/logout.php?a=1'\n")
with open(tmp + "/n.yaml", "w") as f:
    f.write("id: logout-info\ninfo:\n  description: page de logout\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/blog'\n")
check("modèle Nuclei qui déconnecte : écarté avec un compte", dast_run.signs_out(tmp + "/m.yaml") and not dast_run.signs_out(tmp + "/n.yaml"))

def new(state="verified", **k):
    sess = dict({"state": state, "reason": None, "probe": s["probe"], "marker": "Mon compte de test"}, **k)
    return guard.Guard(url, "recette", [("Cookie", "sid=session-ouverte-b71")], session=sess)

g = new()
check("garde : session vérifiée avant et pendant", g.preflight() and g.check_session() and g.state == "reached"
      and g.report()["session"] == {"during": True, "checks": 1})
urllib.request.urlopen(url + "_perdre").read()
g.pace = dict(g.pace, every_s=0.05)
g.start()
check("garde : session perdue pendant le test, arrêt demandé", g.stopped.wait(10))
g.finish()
check("garde : perte non concluante, avec sa raison", (g.state, g.reason, g.conclusive) == ("login-failed", "session-lost", False))
urllib.request.urlopen(url + "_ouvrir").read()
g = new("failed", reason="captcha", probe=None)
check("garde : connexion impossible, aucun test", g.preflight() is False and (g.state, g.reason, g.probes) == ("login-failed", "captcha", 0))
g = new(probe=None)
check("garde : application sans sonde, dit non vérifié pendant le test", g.preflight() and g.check_session()
      and g.report()["session"] == {"during": False, "checks": 0})

plan = dast_run.zap_plan("https://portail.exemple.test/", "portail.exemple.test", 443, "passive", "/tmp/r", "production", "ident", [("Cookie", "sid=1")])
rules = plan["jobs"][0]["rules"]
check("ZAP : session envoyée à la cible seulement", rules[1]["matchString"] == "Cookie" and rules[1]["url"].startswith("^https://portail\\.exemple\\.test"))
import re
out = [re.compile(p.replace("(?i)", "(?i)")) for p in plan["env"]["contexts"][0]["excludePaths"]]
hit = lambda p: any(x.match("https://portail.exemple.test" + p) for x in out)
check("ZAP : déconnexion exclue, le reste gardé", all(map(hit, ("/logout", "/compte/sign-out?x=1", "/user/log_out.php", "/deconnexion", "/?action=logout")))
      and not any(map(hit, ("/", "/blog/output", "/logouts-faq", "/catalogue"))))
check("ZAP sans compte : rien d'exclu", dast_run.zap_plan("https://a.exemple.test/", "a.exemple.test", 443, "passive", "/tmp/r")["env"]["contexts"][0]["excludePaths"] == [])
os.environ.update({"SCANORIA_DAST_SESSION": "{}", "SCANORIA_DAST_SESSION_HEADER": "Cookie: a=1"})
check("outil : aucune variable d'authentification transmise", not [k for k in dast_run.tool_environment() if k in dast_run.AUTH_VARS + ("SCANORIA_DAST_SESSION",)])
check("valeurs d'un cookie masquées une à une", dast_run.secret_values([("Cookie", "a=valeur1; b=valeur22")]) == ["a=valeur1; b=valeur22", "valeur22", "valeur1"])
EOF
while read -r verdict name; do if [[ "$verdict" == ok ]]; then ok "$name"; else ko "$name"; fi; done < "$TMP/py.log"

printf '\nb71 : %d réussis, %d échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
