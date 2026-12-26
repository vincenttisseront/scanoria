#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b75-roles — module roles-check, sessions et droits par rôle (1.6.15, T6), sans
# root, sans conteneur ni Internet : roles_check.py face à une application
# locale à deux comptes (page dont seul le lien est caché, page vraiment
# refusée, page propre à chacun, refus dit avec un code 200), attributs et durée
# de la session, déconnexion en recette et jamais en production, sessions
# transmises par le runner sans identifiants.
# Dépendances : bash, python3, jq.

# shellcheck disable=SC2016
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

python3 -B - "$LIB" "$TMP" "$ROOT" << 'PYEOF' 2>&1 | report || ko "bloc Python interrompu"
import base64, functools, http.server, json, os, sys, threading, time, urllib.parse
lib, tmp, root = sys.argv[1:4]
sys.path[:0] = [lib + "/scan-tools/dast", lib + "/py"]
import crawl, dast_run, guard, roles_check as rc
from scanoria import dastnet, dastsession as ds

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)))

guard.PACES = {k: dict(v, start=500, max=500) for k, v in guard.PACES.items()}
os.makedirs(tmp + "/out")
dast_run.OUT_DIR = tmp + "/out"

# --- Application à deux comptes ---------------------------------------------------------------
MENU = {"a": "<a href=/compte>compte</a> <a href=/admin/utilisateurs>gestion</a> <a href=/admin/journal>journal</a> <a href=/commandes/12>douze</a> <a href=/rapports/annuel>rapport</a> <a href=/admin/aide>aide</a> <a href=/admin/users/7/delete>x</a> <a href=/panne>x</a> <a href=/bref>x</a> <a href=/prefs>x</a>",
        "b": "<a href=/compte>compte</a> <a href=/commandes/13>treize</a>"}
BODY = {"/admin/utilisateurs": "gestion utilisateurs Durand Martin Lefebvre facturation support", "/admin/journal": "journal interne connexions tentatives alertes serveurs",
        "/rapports/annuel": "rapport annuel résultats trimestre bénéfices investissements", "/admin/aide": "aide publique documentation installation serveur questions réponses",
        "/commandes/12": "commande livraison adresse rue Lilas quantité clavier", "/commandes/13": "commande livraison adresse avenue Tilleuls quantité écran", "/bref": "court"}
class App:
    def __init__(self, logout="works", http_only=True):
        self.open, self.asked, self.logout, self.csrf = {"sa1": "a", "sb1": "b"}, [], logout, "jeton-anti-csrf"

    def answer(self, method, path, cookies, body):
        who = self.open.get(cookies.get("sid"))
        p = path.split("?")[0]
        if p == "/logout" and method == "POST":
            if urllib.parse.parse_qs(body).get("csrf") != [self.csrf]:
                return 403, {}, "refus"
            if self.logout == "works":
                self.open.pop(cookies.get("sid"), None)
            return 302, {"Location": "/", "Set-Cookie": "autre=1" if self.logout == "silent" else "sid=; Max-Age=0"}, ""
        if p == "/admin/aide":
            return 200, {}, BODY[p]
        if who is None:
            return (200, {}, "<h1>Bienvenue</h1>") if p == "/" else (302, {"Location": "/login"}, "")
        head = "<p>Bonjour %s, menu principal accueil</p>%s<form action=/logout method=post><input type=hidden name=csrf value=%s></form>" % ({"a": "Alice", "b": "Bruno"}[who], MENU[who], self.csrf)
        if p in ("/", "/compte"):
            return 200, {}, head
        if p == "/panne":
            return 500, {}, "erreur"
        if p == "/prefs":
            return 200, {}, head + ("préférences thème sombre langue française notifications hebdomadaires" if who == "a" else "préférences thème clair langue anglaise résumé quotidien")
        if p in BODY:
            if who == "b" and p == "/admin/journal":
                return 403, {}, "non"
            if who == "b" and p == "/rapports/annuel":
                return 200, {}, head + "<h1>Accès refusé</h1> demandez à votre responsable"
            if who == "b" and p == "/commandes/12":
                return 200, {}, "<title>Introuvable</title>commande introuvable"
            return 200, {}, head + BODY[p]
        return 404, {}, "absente"

def serve(app):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            jar = dict(x.split("=", 1) for x in (self.headers.get("Cookie") or "").split("; ") if "=" in x)
            app.asked.append((self.command, self.path, jar.get("sid")))
            status, headers, text = app.answer(self.command, self.path, jar, body)
            self.send_response(status)
            for k, v in dict({"Content-Type": "text/html; charset=utf-8"}, **headers).items():
                self.send_header(k, v)
            data = text.encode()
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_POST = do_GET
        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d/" % s.server_address[1]

COOKIES = [{"name": "sid", "secure": False, "http_only": False, "same_site": "Lax", "days": 45.0}, {"name": "theme", "secure": False, "http_only": False, "same_site": None, "days": 365.0}]
def account(sid, name, **k):
    return dict({"state": "verified", "reason": None, "headers": [["Cookie", "theme=clair; sid=" + sid]], "probe": {"path": "/compte", "kind": "marker"}, "marker": "Bonjour " + name,
                 "cookies": COOKIES, "paths": ["/compte"]}, **k)
def run(app, rights="lower", kind="permanent", second=True, **over):
    url = serve(app)
    a = dict(account("sa1", "Alice"), **over.get("first", {}))
    os.environ.update(SCANORIA_DAST_URL=url, SCANORIA_DAST_KIND=kind, SCANORIA_DAST_SESSION_HEADER="Cookie: theme=clair; sid=sa1",
                      SCANORIA_DAST_SESSION=json.dumps({"state": "verified", "reason": None, "probe": a["probe"], "marker": a["marker"]}),
                      SCANORIA_DAST_ROLES=json.dumps({"anonymous": [], "first": a, "second": dict(account("sb1", "Bruno"), **(second if isinstance(second, dict) else {})) if second else None, "rights": rights}))
    code = rc.main(["--out=" + tmp + "/out/r.sarif"])
    d = json.load(open(tmp + "/out/r.sarif"))["runs"][0]
    p = d["properties"]["scanoria"]
    return code, p.get("online", {}).get("roles"), p["access"], sorted((r["ruleId"].split("/")[1], r["properties"]["severity"]) for r in d["results"])

app = App()
code, r, access, found = run(app)
by = {i["path"]: i for i in r["items"]}
check("test mené avec les deux comptes", code == 0 and access["state"] == "reached" and r["pages"]["first"] >= 7 and r["complete"], (access, r["pages"], r["complete"]))
check("lien caché mais page rendue à l'autre compte : ouverte", by["/admin/utilisateurs"]["state"] == "open", by.get("/admin/utilisateurs"))
check("403, refus ou absence dits avec un code 200 : jamais « ouverte »", by["/admin/journal"]["state"] == "closed" and by["/commandes/12"]["state"] == "closed" and by["/rapports/annuel"]["state"] in ("closed", "different", "unsure"), by)
check("même adresse, contenu propre à chacun : pas une fuite", by["/prefs"]["state"] == "different", by["/prefs"])
check("page trop courte : non conclue", by["/bref"]["state"] == "unsure", by["/bref"])
check("page ouverte à tous : dite publique, pas une fuite entre comptes", by["/admin/aide"]["state"] == "public")
check("page liée pour les deux : comptée commune, pas comparée", r["shared"] >= 1 and "/compte" not in by)
check("droits plus faibles : pas de comparaison dans l'autre sens", {i["of"] for i in r["items"]} == {"first"})
check("session : seul le cookie indispensable, avec ses attributs et sa durée", r["session"]["cookies"] == [{"name": "sid", "secure": False, "http_only": False, "same_site": "Lax", "days": 45.0}] and r["session"]["days"] == 45.0, r["session"])
check("résultats : gravité moyenne au plus, « Secure » non exigé en http", found == [("cookie-readable-by-scripts", "low"), ("open-to-other-role", "medium"), ("reserved-open-without-session", "low"), ("session-long-lived", "low")], found)
check("production : GET seulement, aucune action, aucune déconnexion", {m for m, _, _ in app.asked} == {"GET"} and not [p for _, p, _ in app.asked if (crawl.acts(p) and not p.startswith("/scanoria-")) or "logout" in p] and r["signed_out"] == "not-tested")
check("session du second compte encore ouverte à la fin", r["held"] is True)
check("rien de la page ni des sessions dans la sortie", not any(w in open(tmp + "/out/r.sarif").read() for w in ("Durand", "sa1", "sb1", "Alice")))

_, r, _, _ = run(App(), rights="same")
check("mêmes droits : comparés dans les deux sens", {(i["of"], i["path"]) for i in r["items"]} >= {("second", "/commandes/13"), ("first", "/commandes/12")})
check("page d'un compte montrée à l'autre : ouverte", next(i for i in r["items"] if i["path"] == "/commandes/13")["state"] in ("open", "unsure"), [i for i in r["items"] if i["of"] == "second"])

# --- Déconnexion, en recette seulement --------------------------------------------------------------
for mode, want in (("works", "closed"), ("cookie", "alive"), ("silent", "unknown")):
    app = App(logout=mode)
    _, r, _, found = run(app, kind="ephemeral")
    posts = [(p, s) for m, p, s in app.asked if m == "POST"]
    check("déconnexion « %s » : %s" % (mode, want), r["signed_out"] == want and posts == [("/logout", "sb1")] and (("session-alive-after-sign-out", "medium") in found) == (want == "alive"), (r["signed_out"], posts))
g = guard.Guard("http://127.0.0.1:1/", "permanent")
try:
    g.submit("/logout", []); check("déconnexion refusée par la garde en production", False)
except ValueError:
    check("déconnexion refusée par la garde en production", True)

# --- Un seul compte, connexion impossible, sans sonde ----------------------------------------------------
_, r, _, found = run(App(), second=False)
check("un seul compte : session vérifiée, droits non comparés et dits tels", r["second"] is False and r["items"] == [] and r["session"]["checked"] and r["rights"] is None)
_, r, access, found = run(App(), second={"state": "failed", "reason": "captcha", "headers": []})
check("second compte impossible à connecter : non concluant, avec sa raison", r is None and (access["state"], access["reason"], access["account"]) == ("login-failed", "captcha", 2) and found == [], access)
_, r, _, _ = run(App(), first={"probe": None}, second=False)
check("application sans sonde : cookies dits non vérifiés", r["session"] == {"kind": "cookie", "cookies": [], "days": None, "checked": False}, r["session"])
_, r, _, found = run(App(), second={"headers": [["Cookie", "sid=perdue"]]})
check("session du second compte perdue : aucun refus compté comme un droit bien vérifié", r["held"] is False and "closed" not in {i["state"] for i in r["items"]} and ("open-to-other-role", "medium") not in found, r["items"])
for k in ("SCANORIA_DAST_ROLES", "SCANORIA_DAST_SESSION", "SCANORIA_DAST_SESSION_HEADER"):
    os.environ.pop(k)
rc.main(["--out=" + tmp + "/out/r.sarif"])
d = json.load(open(tmp + "/out/r.sarif"))["runs"][0]
check("sans compte de test : aucun relevé, aucun résultat", "online" not in d["properties"]["scanoria"] and d["results"] == [])
os.environ["SCANORIA_DAST_ROLES"] = '{"first": {"headers": [["Cookie", "a\\nb"]]}}'
check("sessions mal formées : refusées", rc.main(["--out=" + tmp + "/out/x.sarif"]) == dast_run.RC_CONFIG)
os.environ.pop("SCANORIA_DAST_ROLES")

shell = type("Shell", (App,), {"answer": lambda self, m, p, c, b: (200, {}, "<title>Portail</title><p>chargement application patientez quelques secondes merci</p><div id=app></div>")})
_, r, _, found = run(shell(), first={"probe": None, "paths": ["/admin/rapport", "/admin/export"]})
check("application monopage : même coquille partout, rien n'est dit ouvert", {i["state"] for i in r["items"]} == {"unsure"} and [f for f in found if "open" in f[0]] == [], r["items"])
os.environ["SCANORIA_DAST_SESSION"] = json.dumps({"state": "verified", "probe": {"path": "/compte/supprimer", "kind": "status"}, "marker": "x"})
check("sonde qui annonce une action : jamais rejouée", dast_run.session()["probe"] is None)

part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
jwt = "%s.%s.signature" % (part({"alg": "none"}), part({"iat": 1000, "exp": 1000 + 86400 * 40}))
s = rc.session_facts(None, {"headers": [("Authorization", "Bearer " + jwt)], "cookies": [], "probe": None, "marker": ""}, now=1000)
check("jeton : durée lue dans le jeton", s == {"kind": "token", "cookies": [], "days": 40.0, "checked": True}, s)
seen = rc.words(b"<p>Bonjour</p><SCRIPT>secret()</script ><!-- cache --><style>p{}</style><p>Alice</p><script>reste", "/")
check("mots visibles : scripts, styles et commentaires écartés", seen == {"bonjour", "alice", "reste"}, seen)
t0 = time.monotonic()
rc.words(b"<!--<script>" * 60000, "/")
rc.token_days("a" * 500000, 0)
check("page et jeton hostiles : lus en temps borné", time.monotonic() - t0 < 5)
check("jeton illisible : durée inconnue", [rc.token_days(v, 0) for v in ("Bearer abc", "aaaaaaaaa.bbbbbbbbb.c", "x" * 9 + "." + part({"exp": True}) + ".y")] == [None] * 3)

# --- Runner ---------------------------------------------------------------------------------------------
one = {"username": "essai@exemple.test", "password": os.urandom(12).hex(), "path": "/", "marker": "Bonjour Alice"}
job = {"dast": {"login": one, "login2": dict(one, username="second@exemple.test", password=os.urandom(12).hex(), rights="same")}}
sess = lambda v: ds.parse(json.dumps({"state": "verified", "header": {"name": "Cookie", "value": "sid=" + v}, "probe": {"path": "/compte", "kind": "marker"},
    "cookies": [{"name": "sid", "secure": True, "http_only": "oui", "days": -1}, 5, {"name": "a\nb"}], "paths": ["/compte", "//ailleurs.exemple.test/", "/logout", 3]}).encode())
a = sess("valeur-un")
check("cookies et adresses du navigateur revalidés", a["cookies"] == [{"name": "sid", "secure": True, "http_only": False, "same_site": None, "days": None}] and a["paths"] == ["/compte"], a)
env = ds.roles_env(job, a, sess("valeur-deux"), {"SCANORIA_DAST_AUTH_HEADER": "Cookie: portail=1"})
v = json.loads(env["SCANORIA_DAST_ROLES"])
check("outil : trois identités distinctes, authentification de la cible gardée", v["anonymous"] == [["Cookie", "portail=1"]] and v["first"]["headers"] == [["Cookie", "portail=1; sid=valeur-un"]]
      and v["second"]["headers"] == [["Cookie", "portail=1; sid=valeur-deux"]] and v["rights"] == "same", v)
check("jamais un identifiant ni un mot de passe vers l'outil", not any(w in env["SCANORIA_DAST_ROLES"] for w in ("factice", "@exemple")))
check("mots de passe et identifiants des deux comptes masqués", len(ds.secrets(job)) == 4)
check("second compte jamais donné aux autres outils", "SCANORIA_DAST_ROLES" not in ds.tool_env(job, a, {}) and "SCANORIA_DAST_ROLES" not in dast_run.tool_environment())
check("module concerné par la connexion seulement avec un compte", ds.wanted(job, {"id": "roles-check", "scan": {"network": "target"}}) and not ds.wanted({"dast": {}}, {"id": "roles-check", "scan": {"network": "target"}}))

# --- Banc d'essai du module, enregistré --------------------------------------------------------------------
quiet = type("Q", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None})
bed = root + "/modules/roles-check/testbed"
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(quiet, directory=bed + "/site"))
threading.Thread(target=s.serve_forever, daemon=True).start()
tb = "http://127.0.0.1:%d/" % s.server_address[1]
os.environ.update(dict(dastnet.testbed_input("roles-check", bed), SCANORIA_DAST_URL=tb, SCANORIA_DAST_KIND="ephemeral"))
code = rc.main(["--out=" + tmp + "/out/tb.sarif"])
doc = json.load(open(tmp + "/out/tb.sarif"))
rec = root + "/modules/roles-check/tests/recorded.sarif"
if os.environ.get("RECORD"):
    open(rec, "w").write(json.dumps(doc, ensure_ascii=False, indent=1).replace(tb, "https://192.0.2.10:8443/") + "\n")
keep = lambda d: ([r["ruleId"] for r in d["runs"][0]["results"]], [(i["path"], i["state"]) for i in d["runs"][0]["properties"]["scanoria"]["online"]["roles"]["items"]])
check("banc d'essai : résultats attendus et enregistrés", code == 0 and keep(doc) == keep(json.load(open(rec))) and keep(doc)[0] == ["roles-check/reserved-open-without-session"], keep(doc))
PYEOF

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
printf '\nb75 : %s réussis, %s échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
