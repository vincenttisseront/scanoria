#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b72-routes — module online-check, routes du code et routes en ligne (1.6.9,
# T4), sans root, sans conteneur ni Internet : online_check.py face à de petites
# applications locales (classique, monopage, tout refusé), avec ce qui n'est
# jamais demandé (autre méthode que GET, action, autre origine), adresses
# hostiles, banc d'essai du module, transmission des routes par le runner.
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
import functools, http.server, json, os, sys, threading, time
lib, tmp, root = sys.argv[1:4]
sys.path[:0] = [lib + "/scan-tools/dast", lib + "/py"]
import crawl, dast_run, guard, online_check, routes
from scanoria import dastnet, dastsession

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)))

guard.PACES = {k: dict(v, start=500, max=500) for k, v in guard.PACES.items()}
os.makedirs(tmp + "/out")
dast_run.OUT_DIR = tmp + "/out"

def serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d/" % srv.server_address[1]

def app(answer, seen):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path, self.headers.get("Cookie")))
            status, headers, body = answer(self.path)
            self.send_response(status)
            for k, v in dict({"Content-Type": "text/html"}, **headers).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_POST = do_DELETE = do_HEAD = do_PUT = do_GET
        def log_message(self, *a):
            pass
    return H

def check_app(url, items, **env):
    os.environ.update({"SCANORIA_DAST_URL": url, "SCANORIA_DAST_KIND": "permanent", "SCANORIA_DAST_MODE": "active"}, **env)
    if items is None:
        os.environ.pop("SCANORIA_DAST_ROUTES", None)
    else:
        os.environ["SCANORIA_DAST_ROUTES"] = json.dumps({"commit": "a" * 40, "items": items})
    rc = online_check.main(["--out=" + tmp + "/out/o.sarif"])
    for k in env:
        os.environ.pop(k)
    run = json.load(open(tmp + "/out/o.sarif"))["runs"][0]
    p = run["properties"]["scanoria"]
    return rc, p.get("online", {}).get("routes"), p["access"], [(r["ruleId"].split("/")[1], r["properties"]["url"][len(url) - 1:]) for r in run["results"]]

# --- Application classique ------------------------------------------------------------------
HOME = b"""<a href="/compte">compte</a> <a href=/api/v2/articles/12>article</a> <a href='/debug/etat?x=1'>etat</a>
<a href="/articles/12/supprimer">x</a> <a href="/logout">x</a> <a href="/liste?action=delete">x</a> <a href="http://ailleurs.exemple.test/y">x</a>
<a href="//ailleurs.exemple.test/z">x</a> <a href="javascript:alert(1)">x</a> <a href="/mort">x</a> <a href="/logo.png">x</a>
<form method=post action=/panier/valider></form><form action=/recherche></form>"""
PAGES = {"/": HOME, "/admin/comptes": b"tous les comptes", "/admin/connexion": b"<form><input type=password name=p></form>",
         "/api/v2/articles/12": b"{}", "/debug/etat": b"etat interne", "/liste": b"liste", "/secret/console": b"console"}
def classic(path):
    bare = path.split("?")[0]
    if bare == "/robots.txt":
        return 200, {"Content-Type": "text/plain"}, b"User-agent: *\nDisallow: /secret/console\nDisallow: /*.php$\n"
    if bare in PAGES:
        return 200, {}, PAGES[bare]
    if bare == "/compte":
        return 302, {"Location": "/login"}, b""
    if bare == "/login":
        return 200, {}, b"<form><input type=password></form>"
    if bare == "/interdit":
        return 403, {}, b"non"
    if bare == "/ancien":
        return 302, {"Location": "/liste"}, b""
    if bare == "/panne":
        return 500, {}, b"erreur"
    return 404, {}, b"absente"
CODE = [("GET", "/admin/comptes", "seen"), ("GET", "/admin/connexion", "seen"), ("GET", "/compte", "seen"), ("GET", "/interdit", None),
        ("GET", "/liste", "not-seen"), ("GET", "/disparue", "not-seen"), ("GET", "/articles/{id}", "not-seen"), ("GET", "/objets/:id", "not-seen"),
        ("GET", "/ancien", None), ("GET", "/panne", None), ("POST", "/panier", "seen"), ("DELETE", "/articles/{id}", "seen"),
        ("GET", "/articles/{id}/supprimer", "seen"), ("ANY", "/tout/purge", None), ("GET", "/secret/console", "not-seen")]
items = [dict({"method": m, "path": p}, **({"auth": a} if a else {})) for m, p, a in CODE]
seen = []
srv, url = serve(app(classic, seen))
rc, rep, access, found = check_app(url, items)
by = {(r["method"], r["path"]): r for r in rep["code"]}
state = lambda m, p: by[(m, p)]["online"]
check("test mené, application atteinte", rc == 0 and access["state"] == "reached", access)
check("route gardée dans le code, ouverte en ligne", state("GET", "/admin/comptes") == "open" and by[("GET", "/admin/comptes")]["status"] == 200)
check("page de connexion, renvoi vers elle, 403 : protégées", [state("GET", p) for p in ("/admin/connexion", "/compte", "/interdit")] == ["protected"] * 3)
check("introuvable, renvoi interne, panne : distingués", [state("GET", p) for p in ("/disparue", "/ancien", "/panne")] == ["absent", "redirect", "error"])
check("paramètre inventé introuvable : on ne conclut pas", state("GET", "/objets/:id") == "unknown")
check("route montée sous un préfixe : reconnue par ce qui est en ligne", state("GET", "/articles/{id}") in ("unknown", "open")
      and "/api/v2/articles/12" not in [o["path"] for o in rep["online"]], by[("GET", "/articles/{id}")])
check("autre méthode et action : jamais demandées", [(by[k]["online"], by[k]["why"]) for k in (("POST", "/panier"), ("DELETE", "/articles/{id}"),
      ("GET", "/articles/{id}/supprimer"), ("ANY", "/tout/purge"))] == [("skipped", "method")] * 2 + [("skipped", "action")] * 2)
check("GET seulement, même en mode actif", {m for m, _, _ in seen} == {"GET"})
asked = [p for _, p, _ in seen if not p.startswith("/scanoria-")]   # l'adresse aléatoire de la garde peut contenir « add » ou « del »
check("aucune adresse d'action, de déconnexion ni de fichier appelée", not [p for p in asked if crawl.acts(p) or "logout" in p or p.endswith(".png")], asked)
check("autre origine jamais demandée", not [p for p in asked if "ailleurs" in p or p.startswith("//")])
online = {o["path"]: o for o in rep["online"]}
check("en ligne et inconnues du code : page liée et formulaire", online["/debug/etat"]["online"] == "open" and online["/panier/valider"]["why"] == "method", list(online))
check("lien mort : pas une route en ligne", "/mort" not in online)
check("résultats : seulement ce qui mérite un regard", sorted(found) == [("guard-missing-online", "/admin/comptes"), ("sensitive-route-open", "/secret/console"),
      ("undeclared-route-open", "/debug/etat")], found)
check("relevé complet", rep["complete"] and rep["declared"])
_, rep, _, found = check_app(url, items, SCANORIA_DAST_AUTH_HEADER="Cookie: portail=1")
check("cible derrière une authentification envoyée : rien n'est dit ouvert à tous", found == [] and rep["code"])
_, rep, _, found = check_app(url, None)
check("aucune route connue : dit, pas de comparaison inventée", rep["declared"] is False and rep["code"] == [])
_, rep, _, _ = check_app(url, [{"method": "GET", "path": "//ailleurs.exemple.test/"}, {"method": "GET", "path": "sans-barre"}, {"method": "TRACE", "path": "/x"}, 5,
                              {"method": "GET", "path": "/x\r\nHost: autre"}])
check("routes mal formées ignorées", rep["code"] == [], rep["code"])

# --- Application monopage : la même page pour tout ---------------------------------------------
_, spa = serve(app(lambda p: (200, {}, b"<div id=app></div><script src=/a.js></script>"), []))
_, rep, _, found = check_app(spa, [{"method": "GET", "path": "/admin", "auth": "seen"}, {"method": "GET", "path": "/disparue"}])
check("application monopage : ni ouverte ni absente, aucun résultat", [r["online"] for r in rep["code"]] == ["unknown"] * 2 and found == [], rep)
_, shut = serve(app(lambda p: (403, {}, b"non"), []))
_, rep, access, found = check_app(shut, items)
check("tout refusé : aucun relevé, module non concluant", rep is None and access["state"] == "blocked" and found == [])

# --- Bornes ---------------------------------------------------------------------------------------
hits = []
_, maze = serve(app(lambda p: (200, {}, b"".join(b"<a href='%s/%d'>x</a>" % (p.rstrip("/").encode(), i) for i in range(5))), hits))
_, rep, _, _ = check_app(maze, [])
check("labyrinthe de liens : borné, et dit incomplet", not rep["complete"] and len(hits) < 200, len(hits))
check("adresse dont le nom annonce une action", all(map(crawl.acts, ("/a/delete", "/deleteUser", "/log-out", "/x?do=reset", "/compte/d%C3%A9sactiver"))) and
      not any(map(crawl.acts, ("/archives-list", "/articles", "/restaurants", "/address", "/orders", "/settings", "/calendar", "/markets", "/"))))
rx = routes.matcher
check("reconnaissance des routes : paramètres et préfixe", bool(rx("/a/<int:id>")("/a/7") and rx("/a/[...tout]")("/a/b/c") and rx("/articles/:id")("/api/articles/3/"))
      and not rx("/a/{id}")("/a/7/b") and not rx("/{id}")("/x/y") and not rx("/articles")("/mes-articles"))

check("actions collées ou discrètes", all(map(crawl.acts, ("/deleteaccount", "/cart/del/4", "/removeitem/4", "/invitations/accept/x1", "/teams/join/abc",
      "/notifications/mark-all-as-read", "/email/verify", "/users/12/follow", "/exit", "/session/end"))))
t0 = time.monotonic()
slow = [rx("/*/*/*/*/x")("/" + "a/" * 140 + "y"), rx("/{a}-{b}-{c}-{d}-x/z")("/" + "-" * 290)]
check("adresse hostile : comparaison sans délai", slow == [False, False] and time.monotonic() - t0 < 0.5)
check("route « tout le reste » : ne reconnaît aucune adresse précise", not rx("/*")("/debug") and rx("/docs/*")("/docs/a/b") and rx("/a/{b}.json")("/a/7.json"))

# --- Pages qui trompent -------------------------------------------------------------------------------
MORE = {"/": b"<a href=/debug>x</a>", "/debug": b"x", "/courriel": "<title>Se connecter</title><input type=email>".encode(), "/u/0": b"<h1>Utilisateur introuvable</h1>",
        "/api/u/0": b'{"error": "none"}', "/cat%C3%A9gorie": b"liste"}
_, tricky = serve(app(lambda p: (200, {"Content-Type": "application/json"} if "api" in p else {}, MORE[p]) if p in MORE else (404, {}, b""), []))
_, rep, _, found = check_app(tricky, [{"method": "GET", "path": p, "auth": a} for p, a in (("/courriel", "seen"), ("/u/{id}", "seen"), ("/api/u/{id}", "seen"), ("/catégorie", "not-seen"), ("/*", "not-seen"))])
check("connexion sans mot de passe, « introuvable » en 200, adresse accentuée", [r["online"] for r in rep["code"]][:4] == ["protected", "unknown", "unknown", "open"], rep["code"])
check("une route « tout le reste » ne cache pas une adresse inconnue du code", [f[0] for f in found] == ["undeclared-route-open"], found)
_, rep, _, found = check_app(tricky, [])
check("aucune route du code : rien n'est dit inconnu du code", found == [] and not rep["declared"])

# --- Garde ----------------------------------------------------------------------------------------------
def limited(threshold, status, everywhere):
    n = []
    def answer(p):
        n.append(p)
        if len(n) > threshold and (everywhere or p != "/"):
            return status, {}, b"non"
        return 200, {}, b"".join(b"<a href='/p%d'>x</a>" % i for i in range(100))
    _, u = serve(app(answer, []))
    return check_app(u, []), len(n)
(_, rep, access, _), n = limited(20, 429, True)
check("limite de débit : arrêt en quelques requêtes", access["state"] == "blocked" and access["reason"] == "throttled" and n < 35, (access, n))
(_, rep, access, _), n = limited(20, 503, True)
check("application en panne pendant la visite : arrêt en quelques requêtes", access["state"] == "degraded" and n < 40, (access, n))
(_, rep, access, _), n = limited(20, 500, False)
check("pages en erreur, accueil sain : la visite continue", access["state"] == "reached" and n > 100, (access, n))

# --- Runner ---------------------------------------------------------------------------------------
lease = dastnet.Lease.__new__(dastnet.Lease)
lease.d, lease.m = {"routes": {"commit": "a" * 40, "items": items}}, {"id": "online-check"}
check("routes transmises au module par l'environnement", json.loads(lease.secret_env()["SCANORIA_DAST_ROUTES"])["items"] == items)
lease.m = {"id": "zap"}
check("routes jamais données à un autre outil", lease.secret_env() == {})
job = {"dast": {"login": {"username": "u", "password": "p", "path": "/", "marker": "abc"}}}
scan = {"scan": {"network": "target"}}
check("compte de test : jamais utilisé ici", dastsession.wanted(job, dict(scan, id="nuclei")) and not dastsession.wanted(job, dict(scan, id="online-check")))

# --- Banc d'essai du module, enregistré ------------------------------------------------------------
quiet = type("Q", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *a: None})
bed = root + "/modules/online-check/testbed"
_, tb = serve(functools.partial(quiet, directory=bed + "/site"))
env = dastnet.testbed_input("online-check", bed)
os.environ["SCANORIA_DAST_URL"] = tb
os.environ["SCANORIA_DAST_KIND"] = "ephemeral"
os.environ.update(env)
rc = online_check.main(["--out=" + tmp + "/out/tb.sarif"])
doc = json.load(open(tmp + "/out/tb.sarif"))
rec = os.path.join(root, "modules/online-check/tests/recorded.sarif")
keep = lambda d: (sorted((r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for r in d["runs"][0]["results"]),
                  [(r["path"], r["online"]) for r in d["runs"][0]["properties"]["scanoria"]["online"]["routes"]["code"]])
if os.environ.get("RECORD"):
    text = json.dumps(doc, ensure_ascii=False, indent=1).replace(tb, "https://192.0.2.10:8443/")
    open(rec, "w").write(text + "\n")
check("banc d'essai : résultats attendus et enregistrés", rc == 0 and keep(doc) == keep(json.load(open(rec))), keep(doc))
PYEOF

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
printf '\nb72 : %s réussis, %s échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
