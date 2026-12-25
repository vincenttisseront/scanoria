#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b70-applications — garde des tests sur une application en ligne (1.6.0, T1),
# sans root, sans conteneur ni Internet : guard.py face à de petites applications
# locales (normale, bloquée par une page de vérification, limitée, tout en 403,
# déjà en erreur, connexion demandée, filtrée, absente), réaction pendant le
# test (ralentir, s'arrêter, reprendre), arrêt de l'outil avec ses enfants,
# lots de Nuclei avec un faux « nuclei », plan ZAP d'une application permanente
# et accès rapporté par l'agent navigateur.
# Dépendances : bash, python3.

# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TOOLS="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

ok() { echo + >> "$TMP/tally"; printf 'ok   %s\n' "$1"; }
ko() { echo - >> "$TMP/tally"; printf 'FAIL %s\n' "$1"; }
command -v python3 > /dev/null || { echo "outil manquant : python3" >&2; exit 2; }
report() {
	while IFS= read -r line; do
		case "$line" in
			"ok "*) ok "${line#ok }" ;;
			"ko "*) ko "${line#ko }" ;;
			*) printf '     %s\n' "$line" ;;
		esac
	done
}

mkdir -p "$TMP/bin" "$TMP/feeds/http" "$TMP/feeds/ssl"
# Faux nuclei : note ses options et rend un constat par lot ; code de sortie choisi par FAKE_RC.
cat > "$TMP/bin/nuclei" <<'EOF'
#!/usr/bin/env python3
import json, os, sys, time
a = sys.argv[1:]
if "-version" in a:
    print("Nuclei Engine Version: v3.11.1")
    sys.exit(0)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as f:
    f.write(json.dumps({"rate": a[a.index("-rate-limit") + 1], "header": a[a.index("-H") + 1] if "-H" in a else None,
                        "n": sum(1 for _ in open(a[a.index("-t") + 1], encoding="utf-8"))}) + "\n")
if sum(1 for _ in open(os.environ["FAKE_LOG"], encoding="utf-8")) <= int(os.environ.get("FAKE_HANG", "0")):
    time.sleep(60)   # lot figé
with open(a[a.index("-jsonl-export") + 1], "w", encoding="utf-8") as f:
    f.write(json.dumps({"template-id": "essai", "info": {"name": "Essai", "severity": "low"}, "matched-at": a[a.index("-u") + 1]}) + "\n")
sys.exit(int(os.environ.get("FAKE_RC", "0")))
EOF
chmod 0755 "$TMP/bin/nuclei"

PATH="$TMP/bin:$PATH" FAKE_LOG="$TMP/nuclei.log" python3 -B - "$TOOLS" "$TMP" << 'PYEOF' | report || ko "bloc Python interrompu"
import http.server, json, os, sys, threading, time
tools, tmp = sys.argv[1:3]
sys.path[:0] = [tools + "/dast", tools + "/dast-ai"]
import dast_run, guard

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)))

seen = []
def serve(answer):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, dict(self.headers)))
            status, headers, body = answer(self.path)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d/" % s.server_address[1]

CF = b"<title>Attention Required! | Cloudflare</title>"
normal = serve(lambda p: (200 if p == "/" else 404, {}, b"<p>bonjour</p>"))
TID = "6f1c2f0e-1111-4222-8333-944455556666"

def pre(answer, kind="permanent"):
    g = guard.Guard(serve(answer) if callable(answer) else answer, kind, None, TID)
    return g, g.preflight()

# --- Avant le test
g, go = pre(normal)
check("application normale : atteinte, test permis", go and g.state == "reached" and g.conclusive, g.state)
check("en-tête d'identification et agent annoncés", seen[-1][1].get("X-Scanoria-Scan") == TID and "Scanoria" in seen[-1][1]["User-Agent"])
g, go = pre(lambda p: (403, {"Server": "cloudflare"}, CF))
check("page de blocage : bloquée, trois sondes seulement", not go and (g.state, g.reason) == ("blocked", "challenge") and g.probes == 3, g.report())
g, go = pre(lambda p: (200, {"cf-mitigated": "challenge"}, b""))
check("vérification Cloudflare en 200 : bloquée", not go and g.reason == "challenge", g.reason)
g, go = pre(lambda p: (429, {}, b""))
check("limitation de débit : bloquée", not go and (g.state, g.reason) == ("blocked", "throttled"), g.report())
g, go = pre(lambda p: (403, {}, b"non"))
check("tout en 403, page inexistante comprise : bloquée", not go and (g.state, g.reason) == ("blocked", "refused"), g.report())
g, go = pre(lambda p: (403 if p == "/" else 404, {}, b"non"))
check("accueil interdit mais application visible : test permis, et dit partiel", go and (g.state, g.reason) == ("filtered", "home-refused"), g.report())
g, go = pre(lambda p: (302, {"Location": "/login?next=/"}, b""))
check("renvoi vers la connexion : connexion demandée, jamais « atteinte »", go and g.state == "auth-required", g.state)
g, go = pre(lambda p: (302, {"Location": "https://idp.exemple.test/realms/x/protocol/openid-connect/auth?client_id=a"}, b""))
check("renvoi vers un fournisseur d'identité : connexion demandée", go and g.state == "auth-required", g.state)
g, go = pre(lambda p: (301, {"Location": "https://www.exemple.test/"}, b""))
check("renvoi vers une autre adresse : non testée", not go and (g.state, g.reason) == ("blocked", "redirected"), g.report())
g, go = pre(lambda p: (302, {"Location": "/fr/"}, b"") if p == "/" else (404, {}, b""))
check("renvoi dans l'application : atteinte", go and g.state == "reached", g.report())
check("motif de connexion : pas dans « authors » ni « blogin »", not guard.LOGIN_RE.search("/authors/blogin"))
g, go = pre(lambda p: (500, {}, b""))
check("application déjà en erreur : aucun test", not go and (g.state, g.reason) == ("degraded", "already-failing"), g.report())
g, go = pre(lambda p: (401, {}, b""))
check("connexion demandée : dit, et concluant pour la porte", go and g.state == "auth-required" and g.conclusive, g.state)
g, go = pre(lambda p: (403, {}, CF) if p == "/.env" else (200, {}, b"ok"))
check("pare-feu qui filtre seulement les requêtes sensibles : filtrée", go and g.state == "filtered" and g.conclusive, g.state)
g, go = pre("http://127.0.0.1:9/")
check("aucune réponse : injoignable", not go and (g.state, g.reason) == ("unreachable", "no-response"), g.report())
g, _ = pre(lambda p: (200, {}, b"le script /cdn-cgi/challenge-platform/ et cf-chl dans une page normale"))
check("motif de pare-feu dans une page normale : pas un blocage", g.state == "reached", g.state)

# --- Pendant le test (réactions, sans attendre)
def during(kind="permanent", base=100):
    g = guard.Guard(normal, kind)
    g.baseline_ms, g.baseline_class = base, "ok"
    return g
g = during()
check("cadence prudente d'une application permanente", (g.pace_kind, g.rate) == ("production", 15), g.rate)
check("cadence d'une recette, et inconnu traité comme une production", guard.pace_name("ephemeral") == "recette" and guard.pace_name(None) == "production")
[g.observe("ok", 100) for _ in range(30)]
check("application à l'aise : cadence relevée jusqu'à son plafond", g.rate == guard.PACES["production"]["max"], g.rate)
steps = 0
while g.observe("ok", 5000) and steps < 100:
    steps += 1
check("application lente : ralentie, puis test arrêté à la cadence minimale", (g.state, g.reason, g.rate) == ("degraded", "slow", 5) and g.slowdowns >= 2, g.report())
g = during()
check("deux refus isolés ne suffisent pas", g.observe("challenge", 1) and g.observe("challenge", 1) and g.observe("ok", 100) and g.observe("challenge", 1))
check("trois refus de suite : bloquée", not (g.observe("challenge", 1) and g.observe("challenge", 1)) and g.state == "blocked", g.state)
g = during()
check("trois erreurs de suite : arrêt", not all([g.observe("error", 1) for _ in range(3)]) and (g.state, g.reason) == ("degraded", "errors"), g.report())
g = during()
g.observe("throttled", 1)
check("429 pendant le test : cadence baissée tout de suite", g.rate == 7 and g.slowdowns == 1, g.rate)

# --- Arrêt de l'outil et de ses enfants
g = during()
pidfile = tmp + "/child.pid"
threading.Timer(0.3, lambda: g._stop("blocked", "challenge")).start()
t0 = time.monotonic()
rc = dast_run.run_tool(["sh", "-c", "sleep 60 & echo $! > %s; wait" % pidfile], dict(os.environ), g)
check("outil arrêté par la garde", rc is None and time.monotonic() - t0 < 8, rc)
pid = int(open(pidfile).read())
def gone(p):
    try:
        with open("/proc/%d/stat" % p) as f:
            return f.read().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return True
for _ in range(30):
    if gone(pid):
        break
    time.sleep(0.1)
check("processus enfant arrêté aussi", gone(pid), pid)
check("délai atteint : outil arrêté", dast_run.run_tool(["sleep", "60"], dict(os.environ), during(), 0.2) is None)
check("fin normale : code de l'outil rendu", dast_run.run_tool(["sh", "-c", "exit 3"], dict(os.environ), during()) == 3)

# --- Nuclei par lots
dast_run.TMP, dast_run.NUCLEI_TEMPLATES = tmp, tmp + "/feeds"
for i in range(5):
    with open(tmp + "/feeds/http/m%d.yaml" % i, "w") as f:
        f.write("id: m%d\ninfo:\n  name: m\n  severity: info\n  tags: tech\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n" % i)
dast_run.NUCLEI_BATCH = 2
def nuclei(url, kind="permanent", rc="0"):
    open(os.environ["FAKE_LOG"], "w").close()
    from urllib.parse import urlsplit
    os.environ.update({"SCANORIA_DAST_URL": url, "SCANORIA_DAST_HOST": "127.0.0.1", "SCANORIA_DAST_PORT": str(urlsplit(url).port),
                       "SCANORIA_DAST_MODE": "passive", "SCANORIA_DAST_KIND": kind, "SCANORIA_DAST_TARGET_ID": TID, "FAKE_RC": rc})
    out = tmp + "/r.sarif"
    code = dast_run.run_nuclei(out)
    with open(out) as f:
        run = json.load(f)["runs"][0]
    with open(os.environ["FAKE_LOG"]) as f:
        return code, run, [json.loads(l) for l in f]
code, run, calls = nuclei(normal)
acc = run["properties"]["scanoria"]["access"]
check("Nuclei : tous les modèles passés, par lots", code == 0 and [c["n"] for c in calls] == [2, 2, 1] and (acc["tested"], acc["planned"]) == (5, 5), (code, calls, acc))
check("Nuclei : cadence de la garde et en-tête d'identification", calls[0]["rate"] == "15" and calls[0]["header"] == "X-Scanoria-Scan: " + TID, calls[0])
check("Nuclei : exécution réussie, accès « reached »", run["invocations"] == [{"executionSuccessful": True}] and acc["state"] == "reached", run["invocations"])
code, run, calls = nuclei(serve(lambda p: (403, {}, CF)))
acc = run["properties"]["scanoria"]["access"]
check("Nuclei bloqué : jamais lancé, exécution en échec, raison donnée",
      not calls and run["invocations"] == [{"executionSuccessful": False}] and (acc["state"], acc["reason"], acc["tested"]) == ("blocked", "challenge", 0), acc)
check("rien de la réponse n'est recopié", "Attention Required" not in json.dumps(run))
code, run, _ = nuclei(normal, rc="1")
check("Nuclei en échec : jamais une exécution réussie", code != 0 and run["invocations"] == [{"executionSuccessful": False}], code)
dast_run.NUCLEI_BATCH_S, os.environ["FAKE_HANG"] = 1, "1"
code, run, calls = nuclei(normal)
acc = run["properties"]["scanoria"]["access"]
check("Nuclei : un lot figé est arrêté, rejoué, et le test va au bout",
      code == 0 and [c["n"] for c in calls] == [2, 2, 2, 1] and acc["tested"] == 5 and run["invocations"] == [{"executionSuccessful": True}], (code, calls, acc))
os.environ["FAKE_HANG"] = "2"
code, run, calls = nuclei(normal)
acc = run["properties"]["scanoria"]["access"]
check("Nuclei : un lot figé deux fois n'emporte pas les suivants, et n'est jamais compté comme testé",
      [c["n"] for c in calls] == [2, 2, 2, 1] and acc["tested"] == 3 and run["invocations"] == [{"executionSuccessful": False}], (calls, acc))
del os.environ["FAKE_HANG"]
dast_run.NUCLEI_BUDGET_S = 0
code, run, _ = nuclei(normal)
check("délai atteint avant la fin : test incomplet, donc en échec", run["invocations"] == [{"executionSuccessful": False}], run["invocations"])

# --- Plan ZAP
def job(plan, kind):
    return next((j for j in plan["jobs"] if j["type"] == kind), None)
prod = dast_run.zap_plan("https://app.exemple.test/", "app.exemple.test", 443, "active", tmp, "production", TID)
rec = dast_run.zap_plan("https://app.exemple.test/", "app.exemple.test", 443, "active", tmp)
check("ZAP : en-tête d'identification posé avant tout autre travail", prod["jobs"][0]["type"] == "replacer" and prod["jobs"][0]["rules"][0]["replacementString"] == TID)
check("ZAP : application permanente parcourue doucement", job(prod, "spider")["parameters"]["threadCount"] == 1 and job(prod, "activeScan")["parameters"]["threadPerHost"] == 1)
check("ZAP : recette inchangée, sans identifiant pas d'en-tête", job(rec, "replacer") is None and "threadPerHost" not in job(rec, "activeScan")["parameters"])

# --- Agent navigateur
import types
import browser_agent
def reach(*statuses):
    return browser_agent.access(types.SimpleNamespace(statuses=list(statuses)))
check("agent navigateur : que des 403, bloquée", (reach(403, 403)["state"], reach(403, 403)["reason"]) == ("blocked", "refused"), reach(403, 403))
check("agent navigateur : 429, limitée", reach(429)["reason"] == "throttled")
check("agent navigateur : une page lue suffit", reach(403, 200)["state"] == "reached")
check("agent navigateur : aucune page ouverte, injoignable", reach()["state"] == "unreachable")
check("agent navigateur : que des erreurs, arrêté", (reach(500, 502)["state"], reach(500, 502)["reason"]) == ("degraded", "errors"))
check("agent navigateur : que des 401, connexion demandée", reach(401)["state"] == "auth-required")
check("agent navigateur : codes inconnus, accès non mesuré", reach(None) is None)
g = during()
rc = dast_run.run_tool(["sh", "-c", "(trap '' TERM; sleep 60 & echo $! > %s; wait) & wait" % pidfile], dict(os.environ), g, 0.5)
pid = int(open(pidfile).read())
for _ in range(30):
    if gone(pid):
        break
    time.sleep(0.1)
check("petit-enfant qui ignore l'arrêt : tué avec son groupe", rc is None and gone(pid), pid)
for n in os.listdir(tmp + "/feeds/http"):
    os.unlink(tmp + "/feeds/http/" + n)
os.environ["SCANORIA_DAST_MODE"] = "active"
# Modèles que Nuclei écarterait : un lot fait d'eux seuls sort en erreur (« no templates provided for scan »).
choix = tmp + "/choix"
os.makedirs(choix + "/http")
for nom, texte in (("garde", "id: a\ninfo:\n  tags: tech,cve\nhttp:\n  - method: GET\n"),
                   ("autonome", "id: b\ninfo:\n  tags: osint\nself-contained: true\nhttp:\n  - method: GET\n"),
                   ("oast", "id: c\ninfo:\n  tags: cve, oast\nhttp:\n  - method: GET\n"),
                   ("dos", "id: d\ninfo:\n  tags: dos\nhttp:\n  - method: GET\n"),
                   ("ecrit", "id: e\nhttp:\n  - method: POST\n")):
    with open("%s/http/%s.yaml" % (choix, nom), "w") as f:
        f.write(texte)
noms = lambda chemins: [os.path.basename(c)[:-5] for c in chemins]
check("mode passif : ni modèle autonome, ni étiquette exclue, ni écriture", noms(dast_run.passive_templates(choix)) == ["garde"])
check("mode actif : ni modèle autonome (site tiers), ni déni de service", noms(dast_run.template_list(choix)) == ["ecrit", "garde", "oast"])
check("mode actif sans modèle : refusé, jamais « 0 sur 0 »", dast_run.run_nuclei(tmp + "/vide.sarif") == dast_run.RC_CONFIG)
PYEOF

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
echo
echo "b70 : $PASS réussis, $FAIL échecs"
[[ "$FAIL" == 0 && "$PASS" -gt 0 ]]
