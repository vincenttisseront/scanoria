#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b74-scripts — base retire-db et module web-scripts (1.6.13, T7), sans root, sans
# conteneur ni Internet : base validée et réduite (expressions illisibles ou
# hostiles écartées), reconnaissance par adresse, contenu et empreinte, versions
# comparées comme Retire.js, relevé face à une application locale (scripts d'un
# tiers jamais demandés, script non lu ou non reconnu jamais « sain »).
# RECORD=1 et SCANORIA_RETIRE_DB=<jsrepository-v5.json> refont recorded.sarif.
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
import gzip, hashlib, http.server, json, os, shutil, sys, threading, time
lib, tmp, root = sys.argv[1:4]
sys.path[:0] = [lib + "/scan-tools/dast", lib + "/py"]
import dast_run, web_scripts as w
from scanoria import dastsession, feeds, retirefeed as rf

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)))

# --- Base ------------------------------------------------------------------------------------------
V = "(§§version§§)"
def vuln(below=None, since=None, severity="medium", **ids):
    return {k: v for k, v in {"below": below, "atOrAbove": since, "severity": severity, "identifiers": ids}.items() if v is not None}
doc = {"lib%d" % i: {"vulnerabilities": [], "extractors": {"filename": ["lib%d-%s.js" % (i, V)]}} for i in range(45)}
doc["jquery"] = {"npmname": "jquery", "vulnerabilities": [vuln("1.6.3", severity="high", CVE=["CVE-2011-4969"]), vuln("3.5.0", "1.2.0", CVE=["CVE-2020-11022"], githubID="GHSA-gxr4-xjj5-5px2", summary="XSS\n dans html()"),
                                                      vuln("4.0.0", "3.0.0-beta1")],
                 "extractors": {"uri": ["/%s/jquery(\\.min)?\\.js" % V], "filename": ["jquery-%s(\\.min)?\\.js" % V], "filecontent": ["/\\*!? jQuery v%s" % V, "(cassée", "sans groupe"],
                                "func": ["jQuery.fn.jquery"], "ast": ["//X"], "hashes": {hashlib.sha1(b"empreinte\n").hexdigest(): "2.0.0", "pas-une-empreinte": "1"}}}
doc["bootstrap"] = {"vulnerabilities": [vuln("3.4.0", severity="low")], "extractors": {"uri": ["/%s/(js/)?bootstrap(\\.min)?\\.js" % V]}}
doc["remplace"] = {"vulnerabilities": [vuln(None, "1.0.0")], "extractors": {"filecontentreplace": ["/lib=\"([0-9]+)\"\\+\"([0-9]+)\"/$1.$2/"]}}
doc["fin"] = {"vulnerabilities": [], "extractors": {"filecontent": ["=\"%s(?<=[0-9]{1,2}\\.[0-9]{1,2})\"FIN" % V]}}
doc["<script>"] = doc["jquery"]
out = tmp + "/export.jsonl.gz"
d = rf.parse_retire(doc, out)
check("base réduite, nom hostile et expressions illisibles écartés", (d["rows"], d["skipped"], d["dropped"]) == (49, 1, 2), d)
for bad, name in ((dict(list(doc.items())[:10]), "trop pauvre"), ([], "sans liste")):
    try:
        rf.parse_retire(bad, tmp + "/x"); check("document %s refusé" % name, False)
    except rf.Invalid:
        check("document %s refusé" % name, True)
check("intervalle illisible : jamais élargi", rf.vulnerability(vuln("1.0 ou plus")) is None and rf.vulnerability(vuln()) is None)
check("fin de version : seul un numéro complet est repris ; nom de fichier valide une fois entouré", rf.pattern("filecontent", "v%s(?<=\\d)" % V) == "v(%s)(?<=\\d)" % rf.VERSION and rf.pattern("filename", "(?i)a-%s" % V) is None)
t0 = time.monotonic()
rf.pattern("filecontent", V + "(?<=" + "{1}" * 600)
check("motif hostile : lu sans délai (retour arrière borné)", time.monotonic() - t0 < 5)
check("format connu des bases et des lots", "retire-json" in feeds.INTEL_FORMATS)

# --- Reconnaissance --------------------------------------------------------------------------------
libs = w.load_db(out)
ge = w.at_or_above
check("versions comparées comme Retire.js", ge("1.10.0", "1.9") and not ge("1.8.3-1", "1.8.3") and ge("1.8.3+1", "1.8.3") and not ge("3.0.0-rc1", "3.0.0") and ge("3.0", "3.0.0"))
check("adresse : dossier et nom de fichier", w.by_url(libs, "https://cdn.exemple.test/jquery/1.12.4/jquery.min.js?x=1") == {"jquery": {"1.12.4"}} and w.by_url(libs, "/js/jquery-2.1.0.min.js") == {"jquery": {"2.1.0"}})
check("empreinte de construction : pas une version", w.by_url(libs, "/js/lib3-890f984e77ad.js") == {})
check("contenu, remplacement, fin variable, empreinte", w.by_content(libs, b"/*! jQuery v1.12.4 */") == {"jquery": {"1.12.4"}} and w.by_content(libs, b'x;lib="4"+"17"') == {"remplace": {"4.17"}}
      and w.by_content(libs, b'V="4.17"FIN') == {"fin": {"4.17"}} and w.by_content(libs, b"empreinte\r\n") == {"jquery": {"2.0.0"}} and w.by_content(libs, b"rien") == {})
jq = next(x for x in libs if x["name"] == "jquery")
check("intervalles et version corrigée", [v["ids"] for v in w.vulnerabilities(jq, "1.12.4")] == [["CVE-2020-11022", "GHSA-gxr4-xjj5-5px2"]] and w.fixed_in(w.vulnerabilities(jq, "1.5")) == "3.5.0" and w.vulnerabilities(jq, "4.0.0") == [])
check("faille sans version corrigée : dit inconnue", w.fixed_in([{"below": None}, {"below": "2"}]) is None and w.fixed_in([{"below": "3.999.999"}, {"below": "3.4.0"}]) is None)
import re
slow = [{"name": "x", "re": {"filecontent": [re.compile("(a+)+$")]}, "to": [], "hashes": {}}]
t0 = time.monotonic()
check("contenu hostile : comparaison interrompue, jamais « rien trouvé »", w.by_content(slow, b"a" * 40 + b"!", 0.5) is None and time.monotonic() - t0 < 5)

# --- Application locale -----------------------------------------------------------------------------
asked = []
PAGES = {"/": ("text/html", b"<script src=/js/vendor.js></script><script src='/js/app.js?v=2'></script><link rel=modulepreload href=/js/delete-all.js><a href=/b>b</a>"
                            b"<script src=//cdn.exemple.test/3.3.7/bootstrap.min.js></script><script src='https://stats.exemple.test/s.js' integrity=sha384-x></script><script src='javascript:1'></script>"),
         "/b": ("text/html", b"<script src=/js/perdu.js></script><script src=/js/page.js></script><script src='https://stats.exemple.test/s.js'></script>"),
         "/js/vendor.js": ("text/javascript", b"/*! jQuery v1.12.4 */"), "/js/app.js": ("text/javascript", b"let a = 1"), "/js/delete-all.js": ("text/javascript", b"1"),
         "/js/page.js": ("text/html", b"<title>Accueil</title>")}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        asked.append(self.path)
        t, b = PAGES.get(self.path.split("?")[0], ("text/plain", None))
        self.send_response(200 if b is not None else 404); self.send_header("Content-Type", t); b = b or b"no"
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a):
        pass
def serve(handler=H):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    os.environ.update(SCANORIA_DAST_URL="http://127.0.0.1:%d/" % s.server_address[1], SCANORIA_DAST_KIND="ephemeral")
os.makedirs(tmp + "/out"); dast_run.OUT_DIR = tmp + "/out"
serve()
rc = w.run(tmp + "/out/a.sarif", db=out)
run = json.load(open(tmp + "/out/a.sarif"))["runs"][0]
r = run["properties"]["scanoria"]["online"]["scripts"]
check("bibliothèques : contenu pour les scripts de l'application, adresse pour ceux d'un tiers", rc == 0 and [(x["name"], x["version"], x["by"], x["third_party"]) for x in r["libraries"]]
      == [("jquery", "1.12.4", "content", False), ("bootstrap", "3.3.7", "url", True)], r["libraries"])
check("scripts de l'application : non lu, non reconnu, reconnu", {s["path"]: s["state"] for s in r["scripts"]} == {"/js/perdu.js": "unread", "/js/page.js": "unread", "/js/app.js": "unknown", "/js/delete-all.js": "unread", "/js/vendor.js": "recognised"}, r["scripts"])
check("tiers : comptés par site, intégrité absente si une seule page l'oublie", r["third_parties"] == [{"host": "cdn.exemple.test", "scripts": 1, "without_integrity": 1}, {"host": "stats.exemple.test", "scripts": 1, "without_integrity": 1}], r["third_parties"])
check("rien demandé hors de la cible, aucune adresse d'action demandée, relevé complet", "/js/delete-all.js" not in asked and all(p.startswith("/") and "exemple.test" not in p for p in asked) and r["complete"])
check("gravité « medium » au plus, vraie gravité au relevé", {x["ruleId"]: x["properties"]["severity"] for x in run["results"]} == {"web-scripts/jquery": "medium", "web-scripts/bootstrap": "low"} and r["libraries"][0]["vulns"][0]["severity"] == "medium")
w.SCRIPTS = {"production": 1, "recette": 1}
w.run(tmp + "/out/b.sarif", db=out)
r = json.load(open(tmp + "/out/b.sarif"))["runs"][0]["properties"]["scanoria"]["online"]["scripts"]
check("limite atteinte : relevé dit incomplet", not r["complete"] and r["scripts_total"] == 5)
w.SCRIPTS = {"production": 60, "recette": 150}
w.DB = tmp + "/absente"
w.run.__defaults__ = (w.DB,)
check("base absente : échec, jamais « rien trouvé »", w.main(["--out=" + tmp + "/out/c.sarif"]) == dast_run.RC_TOOL and not os.path.exists(tmp + "/out/c.sarif"))
check("compte de test : jamais utilisé ici", "web-scripts" in dastsession.ANONYMOUS_MODULES)

# --- Banc d'essai -----------------------------------------------------------------------------------
site = root + "/modules/web-scripts/testbed/site"
class T(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a):
        super().__init__(*a, directory=site)
    def log_message(self, *a):
        pass
serve(T)
full = os.environ.get("SCANORIA_RETIRE_DB")
if full:
    print("base réelle : %s" % rf.parse_retire(json.load(open(full)), out))
w.run(tmp + "/out/banc.sarif", db=out)
b = json.load(open(tmp + "/out/banc.sarif"))
check("banc d'essai : les deux règles attendues", sorted(x["ruleId"] for x in b["runs"][0]["results"]) == ["web-scripts/bootstrap", "web-scripts/jquery"])
if os.environ.get("RECORD"):
    text = json.dumps(b, indent=2, ensure_ascii=False).replace(os.environ["SCANORIA_DAST_URL"][7:-1], "192.0.2.10:8443").replace("http://", "https://")
    open(root + "/modules/web-scripts/tests/recorded.sarif", "w").write(text + "\n")
rec = json.load(open(root + "/modules/web-scripts/tests/recorded.sarif"))
key = lambda d: [(x["ruleId"], x["properties"]["severity"]) for x in d["runs"][0]["results"]]
check("banc d'essai : résultats de recorded.sarif", sorted(k[0] for k in key(b)) == sorted(k[0] for k in key(rec)))
PYEOF

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
printf '\nb74 : %s réussis, %s échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
