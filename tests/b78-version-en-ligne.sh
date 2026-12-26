#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b78 — version en ligne (1.6.18, T9), sans root. Couvre :
#   - surface-index : fichiers publics d'un dépôt et leur empreinte, la même que
#     celle de Git ; dossiers de tests, liens, pointeurs LFS et noms étranges écartés ;
#   - online_version.py contre de petites applications locales : balise, en-tête,
#     adresses usuelles, adresse déclarée et sa clé ; valeurs qui n'ont pas la forme
#     d'une version jamais relevées ; page HTML à la place d'un fichier ; GET seulement ;
#   - demande hostile de la console bornée ; bloc transmis au seul module online-check.
# Dépendances : bash, python3, git.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
LIB="$ROOT/src/rootfs/usr/lib/scanoria"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
: > "$TMP/tally"
ok() { echo + >> "$TMP/tally"; printf 'ok   %s\n' "$1"; }
ko() { echo - >> "$TMP/tally"; printf 'FAIL %s\n' "$1"; }
for t in python3 git; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
report() {
	while IFS= read -r line; do
		case "$line" in
			"ok "*) ok "${line#ok }" ;;
			"ko "*) ko "${line#ko }" ;;
			*) printf '     %s\n' "$line" ;;
		esac
	done
}

python3 -B - "$LIB" "$TMP" << 'PYEOF' 2>&1 | report || ko "bloc Python interrompu"
import http.server, json, os, subprocess, sys, threading
lib, tmp = sys.argv[1:3]
sys.path[:0] = [lib + "/scan-tools/dast", lib + "/scan-tools/surface-index", lib + "/py"]
import dast_run, guard, online_check, online_version, surface_index
from scanoria import dastnet

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)))

# --- Fichiers publics d'un dépôt ------------------------------------------------------------
src = tmp + "/src"
def put(path, data):
    os.makedirs(os.path.dirname(src + "/" + path), exist_ok=True)
    with open(src + "/" + path, "wb") as f:
        f.write(data)
CSS, LOGO = b"body { color: #123 }\n", bytes(range(256))
put("web/public/app.css", CSS)
put("web/public/img/logo.png", LOGO)
put("web/public/index.html", b"<h1>x</h1>")
put("web/public/a b.css", b"x")
put("web/public/.cache.json", b"{}")
put("web/public/vide.txt", b"")
put("web/public/video.png", b"version https://git-lfs.github.com/spec/v1\noid sha256:0\n")
put("web/public/gros.js", b"x" * ((1 << 20) + 1))
put("web/tests/public/piege.css", b"x")
put("web/node_modules/lib/public/lib.js", b"x")
put("web/src/app.py", b"x = 1\n")
os.symlink("/etc/hostname", src + "/web/public/lien.txt")
os.symlink("/etc", src + "/web/public/dossier")
assert surface_index.run(src, tmp + "/s.sarif") == 0
public = json.load(open(tmp + "/s.sarif"))["runs"][0]["properties"]["scanoria/public"]
git = lambda data: subprocess.run(["git", "hash-object", "--stdin"], input=data, capture_output=True, check=True).stdout.decode().strip()
check("fichiers publics relevés, le reste écarté", [f[0] for f in public["files"]] == ["web/public/app.css", "web/public/img/logo.png"] and public["truncated"] is False, public)
check("empreintes : celles de Git", [f[1] for f in public["files"]] == [git(CSS), git(LOGO)], public)
for i in range(320):
    put("web/public/lot/f%03d.txt" % i, b"%d" % i)
files, cut = surface_index.public_files(src)
check("liste bornée, et le dit", len(files) <= 300 and cut)

# --- Application en ligne -------------------------------------------------------------------
guard.PACES = {k: dict(v, start=500, max=500) for k, v in guard.PACES.items()}
os.makedirs(tmp + "/out")
dast_run.OUT_DIR = tmp + "/out"

def serve(answer, seen):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path))
            status, headers, body = answer(self.path)
            self.send_response(status)
            for k, v in dict({"Content-Type": "text/html"}, **headers).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_POST = do_HEAD = do_PUT = do_DELETE = do_GET
        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d/" % srv.server_address[1]

def survey(answer, want, base=""):
    seen = []
    url = serve(answer, seen) + base
    os.environ.update({"SCANORIA_DAST_URL": url, "SCANORIA_DAST_KIND": "permanent", "SCANORIA_DAST_MODE": "passive"})
    os.environ.pop("SCANORIA_DAST_VERSION", None)
    if want is not None:
        os.environ["SCANORIA_DAST_VERSION"] = json.dumps(want)
    rc = online_check.main(["--out=" + tmp + "/out/o.sarif"])
    run = json.load(open(tmp + "/out/o.sarif"))["runs"][0]
    online = run["properties"]["scanoria"].get("online", {})
    assert rc == 0 and "routes" in online
    return online.get("version"), seen, run["results"]

SHA = "0123456789abcdef0123456789abcdef01234567"
JSON = {"Content-Type": "application/json"}
def app(pages, headers=None, home=b"<h1>Portail</h1>"):
    def answer(path):
        if path == "/":
            return 200, headers or {}, home
        got = pages.get(path)
        return (404, {}, b"introuvable") if got is None else (200, got[0], got[1])
    return answer
said = lambda v: [(a["from"], a["kind"], a["value"], a["where"]) for a in v["announced"]]

v, seen, results = survey(app({}, {"X-App-Version": "2.4.1"}, b'<meta name="version" content="v2.4.1"><meta name="generator" content="Outil 9.9.9"><h1>x</h1>'), {"files": []})
check("balise et en-tête ; « generator » n'est pas la version de l'application", said(v) == [("page", "version", "v2.4.1", "/"), ("header", "version", "2.4.1", "/")], v)
check("aucun résultat créé", results == [])
check("GET seulement", {m for m, _ in seen} == {"GET"})
v, _, _ = survey(app({"/version.json": (JSON, json.dumps({"version": "2.4.1", "commit": SHA, "node": "22.1.0", "jeton": "ne-pas-relever"}).encode()),
                      "/actuator/info": (JSON, json.dumps({"git": {"commit": {"id": SHA[:7]}}, "build": {"version": "2.4.1"}}).encode())}), {"files": []})
check("adresses usuelles, clés usuelles seulement", said(v) == [("address", "version", "2.4.1", "/version.json"), ("address", "commit", SHA, "/version.json"),
      ("address", "commit", SHA[:7], "/actuator/info"), ("address", "version", "2.4.1", "/actuator/info")] and "ne-pas-relever" not in json.dumps(v), v)
v, _, _ = survey(app({"/version": ({"Content-Type": "text/plain"}, b"v3.0.0-rc.2\n"), "/version.txt": ({"Content-Type": "text/plain"}, b"mot-de-passe interne")}), {"files": []})
check("texte brut : seule la forme d'une version est relevée", said(v) == [("address", "version", "v3.0.0-rc.2", "/version")], v)
v, seen, _ = survey(app({"/api/about": (JSON, b'{"app":{"rev":"2.4.1"},"version":"9.9.9"}'), "/version": ({"Content-Type": "text/plain"}, b"8.8.8")}),
                    {"files": [], "source": {"path": "/api/about", "key": "app.rev"}})
check("adresse déclarée : elle seule, et sa clé", said(v) == [("setting", "version", "2.4.1", "/api/about")] and "/version" not in [p for _, p in seen], v)
v, _, _ = survey(app({"/api/about": (JSON, b'{"app":"2.4.1"}')}), {"files": [], "source": {"path": "/api/about", "key": "app.rev.x"}})
check("clé absente : rien d'inventé", v["announced"] == [] and v["complete"], v)
v, seen, _ = survey(app({"/supprimer-version": (JSON, b'"1.0.0"')}), {"files": [], "source": {"path": "/supprimer-version"}})
check("adresse qui annonce une action : jamais demandée", v["announced"] == [] and not v["complete"] and "/supprimer-version" not in [p for _, p in seen], v)

pages = {"/app.css": ({"Content-Type": "text/css"}, CSS), "/img/logo.png": ({"Content-Type": "image/png"}, LOGO), "/js/a.js": ({"Content-Type": "text/javascript"}, b"a()")}
v, _, _ = survey(app(pages), {"files": [["/app.css"], ["/static/img/logo.png", "/img/logo.png"], ["/absent.css"]]})
check("fichiers publics : empreinte de Git, seconde adresse essayée, absent non cité",
      v["files"] == [{"url": "/app.css", "blob": git(CSS)}, {"url": "/img/logo.png", "blob": git(LOGO)}] and v["asked"] == 3 and v["complete"], v)
v, _, _ = survey(lambda p: (200, {}, b"<title>Portail</title>"), {"files": [["/app.css"]]})
check("application monopage : la page rendue à toute adresse n'est pas un fichier", v["files"] == [] and v["announced"] == [], v)
v, _, _ = survey(app({"/portail/": ({}, b"<h1>x</h1>"), "/portail/app.css": pages["/app.css"], "/portail/version": ({"Content-Type": "text/plain"}, b"1.2.3")}), {"files": [["/app.css"]]}, "portail/")
check("application sous un préfixe", [f["url"] for f in v["files"]] == ["/app.css"] and said(v) == [("address", "version", "1.2.3", "/version")], v)
busy = app(pages)
v, _, _ = survey(lambda p: (429, {}, b"") if p == "/js/a.js" else busy(p), {"files": [["/app.css"], ["/js/a.js"]]})
check("fichier refusé par une limite de débit : relevé dit incomplet", not v["complete"] and [f["url"] for f in v["files"]] == ["/app.css"], v)
v, _, _ = survey(app({}), None)
check("contrôle non demandé : rien", v is None)

# --- Demande et réponse hostiles --------------------------------------------------------------
os.environ["SCANORIA_DAST_VERSION"] = json.dumps({"files": [["//ailleurs.exemple.test/x"], ["/a\r\nHost: x"], "x", [5], ["/ok.css"]] + [["/f%d" % i] for i in range(100)],
                                                  "source": {"path": "http://ailleurs.exemple.test/", "key": "a"}})
w = online_version.wanted()
check("demande bornée, autre origine refusée", len(w["files"]) == 40 and w["files"][0] == ["/ok.css"] and w["source"] is None, w)
deep = {}
for _ in range(50):
    deep = {"build": deep, "version": "1.2.3"}
check("réponse imbriquée : lecture bornée", len(online_version.from_json(deep)) == 3)
check("valeurs sans la bonne forme refusées", [online_version.value(k, x) for k, x in (("version", "1"), ("version", "a" * 200), ("version", "1.2.3<script>"), ("version", 1.2), ("commit", "zzzzzzz"), ("commit", None))] == [None] * 6)

# --- Transmission ---------------------------------------------------------------------------
env = lambda mid: dastnet.Lease.secret_env(type("S", (), {"d": {"version": {"files": []}}, "m": {"id": mid}})())
got = {m: env(m) for m in ("online-check", "nuclei")}
check("bloc transmis au seul module online-check", got["online-check"] and "SCANORIA_DAST_VERSION" in got["online-check"] and "SCANORIA_DAST_VERSION" not in got["nuclei"], got)
PYEOF

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
printf '\nb78 : %d réussis, %d échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" == 0 && "$PASS" -gt 0 ]]
