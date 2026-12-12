#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b62 — veille vulnérabilités, côté helper (1.3.0, W1, W8, W15, docs/VEILLE.md),
# sans root. Mode test (SCANORIA_TEST_ROOT) ; curl est le vrai, qui fait
# confiance à une AC jetable, face à un faux serveur HTTPS local qui sert un
# répertoire (chemins imbriqués, comme le stockage d'OSV).
# Couvre :
# - osvindex.py : horodatages, lecture d'un avis, index trié par identifiant
#   (et non par nom de fichier), avis dont l'identifiant ne suit pas son nom
#   ignoré, changements entre deux index (nouveau, modifié, retiré, disparu),
#   export (méta, changements, reprise dans la fenêtre de 7 jours, avis
#   retirés), modified_id.csv (date comprise, liste coupée non complète, ligne
#   fausse refusée), insertion dans l'index, URL d'un écosystème ;
# - eolfeed.py : produits valides, sans identifiant (comptés, pas exportés),
#   date fausse, doublon, document trop pauvre refusé ;
# - feeds.refresh d'osv-db : index et export publiés (0640), premier passage
#   « baseline », changements au passage suivant ; erreur d'index qui ne
#   bloque jamais la base ;
# - feeds.refresh_delta : avis modifiés appliqués (nouvelle version, archive
#   inchangée reprise par lien physique, archive modifiée réécrite, export et
#   date de l'écosystème mis à jour), aucun changement (aucune nouvelle
#   version), avis disparu (404) ignoré, liste illisible (erreur notée, base
#   gardée, jamais d'exception), écosystème sans date connue ignoré, base sans
#   index ;
# - feeds.refresh d'eol : export des seuls produits avec purl ou CPE, document
#   refusé et export précédent gardé ;
# - manifeste modules/eol conforme (feed, export, licence, appliance ≥ 1.3.0).
# Dépendances : bash, python3, curl, openssl, jq, gzip, python3-yaml.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
SRV_PID=""
cleanup() {
	if [[ -n "$SRV_PID" ]]; then kill "$SRV_PID" 2> /dev/null || true; fi
	rm -rf "$TMP"
}
trap cleanup EXIT
for t in python3 curl openssl jq gzip; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}

T="$TMP/root"
STUBS="$TMP/stubs"
SRV="$TMP/srv"
mkdir -p "$T/var/lib/scanoria" "$T/etc" "$STUBS" "$SRV"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" PYLIB

# --- Fonctions pures (osvindex, eolfeed) ----------------------------------------
cat > "$TMP/pure.py" <<'PY'
import datetime, gzip, json, os, sys, tempfile, zipfile
sys.path.insert(0, os.environ["PYLIB"])
from scanoria import osvindex as oi, eolfeed as ef

def check(label, got, want):
    print(("ok   %s" if got == want else "FAIL %s (obtenu %r, attendu %r)") % ((label,) if got == want else (label, got, want)))

def raises(label, exc, fn, *a):
    try:
        fn(*a)
        print("FAIL %s (aucune erreur)" % label)
    except exc:
        print("ok   %s" % label)

check("horodatage OSV en nanosecondes ramené à la seconde UTC", oi.norm_time("2026-12-12T16:10:46.496124842Z"), "2026-12-12T16:10:46Z")
check("horodatage avec décalage converti en UTC", oi.norm_time("2026-12-12T18:10:46+02:00"), "2026-12-12T16:10:46Z")
check("horodatage invalide → None", oi.norm_time("12/12/2026"), None)

e = oi.entry_of("npm", {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-12-01T00:00:00Z",
                        "aliases": ["CVE-2026-0001", "CVE-2026-0001", "bad id!", "GHSA-aaaa-bbbb-cccc"],
                        "affected": [{"package": {"name": "left-pad"}}, {"package": {"name": "left-pad"}}, {"x": 1}]})
check("avis : alias dédupliqués, invalides et identifiant lui-même écartés", e["aliases"], ["CVE-2026-0001"])
check("avis : paquets dédupliqués", e["packages"], ["left-pad"])
check("avis : non retiré", e["withdrawn"], None)
raises("avis : identifiant différent de celui attendu refusé", oi.IndexError_, oi.entry_of, "npm", {"id": "GHSA-x1"}, "GHSA-x2")
raises("avis : identifiant invalide refusé", oi.IndexError_, oi.entry_of, "npm", {"id": "../x"})

def mkbase(root, ecos):
    for eco, docs in ecos.items():
        d = os.path.join(root, oi.OSV_DIR, eco)
        os.makedirs(d, exist_ok=True)
        with zipfile.ZipFile(os.path.join(d, "all.zip"), "w") as z:
            for name, doc in docs:
                z.writestr(name, json.dumps(doc))

def index_ids(root):
    return [(x["eco"], x["id"]) for x in oi.read_index(os.path.join(root, oi.INDEX_FILE))]

def export_lines(root):
    with gzip.open(os.path.join(root, oi.EXPORT_FILE), "rb") as f:
        return [json.loads(l) for l in f]

w = tempfile.mkdtemp()
v1 = os.path.join(w, "v1")
mkbase(v1, {
    "npm": [("OSV-A.json", {"id": "OSV-A", "modified": "2026-11-01T00:00:00Z"}),
            ("OSV-A-1.json", {"id": "OSV-A-1", "modified": "2026-11-02T00:00:00Z"}),
            ("OSV-B.json", {"id": "OSV-B", "modified": "2026-11-03T00:00:00Z", "withdrawn": "2026-11-03T00:00:00Z"}),
            ("OSV-C.json", {"id": "OSV-C", "modified": "2026-11-04T00:00:00Z"}),
            ("OSV-D.json", {"id": "OSV-D", "modified": "2026-11-05T00:00:00Z"}),
            ("misnamed.json", {"id": "OSV-E", "modified": "2026-11-06T00:00:00Z"}),
            ("broken.json", "pas un objet")],
    "PyPI": [("PYSEC-1.json", {"id": "PYSEC-1", "modified": "2026-10-01T00:00:00Z", "affected": [{"package": {"name": "django"}}]})],
})
now = datetime.datetime(2026, 12, 12, 12, 0, 0, tzinfo=datetime.timezone.utc)
d1 = oi.finish_full(v1, None, now)
check("index : trié par identifiant (OSV-A < OSV-A-1), pas par nom de fichier", index_ids(v1),
      [("PyPI", "PYSEC-1"), ("npm", "OSV-A"), ("npm", "OSV-A-1"), ("npm", "OSV-B"), ("npm", "OSV-C"), ("npm", "OSV-D")])
check("index : avis dont l'identifiant ne suit pas son nom et avis illisible ignorés", ("npm", "OSV-E") in index_ids(v1), False)
check("index : dernière date par écosystème", d1["osv_latest"], {"PyPI": "2026-10-01T00:00:00Z", "npm": "2026-11-05T00:00:00Z"})
check("premier index : baseline, aucun changement publié", (d1["baseline"], d1["changes"]), (True, 0))
x1 = export_lines(v1)
check("export : ligne méta en tête", (x1[0]["kind"], x1[0]["baseline"], x1[0]["window_days"]), ("meta", True, 7))
check("export : avis retirés listés", [(l["eco"], l["id"]) for l in x1 if l["kind"] == "withdrawn"], [("npm", "OSV-B")])

v2 = os.path.join(w, "v2")
mkbase(v2, {
    "npm": [("OSV-A.json", {"id": "OSV-A", "modified": "2026-11-01T00:00:00Z"}),
            ("OSV-A-1.json", {"id": "OSV-A-1", "modified": "2026-12-10T00:00:00Z"}),
            ("OSV-B.json", {"id": "OSV-B", "modified": "2026-11-03T00:00:00Z", "withdrawn": "2026-11-03T00:00:00Z"}),
            ("OSV-C.json", {"id": "OSV-C", "modified": "2026-12-11T00:00:00Z", "withdrawn": "2026-12-11T00:00:00Z"}),
            ("OSV-F.json", {"id": "OSV-F", "modified": "2026-12-11T00:00:00Z", "aliases": ["CVE-2026-0042"], "affected": [{"package": {"name": "lodash"}}]})],
    "PyPI": [("PYSEC-1.json", {"id": "PYSEC-1", "modified": "2026-10-01T00:00:00Z"})],
})
d2 = oi.finish_full(v2, v1, now)
x2 = export_lines(v2)
ch = sorted((l["id"], l["change"]) for l in x2 if l["kind"] == "change")
check("changements : modifié, retiré, disparu, nouveau", ch, [("OSV-A-1", "modified"), ("OSV-C", "withdrawn"), ("OSV-D", "removed"), ("OSV-F", "new")])
check("changements : horodatés de l'export", {l["seen"] for l in x2 if l["kind"] == "change"}, {"2026-12-12T12:00:00Z"})
check("changements : alias et paquets publiés", [(l["aliases"], l["packages"]) for l in x2 if l.get("id") == "OSV-F"], [(["CVE-2026-0042"], ["lodash"])])
check("second index : pas de baseline", (d2["baseline"], d2["changes"], x2[0]["baseline"]), (False, 4, False))

v3 = os.path.join(w, "v3")
mkbase(v3, {"npm": [("OSV-A.json", {"id": "OSV-A", "modified": "2026-11-01T00:00:00Z"})]})
d3 = oi.finish_full(v3, v2, now + datetime.timedelta(days=2))
x3 = export_lines(v3)
carried = [l for l in x3 if l["kind"] == "change" and l["seen"] == "2026-12-12T12:00:00Z"]
check("export suivant : changements des 7 derniers jours repris", sorted(l["id"] for l in carried), ["OSV-A-1", "OSV-C", "OSV-D", "OSV-F"])
v4 = os.path.join(w, "v4")
mkbase(v4, {"npm": [("OSV-A.json", {"id": "OSV-A", "modified": "2026-11-01T00:00:00Z"})]})
oi.finish_full(v4, v3, now + datetime.timedelta(days=10))
check("export suivant : changements de plus de 7 jours abandonnés", [l["id"] for l in export_lines(v4) if l["kind"] == "change" and l["seen"] < "2026-12-15T00:00:00Z"], [])

with gzip.open(os.path.join(v2, oi.INDEX_FILE), "wb") as f:
    f.write(b'{"eco":"npm","id":"OSV-Z"}\n{"eco":"npm","id":"OSV-A"}\n')
check("index précédent dans le désordre : nouveau point de départ", oi.finish_full(v1, v2, now)["baseline"], True)

csv = os.path.join(w, "modified_id.csv")
open(csv, "w").write("2026-12-12T16:10:46.496124842Z,GHSA-new1\n2026-12-12T10:00:00Z,GHSA-new2\n2026-12-11T00:00:00Z,GHSA-old\n2026-12-01T00:00:00Z,GHSA-older\n")
check("modified_id.csv : depuis la date, seconde comprise", oi.recent_ids(csv, "2026-12-11T00:00:00Z", 100),
      ([("2026-12-12T16:10:46Z", "GHSA-new1"), ("2026-12-12T10:00:00Z", "GHSA-new2"), ("2026-12-11T00:00:00Z", "GHSA-old")], "2026-12-12T16:10:46Z", True))
check("modified_id.csv : au-delà de la limite, les plus anciens d'abord, date du plus récent traité", oi.recent_ids(csv, "2026-12-01T00:00:00Z", 2),
      ([("2026-12-11T00:00:00Z", "GHSA-old"), ("2026-12-01T00:00:00Z", "GHSA-older")], "2026-12-11T00:00:00Z", False))
check("modified_id.csv : passage suivant à partir de cette date", [a for _, a in oi.recent_ids(csv, "2026-12-11T00:00:00Z", 2)[0]], ["GHSA-new2", "GHSA-old"])
open(csv, "w").write("2026-12-12T16:10:46Z;GHSA-x\n")
raises("modified_id.csv : ligne fausse refusée", oi.IndexError_, oi.recent_ids, csv, None, 10)

old = os.path.join(v1, oi.INDEX_FILE)
oi.build_index(v1)
out = os.path.join(w, "patched.jsonl.gz")
chg = oi.patch_index(old, {("npm", "OSV-A-0"): {"eco": "npm", "id": "OSV-A-0", "modified": "2026-12-12T00:00:00Z", "withdrawn": None, "aliases": [], "packages": []},
                           ("npm", "OSV-C"): {"eco": "npm", "id": "OSV-C", "modified": "2026-12-12T00:00:00Z", "withdrawn": None, "aliases": [], "packages": []},
                           ("npm", "OSV-Z"): {"eco": "npm", "id": "OSV-Z", "modified": "2026-12-12T00:00:00Z", "withdrawn": None, "aliases": [], "packages": []}}, out)
check("insertion dans l'index : changements", sorted((c["id"], c["change"]) for c in chg), [("OSV-A-0", "new"), ("OSV-C", "modified"), ("OSV-Z", "new")])
check("insertion dans l'index : ordre gardé", [x["id"] for x in oi.read_index(out) if x["eco"] == "npm"], ["OSV-A", "OSV-A-0", "OSV-A-1", "OSV-B", "OSV-C", "OSV-D", "OSV-Z"])

check("URL d'un écosystème encodée", oi.delta_urls("https://osv.exemple.test/{ecosystem}/all.zip", "GitHub Actions"),
      ("https://osv.exemple.test/GitHub%20Actions/modified_id.csv", "https://osv.exemple.test/GitHub%20Actions/"))
check("URL d'un avis : préfixe encodé gardé tel quel, identifiant encodé", oi.item_url("https://osv.exemple.test/GitHub%20Actions/", "GHSA-a/b"),
      "https://osv.exemple.test/GitHub%20Actions/GHSA-a%2Fb.json")
raises("avis : alias qui n'est pas une liste refusé", oi.IndexError_, oi.entry_of, "npm", {"id": "GHSA-x1", "aliases": 3})
raises("avis : affected qui n'est pas une liste refusé", oi.IndexError_, oi.entry_of, "npm", {"id": "GHSA-x1", "affected": {"a": 1}})
raises("source sans gabarit {ecosystem}/all.zip refusée", oi.IndexError_, oi.delta_urls, "https://osv.exemple.test/all.zip", "npm")

def product(i, **kw):
    p = {"name": "prod-%02d" % i, "label": "Produit %d" % i, "category": "framework",
         "identifiers": [{"type": "purl", "id": "pkg:npm/prod-%02d" % i}],
         "releases": [{"name": "1", "label": "1", "eolFrom": "2025-01-01", "isEol": True, "isLts": False, "isMaintained": False,
                       "latest": {"name": "1.9.2", "date": "2024-12-01"}}]}
    p.update(kw)
    return p
doc = {"result": [product(i) for i in range(60)] + [product(60, identifiers=[]), product(61, identifiers=[{"type": "cpe", "id": "cpe:2.3:a:exemple:prod61"}]),
       product(62, releases=[{"name": "2", "eolFrom": "31/12/2026"}]), product(1)]}
out = os.path.join(w, "eol.jsonl.gz")
det = ef.parse_eol(doc, out)
check("eol : produits valides comptés, doublon et date fausse ignorés", (det["products"], det["skipped"]), (62, 2))
rows = [json.loads(l) for l in gzip.open(out)]
check("eol : seuls les produits avec purl ou CPE exportés", (det["rows"], len(rows), any(r["product"] == "prod-60" for r in rows)), (61, 61, False))
check("eol : ligne normalisée", rows[0]["releases"][0], {"cycle": "1", "label": "1", "eol_from": "2025-01-01", "is_eol": True, "is_maintained": False, "lts": False, "latest": "1.9.2"})
check("eol : purl encodé gardé", ef.product_of(product(1, identifiers=[{"type": "purl", "id": "pkg:npm/%40angular/core"}]))["purls"], ["pkg:npm/%40angular/core"])
raises("eol : document trop pauvre refusé", ef.Invalid, ef.parse_eol, {"result": [product(i) for i in range(10)]}, out)
raises("eol : document sans liste refusé", ef.Invalid, ef.parse_eol, {"products": []}, out)
PY
while IFS= read -r line; do
	case "$line" in
		"ok   "*) ok "${line#ok   }" ;;
		*) ko "${line#FAIL }" ;;
	esac
done < <(python3 "$TMP/pure.py" 2> "$TMP/pure.err" || echo "FAIL script interrompu : $(tail -1 "$TMP/pure.err")")

# --- Faux serveur HTTPS -----------------------------------------------------------
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b62" -addext "subjectAltName=IP:127.0.0.1" \
	-keyout "$TMP/srv.key" -out "$TMP/srv.pem" 2> /dev/null
CURL=$(command -v curl)
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	exec "$CURL" --cacert "$TMP/srv.pem" --noproxy 127.0.0.1 "\$@"
EOF
chmod 0755 "$STUBS/curl"

# Sert SRV, chemins imbriqués compris (décodés, « . » et « .. » refusés) ; chaque
# requête est notée dans TMP/requests.
cat > "$TMP/serve.py" <<-'PY'
	import http.server, os, ssl, sys, urllib.parse
	cert, key, portfile, base, log = sys.argv[1:6]
	class H(http.server.BaseHTTPRequestHandler):
	    def log_message(self, *a):
	        pass
	    def reply(self, code, data=b""):
	        self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers()
	        self.wfile.write(data)
	    def do_GET(self):
	        with open(log, "a") as f:
	            f.write(self.path + "\n")
	        parts = [p for p in urllib.parse.unquote(self.path.split("?")[0]).split("/") if p]
	        if not parts or any(p in (".", "..") for p in parts):
	            return self.reply(404)
	        try:
	            data = open(os.path.join(base, *parts), "rb").read()
	        except OSError:
	            return self.reply(404)
	        self.reply(200, data)
	srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
	srv.handle_error = lambda *a: None
	ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
	srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
	open(portfile + ".tmp", "w").write(str(srv.server_address[1])); os.rename(portfile + ".tmp", portfile)
	srv.serve_forever()
PY
python3 "$TMP/serve.py" "$TMP/srv.pem" "$TMP/srv.key" "$TMP/port" "$SRV" "$TMP/requests" &
SRV_PID=$!
for _ in $(seq 50); do [[ -s "$TMP/port" ]] && break; sleep 0.1; done
HOST="127.0.0.1:$(cat "$TMP/port")"

OSV=$(jq -cn --arg ref "https://$HOST/osv/{ecosystem}/all.zip" '{id: "osv-db", type: "feed", resources: {disk_mb: 1},
	feed: {format: "osv-zip", source: {kind: "https", ref: $ref}}}')
EOL=$(jq -cn --arg ref "https://$HOST/eol/full.json" '{id: "eol", type: "feed", resources: {disk_mb: 1},
	feed: {format: "eol-json", source: {kind: "https", ref: $ref}, export: {format: "jsonl.gz"}}}')
OPTS='{"ecosystems": ["npm", "PyPI", "GitHub Actions"]}'
FEEDS="$T/var/lib/scanoria/feeds"
EXPORT="$T/var/lib/scanoria/feeds-export"

# run FONCTION MANIFESTE : « OK », « NONE » ou code Fail et message dans $R
run() {
	R=$(python3 - "$1" "$2" "$OPTS" <<-'PY' 2> "$TMP/err" || true
		import json, os, sys
		sys.path.insert(0, os.environ["PYLIB"])
		from scanoria import feeds
		from scanoria.common import Fail
		try:
		    out = getattr(feeds, sys.argv[1])(json.loads(sys.argv[2]), json.loads(sys.argv[3]), timeout=120)
		    print("NONE" if out is None else "OK")
		except Fail as f:
		    print(f.code + " " + f.message)
	PY
	)
}
status() { jq -r "$2" "$FEEDS/.store/$1/status.json"; }
exported() { gzip -dc "$EXPORT/$1.jsonl.gz" | jq -c "$2"; }
# mkzip FICHIER ID:MODIFIÉ[:RETIRÉ]... : archive OSV, une entrée <id>.json par avis
mkzip() {
	local f=$1
	shift
	mkdir -p "$(dirname "$f")"
	python3 - "$f" "$@" <<-'PY'
		import json, sys, zipfile
		with zipfile.ZipFile(sys.argv[1], "w") as z:
		    for spec in sys.argv[2:]:
		        aid, mod, *wd = spec.split("|")
		        doc = {"id": aid, "modified": mod, "affected": [{"package": {"name": "pkg-" + aid.lower()}}]}
		        if wd:
		            doc["withdrawn"] = wd[0]
		        z.writestr(aid + ".json", json.dumps(doc))
	PY
}
advisory() { # FICHIER ID MODIFIÉ [RETIRÉ]
	jq -cn --arg id "$2" --arg m "$3" --arg w "${4:-}" '{id: $id, modified: $m, affected: [{package: {name: ("pkg-" + ($id | ascii_downcase))}}]}
		+ (if $w == "" then {} else {withdrawn: $w} end)' > "$1"
}
inode() { stat -c %i "$FEEDS/osv-db/osv-scalibr/$1/all.zip"; }
entries() { python3 -c 'import sys, zipfile; print(",".join(sorted(i.filename for i in zipfile.ZipFile(sys.argv[1]).infolist())))' "$FEEDS/osv-db/osv-scalibr/$1/all.zip"; }

# --- osv-db : téléchargement complet ----------------------------------------------
mkzip "$SRV/osv/npm/all.zip" "GHSA-n1|2026-12-01T00:00:00Z" "GHSA-n2|2026-12-02T00:00:00Z" "GHSA-n3|2026-12-03T00:00:00Z"
mkzip "$SRV/osv/PyPI/all.zip" "PYSEC-p1|2026-11-01T00:00:00Z"
mkzip "$SRV/osv/GitHub Actions/all.zip" "GHSA-ga01|2026-11-15T00:00:00Z"
run refresh "$OSV"
expect "osv-db : téléchargement complet" "$R" OK
expect "osv-db : index des avis dans la base active" "$([[ -f "$FEEDS/osv-db/osv-index.jsonl.gz" ]] && echo oui)" oui
expect "osv-db : export publié pour la console, 0640" "$(stat -c %a "$EXPORT/osv-db.jsonl.gz" 2> /dev/null)" 640
expect "osv-db : premier passage = baseline, aucun changement" "$(exported osv-db 'select(.kind == "meta") | .baseline')/$(exported osv-db 'select(.kind == "change")' | wc -l)" true/0
expect "osv-db : date du dernier avis par écosystème" "$(status osv-db '.details.osv_latest.npm + " " + .details.osv_latest.PyPI')" "2026-12-03T00:00:00Z 2026-11-01T00:00:00Z"
mkzip "$SRV/osv/npm/all.zip" "GHSA-n1|2026-12-01T00:00:00Z" "GHSA-n2|2026-12-05T00:00:00Z|2026-12-05T00:00:00Z" "GHSA-n3|2026-12-03T00:00:00Z" "GHSA-n4|2026-12-04T00:00:00Z"
run refresh "$OSV"
expect "osv-db : changements publiés au passage suivant" "$R/$(exported osv-db 'select(.kind == "change") | .id + ":" + .change' | sort | tr -d '"' | tr '\n' ' ')" "OK/GHSA-n2:withdrawn GHSA-n4:new "
expect "osv-db : avis retiré listé pour le gate" "$(exported osv-db 'select(.kind == "withdrawn") | .id' | tr -d '"')" GHSA-n2
expect "osv-db : export identique à celui de la base active" "$(cmp -s "$EXPORT/osv-db.jsonl.gz" "$FEEDS/osv-db/export.jsonl.gz" && echo oui)" oui

# --- osv-db : mise à jour horaire ---------------------------------------------------
before=$(readlink "$FEEDS/osv-db")
pypi_ino=$(inode PyPI)
printf '%s\n' "2026-12-12T10:00:00.123456789Z,GHSA-n5" "2026-12-12T09:00:00Z,GHSA-n3" "2026-12-12T08:00:00Z,GHSA-gone" \
	"2026-12-05T00:00:00Z,GHSA-n2" "2026-12-01T00:00:00Z,GHSA-n1" > "$SRV/osv/npm/modified_id.csv"
printf '%s\n' "2026-11-01T00:00:00Z,PYSEC-p1" > "$SRV/osv/PyPI/modified_id.csv"
printf '%s\n' "2026-12-12T07:00:00Z,GHSA-ga02" "2026-11-15T00:00:00Z,GHSA-ga01" > "$SRV/osv/GitHub Actions/modified_id.csv"
advisory "$SRV/osv/GitHub Actions/GHSA-ga02.json" GHSA-ga02 2026-12-12T07:00:00Z
advisory "$SRV/osv/npm/GHSA-n5.json" GHSA-n5 2026-12-12T10:00:00Z
advisory "$SRV/osv/npm/GHSA-n3.json" GHSA-n3 2026-12-12T09:00:00Z
advisory "$SRV/osv/npm/GHSA-n2.json" GHSA-n2 2026-12-05T00:00:00Z 2026-12-05T00:00:00Z
: > "$TMP/requests"
run refresh_delta "$OSV"
after=$(readlink "$FEEDS/osv-db")
expect "delta : avis modifiés appliqués" "$R/$(status osv-db '.delta.changes')/$(status osv-db '.delta.error')" OK/3/null
expect "delta : nouvelle version de la base" "$([[ "$before" != "$after" ]] && echo oui)" oui
expect "delta : seuls les avis depuis la dernière date téléchargés (avis disparus compris)" "$(grep -c '\.json$' "$TMP/requests")" 7
expect "delta : archive inchangée reprise par lien physique" "$(inode PyPI)" "$pypi_ino"
expect "delta : archive modifiée réécrite" "$(entries npm)" "GHSA-n1.json,GHSA-n2.json,GHSA-n3.json,GHSA-n4.json,GHSA-n5.json"
expect "delta : écosystème avec une espace (GitHub Actions) mis à jour" "$(entries "GitHub Actions")/$(grep -c '^/osv/GitHub%20Actions/GHSA-ga02.json$' "$TMP/requests")" "GHSA-ga01.json,GHSA-ga02.json/1"
expect "delta : avis disparu (404) ignoré" "$(gzip -dc "$FEEDS/osv-db/osv-index.jsonl.gz" | grep -c GHSA-gone || true)" 0
expect "delta : changements publiés" "$(exported osv-db 'select(.kind == "change" and (.id == "GHSA-n5" or .id == "GHSA-n3")) | .id + ":" + .change' | tr -d '"' | sort | tr '\n' ' ')" "GHSA-n3:modified GHSA-n5:new "
expect "delta : changements du passage précédent repris" "$(exported osv-db 'select(.kind == "change" and .id == "GHSA-n4") | .change' | tr -d '"')" new
expect "delta : date de l'écosystème avancée" "$(status osv-db '.details.osv_latest.npm')" 2026-12-12T10:00:00Z
expect "delta : nombre d'avis de l'écosystème" "$(status osv-db '.details.ecosystems.npm')" 5
expect "delta : deux versions gardées au plus" "$(find "$FEEDS/.store/osv-db" -mindepth 1 -maxdepth 1 -type d ! -name '.*' | wc -l)" 2

run refresh_delta "$OSV"
expect "delta sans nouveauté : aucune nouvelle version" "$R/$(status osv-db '.delta.changes')/$([[ "$(readlink "$FEEDS/osv-db")" == "$after" ]] && echo même)" OK/0/même

printf 'pas,un,csv,valide\n' > "$SRV/osv/npm/modified_id.csv"
run refresh_delta "$OSV"
expect "delta : liste illisible → erreur notée, jamais d'exception" "$R/$(status osv-db '.delta.error' | grep -c 'timestamp,id')" OK/1
expect "delta : base gardée après une erreur" "$(readlink "$FEEDS/osv-db")/$(status osv-db .status)" "$after/ok"

rm -f "$SRV/osv/npm/modified_id.csv"
run refresh_delta "$OSV"
expect "delta : liste absente → erreur notée" "$R/$(status osv-db '.delta.error' | grep -c 'modified_id.csv')" OK/1

jq '.details.osv_latest = {}' "$FEEDS/.store/osv-db/status.json" > "$TMP/st.json" && cp "$TMP/st.json" "$FEEDS/.store/osv-db/status.json"
: > "$TMP/requests"
run refresh_delta "$OSV"
expect "delta : écosystème sans date connue ignoré (aucune requête)" "$R/$(wc -l < "$TMP/requests")" OK/0

rm -f "$FEEDS/osv-db/osv-index.jsonl.gz"
run refresh_delta "$OSV"
expect "delta : base sans index → rien à faire" "$R" NONE
run refresh_delta "$EOL"
expect "delta : autre feed → rien à faire" "$R" NONE

R=$(python3 - "$OSV" <<-'PY' 2>&1 || true
	import json, os, sys
	sys.path.insert(0, os.environ["PYLIB"])
	from scanoria import feeds, osvindex
	def boom(*a):
	    raise osvindex.IndexError_("index cassé")
	osvindex.finish_full = boom
	feeds.refresh(json.loads(sys.argv[1]), {"ecosystems": ["npm", "PyPI"]}, timeout=120)
	st = feeds.read_status("osv-db")
	print(st["status"], st["details"].get("index_error"), os.path.exists(os.path.join(feeds.link_path("osv-db"), "export.jsonl.gz")),
	      os.path.exists(feeds.export_path("osv-db")))
PY
)
expect "index en erreur : base activée quand même, sans export (retiré)" "$(tail -1 <<< "$R")" "ok index cassé False False"

# --- eol ---------------------------------------------------------------------------
mkdir -p "$SRV/eol"
eol_doc() { # NOMBRE de produits avec purl, plus un sans identifiant
	jq -cn --argjson n "$1" '{result: ([range(0; $n) | {name: ("prod-" + tostring), label: ("Produit " + tostring), category: "framework",
		identifiers: [{type: "purl", id: ("pkg:npm/prod-" + tostring)}],
		releases: [{name: "1", label: "1", eolFrom: "2025-01-01", isEol: true, isLts: false, isMaintained: false, latest: {name: "1.2.3"}}]}]
		+ [{name: "sans-id", label: "Sans identifiant", identifiers: [], releases: [{name: "1", eolFrom: null}]}])}' > "$SRV/eol/full.json"
}
eol_doc 80
run refresh "$EOL"
expect "eol : téléchargement et validation" "$R" OK
expect "eol : export des seuls produits avec purl ou CPE" "$(gzip -dc "$EXPORT/eol.jsonl.gz" | wc -l)" 80
expect "eol : détails relevés" "$(status eol '[.details.rows, .details.products] | map(tostring) | join("/")')" 80/81
sum=$(sha256sum "$EXPORT/eol.jsonl.gz" | cut -d' ' -f1)
eol_doc 10
run refresh "$EOL"
expect "eol : document trop pauvre refusé" "${R%% *}/$(grep -c 'valid products' <<< "$R")" E_FEED_UNAVAILABLE/1
expect "eol : export précédent intact" "$(sha256sum "$EXPORT/eol.jsonl.gz" | cut -d' ' -f1)" "$sum"
printf '{"result": ' > "$SRV/eol/full.json"
run refresh "$EOL"
expect "eol : JSON illisible refusé" "${R%% *}/$(grep -c 'not valid JSON' <<< "$R")" E_FEED_UNAVAILABLE/1

# --- Manifeste du dépôt -------------------------------------------------------------
if python3 -c 'import yaml' 2> /dev/null; then
	M=$(python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "$ROOT/modules/eol/module.yaml")
	expect "modules/eol : feed eol-json exporté pour la console" "$(jq -r '[.type, .feed.format, .feed.export.format] | join(" ")' <<< "$M")" "feed eol-json jsonl.gz"
	expect "modules/eol : source endoflife.date, quotidienne" "$(jq -r '[.feed.source.kind, .feed.source.ref, .feed.schedule] | join(" ")' <<< "$M")" "https https://endoflife.date/api/v1/products/full daily"
	expect "modules/eol : licence MIT relevée, appliance ≥ 1.3.0" "$(jq -r '[.license.spdx, .license.restrictions, .requires.appliance] | join(" ")' <<< "$M")" "MIT none >=1.3.0"
	O=$(python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "$ROOT/modules/osv-db/module.yaml")
	expect "modules/osv-db : aucun export déclaré (un helper antérieur l'exigerait)" "$(jq -r '.feed.export // "aucun"' <<< "$O")" aucun
else
	ko "python3-yaml absent : manifestes non vérifiés"
fi

echo "b62 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
