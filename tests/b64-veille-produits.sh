#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b64 — veille vulnérabilités, CERT-FR et NVD, côté helper (1.3.3, W5, W3,
# docs/VEILLE.md), sans root. Mode test (SCANORIA_TEST_ROOT) ; curl est le
# vrai, qui fait confiance à une AC jetable, face à un faux serveur HTTPS local.
# Couvre :
# - advisoryfeeds.py : CPE 2.3 (échappements, composants, plages, nœuds niés,
#   critères non vulnérables), enregistrement NVD (état, CVSS, rejetée, sans
#   CPE), liste et détail du CERT-FR (référence, produits, CVE, dates, clôture
#   d'une alerte) ; synchronisation NVD complète par pages, reprise après une
#   interruption, puis incrémentale par fenêtres de 120 jours, CVE rejetée
#   retirée ; synchronisation CERT-FR incrémentale (seuls les avis nouveaux ou
#   révisés relus, avis de plus de 365 jours écartés, détail en échec : version
#   précédente gardée) ;
# - feeds.refresh des feeds cert-fr et nvd-cpe : export publié (0640), état de
#   synchronisation dans la base, aucune requête qui cite un composant, liste
#   illisible refusée et export précédent gardé ;
# - manifestes modules/cert-fr et nvd-cpe (feed, export, licence, appliance
#   ≥ 1.3.3).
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
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" PYLIB TMP

# Documents de test partagés (NVD et CERT-FR).
cat > "$TMP/docs.py" <<'PY'
import datetime

def cpe(vendor, product, version="*"):
    return "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*" % (vendor, product, version)

def nvd_item(cve, status="Analyzed", lm="2026-12-01T10:00:00.000", matches=None, cvss=7.5):
    doc = {"cve": {"id": cve, "vulnStatus": status, "lastModified": lm, "published": "2026-11-01T10:00:00.000",
                   "metrics": {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 5.0}},
                                                 {"type": "Primary", "cvssData": {"baseScore": cvss}}]}}}
    if matches is not None:
        doc["cve"]["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]
    return doc

def page(items, total, start=0):
    return {"resultsPerPage": len(items), "startIndex": start, "totalResults": total, "format": "NVD_CVE",
            "version": "2.0", "vulnerabilities": items}

def day(offset):
    return (datetime.date.today() - datetime.timedelta(days=offset)).isoformat()

def listing(items):
    return [{"title": "Avis " + ref, "reference": ref, "json_url": "/x/%s/json/" % ref,
             "last_revision_date": rev, "scada": False} for ref, rev in items]

def detail(ref, revs, cves=(), products=(), closed=None, title=None):
    doc = {"reference": ref, "title": title or ("Multiples vulnérabilités " + ref), "summary": "", "content": "",
           "affected_systems": [{"description": "toutes versions", "product": {"name": p, "vendor": {"name": v, "scada": False}}} for v, p in products],
           "cves": [{"name": c, "url": "https://www.cve.org/CVERecord?id=" + c} for c in cves],
           "links": [], "risks": [{"description": "Exécution de code"}], "vendor_advisories": [],
           "revisions": [{"description": "Version initiale" if i == 0 else "Mise à jour", "revision_date": r} for i, r in enumerate(revs)]}
    if "-ALE-" in ref:
        doc["closed_at"] = closed
    return doc
PY

# --- Fonctions pures (advisoryfeeds) ----------------------------------------------
cat > "$TMP/pure.py" <<'PY'
import datetime, gzip, json, os, sys, tempfile
sys.path.insert(0, os.environ["PYLIB"])
sys.path.insert(0, os.environ["TMP"])
from scanoria import advisoryfeeds as af
from docs import cpe, nvd_item, page, day, listing, detail

def check(label, got, want):
    print(("ok   %s" if got == want else "FAIL %s (obtenu %r, attendu %r)") % ((label,) if got == want else (label, got, want)))

def raises(label, exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
        print("FAIL %s (aucune erreur)" % label)
    except exc:
        print("ok   %s" % label)

def rows(path):
    with gzip.open(path, "rt") as f:
        return [json.loads(l) for l in f]

check("CPE : échappements levés, 11 composants", af.split_cpe("cpe:2.3:a:acme\\:labs:serveur\\.web:2.4\\(1\\):*:*:*:*:*:*:*")[:4],
      ["a", "acme:labs", "serveur.web", "2.4(1)"])
check("CPE : chaîne qui n'est pas un CPE 2.3", af.split_cpe("cpe:/a:acme:web:1.0"), None)
check("CPE : composants manquants", af.split_cpe("cpe:2.3:a:acme:web"), None)
m = af.cpe_matches([{"nodes": [
    {"negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": cpe("Acme", "Web", "2.4.1")},
        {"vulnerable": True, "criteria": cpe("acme", "web"), "versionStartIncluding": "2.0", "versionEndExcluding": "2.4.9"},
        {"vulnerable": True, "criteria": cpe("acme", "web", "2.4.1")},
        {"vulnerable": False, "criteria": cpe("linux", "noyau")},
        {"vulnerable": True, "criteria": cpe("*", "web")},
        {"vulnerable": True, "criteria": cpe("acme", "outil", "-")},
        {"vulnerable": True, "criteria": "cpe:2.3:x:acme:web:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": cpe("acme", "web"), "versionEndIncluding": "a b"}]},
    {"negate": True, "cpeMatch": [{"vulnerable": True, "criteria": cpe("acme", "autre")}]}]}])
check("CPE : version exacte (casse abaissée), plage, doublon, non vulnérable, joker, sans version et partie inconnue écartés",
      m, [{"p": "a", "v": "acme", "n": "web", "ver": "2.4.1"}, {"p": "a", "v": "acme", "n": "web", "si": "2.0", "ee": "2.4.9"},
          {"p": "a", "v": "acme", "n": "web"}])
vid, row = af.nvd_record(nvd_item("cve-2026-0001", matches=[{"vulnerable": True, "criteria": cpe("acme", "web", "1.0")}]))
check("NVD : CVE normalisée, CVSS principal, état", (vid, row["status"], row["cvss"], row["cvss_version"], row["lm"]),
      ("CVE-2026-0001", "analyzed", 7.5, "3.1", "2026-12-01T10:00:00"))
check("NVD : CVE rejetée → rien à garder", af.nvd_record(nvd_item("CVE-2026-0002", status="Rejected", matches=[]))[1], None)
check("NVD : CVE sans CPE vulnérable → rien à garder", af.nvd_record(nvd_item("CVE-2026-0003"))[1], None)
raises("NVD : état inconnu refusé", af.Invalid, af.nvd_record, nvd_item("CVE-2026-0004", status="Bientôt"))
raises("NVD : identifiant invalide refusé", af.Invalid, af.nvd_record, nvd_item("CVE-26-1"))

check("CERT-FR : liste en tableau, références invalides écartées",
      af.list_items(listing([("CERTFR-2026-AVI-0001", "2026-12-01T10:00:00"), ("AUTRE-1", "2026-12-01"), ("CERTFR-2026-ALE-001", None)])),
      [("CERTFR-2026-AVI-0001", "2026-12-01T10:00:00"), ("CERTFR-2026-ALE-001", None)])
check("CERT-FR : liste dans un objet", len(af.list_items({"count": 1, "results": listing([("CERTFR-2026-AVI-0002", "2026-12-02")])})), 1)
raises("CERT-FR : document sans liste refusé", af.Invalid, af.list_items, {"a": 1})
r = af.certfr_record(detail("CERTFR-2026-ALE-002", ["2026-11-02", "2026-11-20"], ["cve-2026-0001", "CVE-2026-0001", "x"],
                            [("Acme", "Serveur Web"), ("Acme", "Serveur Web"), ("Autre", "Outil")], closed="2026-12-01"),
                     "CERTFR-2026-ALE-002", "alerte", "2026-11-20T09:00:00")
check("CERT-FR : alerte normalisée (CVE dédupliquées, produits, dates, clôture)",
      (r["cves"], r["products"], r["first"], r["revised"], r["closed"], r["rev"]),
      (["CVE-2026-0001"], [{"product": "Serveur Web", "vendor": "Acme"}, {"product": "Outil", "vendor": "Autre"}],
       "2026-11-02", "2026-11-20", "2026-12-01", "2026-11-20T09:00:00"))
raises("CERT-FR : référence différente refusée", af.Invalid, af.certfr_record, detail("CERTFR-2026-AVI-0003", ["2026-11-01"]),
       "CERTFR-2026-AVI-0004", "avis", None)

# Synchronisation NVD avec un faux réseau : pages de 2.
af.NVD_PAGE = 2
work = tempfile.mkdtemp()
def nvd_net(pages_full, pages_delta, calls, fail_at=()):
    def fetch(url, dest, limit):
        calls.append(url)
        if len(calls) in fail_at:
            return 429
        q = dict(p.split("=", 1) if "=" in p else (p, "") for p in url.split("?", 1)[1].split("&"))
        src = pages_delta if "lastModStartDate" in q else pages_full
        doc = src.get(int(q["startIndex"]))
        if doc is None:
            return 404
        json.dump(doc, open(dest, "w"))
        return 200
    return fetch
REF = "https://api.exemple.test/rest/json/cves/2.0"
v = lambda c, n="web", ver="1.0": nvd_item(c, matches=[{"vulnerable": True, "criteria": cpe("acme", n, ver)}])
full = {0: page([v("CVE-2026-0001"), v("CVE-2026-0002")], 5), 2: page([v("CVE-2026-0003"), nvd_item("CVE-2026-0004")], 5, 2),
        4: page([v("CVE-2026-0005")], 5, 4)}
now = datetime.datetime(2026, 12, 12, 12, 0, tzinfo=datetime.timezone.utc)
base1 = os.path.join(work, "b1"); os.makedirs(base1)
calls = []
d = af.nvd_sync(REF, work, os.path.join(base1, af.EXPORT_FILE), None, nvd_net(full, {}, calls, fail_at=(3, 4)), lambda: 3000, now=now)
check("NVD : complète interrompue par une limite de débit, reprise prévue", (d["mode"], d["complete"], d["next_index"], d["rows"], d["stopped"]),
      ("full", False, 4, 3, "HTTP 429"))
check("NVD : relance unique après 429 puis arrêt", len(calls), 4)
check("NVD : sans clé ni CPE dans les requêtes, CVE rejetées exclues", all("cpeName" not in u and "apiKey" not in u and u.endswith("&noRejected") for u in calls), True)
base2 = os.path.join(work, "b2"); os.makedirs(base2)
calls = []
delta = {0: page([v("CVE-2026-0002", ver="2.0"), nvd_item("CVE-2026-0003", status="Rejected")], 2)}
d = af.nvd_sync(REF, work, os.path.join(base2, af.EXPORT_FILE), base1, nvd_net(full, delta, calls), lambda: 3000, now=now)
check("NVD : reprise à l'index noté, puis fenêtre incrémentale", (calls[0].split("startIndex=")[1].split("&")[0], "lastModStartDate" in calls[1], d["complete"]),
      ("4", True, True))
got = rows(os.path.join(base2, af.EXPORT_FILE))
check("NVD : CVE modifiée remplacée, rejetée retirée, sans CPE jamais gardée", [(r["vuln_id"], r["m"][0].get("ver")) for r in got],
      [("CVE-2026-0001", "1.0"), ("CVE-2026-0002", "2.0"), ("CVE-2026-0005", "1.0")])
check("NVD : état incrémental (date haute = maintenant)", json.load(open(os.path.join(base2, af.STATE_FILE))), {"mode": "incremental", "high_water": now.isoformat()})
base3 = os.path.join(work, "b3"); os.makedirs(base3)
later = now + datetime.timedelta(days=250)
calls = []
d = af.nvd_sync(REF, work, os.path.join(base3, af.EXPORT_FILE), base2, nvd_net(full, {0: page([], 0)}, calls), lambda: 3000, now=later)
check("NVD : 250 jours d'écart → trois fenêtres de 120 jours au plus", len(calls), 3)
check("NVD : fenêtres contiguës", [u.split("lastModStartDate=")[1].split("&")[0][:10] for u in calls], ["2026-12-12", "2027-04-11", "2027-08-09"])
base4 = os.path.join(work, "b4"); os.makedirs(base4)
raises("NVD : API injoignable sans rien lire → refus (base active gardée)", af.Invalid, af.nvd_sync, REF, work,
       os.path.join(base4, af.EXPORT_FILE), base3, lambda u, d, l: 503, lambda: 3000, now=later)
raises("NVD : adresse qui n'est pas l'API 2.0 refusée", af.Invalid, af.nvd_sync, "https://api.exemple.test/cves?x=1", work,
       os.path.join(base4, af.EXPORT_FILE), None, lambda u, d, l: 200, lambda: 3000)

# Synchronisation CERT-FR avec un faux réseau.
BASE = "https://cert.exemple.test/"
def cert_net(lists, details, calls):
    def fetch(url, dest, limit):
        calls.append(url)
        doc = lists[url[len(BASE):]]
        json.dump(doc, open(dest, "w"))
    def many(items, limit):
        codes = {}
        for url, dest in items:
            calls.append(url)
            doc = details.get(url[len(BASE):])
            if doc is None:
                codes[dest] = 404
                continue
            json.dump(doc, open(dest, "w"))
            codes[dest] = 200
        return codes
    return fetch, many
old, recent = day(400), day(3)
lists = {"avis/json/": listing([("CERTFR-2026-AVI-0010", recent + "T10:00:00"), ("CERTFR-2025-AVI-0001", old + "T10:00:00")]),
         "alerte/json/": listing([("CERTFR-2026-ALE-001", day(10) + "T08:00:00")])}
details = {"avis/CERTFR-2026-AVI-0010/json/": detail("CERTFR-2026-AVI-0010", [recent], ["CVE-2026-0001"], [("Acme", "Web")]),
           "alerte/CERTFR-2026-ALE-001/json/": detail("CERTFR-2026-ALE-001", [day(10)], ["CVE-2026-0002"])}
c1 = os.path.join(work, "c1"); os.makedirs(c1)
calls = []
fetch, many = cert_net(lists, details, calls)
d = af.certfr_sync(BASE, work, os.path.join(c1, af.EXPORT_FILE), None, fetch, many, lambda: 3000)
check("CERT-FR : avis récent et alerte lus, avis de plus de 365 jours écarté",
      (d["rows"], d["avis"], d["alertes"], d["open_alerts"], d["fetched"]), (2, 1, 1, 1, 2))
check("CERT-FR : deux listes puis un détail par publication", sorted(u[len(BASE):] for u in calls),
      ["alerte/CERTFR-2026-ALE-001/json/", "alerte/json/", "avis/CERTFR-2026-AVI-0010/json/", "avis/json/"])
c2 = os.path.join(work, "c2"); os.makedirs(c2)
lists["avis/json/"].append(listing([("CERTFR-2026-AVI-0011", recent + "T12:00:00")])[0])
lists["alerte/json/"][0]["last_revision_date"] = day(1) + "T08:00:00"
details["alerte/CERTFR-2026-ALE-001/json/"] = detail("CERTFR-2026-ALE-001", [day(10), day(1)], ["CVE-2026-0002"], closed=day(1))
calls = []
fetch, many = cert_net(lists, details, calls)
d = af.certfr_sync(BASE, work, os.path.join(c2, af.EXPORT_FILE), c1, fetch, many, lambda: 3000)
check("CERT-FR : seul l'avis révisé relu, nouvel avis en échec compté", (d["reused"], d["fetched"], d["failed"], d["open_alerts"]), (1, 1, 1, 0))
check("CERT-FR : export trié, alerte close", [(r["ref"], r.get("closed")) for r in rows(os.path.join(c2, af.EXPORT_FILE))],
      [("CERTFR-2026-ALE-001", day(1)), ("CERTFR-2026-AVI-0010", None)])
lists["avis/json/"] = {"erreur": "x"}
raises("CERT-FR : liste inutilisable refusée", af.Invalid, af.certfr_sync, BASE, work, os.path.join(c2, "x.gz"), c1, *cert_net(lists, details, []), lambda: 3000)
raises("CERT-FR : source sans « / » final refusée", af.Invalid, af.certfr_sync, "https://cert.exemple.test", work, os.path.join(c2, "x.gz"), c1, *cert_net(lists, details, []), lambda: 3000)
PY
while IFS= read -r line; do
	case "$line" in
		"ok   "*) ok "${line#ok   }" ;;
		*) ko "${line#FAIL }" ;;
	esac
done < <(python3 "$TMP/pure.py" 2> "$TMP/pure.err" || echo "FAIL script interrompu : $(tail -1 "$TMP/pure.err")")

# --- Faux serveur HTTPS -----------------------------------------------------------
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b64" -addext "subjectAltName=IP:127.0.0.1" \
	-keyout "$TMP/srv.key" -out "$TMP/srv.pem" 2> /dev/null
CURL=$(command -v curl)
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	exec "$CURL" --cacert "$TMP/srv.pem" --noproxy 127.0.0.1 "\$@"
EOF
chmod 0755 "$STUBS/curl"

# Sert SRV. /nvd/cves/2.0 : page « full-<startIndex> » ou « delta-<startIndex> »
# selon lastModStartDate. Chaque requête (avec sa requête) est notée.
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
	            f.write(self.path + " " + self.headers.get("Accept", "") + "\n")
	        path, _, query = self.path.partition("?")
	        parts = [p for p in urllib.parse.unquote(path).split("/") if p]
	        if not parts or any(p in (".", "..") for p in parts):
	            return self.reply(404)
	        if parts == ["nvd", "cves", "2.0"]:
	            q = urllib.parse.parse_qs(query, keep_blank_values=True)
	            parts = ["nvd", ("delta-" if "lastModStartDate" in q else "full-") + q.get("startIndex", ["0"])[0] + ".json"]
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
export HOST

feed() { # ID FORMAT REF
	jq -cn --arg id "$1" --arg f "$2" --arg ref "$3" '{id: $id, type: "feed", resources: {disk_mb: 1},
		feed: {format: $f, source: {kind: "https", ref: $ref}, export: {format: "jsonl.gz"}}}'
}
CERTFR=$(feed cert-fr certfr-json "https://$HOST/certfr/")
NVD=$(feed nvd-cpe nvd-api "https://$HOST/nvd/cves/2.0")
FEEDS="$T/var/lib/scanoria/feeds"
EXPORT="$T/var/lib/scanoria/feeds-export"

run() {
	R=$(python3 - "$1" <<-'PY' 2> "$TMP/err" || true
		import json, os, sys
		sys.path.insert(0, os.environ["PYLIB"])
		from scanoria import feeds
		from scanoria.common import Fail
		try:
		    feeds.refresh(json.loads(sys.argv[1]), {}, timeout=120)
		    print("OK")
		except Fail as f:
		    print(f.code + " " + f.message)
	PY
	)
}
status() { jq -r "$2" "$FEEDS/.store/$1/status.json"; }
exported() { gzip -dc "$EXPORT/$1.jsonl.gz" | jq -c "$2"; }
sha() { sha256sum "$EXPORT/$1.jsonl.gz" | cut -d' ' -f1; }

# --- cert-fr -------------------------------------------------------------------------
python3 - <<-'PY'
	import json, os, sys
	sys.path.insert(0, os.environ["TMP"])
	from docs import listing, detail, day
	srv = os.path.join(os.environ["TMP"], "srv", "certfr")
	def put(rel, doc):
	    path = os.path.join(srv, rel)
	    os.makedirs(os.path.dirname(path), exist_ok=True)
	    json.dump(doc, open(path, "w"))
	put("avis/json", listing([("CERTFR-2026-AVI-0100", day(2) + "T10:00:00"), ("CERTFR-2026-AVI-0101", day(5) + "T10:00:00")]))
	put("alerte/json", listing([("CERTFR-2026-ALE-010", day(4) + "T08:00:00")]))
	put("avis/CERTFR-2026-AVI-0100/json", detail("CERTFR-2026-AVI-0100", [day(2)], ["CVE-2026-0001", "CVE-2026-0002"], [("Acme", "Serveur Web")]))
	put("avis/CERTFR-2026-AVI-0101/json", detail("CERTFR-2026-AVI-0101", [day(5)], ["CVE-2026-0003"]))
	put("alerte/CERTFR-2026-ALE-010/json", detail("CERTFR-2026-ALE-010", [day(4)], ["CVE-2026-0002"]))
PY
: > "$TMP/requests"
run "$CERTFR"
expect "cert-fr : listes et détails téléchargés" "$R" OK
expect "cert-fr : cinq requêtes, aucune qui cite un composant" "$(cut -d' ' -f1 "$TMP/requests" | sort | tr '\n' ' ')" \
	"/certfr/alerte/CERTFR-2026-ALE-010/json/ /certfr/alerte/json/ /certfr/avis/CERTFR-2026-AVI-0100/json/ /certfr/avis/CERTFR-2026-AVI-0101/json/ /certfr/avis/json/ "
expect "cert-fr : listes demandées en JSON" "$(grep -c ' application/json$' "$TMP/requests")" 2
expect "cert-fr : export publié pour la console, 0640" "$(stat -c %a "$EXPORT/cert-fr.jsonl.gz" 2> /dev/null)" 640
expect "cert-fr : publications exportées" "$(status cert-fr '[.details.rows, .details.avis, .details.alertes, .details.open_alerts] | map(tostring) | join("/")')" 3/2/1/1
expect "cert-fr : CVE et produits de l'avis" "$(exported cert-fr 'select(.ref == "CERTFR-2026-AVI-0100") | [.cves[1], .products[0].vendor, .kind] | join(" ")')" '"CVE-2026-0002 Acme avis"'
: > "$TMP/requests"
run "$CERTFR"
expect "cert-fr : rien de révisé → seules les deux listes" "$R/$(wc -l < "$TMP/requests")/$(status cert-fr '.details.reused')" OK/2/3
sum=$(sha cert-fr)
printf '{"erreur": ' > "$SRV/certfr/avis/json"
run "$CERTFR"
expect "cert-fr : liste illisible refusée, export précédent gardé" "${R%% *}/$(sha cert-fr)" "E_FEED_UNAVAILABLE/$sum"

# --- nvd-cpe -------------------------------------------------------------------------
python3 - <<-'PY'
	import json, os, sys
	sys.path.insert(0, os.environ["TMP"])
	from docs import nvd_item, page, cpe
	srv = os.path.join(os.environ["TMP"], "srv", "nvd")
	os.makedirs(srv, exist_ok=True)
	items = [nvd_item("CVE-2026-%04d" % i, matches=[{"vulnerable": True, "criteria": cpe("acme", "serveur_web"), "versionEndExcluding": "2.%d" % i}]) for i in range(1, 7)]
	json.dump(page(items, 6), open(os.path.join(srv, "full-0.json"), "w"))
	json.dump(page([], 0), open(os.path.join(srv, "delta-0.json"), "w"))
PY
: > "$TMP/requests"
run "$NVD"
expect "nvd-cpe : synchronisation complète en une page" "$R/$(status nvd-cpe '[.details.mode, .details.rows, .details.complete] | map(tostring) | join(" ")')" "OK/incremental 6 true"
expect "nvd-cpe : page complète puis fenêtre incrémentale, sans CPE ni clé" "$(cut -d' ' -f1 "$TMP/requests" | sed -E 's/lastModStartDate=[^&]*&lastModEndDate=[^&]*/DATES/' | tr '\n' ' ')" \
	"/nvd/cves/2.0?resultsPerPage=1000&startIndex=0&noRejected /nvd/cves/2.0?resultsPerPage=1000&startIndex=0&DATES "
expect "nvd-cpe : état de synchronisation gardé dans la base" "$(jq -r .mode "$FEEDS/nvd-cpe/state.json")" incremental
expect "nvd-cpe : critère CPE exporté" "$(exported nvd-cpe 'select(.vuln_id == "CVE-2026-0002") | .m[0] | [.v, .n, .ee] | join(" ")')" '"acme serveur_web 2.2"'
jq -n --slurpfile d <(python3 -c 'import json, os, sys; sys.path.insert(0, os.environ["TMP"]); from docs import nvd_item, page; print(json.dumps(page([nvd_item("CVE-2026-0001", status="Rejected")], 1)))') '$d[0]' > "$SRV/nvd/delta-0.json"
: > "$TMP/requests"
run "$NVD"
expect "nvd-cpe : mise à jour suivante : une seule requête incrémentale" "$R/$(wc -l < "$TMP/requests")/$(grep -c lastModStartDate "$TMP/requests")" OK/1/1
expect "nvd-cpe : CVE rejetée retirée" "$(status nvd-cpe '.details.rows')/$(gzip -dc "$EXPORT/nvd-cpe.jsonl.gz" | grep -c CVE-2026-0001 || true)" 5/0
sum=$(sha nvd-cpe)
rm -f "$SRV/nvd/delta-0.json"
run "$NVD"
expect "nvd-cpe : API injoignable → refus, export précédent gardé" "${R%% *}/$(sha nvd-cpe)" "E_FEED_UNAVAILABLE/$sum"

# Synchronisation complète interrompue (temps écoulé) : ce qui est lu est publié,
# et la mise à jour suivante reprend à la page suivante, sans tout relire.
R=$(python3 - <<-'PY' 2> "$TMP/err" || true
	import json, os, sys, tempfile, gzip
	sys.path.insert(0, os.environ["PYLIB"])
	sys.path.insert(0, os.environ["TMP"])
	from scanoria import advisoryfeeds as af
	from docs import nvd_item, page, cpe
	items = [nvd_item("CVE-2026-%04d" % i, matches=[{"vulnerable": True, "criteria": cpe("acme", "outil")}]) for i in range(1, 4)]
	urls = []
	def fetch(url, dest, limit):
	    urls.append(url.split("?", 1)[1])
	    if "lastModStartDate" in url:
	        doc = page([], 0)
	    elif "startIndex=0&" in url:
	        doc = page(items[:2], 3)
	    else:
	        doc = page(items[2:], 3, 2)
	    json.dump(doc, open(dest, "w"))
	    return 200
	calls = {"n": 0}
	def short():  # assez de temps pour une seule page
	    calls["n"] += 1
	    return 1000 if calls["n"] == 1 else 10
	base = tempfile.mkdtemp(dir=os.environ["TMP"])
	v1, v2, work = (os.path.join(base, d) for d in ("v1", "v2", "work"))
	for d in (v1, v2, work):
	    os.makedirs(d)
	ref = "https://exemple.test/rest/json/cves/2.0"
	d1 = af.nvd_sync(ref, work, os.path.join(v1, af.EXPORT_FILE), None, fetch, short)
	first = list(urls)
	urls.clear()
	d2 = af.nvd_sync(ref, work, os.path.join(v2, af.EXPORT_FILE), v1, fetch, lambda: 1000)
	rows = [json.loads(l)["vuln_id"] for l in gzip.open(os.path.join(v2, af.EXPORT_FILE), "rt")]
	print(" ".join([d1["mode"], str(d1["rows"]), str(d1["next_index"]), str(d1["complete"]), "stopped" if d1.get("stopped") else "-",
	                str(len(first)), urls[0].split("&noRejected")[0], d2["mode"], str(d2["rows"]), str(d2["complete"]), ",".join(rows)]))
	PY
)
expect "nvd-cpe : synchronisation complète interrompue puis reprise à la page suivante" "$R" \
	"full 2 2 False stopped 1 resultsPerPage=1000&startIndex=2 incremental 3 True CVE-2026-0001,CVE-2026-0002,CVE-2026-0003"

# --- Manifestes du dépôt --------------------------------------------------------------
if python3 -c 'import yaml' 2> /dev/null; then
	for spec in "cert-fr certfr-json https://cert.cyber.gouv.fr/ etalab-2.0" \
		"nvd-cpe nvd-api https://services.nvd.nist.gov/rest/json/cves/2.0 LicenseRef-NVD-terms-of-use"; do
		read -r id fmt src lic <<< "$spec"
		M=$(python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "$ROOT/modules/$id/module.yaml")
		expect "modules/$id : feed $fmt exporté, quotidien" "$(jq -r '[.type, .feed.format, .feed.export.format, .feed.schedule] | join(" ")' <<< "$M")" "feed $fmt jsonl.gz daily"
		expect "modules/$id : source publique complète, sans gabarit" "$(jq -r '.feed.source.kind + " " + .feed.source.ref' <<< "$M")" "https $src"
		expect "modules/$id : licence relevée le 2026-12-12, appliance ≥ 1.3.3" "$(jq -r '[.license.spdx, .license.restrictions, .license.verified_at, .requires.appliance] | join(" ")' <<< "$M")" "$lic none 2026-12-12 >=1.3.3"
	done
else
	ko "python3-yaml absent : manifestes non vérifiés"
fi

echo "b64 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
