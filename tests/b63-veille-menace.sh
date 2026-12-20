#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b63 — veille vulnérabilités, sources de la menace réelle, côté helper (1.3.1,
# W2, W4, W7, docs/VEILLE.md), sans root. Mode test (SCANORIA_TEST_ROOT) ; curl
# est le vrai, qui fait confiance à une AC jetable, face à un faux serveur HTTPS
# local qui sert un répertoire.
# Couvre :
# - watchfeeds.py : enregistrement CVE 5.x (publié, rejeté, CVSS de la CNA puis
#   de l'ADP, CVSS 4.0 préféré, CWE de la CNA et de l'ADP, SSVC de la CISA,
#   identifiant différent du nom refusé), choix du vidage complet le plus récent
#   (hôte étranger et nom inattendu écartés), EUVD (correspondance, doublon,
#   vidage KEV en liste ou en objet), Exploit-DB, Metasploit (exploit, audit,
#   rang), Nuclei (lignes JSON, liste, chemin hostile écarté) ;
# - feeds.refresh des feeds cvelist (archive imbriquée « .zip.zip »), euvd
#   (deux vidages), exploitdb, metasploit-meta, nuclei-cves : export publié
#   (0640), lignes attendues, document refusé et export précédent gardé, base
#   qui fond de moitié refusée ;
# - manifestes modules/cvelist, euvd, exploitdb, metasploit-meta, nuclei-cves
#   (feed, export, licence, appliance ≥ 1.3.1, aucune requête par CVE).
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

# Enregistrement CVE 5.x de test (fonction partagée avec le faux serveur).
cat > "$TMP/cverec.py" <<'PY'
def record(cve, state="PUBLISHED", cna_metrics=None, adp=None, cwe=None):
    doc = {"dataType": "CVE_RECORD", "dataVersion": "5.1",
           "cveMetadata": {"cveId": cve, "state": state, "datePublished": "2026-12-01T10:00:00.000Z",
                           "dateUpdated": "2026-12-10T08:00:00.000Z"},
           "containers": {"cna": {"metrics": cna_metrics or [],
                                  "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": c, "lang": "en", "description": c}]} for c in (cwe or [])]}}}
    if state == "REJECTED":
        doc["containers"] = {"cna": {"rejectedReasons": [{"lang": "en", "value": "doublon"}]}}
    if adp:
        doc["containers"]["adp"] = adp
    return doc

def vulnrichment(exploitation="none", automatable="no", impact="partial", cvss=None, cwe=None):
    metrics = [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": exploitation}, {"Automatable": automatable}, {"Technical Impact": impact}]}}}]
    if cvss:
        metrics.insert(0, {"cvssV3_1": {"version": "3.1", "baseScore": cvss, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}})
    a = {"providerMetadata": {"shortName": "CISA-ADP"}, "title": "CISA ADP Vulnrichment", "metrics": metrics}
    if cwe:
        a["problemTypes"] = [{"descriptions": [{"type": "CWE", "cweId": cwe, "lang": "en", "description": cwe}]}]
    return a
PY

# --- Fonctions pures (watchfeeds) --------------------------------------------------
cat > "$TMP/pure.py" <<'PY'
import gzip, json, os, sys, tempfile, zipfile
sys.path.insert(0, os.environ["PYLIB"])
sys.path.insert(0, os.environ["TMP"])
from scanoria import watchfeeds as wf
from cverec import record, vulnrichment

def check(label, got, want):
    print(("ok   %s" if got == want else "FAIL %s (obtenu %r, attendu %r)") % ((label,) if got == want else (label, got, want)))

def raises(label, exc, fn, *a):
    try:
        fn(*a)
        print("FAIL %s (aucune erreur)" % label)
    except exc:
        print("ok   %s" % label)

v4 = {"cvssV4_0": {"version": "4.0", "baseScore": 8.7, "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}
v31 = {"cvssV3_1": {"version": "3.1", "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}
vid, row = wf.cve_record(record("CVE-2026-0001", cna_metrics=[v31, v4], cwe=["CWE-79", "CWE-79", "bad"]), "CVE-2026-0001")
check("CVE : CVSS 4.0 de la CNA préféré", (row["cvss"], row["cvss_version"], row["cvss_by"]), (8.7, "4.0", "cna"))
check("CVE : CWE dédupliquées, invalides écartées", row["cwe"], ["CWE-79"])
check("CVE : dates et état", (row["state"], row["published"], row["updated"]), ("published", "2026-12-01", "2026-12-10"))
vid, row = wf.cve_record(record("CVE-2026-0002", cna_metrics=[{"other": {"type": "unknown", "content": {"other": "critical"}}}],
                                adp=[{"providerMetadata": {"shortName": "CVE"}}, vulnrichment("active", "yes", "total", cvss=9.8, cwe="CWE-502")]), "CVE-2026-0002")
check("CVE : CVSS de l'ADP quand la CNA n'en donne pas", (row["cvss"], row["cvss_by"]), (9.8, "adp"))
check("CVE : SSVC de la CISA", (row["ssvc_exploitation"], row["ssvc_automatable"], row["ssvc_impact"]), ("active", "yes", "total"))
check("CVE : CWE de l'ADP ajoutée", row["cwe"], ["CWE-502"])
vid, row = wf.cve_record(record("CVE-2026-0003", adp=[{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "imminent"}]}}}]}]), "CVE-2026-0003")
check("CVE : valeur SSVC inconnue écartée", "ssvc_exploitation" in row, False)
check("CVE : rejetée", wf.cve_record(record("CVE-2026-0004", state="REJECTED"), "CVE-2026-0004")[1], {"state": "rejected", "updated": "2026-12-10"})
raises("CVE : identifiant différent du nom du fichier refusé", wf.Invalid, wf.cve_record, record("CVE-2026-0005"), "CVE-2026-0006")
raises("CVE : document qui n'est pas un enregistrement refusé", wf.Invalid, wf.cve_record, {"dataType": "X"}, "CVE-2026-0005")
raises("CVE : état inconnu refusé", wf.Invalid, wf.cve_record, record("CVE-2026-0007", state="RESERVED"), "CVE-2026-0007")
check("CVE : note hors bornes ignorée", "cvss" in wf.cve_record(record("CVE-2026-0008", cna_metrics=[{"cvssV3_1": {"baseScore": 11}}]), "CVE-2026-0008")[1], False)

ref = "https://api.exemple.test/repos/CVEProject/cvelistV5/releases?per_page=30"
def asset(host, day, rel="cve_x"):
    name = "%s_all_CVEs_at_midnight.zip.zip" % day
    return {"name": name, "browser_download_url": "https://%s/CVEProject/cvelistV5/releases/download/%s/%s" % (host, rel, name)}
doc = [{"assets": [asset("github.com", "2026-12-11"), {"name": "2026-12-12_delta_CVEs_at_1800Z.zip", "browser_download_url": "https://github.com/CVEProject/cvelistV5/releases/download/r/2026-12-12_delta_CVEs_at_1800Z.zip"}]},
       {"assets": [asset("github.com", "2026-12-12")]},
       {"assets": [asset("autre.exemple.test", "2026-12-13")]},
       {"draft": True, "assets": [asset("github.com", "2026-12-14")]}]
check("vidage CVE : le plus récent de github.com, delta et hôte étranger écartés", wf.pick_baseline(doc, ref),
      ("https://github.com/CVEProject/cvelistV5/releases/download/cve_x/2026-12-12_all_CVEs_at_midnight.zip.zip", "2026-12-12"))
check("vidage CVE : même hôte que la source accepté (miroir)", wf.pick_baseline({"assets": [asset("api.exemple.test", "2026-12-12")]}, ref)[1], "2026-12-12")
raises("vidage CVE : aucun vidage complet refusé", wf.Invalid, wf.pick_baseline, [{"assets": []}], ref)
raises("vidage CVE : autre dépôt refusé", wf.Invalid, wf.pick_baseline, {"assets": [asset("github.com", "2026-12-12")]}, "https://api.exemple.test/repos/autre/depot/releases")
raises("vidage CVE : source qui n'est pas l'API des releases refusée", wf.Invalid, wf.pick_baseline, doc, "https://api.exemple.test/x")

w = tempfile.mkdtemp()
m = os.path.join(w, "map.csv")
open(m, "w").write("euvd_id,cve_id\nEUVD-2026-20,CVE-2026-0001\nEUVD-2026-3,CVE-2026-0001\nEUVD-2026-4,CVE-2026-0002\nmauvais,CVE-2026-0003\n")
k = os.path.join(w, "kev.json")
json.dump([{"cveId": "CVE-2026-0002", "euvdId": "EUVD-2026-4", "dateAdded": "2026-12-05", "sources": ["cisa_kev", "eukev_kev", "Mauvais Nom"]},
           {"cveId": "CVE-2026-0009", "euvdId": "EUVD-2026-9", "dateAdded": "2026-12-06", "sources": ["eukev_kev"]}, {"cveId": "x"}], open(k, "w"))
out = os.path.join(w, "euvd.gz")
det = wf.parse_euvd(m, k, out, 1 << 20)
rows = {r["vuln_id"]: r for r in map(json.loads, gzip.open(out))}
check("EUVD : plus ancien identifiant gardé pour une CVE", rows["CVE-2026-0001"], {"vuln_id": "CVE-2026-0001", "euvd_id": "EUVD-2026-3"})
check("EUVD : exploitée, date et sources (nom invalide écarté)", rows["CVE-2026-0002"],
      {"vuln_id": "CVE-2026-0002", "euvd_id": "EUVD-2026-4", "euvd_exploited": True, "euvd_exploited_added": "2026-12-05", "euvd_sources": ["cisa_kev", "eukev_kev"]})
check("EUVD : identifiant repris du vidage KEV", rows["CVE-2026-0009"]["euvd_id"], "EUVD-2026-9")
check("EUVD : détails", (det["rows"], det["mapped"], det["exploited"], det["skipped"]), (3, 3, 2, 2))
json.dump({"items": [{"cveId": "CVE-2026-0002"}]}, open(k, "w"))
check("EUVD : vidage KEV en objet accepté", wf.parse_euvd(m, k, out, 1 << 20)["exploited"], 1)
json.dump({"total": 3}, open(k, "w"))
raises("EUVD : vidage KEV sans liste refusé", wf.Invalid, wf.parse_euvd, m, k, out, 1 << 20)
open(m, "w").write("id,cve\nEUVD-2026-3,CVE-2026-0001\n")
raises("EUVD : correspondance sans les colonnes attendues refusée", wf.Invalid, wf.parse_euvd, m, k, out, 1 << 20)

e = os.path.join(w, "edb.csv")
open(e, "w").write('id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags\n'
                   '101,exploits/x/101.py,"Produit 1.0 - Injection, ""SQL""",2026-11-02,auteur,webapps,php,,2026-11-02,2026-11-02,1,CVE-2026-0001;OSVDB-1,\n'
                   '102,exploits/x/102.c,Produit 1.1 - RCE,2026-11-01,auteur,remote,linux,80,2026-11-01,2026-11-01,0,CVE-2026-0001;CVE-2026-0002,\n'
                   'abc,exploits/x/abc.c,faux,2026-11-01,auteur,remote,linux,,,,0,CVE-2026-0003,\n'
                   '103,exploits/x/103.c,sans CVE,2026-11-01,auteur,dos,linux,,,,0,OSVDB-9,\n')
out = os.path.join(w, "edb.gz")
det = wf.parse_exploitdb(e, out, 1 << 20)
rows = {r["vuln_id"]: r for r in map(json.loads, gzip.open(out))}
check("Exploit-DB : exploits par CVE, vérifiés, premier, types", rows["CVE-2026-0001"],
      {"vuln_id": "CVE-2026-0001", "edb": 2, "edb_verified": 1, "edb_first": "2026-11-01", "edb_ids": [101, 102], "edb_types": ["remote", "webapps"]})
check("Exploit-DB : identifiant invalide ignoré, entrée sans CVE comptée", (det["rows"], det["entries"], det["skipped"]), (2, 3, 1))
open(e, "w").write("id,codes\n1,CVE-2026-0001\n")
raises("Exploit-DB : index sans les colonnes attendues refusé", wf.Invalid, wf.parse_exploitdb, e, out, 1 << 20)

ms = os.path.join(w, "msf.json")
json.dump({"exploit_a": {"fullname": "exploit/multi/http/a", "type": "exploit", "rank": 600, "references": ["CVE-2026-0001", "URL-https://exemple.test"]},
           "exploit_b": {"fullname": "exploit/linux/b", "type": "exploit", "rank": 300, "references": ["CVE-2026-0001"]},
           "aux_c": {"fullname": "auxiliary/scanner/c", "type": "auxiliary", "rank": 300, "references": ["CVE-2026-0002"]},
           "payload_d": {"fullname": "payload/d", "type": "payload", "references": ["CVE-2026-0003"]},
           "bad": {"fullname": "Exploit/../x", "type": "exploit", "references": ["CVE-2026-0004"]}}, open(ms, "w"))
out = os.path.join(w, "msf.gz")
det = wf.parse_metasploit(ms, out, 1 << 20)
rows = {r["vuln_id"]: r for r in map(json.loads, gzip.open(out))}
check("Metasploit : modules d'exploitation, meilleur rang", rows["CVE-2026-0001"],
      {"vuln_id": "CVE-2026-0001", "msf_exploit": 2, "msf_other": 0, "msf_rank": 600, "msf_modules": ["exploit/linux/b", "exploit/multi/http/a"]})
check("Metasploit : module d'audit compté à part, sans rang", rows["CVE-2026-0002"], {"vuln_id": "CVE-2026-0002", "msf_exploit": 0, "msf_other": 1, "msf_modules": ["auxiliary/scanner/c"]})
check("Metasploit : charge utile et nom hostile écartés", (sorted(rows), det["skipped"]), (["CVE-2026-0001", "CVE-2026-0002"], 1))
json.dump([1, 2], open(ms, "w"))
raises("Metasploit : document qui n'est pas un objet refusé", wf.Invalid, wf.parse_metasploit, ms, out, 1 << 20)

nu = os.path.join(w, "nuclei.json")
open(nu, "w").write('{"ID":"CVE-2026-0001","Info":{"Name":"x"},"file_path":"http/cves/2026/CVE-2026-0001.yaml"}\n'
                    '{"ID":"CVE-2026-0001","file_path":"network/cves/2026/CVE-2026-0001.yaml"}\n'
                    '{"ID":"CVE-2026-0002","file_path":"../../etc/passwd.yaml"}\npas du json\n{"ID":"GHSA-x"}\n')
out = os.path.join(w, "nuclei.gz")
det = wf.parse_nuclei(nu, out, 1 << 20)
rows = {r["vuln_id"]: r for r in map(json.loads, gzip.open(out))}
check("Nuclei : modèles par CVE", rows["CVE-2026-0001"], {"vuln_id": "CVE-2026-0001", "nuclei": 2, "nuclei_templates": ["http/cves/2026/CVE-2026-0001.yaml", "network/cves/2026/CVE-2026-0001.yaml"]})
check("Nuclei : chemin hostile écarté, lignes illisibles comptées", (rows["CVE-2026-0002"]["nuclei_templates"], det["skipped"]), ([], 2))
json.dump([{"ID": "CVE-2026-0003", "file_path": "http/cves/2026/CVE-2026-0003.yaml"}], open(nu, "w"))
check("Nuclei : liste JSON acceptée", wf.parse_nuclei(nu, out, 1 << 20)["rows"], 1)
open(nu, "w").write('{"ID":"GHSA-x"}\n')
raises("Nuclei : aucun modèle lié à une CVE refusé", wf.Invalid, wf.parse_nuclei, nu, out, 1 << 20)

open(e, "w").write('id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags\n'
                   '\u00b2,exploits/x/s.c,chiffre exposant,2026-11-01,auteur,remote,linux,,,,0,CVE-2026-0005,\n'
                   '104,exploits/x/104.c,ok,2026-11-01,auteur,remote,linux,,,,0,CVE-2026-0006,\n')
det = wf.parse_exploitdb(e, out, 1 << 20)
check("Exploit-DB : identifiant en chiffre non ASCII ignoré", (det["rows"], det["skipped"]), (1, 1))

cz = os.path.join(w, "cves.zip")
with zipfile.ZipFile(cz, "w", zipfile.ZIP_DEFLATED) as z:
    for n in range(1, 4):
        cve = "CVE-2026-%04d" % n
        z.writestr("cvelistV5-main/cves/2026/0xxx/%s.json" % cve, json.dumps(record(cve)))
    big = record("CVE-2026-0009")
    big["containers"]["cna"]["problemTypes"] = [{"descriptions": [{"type": "CWE", "cweId": "CWE-%d" % i, "lang": "en"} for i in range(1, 6)]}]
    z.writestr("cvelistV5-main/cves/2026/0xxx/CVE-2026-0009.json", json.dumps(big))
calls = []
det = wf.parse_cvelist_zip(cz, os.path.join(w, "cve.gz"), w, check=lambda: calls.append(1))
check("vidage CVE : délai contrôlé pendant la lecture", (det["rows"], len(calls)), (4, 1))
saved = wf.MAX_INFLATED
wf.MAX_INFLATED = 100
raises("vidage CVE : décompression au-delà du budget refusée", wf.Invalid, wf.parse_cvelist_zip, cz, os.path.join(w, "cve.gz"), w)
wf.MAX_INFLATED = saved
saved = wf.MAX_LINE
wf.MAX_LINE = 120
det = wf.parse_cvelist_zip(cz, os.path.join(w, "cve.gz"), w)
check("vidage CVE : ligne trop longue ignorée, jamais publiée", (det["rows"], det["skipped"]), (3, 1))
wf.MAX_LINE = saved
def stop():
    raise RuntimeError("délai")
raises("vidage CVE : délai dépassé arrête la lecture", RuntimeError, wf.parse_cvelist_zip, cz, os.path.join(w, "cve.gz"), w, stop)
PY
while IFS= read -r line; do
	case "$line" in
		"ok   "*) ok "${line#ok   }" ;;
		*) ko "${line#FAIL }" ;;
	esac
done < <(python3 "$TMP/pure.py" 2> "$TMP/pure.err" || echo "FAIL script interrompu : $(tail -1 "$TMP/pure.err")")

# --- Faux serveur HTTPS -----------------------------------------------------------
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b63" -addext "subjectAltName=IP:127.0.0.1" \
	-keyout "$TMP/srv.key" -out "$TMP/srv.pem" 2> /dev/null
CURL=$(command -v curl)
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	exec "$CURL" --cacert "$TMP/srv.pem" --noproxy 127.0.0.1 "\$@"
EOF
chmod 0755 "$STUBS/curl"

# Sert SRV (chemin sans la requête, « . » et « .. » refusés) ; chaque requête est
# notée dans TMP/requests.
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
export HOST

feed() { # ID FORMAT REF
	jq -cn --arg id "$1" --arg f "$2" --arg ref "$3" '{id: $id, type: "feed", resources: {disk_mb: 1},
		feed: {format: $f, source: {kind: "https", ref: $ref}, export: {format: "jsonl.gz"}}}'
}
CVELIST=$(feed cvelist cvelist-zip "https://$HOST/repos/CVEProject/cvelistV5/releases?per_page=30")
EUVD=$(feed euvd euvd-dumps "https://$HOST/euvd/api/")
EDB=$(feed exploitdb exploitdb-csv "https://$HOST/edb/files_exploits.csv")
MSF=$(feed metasploit-meta msf-json "https://$HOST/msf/modules_metadata_base.json")
NUC=$(feed nuclei-cves nuclei-cves "https://$HOST/nuclei/cves.json")
FEEDS="$T/var/lib/scanoria/feeds"
EXPORT="$T/var/lib/scanoria/feeds-export"

# run MANIFESTE : « OK » ou code Fail et message dans $R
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

# --- cvelist -------------------------------------------------------------------------
# cvezip JOUR NOMBRE : vidage imbriqué (« .zip.zip ») de NOMBRE CVE publiées, une
# rejetée et un fichier hors liste, plus la liste des releases qui le cite.
cvezip() {
	python3 - "$1" "$2" <<-'PY'
		import json, os, sys, zipfile
		sys.path.insert(0, os.environ["TMP"])
		from cverec import record, vulnrichment
		day, n = sys.argv[1], int(sys.argv[2])
		srv = os.path.join(os.environ["TMP"], "srv")
		rel = os.path.join(srv, "CVEProject/cvelistV5/releases/download/cve_%s_0000Z" % day)
		os.makedirs(rel, exist_ok=True)
		inner = os.path.join(os.environ["TMP"], "inner.zip")
		with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
		    for i in range(1, n + 1):
		        cve = "CVE-2026-%04d" % i
		        doc = record(cve, cna_metrics=[{"cvssV3_1": {"baseScore": 5.0 + i % 5}}], cwe=["CWE-79"],
		                     adp=[vulnrichment("active" if i == 1 else "poc", "yes")])
		        z.writestr("cvelistV5-main/cves/2026/0xxx/%s.json" % cve, json.dumps(doc))
		    z.writestr("cvelistV5-main/cves/2026/9xxx/CVE-2026-9999.json", json.dumps(record("CVE-2026-9999", state="REJECTED")))
		    z.writestr("cvelistV5-main/cves/2026/9xxx/CVE-2026-9998.json", json.dumps(record("CVE-2026-0001")))
		    z.writestr("cvelistV5-main/cves/deltaLog.json", "[]")
		name = "%s_all_CVEs_at_midnight.zip.zip" % day
		with zipfile.ZipFile(os.path.join(rel, name), "w") as z:
		    z.write(inner, "%s_all_CVEs_at_midnight.zip" % day)
		url = "https://%s/CVEProject/cvelistV5/releases/download/cve_%s_0000Z/%s" % (os.environ["HOST"], day, name)
		lst = os.path.join(srv, "repos/CVEProject/cvelistV5")
		os.makedirs(lst, exist_ok=True)
		json.dump([{"tag_name": "cve_%s_1800Z" % day, "assets": [{"name": "%s_delta_CVEs_at_1800Z.zip" % day, "browser_download_url": url + ".delta"}]},
		           {"tag_name": "cve_%s_0000Z" % day, "assets": [{"name": name, "browser_download_url": url}]}],
		          open(os.path.join(lst, "releases"), "w"))
	PY
}
cvezip 2026-12-12 6
: > "$TMP/requests"
run "$CVELIST"
expect "cvelist : vidage imbriqué téléchargé et lu" "$R" OK
expect "cvelist : liste des releases puis un seul vidage, aucune requête par CVE" "$(sed 's/?.*//' "$TMP/requests" | tr '\n' ' ')" \
	"/repos/CVEProject/cvelistV5/releases /CVEProject/cvelistV5/releases/download/cve_2026-12-12_0000Z/2026-12-12_all_CVEs_at_midnight.zip.zip "
expect "cvelist : export publié pour la console, 0640" "$(stat -c %a "$EXPORT/cvelist.jsonl.gz" 2> /dev/null)" 640
expect "cvelist : CVE publiées et rejetée, doublon mal nommé ignoré" "$(status cvelist '[.details.rows, .details.published, .details.rejected, .details.skipped, .details.baseline] | map(tostring) | join("/")')" "7/6/1/1/2026-12-12"
expect "cvelist : ligne normalisée (CVSS, CWE, SSVC)" "$(exported cvelist 'select(.vuln_id == "CVE-2026-0001") | [(.cvss * 10 | floor), .cvss_by, .cwe[0], .ssvc_exploitation, .ssvc_automatable] | map(tostring) | join(" ")')" '"60 cna CWE-79 active yes"'
expect "cvelist : CVE rejetée exportée" "$(exported cvelist 'select(.vuln_id == "CVE-2026-9999") | .state')" '"rejected"'
expect "cvelist : base active sans l'archive" "$(find "$FEEDS/cvelist/" -name '*.zip' | wc -l)" 0
sum=$(sha cvelist)
cvezip 2026-12-13 2
run "$CVELIST"
expect "cvelist : base qui fond de moitié refusée" "${R%% *}/$(grep -c 'instead of' <<< "$R")" E_FEED_UNAVAILABLE/1
expect "cvelist : export précédent intact" "$(sha cvelist)" "$sum"
printf '{"message": "API rate limit exceeded"}' > "$SRV/repos/CVEProject/cvelistV5/releases"
run "$CVELIST"
expect "cvelist : liste sans vidage complet refusée" "${R%% *}/$(grep -c 'no complete CVE list' <<< "$R")" E_FEED_UNAVAILABLE/1

# --- euvd ----------------------------------------------------------------------------
mkdir -p "$SRV/euvd/api/dump" "$SRV/euvd/api/kev"
{ echo "euvd_id,cve_id"; for i in $(seq 1 6); do printf 'EUVD-2026-%d,CVE-2026-%04d\n' "$((100 + i))" "$i"; done; } > "$SRV/euvd/api/dump/cve-euvd-mapping"
jq -cn '[{cveId: "CVE-2026-0001", euvdId: "EUVD-2026-101", dateAdded: "2026-12-05", sources: ["cisa_kev", "eukev_kev"]}]' > "$SRV/euvd/api/kev/dump"
: > "$TMP/requests"
run "$EUVD"
expect "euvd : deux vidages téléchargés" "$R/$(tr '\n' ' ' < "$TMP/requests")" "OK//euvd/api/dump/cve-euvd-mapping /euvd/api/kev/dump "
expect "euvd : identifiants et drapeau exploité exportés" "$(exported euvd 'select(.vuln_id == "CVE-2026-0001") | [.euvd_id, .euvd_exploited, .euvd_exploited_added] | map(tostring) | join(" ")')" '"EUVD-2026-101 true 2026-12-05"'
expect "euvd : détails" "$(status euvd '[.details.rows, .details.mapped, .details.exploited] | map(tostring) | join("/")')" 6/6/1
sum=$(sha euvd)
rm -f "$SRV/euvd/api/kev/dump"
run "$EUVD"
expect "euvd : vidage KEV absent → refus, export précédent gardé" "${R%% *}/$(grep -c 'HTTP 404' <<< "$R")/$(sha euvd)" "E_FEED_UNAVAILABLE/1/$sum"

# --- exploitdb, metasploit-meta, nuclei-cves ------------------------------------------
mkdir -p "$SRV/edb" "$SRV/msf" "$SRV/nuclei"
{ echo "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags"
	for i in $(seq 1 6); do printf '%d,exploits/x/%d.py,Produit %d - RCE,2026-11-0%d,auteur,remote,linux,,,,1,CVE-2026-%04d,\n' "$i" "$i" "$i" "$i" "$i"; done; } > "$SRV/edb/files_exploits.csv"
run "$EDB"
expect "exploitdb : index lu, une ligne par CVE" "$R/$(gzip -dc "$EXPORT/exploitdb.jsonl.gz" | wc -l)/$(exported exploitdb 'select(.vuln_id == "CVE-2026-0002") | .edb_ids[0]')" OK/6/2
jq -cn '{a: {fullname: "exploit/multi/http/a", type: "exploit", rank: 600, references: ["CVE-2026-0001"]},
	b: {fullname: "auxiliary/scanner/b", type: "auxiliary", rank: 300, references: ["CVE-2026-0002"]}}' > "$SRV/msf/modules_metadata_base.json"
run "$MSF"
expect "metasploit-meta : modules par CVE" "$R/$(exported metasploit-meta 'select(.vuln_id == "CVE-2026-0001") | [.msf_exploit, .msf_rank] | map(tostring) | join(" ")')" 'OK/"1 600"'
for i in 1 2 3; do printf '{"ID":"CVE-2026-%04d","file_path":"http/cves/2026/CVE-2026-%04d.yaml"}\n' "$i" "$i"; done > "$SRV/nuclei/cves.json"
run "$NUC"
expect "nuclei-cves : modèles par CVE" "$R/$(gzip -dc "$EXPORT/nuclei-cves.jsonl.gz" | wc -l)" OK/3
sum=$(sha nuclei-cves)
printf '[1, 2' > "$SRV/nuclei/cves.json"
run "$NUC"
expect "nuclei-cves : liste illisible refusée, export précédent gardé" "${R%% *}/$(sha nuclei-cves)" "E_FEED_UNAVAILABLE/$sum"

# --- Manifestes du dépôt --------------------------------------------------------------
if python3 -c 'import yaml' 2> /dev/null; then
	for spec in "cvelist cvelist-zip https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=30" \
		"euvd euvd-dumps https://euvdservices.enisa.europa.eu/api/" \
		"exploitdb exploitdb-csv https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv" \
		"metasploit-meta msf-json https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json" \
		"nuclei-cves nuclei-cves https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"; do
		read -r id fmt src <<< "$spec"
		M=$(python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "$ROOT/modules/$id/module.yaml")
		expect "modules/$id : feed $fmt exporté, quotidien" "$(jq -r '[.type, .feed.format, .feed.export.format, .feed.schedule] | join(" ")' <<< "$M")" "feed $fmt jsonl.gz daily"
		expect "modules/$id : source complète, sans gabarit par CVE" "$(jq -r '.feed.source.kind + " " + .feed.source.ref' <<< "$M")" "https $src"
		expect "modules/$id : licence relevée le 2026-12-12, appliance ≥ 1.3.1" "$(jq -r '[.license.restrictions, .license.verified_at, .requires.appliance] | join(" ")' <<< "$M")" "none 2026-12-12 >=1.3.1"
	done
else
	ko "python3-yaml absent : manifestes non vérifiés"
fi

echo "b63 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
