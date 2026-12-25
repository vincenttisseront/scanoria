#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b73-tls — module sslyze (1.6.11, T8), sans root, sans conteneur ni Internet :
# jugement des faits TLS (versions, chiffrements, failles, certificat), contrôle
# non abouti jamais présenté comme bon, enveloppe face à une application locale
# avec une lecture simulée, puis vraie lecture si SSLyze est installé
# (SCANORIA_SSLYZE_PYTHON ; en CI, b46-live le lance dans son image).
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
import datetime, http.server, json, os, sys, threading
lib, tmp, root = sys.argv[1:4]
sys.path[:0] = [lib + "/scan-tools/dast", lib + "/py"]
import dast_run, tls_check as t
from scanoria import dastsession

def check(label, cond, got=None):
    print(("ok " if cond else "ko ") + label + ("" if cond or got is None else " (obtenu %r)" % (got,)))

NOW = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
day = lambda n: (NOW + datetime.timedelta(days=n)).isoformat()
def cert(**o):
    return dict({"subject": "portail.exemple.test", "issuer": "AC exemple", "names": ["portail.exemple.test"], "names_total": 1, "not_before": day(-30), "not_after": day(60),
                 "key": "EC", "bits": 256, "signature": "sha256", "sha1_chain": False, "self_signed": False, "trusted": True, "chain": []}, **o)
def facts(certs=None, old=(), ciphers=(), flaws=None):
    p = {k: k in old or k in ("TLS 1.2", "TLS 1.3") for k in t.PROTOCOLS}
    return {"protocols": p, "ciphers": [["TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", False], *ciphers], "flaws": dict({f: False for f in t.FLAWS}, **(flaws or {})),
            "certificates": [cert()] if certs is None else certs}
def rules(f, host="portail.exemple.test"):
    return [k for k, _ in t.judge(f, host, NOW)[1]]

check("serveur sain : aucun résultat", rules(facts()) == [], rules(facts()))
check("versions anciennes réunies en un résultat", t.judge(facts(old=("SSL 3.0", "TLS 1.0")), "portail.exemple.test", NOW)[1] == [("old-protocol", "SSL 3.0, TLS 1.0")])
bad = [["TLS 1.2", n, a] for n, a in (("TLS_RSA_WITH_RC4_128_SHA", False), ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", False), ("TLS_RSA_WITH_NULL_SHA256", False), ("TLS_DH_anon_WITH_AES_128_CBC_SHA", True))]
check("chiffrements faibles reconnus", len(t.judge(facts(ciphers=bad), "portail.exemple.test", NOW)[0]["weak_ciphers"]) == 4)
check("chiffrements courants non signalés", not any(t.weak(n, False) for n in ("TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")))
check("failles connues signalées", rules(facts(flaws={"heartbleed": True, "robot": True})) == ["heartbleed", "robot"])
rep, found = t.judge(facts(flaws={"heartbleed": None}), "portail.exemple.test", NOW)
check("contrôle non abouti : ni résultat ni « absent »", found == [] and rep["flaws"][0] == {"id": "heartbleed", "found": None})
check("certificat expiré, pas encore valable", rules(facts([cert(not_after=day(-1))])) == ["certificate-expired"] and rules(facts([cert(not_before=day(1))])) == ["certificate-expired"])
check("bientôt expiré : 30 jours, pas 31", rules(facts([cert(not_after=day(30))])) == ["certificate-expiring"] and rules(facts([cert(not_after=day(31))])) == [])
inter = {"subject": "AC intermédiaire", "not_after": day(5), "self_signed": False}
rep, found = t.judge(facts([cert(chain=[inter])]), "portail.exemple.test", NOW)
check("certificat intermédiaire qui expire avant : c'est lui qui compte", rep["certificate"]["expires_for"] == "AC intermédiaire" and found[0][0] == "certificate-expiring")
check("racine reçue et périmée : sans effet", rules(facts([cert(chain=[dict(inter, self_signed=True, not_after=day(-9))])])) == [])
names = lambda *n: cert(names=list(n))
check("nom couvert : exact, joker d'un seul niveau, adresse", t.covers(["*.exemple.test"], "portail.exemple.test") and not t.covers(["*.exemple.test"], "a.b.exemple.test")
      and not t.covers(["*.exemple.test"], "exemple.test") and t.covers(["192.0.2.10"], "192.0.2.10") and not t.covers(["*.2.10"], "192.0.2.10"))
check("nom non couvert signalé", rules(facts([names("autre.exemple.test")])) == ["certificate-name"])
check("clé et signature faibles, autosigné", rules(facts([cert(key="RSA", bits=1024, self_signed=True)])) == ["certificate-self-signed", "certificate-weak"] and rules(facts([cert(sha1_chain=True)])) == ["certificate-weak"])
check("autorité privée : montrée, jamais un défaut", rules(facts([cert(trusted=False)])) == [])
rep, _ = t.judge(facts([cert(), cert(key="RSA", bits=2048, not_after=day(3))]), "portail.exemple.test", NOW)
check("deux certificats : la plus proche échéance est montrée", rep["certificate"]["key"] == "RSA")
check("gravités au plus « medium »", {r[0] for r in t.RULES.values()} == {"medium", "low"})
a, b = (t.to_sarif(t.judge(facts([cert(not_after=day(n))]), "portail.exemple.test", NOW)[1], "https://portail.exemple.test/")["runs"][0]["results"][0]["partialFingerprints"] for n in (10, 9))
check("empreinte stable d'un jour à l'autre", a == b)

# --- Enveloppe ---------------------------------------------------------------------------------------
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
os.makedirs(tmp + "/out"); dast_run.OUT_DIR = tmp + "/out"
os.environ.update(SCANORIA_DAST_URL="http://127.0.0.1:%d/" % srv.server_address[1], SCANORIA_DAST_KIND="permanent")
rc = t.main(["--out=" + tmp + "/out/http.sarif"])
run = json.load(open(tmp + "/out/http.sarif"))["runs"][0]
check("application en http : signalée, SSLyze jamais lancé", rc == 0 and [r["ruleId"] for r in run["results"]] == ["sslyze/no-https"] and run["properties"]["scanoria"]["online"]["tls"] == {"https": False})
class Fake:
    scheme, pace_kind, conclusive, state, reason, probes, refused, stopped = "https", "production", True, "reached", None, 1, 0, threading.Event()
    preflight = start = finish = lambda self: True
    report = lambda self, **k: {"state": "reached"}
dast_run.new_guard = lambda url, auth: Fake()
asked = []
rc = t.run(tmp + "/out/tls.sarif", read=lambda h, p, recette, stopped: asked.append((h, recette)) or facts(old=("TLS 1.0",)), now=NOW)
run = json.load(open(tmp + "/out/tls.sarif"))["runs"][0]
check("lecture transmise, renégociation seulement en recette", rc == 0 and asked == [("127.0.0.1", False)] and [r["ruleId"] for r in run["results"]] == ["sslyze/old-protocol", "sslyze/certificate-name"])
check("aucune connexion TLS aboutie : échec, jamais « sain »", t.run(tmp + "/out/x.sarif", read=lambda *a: None, now=NOW) == dast_run.RC_TOOL and not os.path.exists(tmp + "/out/x.sarif"))
Fake.stopped.set()
t.run(tmp + "/out/arret.sarif", read=lambda *a: None, now=NOW)
check("arrêt par la garde avant toute lecture : aucun relevé inventé", "online" not in json.load(open(tmp + "/out/arret.sarif"))["runs"][0]["properties"]["scanoria"])
os.environ["SCANORIA_DAST_URL"] = "https://127.0.0.1/"
t.run = lambda out: 1 / 0
check("erreur inattendue : code d'échec", t.main(["--out=" + tmp + "/out/y.sarif"]) == dast_run.RC_TOOL)
check("compte de test : jamais utilisé ici", not dastsession.wanted({"dast": {"login": {"username": "u", "password": "p", "path": "/", "marker": "abc"}}}, {"id": "sslyze", "scan": {"network": "target"}}))
PYEOF

# --- Vraie lecture ----------------------------------------------------------------------------------------
if [[ -n "${SCANORIA_SSLYZE_PYTHON:-}" ]]; then
	openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=scanoria-dast-testbed -addext "subjectAltName=IP:127.0.0.1" -keyout "$TMP/k.pem" -out "$TMP/c.pem" 2> /dev/null
	openssl s_server -accept 127.0.0.1:19443 -key "$TMP/k.pem" -cert "$TMP/c.pem" -www -quiet > /dev/null 2>&1 &
	PID=$!
	trap 'kill "$PID" 2> /dev/null; rm -rf "$TMP"' EXIT
	sleep 1
	if SCANORIA_DAST_URL=https://127.0.0.1:19443/ SCANORIA_DAST_KIND=ephemeral "$SCANORIA_SSLYZE_PYTHON" -B -W ignore - "$LIB" "$TMP" 2> /dev/null << 'PYEOF'
import sys
sys.path.insert(0, sys.argv[1] + "/scan-tools/dast")
import dast_run, tls_check
dast_run.OUT_DIR = sys.argv[2]
sys.exit(tls_check.main(["--out=" + sys.argv[2] + "/vrai.sarif"]))
PYEOF
	then ok "vraie lecture SSLyze"; else ko "vraie lecture SSLyze"; fi
	[[ -n "${RECORD:-}" ]] && sed 's/127\.0\.0\.1:19443/192.0.2.10:8443/g; s/127\.0\.0\.1/192.0.2.10/g' "$TMP/vrai.sarif" | jq . > "$ROOT/modules/sslyze/tests/recorded.sarif"
	if [[ "$(jq -c '[.runs[0].results[].ruleId]' "$TMP/vrai.sarif")" == '["sslyze/certificate-expiring","sslyze/certificate-self-signed"]' ]]; then ok "vraie lecture : résultats du banc d'essai"; else ko "vraie lecture : résultats du banc d'essai"; fi
fi

PASS=$(grep -c + "$TMP/tally" || true)
FAIL=$(grep -c -- - "$TMP/tally" || true)
printf '\nb73 : %s réussis, %s échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
