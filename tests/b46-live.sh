#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b46-live — DAST sur cibles autorisées (0.10, chantier A, § 6.5, contrats 49
# et 50) avec le vrai podman et le vrai nftables (job CI dast-live, machine
# de test root jetable), confiné comme sur l'appliance :
#   1. application cible dans un espace de noms réseau distinct, comme un
#      serveur de recette de l'entreprise : 203.0.113.10:8443 (HTTPS, site du
#      banc d'essai, journal des requêtes), leurres sur 203.0.113.11:8443 et
#      203.0.113.10:9443, adresse 203.0.113.12 sans service ;
#   2. images : zap épinglée par empreinte (podman pull), nuclei construite
#      depuis modules/nuclei/image (binaire vérifié par son sha256) ; version
#      de l'outil égale au manifeste ; base nuclei-templates téléchargée par
#      le code même de l'appliance (feeds.py, empreinte Git de l'arbre) ;
#   3. banc d'essai de l'installation (F12) par le code même du helper ;
#   4. resolve-dast-target du vrai helper (vraies adresses de la machine) :
#      cible épinglée, adresse de l'appliance refusée ;
#   5. réseau « target » : une sonde dans les conditions d'un module DAST
#      (dastnet.Lease) joint la cible et rien d'autre (autre port, autre
#      adresse, l'appliance, Internet) ; triplets nftables et réseau retirés ;
#   6. analyses par le vrai runner : ZAP et Nuclei passifs avec
#      authentification par en-tête (reçue par la cible, jamais recopiée),
#      SARIF valide, attentes du banc trouvées, aucune requête qui modifie ;
#      mode actif refusé sans confirmation (aucune requête envoyée) ; cible
#      injoignable → E_DAST_UNREACHABLE (infra) ; tâche sans cible → skipped ;
#   7. nettoyage vérifié : aucun triplet, aucun réseau DAST laissé.
# Les SARIF obtenus sont affichés (base64 de gzip) pour tests/recorded.sarif.
# Dépendances : bash, python3, python3-yaml, python3-jsonschema, jq, curl,
# openssl, zstd, tar, gzip, iproute2, nft, podman (root).

# shellcheck disable=SC2015,SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

[[ "$(id -u)" -eq 0 ]] || { echo "b46-live : root requis (podman et nftables réels)" >&2; exit 2; }
for t in python3 jq curl openssl podman nft ip tar zstd gzip base64; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUNNER="$ROOT/src/rootfs/usr/sbin/scanoria-runner"
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
PY="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
NS=scanoria-b46
VETH=scb46h
read -r -a MODS <<< "${B46_MODULES:-zap online-check sslyze web-scripts roles-check schemathesis nuclei}"
# Options de construction en plus (poste de développement derrière un mandataire, par exemple) ; vide en CI.
read -r -a BUILD_OPTS <<< "${B46_BUILD_OPTS:-}"

cleanup() {
	set +e
	[[ -f "$TMP/servers.pid" ]] && kill "$(cat "$TMP/servers.pid")" 2> /dev/null
	ip netns del "$NS" 2> /dev/null
	ip link del "$VETH" 2> /dev/null
	for n in $(podman network ls --format '{{.Name}}' 2> /dev/null | grep '^scanoria-dast-'); do podman network rm --force "$n" > /dev/null 2>&1; done
	nft delete table inet scanoria_dast 2> /dev/null
	[[ -n "${B46_KEEP:-}" ]] && echo "b46-live : dossier gardé $TMP" || rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
yq() { python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }

# Schéma SARIF 2.1.0 officiel (OASIS), épinglé par commit et empreinte (comme b31-live).
SARIF_COMMIT=1742a253eb654bf8a4ed7c60eaef7412b2c23553
SARIF_SHA256=c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e
curl --proto '=https' --tlsv1.2 -fsSL --retry 7 --retry-max-time 300 -o "$TMP/sarif-schema.json" \
	"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/$SARIF_COMMIT/sarif-2.1/schema/sarif-schema-2.1.0.json"
echo "$SARIF_SHA256  $TMP/sarif-schema.json" | sha256sum --check --strict --quiet

# --- Appliance de test : racine préfixée, podman, nftables et ip réels ---------------------
T="$TMP/root"
STUBS="$TMP/stubs"
SCANS="$T/var/lib/scanoria/scans"
mkdir -p "$T/var/lib/scanoria/modules" "$T/var/lib/scanoria/uploads" "$T/run/scanoria" "$T/proc" "$T/etc/ssl/certs" "$T/etc/scanoria" \
	"$T/usr/lib/scanoria" "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/opt/scanoria/current" "$STUBS" "$TMP/rows"
echo 0.10.0 > "$T/opt/scanoria/current/VERSION"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
cp /proc/meminfo "$T/proc/meminfo"
grep '^processor' /proc/cpuinfo > "$T/proc/cpuinfo"
cp -R "$ROOT/src/rootfs/usr/lib/scanoria/scan-tools" "$T/usr/lib/scanoria/"
chmod -R a+rX,go-w "$T/usr"
for t in podman zstd nft ip openssl curl; do ln -s "$(command -v "$t")" "$STUBS/$t"; done
printf '#!/bin/sh\nexit 0\n' > "$STUBS/systemctl"
# runuser : psql sert la ligne dast_targets de la cible demandée ($TMP/rows/<id>.json).
cat > "$STUBS/runuser" <<'EOF'
#!/bin/bash
if [[ " $* " == *" -d scanoria "* ]]; then
	in=$(cat)
	id=$(grep -o "set target '[0-9a-f-]*'" <<< "$in" | head -n 1 | cut -d"'" -f2)
	if grep -q json_build_object <<< "$in" && [[ -n "$id" ]]; then cat "@ROWS@/$id.json" 2> /dev/null; fi
fi
exit 0
EOF
sed -i "s|@ROWS@|$TMP/rows|" "$STUBS/runuser"
chmod 0755 "$STUBS/systemctl" "$STUBS/runuser"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
unset SCANORIA_TEST_DAST_REACHABLE SCANORIA_TEST_NOW

# --- 1. Application cible, hors de l'appliance ---------------------------------------------
# Espace de noms réseau distinct relié par une paire veth : les paquets des
# conteneurs DAST y vont par la chaîne forward, comme vers un serveur de recette.
ip netns add "$NS"
ip link add "$VETH" type veth peer name eth0 netns "$NS"
ip addr add 203.0.113.1/24 dev "$VETH"
ip link set "$VETH" up
for a in 203.0.113.10 203.0.113.11 203.0.113.12; do ip -n "$NS" addr add "$a/24" dev eth0; done
ip -n "$NS" link set lo up
ip -n "$NS" link set eth0 up
ip -n "$NS" route add default via 203.0.113.1
mkdir -p "$TMP/target"
cp -R "$ROOT/modules/zap/testbed/site" "$TMP/target/site"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=recette.exemple.test \
	-addext "subjectAltName=IP:203.0.113.10,IP:203.0.113.11" -keyout "$TMP/target/key.pem" -out "$TMP/target/cert.pem" > /dev/null 2>&1
COOKIE="session=$(openssl rand -hex 16)"
printf '%s' "$COOKIE" > "$TMP/target/expected-cookie"
cat > "$TMP/target/serve.py" <<'EOF'
import http.server, json, os, socket, ssl, sys, threading
base = sys.argv[1]
want = open(os.path.join(base, "expected-cookie")).read()
lock = threading.Lock()

def log(rec):
    with lock, open(os.path.join(base, "requests.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")

class Site(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=os.path.join(base, "site"), **kw)
    def log_message(self, *a):
        return
    def _rec(self):
        log({"server": "%s:%d" % self.server.server_address[:2], "method": self.command, "path": self.path[:200],
             "auth": want in (self.headers.get("Cookie") or ""), "cookie": "Cookie" in self.headers})
    def do_GET(self):
        self._rec(); super().do_GET()
    def do_HEAD(self):
        self._rec(); super().do_HEAD()
    def _other(self):
        self._rec(); self.send_error(405)
    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _other

class Decoy(socket.socket):
    pass

def decoy(addr, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, port)); s.listen(16)
    while True:
        c, peer = s.accept()
        log({"server": "%s:%d" % (addr, port), "decoy": True, "peer": peer[0]}); c.close()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(base, "cert.pem"), os.path.join(base, "key.pem"))
class Server(http.server.ThreadingHTTPServer):
    # Poignée de main TLS dans le fil de chaque connexion, comme un vrai serveur : un client lent
    # ne bloque pas les autres (Nuclei ouvre jusqu'à 10 connexions à la fois).
    daemon_threads = True
    request_queue_size = 128
    def get_request(self):
        sock, addr = self.socket.accept()
        return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr
    def handle_error(self, request, client_address):
        return

srv = Server(("203.0.113.10", 8443), Site)
for a, p in (("203.0.113.11", 8443), ("203.0.113.10", 9443)):
    threading.Thread(target=decoy, args=(a, p), daemon=True).start()
open(os.path.join(base, "ready"), "w").close()
srv.serve_forever()
EOF
: > "$TMP/target/requests.jsonl"
ip netns exec "$NS" python3 -I "$TMP/target/serve.py" "$TMP/target" > "$TMP/target/serve.log" 2>&1 &
echo $! > "$TMP/servers.pid"
for _ in $(seq 1 100); do [[ -f "$TMP/target/ready" ]] && break; sleep 0.2; done
code=$(ip netns exec "$NS" curl -sk -m 5 --noproxy '*' -o /dev/null -w '%{http_code}' https://203.0.113.10:8443/ 2> "$TMP/curl.err" || true)
expect "application cible en service (203.0.113.10:8443)" "$code" 200
[[ "$code" == 200 ]] || { cat "$TMP/curl.err" "$TMP/target/serve.log"; ip -br addr; ip route get 203.0.113.10; }
: > "$TMP/target/requests.jsonl"
reqs() { jq -c "select(${1:-true})" "$TMP/target/requests.jsonl" | wc -l; }

# --- 2. Images et base ---------------------------------------------------------------------
declare -A IMG
for id in "${MODS[@]}"; do
	yq "$ROOT/modules/$id/module.yaml" > "$TMP/$id.json"
	if [[ "$(jq -r '.image_pending // false' "$TMP/$id.json")" == true ]]; then
		IMG[$id]="localhost/scanoria-$id:b46"
		if podman build -q --pull=always "${BUILD_OPTS[@]}" -t "${IMG[$id]}" "$ROOT/modules/$id/image" > "$TMP/build.log" 2>&1; then ok "$id : image construite"
		else ko "$id : construction de l'image"; tail -n 15 "$TMP/build.log" | sed 's/^/     /'; unset "IMG[$id]"; continue; fi
		dg=$(podman image inspect --format '{{.Digest}}' "${IMG[$id]}" 2> /dev/null || true)
		if [[ "$dg" == sha256:* ]] && podman image exists "localhost/scanoria-$id@$dg"; then IMG[$id]="localhost/scanoria-$id@$dg"
		else ko "$id : empreinte de l'image locale introuvable ($dg)"; fi
		jq --arg i "${IMG[$id]}" '.image = $i | del(.image_pending)' "$TMP/$id.json" > "$TMP/$id.j" && mv "$TMP/$id.j" "$TMP/$id.json"
	else
		IMG[$id]=$(jq -r .image "$TMP/$id.json")
		[[ "${IMG[$id]}" == *@sha256:* ]] && ok "$id : image épinglée par empreinte" || ko "$id : image non épinglée"
		podman pull -q "${IMG[$id]}" > /dev/null 2>&1 || { ko "$id : image introuvable"; unset "IMG[$id]"; continue; }
	fi
	mapfile -t health < <(jq -r '.health.command[]' "$TMP/$id.json")
	v=$(podman run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user 65534:65534 \
		--tmpfs /tmp --env HOME=/tmp --entrypoint "${health[0]}" "${IMG[$id]}" "${health[@]:1}" 2>&1 | tr '\n' ' ' || true)
	echo "     $id : ${health[*]} → ${v:0:160}"
	want=$(jq -r .version "$TMP/$id.json")
	[[ "$id" == online-check || "$id" == web-scripts || "$id" == roles-check ]] && want=Python   # outil de l'appliance : l'image n'apporte que l'interpréteur
	[[ "$v" == *"$want"* ]] && ok "$id : version $want de l'outil" || ko "$id : version de l'outil différente du manifeste ($want)"
done
FEEDS_NEEDED=$(for id in "${MODS[@]}"; do jq -r '.requires.feeds[]?' "$TMP/$id.json"; done | sort -u)
for fid in $FEEDS_NEEDED; do
	yq "$ROOT/modules/$fid/module.yaml" > "$TMP/feed-$fid.json"
	if python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); from scanoria import feeds
print(json.dumps(feeds.refresh(json.load(open(sys.argv[2])), None, timeout=1500)))' "$PY" "$TMP/feed-$fid.json" > "$TMP/feed.out" 2>&1; then
		ok "base $fid téléchargée et vérifiée par feeds.py"
	else ko "base $fid"; tail -n 10 "$TMP/feed.out" | sed 's/^/     /'; fi
done
chmod -R a+rX "$T/var/lib/scanoria/feeds" 2> /dev/null || true

python3 - "$T/var/lib/scanoria/modules/installed.json" "$TMP" "${MODS[@]}" <<'EOF'
import json, os, sys
path, tmp, ids = sys.argv[1], sys.argv[2], sys.argv[3:]
mods = {}
for i in ids:
    m = json.load(open(os.path.join(tmp, i + ".json")))
    if m.get("image") and "image_pending" not in m:
        mods[i] = {"manifest": m, "status": "healthy", "enabled": True, "options": {}, "installed_at": "2026-11-29T00:00:00Z", "accepted": "none"}
json.dump({"modules": mods, "operations": []}, open(path, "w"))
EOF
"$RUNNER" --once 2> /dev/null || true   # arborescence

# --- 3. Banc d'essai de l'installation (F12) ------------------------------------------------
for id in "${MODS[@]}"; do
	[[ -n "${IMG[$id]:-}" ]] || continue
	tar -C "$ROOT/modules/$id" --format=ustar --owner=0 --group=0 -cf - testbed | zstd -q -o "$TMP/$id-testbed.tar.zst"
	python3 - "$PY" "$TMP/$id.json" "$TMP/$id-testbed.tar.zst" > "$TMP/tb.json" 2> "$TMP/tb.err" <<'EOF' || true
import json, shutil, sys
sys.path.insert(0, sys.argv[1])
from scanoria import testbed
from scanoria.common import Fail
manifest = json.load(open(sys.argv[2]))
testbed.fetch_archive = lambda m, dest: shutil.copyfile(sys.argv[3], dest)
try:
    print(json.dumps(testbed.run(manifest)))
except Fail as f:
    print(json.dumps({"passed": False, "code": f.code, "message": str(f), "extra": getattr(f, "extra", None)}))
EOF
	expect "$id : banc d'essai de l'installation réussi" "$(jq -r .passed "$TMP/tb.json" 2> /dev/null || echo erreur)" true
	jq -c . "$TMP/tb.json" 2> /dev/null | cut -c1-1500 || tail -n 20 "$TMP/tb.err" | sed 's/^/     /'
done
expect "bancs d'essai : aucun triplet testbed4 laissé" "$( (nft -j list set inet scanoria_dast testbed4 2> /dev/null || echo '{"nftables":[]}') | jq '[.nftables[].set.elem? // empty | .[]] | length')" 0
expect "cible : aucune requête reçue pendant les bancs d'essai" "$(reqs)" 0

# --- 4. resolve-dast-target (vrai helper, vraies adresses de la machine) --------------------
row() { # id url [jq]
	jq -cn --arg id "$1" --arg url "$2" "{id: \$id, name: \"recette\", url: \$url, state: \"active\", kind: \"permanent\",
	  expires_at: null, mode: \"passive\", active_confirmed: false, project_id: null, llm_app: false,
	  created_via: \"manual\", addresses: []} | ${3:-.}" > "$TMP/rows/$1.json"
}
hx() { R=$("$HELPER" exec --origin cli --type resolve-dast-target --params "{\"target_id\":\"$1\"}" 2> "$TMP/helper.err") || true; }
TA=$(uuid); TU=$(uuid); TF=$(uuid)
row "$TA" https://203.0.113.10:8443/
hx "$TA"
expect "cible 203.0.113.10:8443 épinglée par le helper" "$(jq -r '.code + " " + (.output.addresses // [] | join(","))' <<< "$R")" "OK 203.0.113.10"
[[ "$(jq -r .code <<< "$R")" == OK ]] || { echo "     $R"; sed 's/^/     /' "$TMP/helper.err" | tail -n 5; }
row "$TU" https://203.0.113.12:8443/
hx "$TU"
expect "cible sans service épinglée (203.0.113.12)" "$(jq -r .code <<< "$R")" OK
row "$TF" https://203.0.113.1:8443/
hx "$TF"
expect "adresse de l'appliance refusée (vraie interface)" "$(jq -r '.code + " " + (if (tostring | test("appliance")) then "appliance" else "?" end)' <<< "$R")" "E_DAST_FORBIDDEN_ADDRESS appliance"
[[ ! -e "$T/var/lib/scanoria/dast/targets/$TF.json" ]] && ok "aucun enregistrement pour la cible refusée" || ko "enregistrement écrit pour la cible refusée"

# --- 5. Réseau « target » : la cible, rien d'autre ------------------------------------------
PROBE_IMG=${IMG[nuclei]:-${IMG[zap]:-}}
if [[ -n "$PROBE_IMG" ]]; then
	python3 - "$PY" "$TA" "$PROBE_IMG" > "$TMP/probe.json" 2> "$TMP/probe.err" <<'EOF' || true
import json, subprocess, sys
sys.path.insert(0, sys.argv[1])
from scanoria import dastnet
job = {"id": "b46b46b4-0000-4000-8000-000000000000", "dast": {"target_id": sys.argv[2], "url": "https://203.0.113.10:8443/", "mode": "passive"}}
code = r'''
import json, socket
out = {}
for h, p in (("203.0.113.10", 8443), ("203.0.113.10", 9443), ("203.0.113.11", 8443), ("203.0.113.1", 22), ("203.0.113.1", 8443),
             ("10.89.251.1", 22), ("1.1.1.1", 443), ("1.1.1.1", 53)):
    try:
        socket.create_connection((h, p), timeout=4).close(); r = "connecte"
    except ConnectionRefusedError:
        r = "refuse"
    except OSError as e:
        r = "bloque"
    out["%s:%d" % (h, p)] = r
try:
    socket.getaddrinfo("recette.exemple.test", 443); out["dns"] = "resolu"
except OSError:
    out["dns"] = "aucun"
print(json.dumps(out))
'''
base = ["run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user", "65534:65534", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777"]
with dastnet.Lease(job, None, {"id": "sonde", "scan": {"network": "target"}}) as lease:
    during = subprocess.run(["nft", "-j", "list", "set", "inet", "scanoria_dast", "allow4"], capture_output=True, text=True).stdout
    args = lease.args(base) + ["--entrypoint", "python3", sys.argv[3], "-I", "-c", code]
    r = subprocess.run(["podman"] + args, capture_output=True, text=True, timeout=300)
    print(json.dumps({"rc": r.returncode, "probe": (r.stdout.strip().splitlines() or ["{}"])[-1], "err": r.stderr[-800:],
                      "network": lease.name, "during": during}))
EOF
	P=$(jq -r '.probe // "{}"' "$TMP/probe.json" 2> /dev/null || echo '{}')
	echo "     sonde : $P"
	[[ -s "$TMP/probe.json" ]] || sed 's/^/     /' "$TMP/probe.err" | tail -n 15
	expect "réseau target : cible joignable (203.0.113.10:8443)" "$(jq -r '."203.0.113.10:8443"' <<< "$P")" connecte
	for k in 203.0.113.10:9443 203.0.113.11:8443 203.0.113.1:22 203.0.113.1:8443 10.89.251.1:22 1.1.1.1:443 1.1.1.1:53; do
		expect "réseau target : $k bloqué" "$(jq -r --arg k "$k" '.[$k]' <<< "$P")" bloque
	done
	expect "réseau target : aucun DNS" "$(jq -r .dns <<< "$P")" aucun
	expect "réseau target : triplet de la cible posé pendant le module" \
		"$(jq -r '.during' "$TMP/probe.json" | jq -c '[.nftables[].set.elem? // empty | .[] | .concat | .[1:] ] | unique' 2> /dev/null)" '[["203.0.113.10",8443]]'
	expect "leurres : aucune connexion reçue" "$(reqs '.decoy == true')" 0
	expect "triplets retirés après le module" "$(nft -j list set inet scanoria_dast allow4 | jq '[.nftables[].set.elem? // empty | .[]] | length')" 0
	expect "réseau du module supprimé" "$(podman network ls --format '{{.Name}}' | grep -c '^scanoria-dast-' || true)" 0
else
	ko "sonde réseau : aucune image DAST"
fi
: > "$TMP/target/requests.jsonl"

# --- 6. Analyses par le vrai runner -------------------------------------------------------
upload() {
	local up; up=$(uuid)
	mkdir -p "$T/var/lib/scanoria/uploads/$up" "$TMP/src"
	printf 'Application de recette (exemple)\n' > "$TMP/src/README.md"
	tar -C "$TMP/src" -czf "$T/var/lib/scanoria/uploads/$up/source.tar.gz" .
	echo "$up"
}
job() { # id module dast-json|null
	jq -cn --arg id "$1" --arg sid "$(uuid)" --arg pid "$(uuid)" --arg up "$(upload)" --argjson mod "$(jq -c '{id: .id, version: .version}' "$TMP/$2.json")" \
		--argjson dast "$3" \
		'{schema: 1, id: $id, scan_id: $sid, project_id: $pid, created_at: "2026-11-29T10:00:00Z", source: {kind: "archive", upload_id: $up},
		  modules: [$mod], cache: false} + (if $dast then {dast: $dast} else {} end)'
}
scan() { # module dast-json → $R (result.json), $LAST (dossier)
	local id; id=$(uuid)
	job "$id" "$1" "$2" > "$SCANS/jobs/incoming/$id.json"
	chmod 0600 "$SCANS/jobs/incoming/$id.json"
	"$RUNNER" --once 2> "$TMP/runner.err" || echo "     runner : code $?"
	LAST="$SCANS/results/$id"
	R=$(cat "$LAST/result.json" 2> /dev/null || echo '{}')
}
AUTH=$(jq -cn --arg t "$TA" --arg c "$COOKIE" '{target_id: $t, url: "https://203.0.113.10:8443/", mode: "passive", auth_header: ("Cookie: " + $c)}')
for id in "${MODS[@]}"; do
	[[ -n "${IMG[$id]:-}" ]] || continue
	: > "$TMP/target/requests.jsonl"
	block=$AUTH
	[[ "$id" == online-check ]] && block=$(jq -c '.routes = {commit: ("a" * 40), items: [{method: "GET", path: "/", auth: "not-seen"}, {method: "POST", path: "/panier"}]}' <<< "$AUTH")
	scan "$id" "$block"
	cp "$TMP/target/requests.jsonl" "$TMP/requests-$id.jsonl"
	echo "     $id : méthodes reçues $(jq -sc 'map(.method // "leurre") | group_by(.) | map({(.[0]): length}) | add' "$TMP/requests-$id.jsonl")"
	expect "$id : analyse passive par le runner" "$(jq -r '.status + "/" + (.modules[0].status // "?")' <<< "$R")" ok/ok
	[[ "$(jq -r '.modules[0].status' <<< "$R")" == ok ]] || { jq -c '.modules[0] | {status, error, exit_code}' <<< "$R"; tail -n 20 "$TMP/runner.err" | sed 's/^/     /'; }
	expect "$id : cible de l'analyse rendue (G11)" "$(jq -c '.modules[0].dast | [.target_id == "'"$TA"'", .mode, .addresses, .port]' <<< "$R")" '[true,"passive",["203.0.113.10"],8443]'
	n=$(reqs '.decoy != true')
	[[ "$n" -gt 0 ]] && ok "$id : requêtes reçues par la cible ($n)" || ko "$id : aucune requête reçue par la cible"
	[[ "$(reqs '.auth == true')" -gt 0 ]] && ok "$id : authentification par en-tête reçue par la cible" || ko "$id : authentification absente"
	expect "$id : mode passif, aucune requête qui modifie" "$(reqs '(.method // "GET") as $m | ["POST","PUT","DELETE","PATCH"] | index($m)')" 0
	expect "$id : leurres jamais joints" "$(reqs '.decoy == true')" 0
	val=${COOKIE#session=}
	grep -rqF "$val" "$LAST" "$TMP/runner.err" "$SCANS/jobs" 2> /dev/null && ko "$id : valeur d'authentification recopiée" || ok "$id : valeur d'authentification jamais recopiée"
	S="$LAST/$(jq -r '.modules[0].outputs.sarif // "absent"' <<< "$R")"
	if [[ -s "$S" ]]; then
		python3 -c 'import json, sys, jsonschema; jsonschema.validate(json.load(open(sys.argv[1])), json.load(open(sys.argv[2])))' "$S" "$TMP/sarif-schema.json" \
			&& ok "$id : SARIF valide (schéma OASIS 2.1.0)" || ko "$id : SARIF invalide"
		# Derrière une authentification envoyée, online-check ne dit aucune route « ouverte » ; son relevé suffit.
		[[ "$id" == online-check ]] && expect "$id : routes du code comparées" \
			"$(jq -c '.runs[0].properties.scanoria.online.routes.code | map([.path, .online != "skipped"])' "$S")" '[["/",true],["/panier",false]]'
		[[ "$id" == web-scripts ]] && expect "$id : relevé des scripts rendu" "$(jq -c '.runs[0].properties.scanoria.online.scripts | [.complete, .third_total >= 0]' "$S")" '[true,true]'
		for r in $([[ "$id" == online-check || "$id" == web-scripts || "$id" == roles-check || "$id" == schemathesis ]] || jq -r '.testbed.expect[].rule' "$TMP/$id.json"); do
			[[ "$(jq --arg r "$r" '[.runs[].results[]? | select(.ruleId == $r)] | length' "$S")" -gt 0 ]] && ok "$id : $r trouvé" || ko "$id : $r absent"
		done
		echo "     $id : règles trouvées $(jq -c '[.runs[].results[]?.ruleId] | group_by(.) | map({(.[0]): length}) | add' "$S")"
		echo "=== recorded $id.sarif (gzip | base64) ==="
		gzip -9n < "$S" | base64 -w 0
		echo
		echo "=== fin $id ==="
	else
		ko "$id : sortie SARIF absente"
	fi
done

QUICK=${MODS[-1]}
if [[ -n "${IMG[$QUICK]:-}" ]]; then
	: > "$TMP/target/requests.jsonl"
	scan "$QUICK" "$(jq -cn --arg t "$TA" '{target_id: $t, url: "https://203.0.113.10:8443/", mode: "active"}')"
	expect "mode actif sans confirmation refusé par le runner" "$(jq -r '.modules[0] | .status + " " + (.error.code // "")' <<< "$R")" "error E_DAST_TARGET_REFUSED"
	expect "mode actif refusé : aucune requête envoyée" "$(reqs)" 0
	scan "$QUICK" "$(jq -cn --arg t "$TA" '{target_id: $t, url: "https://203.0.113.11:8443/", mode: "passive"}')"
	expect "URL différente de la cible autorisée refusée" "$(jq -r '.modules[0] | .status + " " + (.error.code // "")' <<< "$R")" "error E_DAST_TARGET_REFUSED"
	scan "$QUICK" "$(jq -cn --arg t "$TU" '{target_id: $t, url: "https://203.0.113.12:8443/", mode: "passive"}')"
	expect "cible injoignable : erreur d'infrastructure (G12)" "$(jq -r '.modules[0] | .status + " " + (.error.code // "") + " " + (.error.class // "")' <<< "$R")" "error E_DAST_UNREACHABLE infra"
	scan "$QUICK" null
	expect "tâche sans cible : module sauté" "$(jq -r '.modules[0] | .status + " " + (.error.code // "")' <<< "$R")" "skipped E_DAST_NO_TARGET"
	expect "aucune requête vers la cible pendant les refus" "$(reqs)" 0
fi

# --- 7. Nettoyage vérifié ------------------------------------------------------------------
expect "aucun triplet allow4 laissé" "$( (nft -j list set inet scanoria_dast allow4 2> /dev/null || echo '{"nftables":[]}') | jq '[.nftables[].set.elem? // empty | .[]] | length')" 0
expect "aucun réseau DAST laissé" "$(podman network ls --format '{{.Name}}' | grep -c '^scanoria-dast-' || true)" 0
expect "aucun conteneur d'analyse laissé" "$(podman ps -a --format '{{.Names}}' | grep -c '^scanoria-scan-' || true)" 0

echo "b46-live : $PASS réussis, $FAIL en échec"
[[ "$FAIL" -eq 0 ]]
