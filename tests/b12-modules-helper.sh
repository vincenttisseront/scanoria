#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b12 — moteur des modules (scanoria-helper : refresh-catalog, install-modules,
# uninstall-module, set-module-state, update-module), sans root. Le helper
# tourne en mode test (SCANORIA_TEST_ROOT) ; podman, systemctl, sysctl,
# runuser et curl sont des bouchons (curl sert une fausse release du catalogue
# depuis le disque). L'index est signé par une clé Ed25519 jetable.
# Couvre : signature, empreintes, index plus ancien ou mal numéroté, image par
# étiquette ; dépendances, conflits, ressources, sysctl, licences, options ;
# banc d'essai (attendu non atteint, archive piégée : lien, « .. », empreinte) ;
# retour arrière complet ; unités Quadlet, base PostgreSQL, sauvegarde avant
# mise à jour et restauration ; retrait bloqué par une dépendance ; demandes
# hostiles ; conformité de state.json à son schéma.
# Dépendances : bash, python3, jq, openssl, zstd, tar.

# Les motifs jq et les « bash -c » sont volontairement entre apostrophes.
# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { # libellé valeur_obtenue valeur_attendue
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
for t in python3 jq openssl zstd tar; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

T="$TMP/root"
FIX="$TMP/fix"
STUBS="$TMP/stubs"
REL="$FIX/rel"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/run/scanoria" "$T/etc/scanoria" \
	"$T/opt/scanoria/current" "$T/proc" "$T/usr/share/scanoria/schemas" "$STUBS" "$REL"
chmod 0700 "$T/var/lib/scanoria/requests/incoming" "$T/var/lib/scanoria/requests/work"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW
export SCANORIA_TEST_HEALTH_TIMEOUT=1
CALLS="$TMP/calls.log"
: > "$CALLS"

echo 0.2.0 > "$T/opt/scanoria/current/VERSION"
printf 'MemTotal:       16384000 kB\n' > "$T/proc/meminfo"
for i in 0 1 2 3; do printf 'processor\t: %d\n' "$i"; done > "$T/proc/cpuinfo"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
echo '{"repo": "exemple/scanoria"}' > "$T/etc/scanoria/catalog.json"
# Schéma d'index de test (le schéma réel est fourni par le chantier catalogue).
cat > "$T/usr/share/scanoria/schemas/catalog-index.schema.json" <<-'EOF'
	{"type": "object", "required": ["schema", "version", "generated_at", "modules", "packs"],
	 "properties": {"modules": {"type": "array"}, "packs": {"type": "array"}}}
EOF

openssl genpkey -algorithm ed25519 -out "$TMP/sign.key" 2> /dev/null
openssl pkey -in "$TMP/sign.key" -pubout -out "$T/etc/scanoria/update-pubkey.pem"
openssl genpkey -algorithm ed25519 -out "$TMP/other.key" 2> /dev/null

# --- Bouchons ------------------------------------------------------------------
cat > "$STUBS/curl" <<-EOF
	#!/usr/bin/env python3
	import json, os, re, shutil, sys
	a = sys.argv[1:]
	with open("$CALLS", "a") as f:
	    f.write(json.dumps(["curl"] + a) + "\n")
	out = a[a.index("--output") + 1] if "--output" in a else None
	wo = a[a.index("--write-out") + 1] if "--write-out" in a else ""
	url = a[-1]
	fix = "$FIX"
	code, src = 404, None
	m = re.fullmatch(r"https://api\.github\.com/repos/exemple/scanoria/releases\?per_page=30", url)
	if m:
	    c = open(fix + "/api-code").read().strip() if os.path.exists(fix + "/api-code") else "200"
	    code, src = int(c), fix + "/api-releases.json"
	elif url == "https://github.com/exemple/scanoria/releases.atom":
	    code, src = 200, fix + "/releases.atom"
	elif url.startswith("https://github.com/exemple/scanoria/releases/tag/"):
	    p = fix + "/tag/" + url.rsplit("/", 1)[1] + ".html"
	    if os.path.isfile(p):
	        code, src = 200, p
	elif url.startswith("https://github.com/exemple/scanoria/releases/download/"):
	    p = fix + "/rel/" + url.split("/releases/download/", 1)[1]
	    if os.path.exists(fix + "/download-code"):
	        code = int(open(fix + "/download-code").read().strip())
	    elif os.path.isfile(p):
	        code, src = 200, p
	elif url.startswith("https://feeds.exemple.test/"):
	    # Base de vulnérabilités factice (feeds.py, 0.3.4) : une archive zip par écosystème.
	    code = 503 if os.path.exists(fix + "/feed-fail") else 200
	    src = fix + "/feed.zip" if code == 200 else None
	elif url.startswith("http://127.0.0.1:"):
	    code = 503 if os.path.exists(fix + "/health-fail") else 200
	    # health-fail-image : seul le service qui tourne avec cette image est malade.
	    if os.path.exists(fix + "/health-fail-image"):
	        bad = open(fix + "/health-fail-image").read().strip()
	        cont = "$T/etc/containers/systemd/scanoria-mod-svc.container"
	        if os.path.exists(cont) and ("Image=" + bad + "\n") in open(cont).read():
	            code = 503
	if out and src and code == 200 and out != "/dev/null":
	    shutil.copyfile(src, out)
	sys.stdout.write(wo.replace("%{http_code}", str(code)).replace("%{redirect_url}", ""))
EOF
cat > "$STUBS/podman" <<-EOF
	#!/bin/bash
	jq -cn '["podman"] + \$ARGS.positional' --args -- "\$@" >> "$CALLS"
	case "\$1" in
	pull) [[ -e "$FIX/podman-fail-pull" ]] && exit 125; exit 0 ;;
	# Image absente du stockage quand le registre la refuse (repli hors ligne, 0.6).
	image) [[ "\$2" == exists && ( -e "$FIX/podman-fail-pull" || -e "$FIX/podman-fail-exists" ) ]] && exit 1; exit 0 ;;
	run)
		out=""
		prev=""
		for a in "\$@"; do
			if [[ "\$prev" == "--volume" && "\$a" == *:/out:rw ]]; then out=\${a%%:/out:rw}; fi
			prev=\$a
		done
		if [[ -z "\$out" ]]; then [[ -e "$FIX/podman-fail-health" ]] && exit 1; exit 0; fi
		case "\$(cat "$FIX/scan-trick" 2> /dev/null)" in
		fifo) mkfifo "\$out/result.sarif"; exit 1 ;;
		dirlink) mkdir -p "$TMP/ailleurs" && cp "$FIX/scan-output" "$TMP/ailleurs/result.sarif" && ln -s "$TMP/ailleurs" "\$out/d"; exit 1 ;;
		esac
		[[ -e "$FIX/scan-output" ]] && cp "$FIX/scan-output" "\$out/result.sarif"
		src=\${out%/out}/src
		echo "\$(stat -c %a "\$src") \$(stat -c %a "\$src/README")" > "$FIX/src-modes"
		stat -c %u "\$src/README" > "$FIX/src-owner"
		exit "\$(cat "$FIX/scan-rc" 2> /dev/null || echo 1)" ;;
	*) exit 0 ;;
	esac
EOF
cat > "$STUBS/systemctl" <<-EOF
	#!/bin/bash
	jq -cn '["systemctl"] + \$ARGS.positional' --args -- "\$@" >> "$CALLS"
	[[ "\$1" == start && -e "$FIX/systemctl-fail-start" ]] && exit 1
	exit 0
EOF
for c in sysctl runuser; do
	cat > "$STUBS/$c" <<-EOF
		#!/bin/bash
		jq -cn --arg c "$c" '[\$c] + \$ARGS.positional' --args -- "\$@" >> "$CALLS"
		cat >> "$TMP/stdin-$c.log"
		exit 0
	EOF
done
: > "$TMP/stdin-runuser.log"
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
chmod 0755 "$STUBS"/*

# --- Fabrication d'une release du catalogue -------------------------------------
DIGEST=$(printf '%064d' 0 | tr 0 a)
img() { printf 'registry.exemple.test/scanoria/%s@sha256:%s' "$1" "$DIGEST"; }

# Banc d'essai : testbed/README et testbed/src/app.txt (contenu sans motif de secret).
mk_testbed() { # nom_archive [piège : symlink|dotdot]
	local d="$TMP/tb-$1"
	rm -rf "$d" && mkdir -p "$d/testbed/src"
	echo "banc d'essai" > "$d/testbed/README"
	echo "fichier analysé" > "$d/testbed/src/app.txt"
	case "${2:-}" in
	symlink) ln -s /etc/passwd "$d/testbed/src/lien" ;;
	esac
	if [[ "${2:-}" == dotdot ]]; then
		python3 - "$d" "$TMP/$1.tar" <<-'PY'
			import io, sys, tarfile
			with tarfile.open(sys.argv[2], "w", format=tarfile.USTAR_FORMAT) as t:
			    t.add(sys.argv[1] + "/testbed", arcname="testbed")
			    data = b"x"
			    i = tarfile.TarInfo("testbed/../../evade.txt"); i.size = len(data)
			    t.addfile(i, io.BytesIO(data))
		PY
	else
		tar -C "$d" --format=ustar --owner=0 --group=0 -cf "$TMP/$1.tar" testbed
	fi
	zstd -q -f -o "$TMP/$1" "$TMP/$1.tar"
	rm -f "$TMP/$1.tar"
}

# module ID VERSION TYPE [jq de surcharge]
module() {
	local id=$1 ver=$2 type=$3 extra=${4:-.}
	jq -cn --arg id "$id" --arg ver "$ver" --arg type "$type" --arg img "$(img "$id")" '
		{id: $id, name: $id, version: $ver, type: $type, categories: ["secrets"],
		 license: {spdx: "MIT", url: "https://exemple.test/licence", restrictions: "none"},
		 upstream: {homepage: "https://exemple.test", source: "https://exemple.test/src"},
		 image: $img, resources: {min_ram_mb: 256, min_cpu: 1, disk_mb: 100}, hostname: null,
		 needs: {sysctl: {}, postgres: false}, requires: {modules: [], feeds: []}, conflicts: [],
		 options: {type: "object", additionalProperties: false, properties: {}},
		 health: {command: [$id, "--version"]}, upgrade: {policy: "on-demand"},
		 testbed_archive: null, testbed_sha256: null}
		+ (if $type == "scanner" then
			{scan: {inputs: ["repo"], command: [$id, "scan", "/src", "--out", "/out/result.sarif"], timeout_s: 60, network: "none"},
			 outputs: {sarif: {path: "/out/result.sarif", version: "2.1.0"}},
			 testbed: {path: "testbed/", expect: [{rule: "fake-token", category: "secrets", min: 1}]},
			 testbed_archive: ("testbed-" + $id + "-" + $ver + ".tar.zst")}
		   else {} end)
		| '"$extra"
}

# publish N MODULES_JSON [clé] : écrit la release catalog-vN (index, archives, SHA256SUMS signé)
publish() {
	local n=$1 mods=$2 key=${3:-$TMP/sign.key} d="$REL/catalog-v$1" a sums
	rm -rf "$d" && mkdir -p "$d"
	sums=""
	for a in $(jq -r '.[] | .testbed_archive // empty' <<< "$mods"); do
		[[ -f "$TMP/$a" ]] || mk_testbed "$a"
		cp "$TMP/$a" "$d/$a"
	done
	local fixed="[]" m sha
	while read -r m; do
		a=$(jq -r '.testbed_archive // empty' <<< "$m")
		if [[ -n "$a" ]]; then
			sha=$(sha256sum "$d/$a" | cut -d' ' -f1)
			m=$(jq -c --arg s "${TB_SHA_OVERRIDE:-$sha}" '.testbed_sha256 = $s' <<< "$m")
		fi
		fixed=$(jq -c --argjson m "$m" '. + [$m]' <<< "$fixed")
	done < <(jq -c '.[]' <<< "$mods")
	jq -n --argjson n "${INDEX_N:-$n}" --argjson mods "$fixed" \
		'{schema: 1, version: $n, generated_at: "2026-11-24T00:00:00Z", modules: $mods, packs: []}' \
		> "$d/catalog-index.json"
	sums="$(sha256sum "$d/catalog-index.json" | cut -d' ' -f1)  catalog-index.json"$'\n'
	for a in $(find "$d" -maxdepth 1 -name 'testbed-*.tar.zst' -printf '%f\n' | sort); do
		sums+="$(sha256sum "$d/$a" | cut -d' ' -f1)  $a"$'\n'
	done
	printf '%s' "$sums" > "$d/SHA256SUMS"
	openssl pkeyutl -sign -inkey "$key" -rawin -in "$d/SHA256SUMS" -out "$d/SHA256SUMS.sig"
	jq -n --arg tag "catalog-v$n" '[{tag_name: $tag, name: ("Catalogue Scanoria"), draft: false, prerelease: false},
		{tag_name: "v0.1.0", name: "0.1.0", draft: false, prerelease: false}]' > "$FIX/api-releases.json"
}

# --- Exécution ----------------------------------------------------------------
# hx TYPE PARAMS : lance une demande, mémorise le résultat dans $R
hx() {
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
code() { jq -r .code <<< "$R"; }
STATE="$T/var/lib/scanoria/modules/state.json"
mstate() { jq -r --arg id "$1" '[.modules[] | select(.id == $id)][0] | if . == null then "absent" else .status + "/" + (.enabled|tostring) + "/" + .version end' "$STATE"; }
state_valid() {
	python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
from scanoria import common, schema
st = common.load_json_file(sys.argv[2], 1 << 22)
errs = schema.load("schemas", "modules-state").errors(st)
print("ok" if not errs else errs[:3])' "$PYLIB" "$STATE"
}
called() { grep -c -F -- "$1" "$CALLS" || true; }
inst() { # id [version] [options]
	jq -cn --arg id "$1" --arg v "$2" --argjson o "${3:-{\}}" --argjson acc "${ACCEPT:-[]}" \
		'{modules: [{id: $id, version: $v, options: $o}], accept_licenses: $acc}'
}
SARIF_OK=$(jq -cn '{version: "2.1.0", runs: [{tool: {driver: {name: "fake", rules: [{id: "fake-token"}]}},
	results: [{ruleId: "fake-token", message: {text: "jeton factice"}}]}]}')
printf '%s' "$SARIF_OK" > "$FIX/scan-output"

# === 1. refresh-catalog =====================================================
GL1=$(module gitleaks 8.0.0 scanner)
GL2=$(module gitleaks 8.1.0 scanner)
TRIVY=$(module trivy 0.60.0 scanner '.requires.feeds = ["trivy-db"]')
TDB=$(module trivy-db 1 feed '.image = null | .health = null | .feed = {format: "osv-zip", mount: "/feeds/trivy-db",
	source: {kind: "https", ref: "https://feeds.exemple.test/{ecosystem}/all.zip"}, schedule: "daily"}
	| .options.properties.ecosystems = {type: "array", default: ["npm"], items: {type: "string"}}')
python3 -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], "w"); z.writestr("GHSA-0000-0000-0000.json", "{}"); z.close()' "$FIX/feed.zip"
SVC=$(module svc 1.0.0 service '.hostname = "svc" | .needs.postgres = true | .needs.sysctl = {"vm.max_map_count": 524288}
	| .service = {port: 9000, health_path: "/health", units: [], volumes: [{name: "data", path: "/data"}],
	              env: {DB_URL: "{db_url_jdbc}"}, secrets: [{name: "db-password", env: "DB_PASSWORD"}]} | .resources.min_ram_mb = 1024')
SVC2=$(module svc 1.1.0 service '.image = "'"$(img svc-next)"'" | .hostname = "svc" | .needs.postgres = true
	| .service = {port: 9000, health_path: "/health", units: [], volumes: [{name: "data", path: "/data"}]}')
BIG=$(module big 1.0.0 scanner '.resources.min_ram_mb = 900000')
MANYCPU=$(module manycpu 1.0.0 scanner '.resources.min_cpu = 64')
SEMG=$(module semgrep 1.0.0 scanner '.license.restrictions = "no-redistribution"')
OPEN=$(module opengrep 1.0.0 scanner '.conflicts = ["semgrep"]')
NEWAPP=$(module newapp 1.0.0 scanner '.requires.appliance = ">=9.0.0"')
DEPTOP=$(module deptop 1.0.0 scanner '.requires.modules = ["gitleaks"]')
WOPT=$(module wopt 1.0.0 scanner '.options.properties = {level: {enum: ["low", "high"], default: "low"}}')
BADSYS=$(module badsys 1.0.0 scanner '.needs.sysctl = {"kernel.core_pattern": 1}')
TRAP1=$(module trapl 1.0.0 scanner)
DEEP=$(module deep 1.0.0 scanner '.outputs.sarif.path = "/out/d/result.sarif"')
TRAP2=$(module trapd 1.0.0 scanner)
mk_testbed testbed-trapl-1.0.0.tar.zst symlink
mk_testbed testbed-trapd-1.0.0.tar.zst dotdot
ALL=$(jq -cn --argjson a "[$GL1,$GL2,$TRIVY,$TDB,$SVC,$SVC2,$BIG,$MANYCPU,$SEMG,$OPEN,$NEWAPP,$DEPTOP,$WOPT,$BADSYS,$TRAP1,$TRAP2,$DEEP]" '$a')

publish 3 "$ALL"
# Appliance installée avant l'entrée tmpfiles.d : répertoire créé en 0700 par un
# helper plus ancien. Il doit être rétabli en 0750 (groupe scanoria hors mode test),
# sinon la console ne peut pas lire l'index publié (« catalogue pas encore disponible »).
mkdir -p "$T/var/lib/scanoria" && install -d -m 0700 "$T/var/lib/scanoria/catalog"
rm -f "$T/var/lib/scanoria/modules/state.json"
hx refresh-catalog '{}'
expect "refresh-catalog : index signé accepté" "$(code)" OK
expect "refresh-catalog : répertoire du catalogue lisible par la console (0750)" "$(stat -c %a "$T/var/lib/scanoria/catalog")" 750
expect "refresh-catalog : état des modules publié dès la première actualisation" \
	"$(jq -c '[.version, .modules]' "$T/var/lib/scanoria/modules/state.json" 2> /dev/null)" '[1,[]]'
expect "refresh-catalog : répertoire des modules lisible par la console (0750)" "$(stat -c %a "$T/var/lib/scanoria/modules")" 750
expect "refresh-catalog : numéro publié" "$(jq -r .version "$T/var/lib/scanoria/catalog/catalog-index.json")" 3
expect "refresh-catalog : droits 0640" "$(stat -c %a "$T/var/lib/scanoria/catalog/catalog-index.json")" 640
expect "refresh-catalog : source mémorisée" "$(jq -r .tag "$T/var/lib/scanoria/catalog/source.json")" catalog-v3
hx refresh-catalog '{}'
expect "refresh-catalog : même index, inchangé" "$(jq -r .output.changed <<< "$R")" false
hx refresh-catalog '{"force": true}'
expect "refresh-catalog : paramètre inconnu refusé" "$(code)" E_SCHEMA

cp "$T/var/lib/scanoria/catalog/catalog-index.json" "$TMP/index-v3.json"
publish 2 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : index plus ancien refusé" "$(code)" E_VERSION
publish 4 "$ALL" "$TMP/other.key"
hx refresh-catalog '{}'
expect "refresh-catalog : signature d'une autre clé refusée" "$(code)" E_SIGNATURE
publish 4 "$ALL"
rm "$REL/catalog-v4/SHA256SUMS.sig"
hx refresh-catalog '{}'
expect "refresh-catalog : index non signé refusé" "$(code)" E_NOT_FOUND
publish 4 "$ALL"
echo ' ' >> "$REL/catalog-v4/catalog-index.json"
hx refresh-catalog '{}'
expect "refresh-catalog : index modifié après signature refusé" "$(code)" E_CHECKSUM
INDEX_N=7 publish 4 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : numéro de l'index différent du tag refusé" "$(code)" E_VERSION
publish 4 "$(jq -c '.[0].image = "registry.exemple.test/scanoria/gitleaks:latest"' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : image par étiquette refusée" "$(code)" E_CHECKSUM
publish 4 "$(jq -c '.[0].id = "../gitleaks"' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : identifiant « ../ » refusé" "$(code)" E_CHECKSUM
publish 4 "$(jq -c '.[0].scan.env = {"LD_PRELOAD": "/tmp/x.so"}' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : variable LD_* dans scan.env refusée" "$(code)" E_CHECKSUM
publish 4 "$(jq -c '. + [.[0]]' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : module en double refusé" "$(code)" E_CHECKSUM
publish 4 "$ALL"
jq 'del(.packs)' "$REL/catalog-v4/catalog-index.json" > "$TMP/i.json"
mv "$TMP/i.json" "$REL/catalog-v4/catalog-index.json"
(cd "$REL/catalog-v4" && { printf '%s  catalog-index.json\n' "$(sha256sum catalog-index.json | cut -d' ' -f1)"; grep testbed- SHA256SUMS; } > S && mv S SHA256SUMS)
openssl pkeyutl -sign -inkey "$TMP/sign.key" -rawin -in "$REL/catalog-v4/SHA256SUMS" -out "$REL/catalog-v4/SHA256SUMS.sig"
hx refresh-catalog '{}'
expect "refresh-catalog : index hors schéma refusé" "$(code)" E_CHECKSUM
expect "refresh-catalog : l'index vérifié reste en place" "$(jq -r .version "$T/var/lib/scanoria/catalog/catalog-index.json")" 3
echo 429 > "$FIX/api-code"
publish 4 "$ALL"
cat > "$FIX/releases.atom" <<-'EOF'
	<?xml version="1.0" encoding="UTF-8"?>
	<feed xmlns="http://www.w3.org/2005/Atom">
	<entry><title>Catalogue Scanoria 4</title><link rel="alternate" href="https://github.com/exemple/scanoria/releases/tag/catalog-v4"/></entry>
	<entry><title>[rejected] Catalogue Scanoria 9</title><link rel="alternate" href="https://github.com/exemple/scanoria/releases/tag/catalog-v9"/></entry>
	<entry><title>0.1.0</title><link rel="alternate" href="https://github.com/exemple/scanoria/releases/tag/v0.1.0"/></entry>
	</feed>
EOF
hx refresh-catalog '{}'
expect "refresh-catalog : repli sur releases.atom en 429 (rejetée ignorée)" "$(code)/$(jq -r .output.version <<< "$R")" OK/4
# 1.4.1 : flux Atom limité aux dix dernières releases, toutes de l'appliance ;
# le catalogue est trouvé en sondant les adresses publiques des releases.
# Index installé gardé puis remis en place : la suite repart de catalog-v4.
cp -a "$T/var/lib/scanoria/catalog" "$TMP/catalog-saved"
{
	echo '<?xml version="1.0" encoding="UTF-8"?>'
	echo '<feed xmlns="http://www.w3.org/2005/Atom">'
	for i in 0 1 2 3 4 5 6 7 8 9; do
		echo "<entry><title>Scanoria 0.2.$i</title><link rel=\"alternate\" href=\"https://github.com/exemple/scanoria/releases/tag/v0.2.$i\"/></entry>"
	done
	echo '</feed>'
} > "$FIX/releases.atom"
publish 5 "$ALL"
publish 6 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : catalogue sorti du flux Atom trouvé par sondage" "$(code)/$(jq -r .output.version <<< "$R")" OK/6
mkdir -p "$FIX/tag"
printf '<html><head><title>Release [rejected] Catalogue Scanoria 7 · exemple/scanoria</title></head></html>\n' > "$FIX/tag/catalog-v7.html"
publish 7 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : sondage, release rejetée ignorée" "$(code)/$(jq -r .output.version <<< "$R")" OK/6
publish 9 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : sondage, numéro manquant toléré" "$(code)/$(jq -r .output.version <<< "$R")" OK/9
echo '<html>' > "$FIX/releases.atom"
publish 10 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : flux Atom illisible, sondage seul" "$(code)/$(jq -r .output.version <<< "$R")" OK/10
rm -rf "$T/var/lib/scanoria/catalog"
hx refresh-catalog '{}'
expect "refresh-catalog : sondage sans index installé (premier démarrage)" "$(code)/$(jq -r .output.version <<< "$R")" OK/10
publish 13 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : sondage, deux numéros manquants tolérés" "$(code)/$(jq -r .output.version <<< "$R")" OK/13
# 1.4.3 : appliance neuve et premiers numéros troués (comme catalog-v4 à v8 en
# production) : sans plancher, le sondage s'arrête avant le trou ; le plancher
# de la version le fait partir d'un catalogue publié connu.
rm -rf "$T/var/lib/scanoria/catalog"
for n in 3 4 5; do mv "$REL/catalog-v$n/SHA256SUMS" "$REL/catalog-v$n/SHA256SUMS.bak"; done
hx refresh-catalog '{}'
expect "refresh-catalog : sans plancher, un trou de trois numéros arrête le sondage" "$(code)/$(jq -r .output.version <<< "$R")" OK/2
rm -rf "$T/var/lib/scanoria/catalog"
SCANORIA_TEST_CATALOG_FLOOR=9 hx refresh-catalog '{}'
expect "refresh-catalog : appliance neuve, sondage depuis le plancher" "$(code)/$(jq -r .output.version <<< "$R")" OK/13
rm -rf "$T/var/lib/scanoria/catalog"
SCANORIA_TEST_CATALOG_FLOOR=8 hx refresh-catalog '{}'
expect "refresh-catalog : plancher non publié ignoré" "$(code)/$(jq -r .output.version <<< "$R")" OK/2
SCANORIA_TEST_CATALOG_FLOOR=9 hx refresh-catalog '{}'
expect "refresh-catalog : index installé plus ancien que le plancher" "$(code)/$(jq -r .output.version <<< "$R")" OK/13
SCANORIA_TEST_CATALOG_FLOOR=9 hx refresh-catalog '{}'
expect "refresh-catalog : index installé plus récent que le plancher gardé" "$(code)/$(jq -r .output.version <<< "$R")" OK/13
rm -rf "$T/var/lib/scanoria/catalog"
mkdir -p "$FIX/tag"
printf '<title>Release [rejected] Catalogue Scanoria 13 · exemple/scanoria · GitHub</title>\n' > "$FIX/tag/catalog-v13.html"
SCANORIA_TEST_CATALOG_FLOOR=13 hx refresh-catalog '{}'
expect "refresh-catalog : plancher rejeté jamais installé, numéro publié précédent" "$(code)/$(jq -r .output.version <<< "$R")" OK/10
rm "$FIX/tag/catalog-v13.html"
SCANORIA_TEST_CATALOG_FLOOR=9 hx refresh-catalog '{}'
expect "refresh-catalog : plancher, retour au dernier catalogue" "$(code)/$(jq -r .output.version <<< "$R")" OK/13
for n in 3 4 5; do mv "$REL/catalog-v$n/SHA256SUMS.bak" "$REL/catalog-v$n/SHA256SUMS"; done
for n in 14 15 16; do
	publish $n "$ALL"
	printf '<title>Release [rejected] Catalogue Scanoria %s · exemple/scanoria · GitHub</title>\n' $n > "$FIX/tag/catalog-v$n.html"
done
hx refresh-catalog '{}'
expect "refresh-catalog : sondage, plusieurs releases rejetées de suite ignorées" "$(code)/$(jq -r .output.version <<< "$R")" OK/13
printf '<title>Release Catalogue Scanoria 17 [rejected] · exemple/scanoria · GitHub</title>\n' > "$FIX/tag/catalog-v17.html"
publish 17 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : sondage, « [rejected] » compté en tête du nom seulement" "$(code)/$(jq -r .output.version <<< "$R")" OK/17
echo 429 > "$FIX/download-code"
hx refresh-catalog '{}'
expect "refresh-catalog : sondage limité (429) → erreur réseau" "$(code)" E_NETWORK
rm "$FIX/download-code"
cat > "$FIX/releases.atom" <<-'EOF'
	<?xml version="1.0" encoding="UTF-8"?>
	<feed xmlns="http://www.w3.org/2005/Atom">
	<entry><title>Catalogue Scanoria 17</title><link rel="alternate" href="https://github.com/exemple/scanoria/releases/tag/catalog-v17"/></entry>
	</feed>
EOF
publish 18 "$ALL"
hx refresh-catalog '{}'
expect "refresh-catalog : catalogue du flux complété par le sondage" "$(code)/$(jq -r .output.version <<< "$R")" OK/18
rm "$FIX/api-code"
rm -rf "$T/var/lib/scanoria/catalog" "$FIX/tag" "$REL"/catalog-v{5,6,7,9,10,13,14,15,16,17,18}
cp -a "$TMP/catalog-saved" "$T/var/lib/scanoria/catalog"
publish 4 "$ALL"

# === 2. Demandes hostiles ===================================================
hx install-modules '{"modules": [{"id": "../etc", "version": "1", "options": {}}], "accept_licenses": []}'
expect "install : id « ../ » refusé par le schéma" "$(code)" E_SCHEMA
hx install-modules '{"modules": [{"id": "gitleaks", "version": "8.0.0/../x", "options": {}}], "accept_licenses": []}'
expect "install : version avec « / » refusée" "$(code)" E_SCHEMA
hx install-modules '{"modules": [{"id": "gitleaks", "version": "8.0.0", "options": {}, "image": "x"}], "accept_licenses": []}'
expect "install : champ inconnu (image) refusé" "$(code)" E_SCHEMA
hx install-modules '{"modules": [], "accept_licenses": []}'
expect "install : liste vide refusée" "$(code)" E_SCHEMA
hx install-modules "$(jq -cn '{modules: [{id: "gitleaks", version: "8.0.0", options: {}}, {id: "gitleaks", version: "8.1.0", options: {}}], accept_licenses: []}')"
expect "install : identifiant en double refusé" "$(code)" E_INVALID_PARAM
hx install-modules "$(inst gitleaks 9.9.9)"
expect "install : version absente du catalogue" "$(code)" E_NOT_FOUND
hx install-modules "$(inst wopt 1.0.0 '{"level": "max"}')"
expect "install : option hors schéma refusée" "$(code)" E_INVALID_PARAM
hx install-modules "$(inst wopt 1.0.0 '{"cmd": "rm -rf /"}')"
expect "install : option inconnue refusée" "$(code)" E_INVALID_PARAM
hx uninstall-module '{"id": "gitleaks", "keep_data": "no"}'
expect "uninstall : keep_data non booléen refusé" "$(code)" E_SCHEMA
hx set-module-state '{"id": "gitleaks"}'
expect "set-module-state : enabled manquant refusé" "$(code)" E_SCHEMA
expect "aucune image tirée par les demandes refusées" "$(called '"pull"')" 0

# === 3. Contrôles préalables ================================================
hx install-modules "$(inst big 1.0.0)"
expect "install : mémoire insuffisante, refus clair" "$(code)/$(jq -r .output.resource <<< "$R")" E_RESOURCES/ram
hx install-modules "$(inst manycpu 1.0.0)"
expect "install : CPU insuffisants" "$(code)" E_RESOURCES
hx install-modules "$(inst badsys 1.0.0)"
expect "install : réglage noyau non autorisé" "$(code)" E_RESOURCES
hx install-modules "$(inst semgrep 1.0.0)"
expect "install : licence restreinte sans acceptation" "$(code)/$(jq -r '.output.licenses[0].restrictions' <<< "$R")" E_LICENSE/no-redistribution
hx install-modules "$(inst newapp 1.0.0)"
expect "install : version de l'appliance insuffisante" "$(code)" E_DEPENDENCY
expect "aucun changement après les refus" "$(called '"pull"')/$(jq '.modules | length' "$STATE" 2> /dev/null || echo 0)" 0/0

# === 4. Installation d'un scanner, banc d'essai =============================
hx install-modules "$(inst gitleaks 8.0.0)"
expect "install gitleaks : succès" "$(code)" OK
expect "install gitleaks : sain et activé" "$(mstate gitleaks)" healthy/true/8.0.0
expect "install gitleaks : banc d'essai passé" "$(jq -r '.modules[] | select(.id=="gitleaks") | .testbed.passed' "$STATE")" true
expect "install gitleaks : image tirée par empreinte" "$(called "\"pull\",\"--quiet\",\"$(img gitleaks)\"")" 1
expect "state.json conforme à son schéma" "$(state_valid)" ok
expect "state.json : droits 0640" "$(stat -c %a "$STATE")" 640
# 1.1 (mises à jour des modules) : empreinte en service et ce que l'installation a posé.
expect "state.json : empreinte de l'image en service" "$(jq -r '.modules[] | select(.id=="gitleaks") | .image_digest | test("^sha256:[0-9a-f]{64}$")' "$STATE")" true
expect "state.json : empreinte d'installation (licence, sysctl, dépendances)" \
	"$(jq -c '.modules[] | select(.id=="gitleaks") | .footprint | [.license != null, .sysctl, .postgres, .requires, (.resources | type)]' "$STATE")" '[true,{},false,[],"object"]'
expect "state.json : opération terminée" "$(jq -r '.operations[-1] | .kind + "/" + .result + "/" + (.progress|tostring)' "$STATE")" install/ok/100
expect "state.json : suivi par module" "$(jq -r '.operations[-1].items | map(.id + "/" + .state + "/" + (.finished_at != null | tostring)) | join(",")' "$STATE")" gitleaks/ok/true
expect "state.json : journal des étapes" "$(jq -r '[.operations[-1].log[] | select(.module == "gitleaks") | .event] | join(",")' "$STATE")" pull,health,testbed,ok
expect "state.json : début de l'étape courante" "$(jq -r '.operations[-1].step_started_at | test("Z$")' "$STATE")" true
RUNLINE=$(grep -F '"podman","run"' "$CALLS" | grep -F /out:rw | tail -1)
for flag in '"--network=none"' '"--read-only"' '"--cap-drop=ALL"' '"--security-opt=no-new-privileges"' \
	'"--user","65534:65534"' '"--pids-limit","512"' '"--pull=never"' ':/src:ro"' '"--entrypoint","[\"gitleaks\"]"'; do
	expect "banc d'essai confiné : $flag" "$(grep -c -F -- "$flag" <<< "$RUNLINE")" 1
done
expect "banc d'essai : droits du propriétaire seul" "$(cat "$FIX/src-modes" 2> /dev/null)" "700 600"
# Root : chown direct ; sans root : « podman unshare chown -R » (bouchon).
if [[ "$(id -u)" -eq 0 ]]; then
	expect "banc d'essai : sources données à 65534" "$(cat "$FIX/src-owner" 2> /dev/null)" 65534
else
	expect "banc d'essai : sources données à 65534" "$(grep -F '"podman","unshare","chown","-R","65534:65534"' "$CALLS" | grep -c -F '/src"')" 1
fi
expect "répertoire de travail du banc d'essai supprimé" "$(find "$T/var/lib/scanoria/modules/work" -mindepth 1 | wc -l)" 0
hx install-modules "$(inst gitleaks 8.0.0)"
expect "install : déjà installé, sans effet" "$(code)/$(jq -r '.output.skipped[0]' <<< "$R")" OK/gitleaks
hx install-modules "$(inst opengrep 1.0.0)"
expect "install opengrep (sans conflit installé)" "$(code)" OK
ACCEPT='["semgrep"]' hx install-modules "$(ACCEPT='["semgrep"]' inst semgrep 1.0.0)"
expect "install : conflit avec un module installé" "$(code)" E_CONFLICT
hx uninstall-module '{"id": "opengrep", "keep_data": false}'
expect "uninstall opengrep" "$(code)/$(mstate opengrep)" OK/absent
hx install-modules "$(ACCEPT='["semgrep"]' inst semgrep 1.0.0)"
expect "install : licence restreinte acceptée" "$(code)" OK
hx install-modules "$(inst opengrep 1.0.0)"
expect "install : conflit déclaré par le nouveau module" "$(code)" E_CONFLICT

# Échecs du banc d'essai et retour arrière complet
jq -c '.runs[0].results = []' <<< "$SARIF_OK" > "$FIX/scan-output"
hx install-modules "$(inst wopt 1.0.0 '{"level": "high"}')"
expect "banc d'essai : attendu non atteint → échec" "$(code)" E_TESTBED
expect "banc d'essai : module retiré (retour arrière)" "$(mstate wopt)" absent
expect "banc d'essai : image retirée" "$(called "\"rmi\",\"--ignore\",\"$(img wopt)\"")" 1
expect "banc d'essai : opération en échec" "$(jq -r '.operations[-1].result' "$STATE")" failed
expect "banc d'essai : module en échec avec son code" "$(jq -r '.operations[-1].items[0] | .state + "/" + .code' "$STATE")" failed/E_TESTBED
expect "banc d'essai : journal de l'échec" "$(jq -r '.operations[-1].log[-1] | .event + "/" + .code' "$STATE")" failed/E_TESTBED
expect "banc d'essai : retour arrière complet signalé" "$(jq -r '.operations[-1].rollback' "$STATE")" complete
echo 'pas du json' > "$FIX/scan-output"
hx install-modules "$(inst wopt 1.0.0)"
expect "banc d'essai : sortie non JSON → échec" "$(code)" E_TESTBED
jq -c '.version = "2.0.0"' <<< "$SARIF_OK" > "$FIX/scan-output"
hx install-modules "$(inst wopt 1.0.0)"
expect "banc d'essai : SARIF d'une autre version → échec" "$(code)" E_TESTBED
rm "$FIX/scan-output"
hx install-modules "$(inst wopt 1.0.0)"
expect "banc d'essai : sortie absente → échec" "$(code)" E_TESTBED
printf '%s' "$SARIF_OK" > "$FIX/scan-output"
echo 2 > "$FIX/scan-rc"
hx install-modules "$(inst wopt 1.0.0)"
expect "banc d'essai : code de sortie inattendu → échec" "$(code)" E_TESTBED
# 0.4.0 : OSV-Scanner tué (137) à sa limite mémoire ; le message doit le dire.
echo 137 > "$FIX/scan-rc"
hx install-modules "$(inst wopt 1.0.0)"
expect "banc d'essai : tué avant son délai → manque de mémoire signalé avec la limite" \
	"$(code)/$(jq -r .message <<< "$R" | grep -c -F 'most likely out of memory (container limit 256 MB')" E_TESTBED/1
rm "$FIX/scan-rc"

# Catalogue actualisé avant une installation quand il date de plus d'une heure :
# sinon une appliance installe avec les manifestes de la veille (0.4.0).
SRCF="$T/var/lib/scanoria/catalog/source.json"
publish 5 "$ALL"
hx install-modules "$(inst gitleaks 8.0.0)"
expect "install : catalogue vérifié il y a moins d'une heure, pas réactualisé" \
	"$(code)/$(jq -r .version "$T/var/lib/scanoria/catalog/catalog-index.json")" OK/4
jq '.checked_at = "2026-01-01T00:00:00Z"' "$SRCF" > "$TMP/s.json" && cat "$TMP/s.json" > "$SRCF"
hx install-modules "$(inst gitleaks 8.0.0)"
expect "install : catalogue ancien actualisé avant l'installation" \
	"$(code)/$(jq -r .version "$T/var/lib/scanoria/catalog/catalog-index.json")" OK/5
jq '.checked_at = "2026-01-01T00:00:00Z"' "$SRCF" > "$TMP/s.json" && cat "$TMP/s.json" > "$SRCF"
echo 500 > "$FIX/api-code"
hx install-modules "$(inst gitleaks 8.0.0)"
expect "install : actualisation impossible, l'index en place sert" \
	"$(code)/$(jq -r .version "$T/var/lib/scanoria/catalog/catalog-index.json")" OK/5
rm "$FIX/api-code"
hx install-modules "$(inst trapl 1.0.0)"
expect "banc d'essai : archive avec lien symbolique refusée" "$(code)/$(mstate trapl)" E_ARCHIVE/absent
hx install-modules "$(inst trapd 1.0.0)"
expect "banc d'essai : archive avec « .. » refusée" "$(code)/$(mstate trapd)" E_ARCHIVE/absent
expect "aucun fichier hors du répertoire de travail" "$(find "$T" -name evade.txt | wc -l)" 0
echo fifo > "$FIX/scan-trick"
hx install-modules "$(inst wopt 1.0.0)"
expect "sortie piégée : FIFO refusé sans bloquer le helper" "$(code)/$(mstate wopt)" E_TESTBED/absent
echo dirlink > "$FIX/scan-trick"
hx install-modules "$(inst deep 1.0.0)"
expect "sortie piégée : lien vers un répertoire de l'hôte refusé" "$(code)/$(mstate deep)" E_TESTBED/absent
rm "$FIX/scan-trick"
expect "conteneur nommé retiré après chaque exécution" "$(grep -c -F '"podman","rm","--force","--ignore","--time","0","scanoria-run-' "$CALLS")" "$(grep -F '"podman","run"' "$CALLS" | grep -c -F '"--timeout"')"
touch "$FIX/podman-fail-health"
hx install-modules "$(inst wopt 1.0.0)"
expect "santé du scanner en échec → retour arrière" "$(code)/$(mstate wopt)" E_HEALTH_ROLLED_BACK/absent
rm "$FIX/podman-fail-health"
touch "$FIX/podman-fail-pull"
hx install-modules "$(inst wopt 1.0.0)"
expect "image introuvable → échec" "$(code)/$(mstate wopt)" E_NETWORK/absent
rm "$FIX/podman-fail-pull"
hx install-modules "$(inst wopt 1.0.0 '{"level": "high"}')"
expect "install wopt avec option" "$(code)/$(jq -r '.modules[] | select(.id=="wopt") | .options.level' "$STATE")" OK/high

# Dépendances (G1)
hx install-modules "$(inst trivy 0.60.0)"
expect "install trivy : feed requis installé d'office" "$(code)/$(mstate trivy-db)" OK/healthy/true/1
expect "trivy : feed monté en lecture seule" "$(grep -F '"podman","run"' "$CALLS" | grep -F /out:rw | tail -1 | grep -c -F '/feeds/trivy-db:ro')" 1
expect "feed : base téléchargée avant le banc d'essai" "$(ls "$T/var/lib/scanoria/feeds/trivy-db/osv-scalibr/npm")" all.zip
expect "feed : âge publié dans l'état" "$(jq -r '.feeds[] | select(.id == "trivy-db") | .status + "/" + (.updated_at != null | tostring)' "$STATE")" ok/true
touch "$FIX/feed-fail"
hx refresh-feeds '{}'
expect "refresh-feeds : échec réseau signalé" "$(code)" E_FEED_UNAVAILABLE
expect "refresh-feeds : base précédente gardée" "$(jq -r '.feeds[] | select(.id == "trivy-db") | .status' "$STATE")/$(ls "$T/var/lib/scanoria/feeds/trivy-db/osv-scalibr/npm")" stale/all.zip
rm "$FIX/feed-fail"
hx refresh-feeds '{"ids": ["trivy-db"]}'
expect "refresh-feeds : nouvelle base" "$(code)/$(jq -r '.feeds[] | select(.id == "trivy-db") | .status' "$STATE")" OK/ok
hx refresh-feeds '{"ids": ["gitleaks"]}'
expect "refresh-feeds : id qui n'est pas un feed installé" "$(code)" E_NOT_FOUND
hx uninstall-module '{"id": "trivy-db", "keep_data": true}'
expect "uninstall : retrait bloqué par une dépendance" "$(code)/$(jq -r '.output.required_by[0]' <<< "$R")" E_DEPENDENCY/trivy
hx set-module-state '{"id": "trivy-db", "enabled": false}'
expect "désactivation bloquée par un module actif qui en dépend" "$(code)" E_DEPENDENCY
hx set-module-state '{"id": "trivy", "enabled": false}'
expect "désactivation d'un scanner" "$(code)/$(mstate trivy)" OK/disabled/false/0.60.0
hx set-module-state '{"id": "trivy", "enabled": false}'
expect "désactivation répétée sans effet" "$(code)/$(jq -r .output.changed <<< "$R")" OK/false
hx set-module-state '{"id": "trivy-db", "enabled": false}'
expect "désactivation du feed une fois trivy désactivé" "$(code)" OK
hx set-module-state '{"id": "trivy", "enabled": true}'
expect "réactivation refusée tant que le feed est désactivé" "$(code)" E_DEPENDENCY
hx set-module-state '{"id": "trivy-db", "enabled": true}'
hx set-module-state '{"id": "trivy", "enabled": true}'
expect "réactivation" "$(code)/$(mstate trivy)" OK/healthy/true/0.60.0
hx install-modules "$(inst deptop 1.0.0)"
expect "install avec dépendance déjà présente" "$(code)/$(jq -r '.output.skipped[0]' <<< "$R")" OK/gitleaks

# 1.1.5 : manifeste d'un scanner installé rafraîchi par un index plus récent, même
# version et même image (entrée SBOM ajoutée après coup : la re-corrélation F3
# écartait sinon le module, E_INPUT_UNSUPPORTED).
REG="$T/var/lib/scanoria/modules/installed.json"
TRIVY_SBOM=$(jq -c '.scan.inputs += ["sbom"] | .scan.sbom_command = .scan.command' <<< "$TRIVY")
publish 6 "$(jq -c --argjson t "$TRIVY_SBOM" 'map(if .id == "trivy" then $t else . end)' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : manifeste du scanner installé rafraîchi" \
	"$(code)/$(jq -c .output.manifests_refreshed <<< "$R")/$(jq -c '.modules.trivy.manifest.scan.inputs | index("sbom") != null' "$REG")/$(jq -r '.modules.trivy.manifest.scan.sbom_command != null' "$REG")" \
	'OK/["trivy"]/true/true'
expect "refresh-catalog : statut et version inchangés" "$(mstate trivy)" healthy/true/0.60.0
TRIVY_LIC=$(jq -c '.scan.inputs = ["repo"] | .license.restrictions = "private-code-forbidden"' <<< "$TRIVY_SBOM")
publish 7 "$(jq -c --argjson t "$TRIVY_LIC" 'map(if .id == "trivy" then $t else . end)' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : licence changée, manifeste gardé (nouvelle acceptation requise)" \
	"$(code)/$(jq -c .output.manifests_refreshed <<< "$R")/$(jq -r '.modules.trivy.manifest.license.restrictions' "$REG")" \
	'OK/[]/none'
TRIVY_IMG=$(jq -c --arg i "$(img trivy-other)" '.scan.inputs = ["repo"] | .image = $i' <<< "$TRIVY")
publish 8 "$(jq -c --argjson t "$TRIVY_IMG" 'map(if .id == "trivy" then $t else . end)' <<< "$ALL")"
hx refresh-catalog '{}'
expect "refresh-catalog : autre image pour la même version, manifeste gardé" \
	"$(code)/$(jq -c .output.manifests_refreshed <<< "$R")/$(jq -c '.modules.trivy.manifest.scan.inputs | index("sbom") != null' "$REG")" \
	'OK/[]/true'

# === 5. Module service : Quadlet, base, sysctl, routage ======================
UNITS="$T/etc/containers/systemd"
hx install-modules "$(inst svc 1.0.0)"
expect "install svc : succès" "$(code)/$(mstate svc)" OK/healthy/true/1.0.0
CONT="$UNITS/scanoria-mod-svc.container"
expect "Quadlet : conteneur généré" "$([[ -f "$CONT" ]] && echo oui)" oui
expect "Quadlet : image par empreinte" "$(grep -c -F "Image=$(img svc)" "$CONT")" 1
expect "Quadlet : publié sur 127.0.0.1 seulement" "$(grep -c -E '^PublishPort=127\.0\.0\.1:18[0-9]{3}:9000$' "$CONT")" 1
expect "Quadlet : aucune capacité" "$(grep -c -x 'DropCapability=ALL' "$CONT")" 1
expect "Quadlet : démarrage à l'amorçage" "$(grep -c -x 'WantedBy=multi-user.target' "$CONT")" 1
expect "Quadlet : réseau et volume" "$(find "$UNITS" -maxdepth 1 \( -name scanoria-mod-svc.network -o -name scanoria-mod-svc_data.volume \) | wc -l)" 2
expect "base PostgreSQL créée" "$(grep -c -F "CREATE DATABASE" "$TMP/stdin-runuser.log")" 1
SECRET="$T/var/lib/scanoria/modules/svc/secrets/db-password"
expect "mot de passe de la base en secret 0600" "$(stat -c %a "$SECRET")" 600
expect "fichier d'environnement en 0600 sans gabarit restant ni mot de passe" "$(stat -c %a "$T/etc/scanoria/modules/svc/env")/$(grep -c '{' "$T/etc/scanoria/modules/svc/env")/$(grep -c -F "$(cat "$SECRET")" "$T/etc/scanoria/modules/svc/env")" 600/0/0
expect "mot de passe passé par un secret Podman" "$(grep -c -x 'Secret=scanoria-mod-svc-db-password,type=env,target=DB_PASSWORD' "$CONT")" 1
expect "sysctl posé" "$(grep -c -x 'vm.max_map_count = 524288' "$T/etc/sysctl.d/60-scanoria-svc.conf")" 1
expect "systemd rechargé puis service démarré" "$(called '"systemctl","start","scanoria-mod-svc.service"')" 1
expect "state.json conforme après un service" "$(state_valid)" ok
hx set-module-state '{"id": "svc", "enabled": false}'
expect "désactivation d'un service" "$(code)/$(mstate svc)" OK/disabled/false/1.0.0
expect "service désactivé : plus de section [Install]" "$(grep -c WantedBy "$CONT" || true)" 0
expect "service désactivé : arrêté" "$(called '"systemctl","stop","scanoria-mod-svc.service"')" 1
touch "$FIX/health-fail"
hx set-module-state '{"id": "svc", "enabled": true}'
expect "réactivation en échec de santé → reste désactivé" "$(code)/$(mstate svc)" E_HEALTH_ROLLED_BACK/disabled/false/1.0.0
expect "réactivation en échec : unités d'avant remises" "$(grep -c WantedBy "$CONT" || true)" 0
rm "$FIX/health-fail"
hx set-module-state '{"id": "svc", "enabled": true}'
expect "réactivation d'un service" "$(code)/$(mstate svc)" OK/healthy/true/1.0.0

# Mise à jour : sauvegarde préalable, retour arrière en cas d'échec
img svc-next > "$FIX/health-fail-image"
hx update-module '{"id": "svc", "version": "1.1.0"}'
expect "update svc en échec de santé → version précédente gardée" "$(code)/$(mstate svc)" E_HEALTH_ROLLED_BACK/healthy/true/1.0.0
expect "update : sauvegarde de la base avant changement" "$(grep -F '"runuser"' "$CALLS" | grep -c -F pg_dump)" 1
expect "update : volume sauvegardé" "$(called '"volume","export"')" 1
expect "update en échec : base restaurée" "$(grep -F '"runuser"' "$CALLS" | grep -c -F pg_restore)" 1
expect "update en échec : unités d'avant remises" "$(grep -c -F "Image=$(img svc)" "$CONT")" 1
expect "update en échec : erreur notée" "$(jq -r '.modules[] | select(.id=="svc") | .last_error | startswith("update to 1.1.0 failed")' "$STATE")" true
rm "$FIX/health-fail-image"
hx update-module '{"id": "svc", "version": "1.1.0"}'
expect "update svc" "$(code)/$(mstate svc)" OK/healthy/true/1.1.0
expect "update : sysctl retiré (plus exigé)" "$([[ -e "$T/etc/sysctl.d/60-scanoria-svc.conf" ]] && echo présent || echo retiré)" retiré
hx update-module '{"id": "svc", "version": "1.0.0"}'
expect "update vers une version plus ancienne refusée" "$(code)" E_VERSION
# 1.1 : aucune analyse interrompue. Une analyse en cours qui utilise le module
# (marqueur du runner) fait différer la mise à jour, sans rien changer.
WORKD="$T/var/lib/scanoria/scans/jobs/work"
mkdir -p "$WORKD"
MK="$WORKD/$(cat /proc/sys/kernel/random/uuid).running"
echo '{"id": "x", "modules": ["gitleaks"]}' > "$MK"
: > "$CALLS"
export SCANORIA_MAINT_IDLE_WAIT_S=1 SCANORIA_MAINT_POLL_S=0.2
hx update-module '{"id": "gitleaks", "version": "8.1.0"}'
expect "update pendant une analyse qui utilise le module : différée, rien changé" "$(code)/$(mstate gitleaks)/$(called '"pull"')" E_MODULE_BUSY/healthy/true/8.0.0/0
expect "update différée : opération en échec, étape d'attente" "$(jq -r '.operations[-1] | .kind + "/" + .result + "/" + .step' "$STATE")" update/failed/wait-scans
expect "update différée : marque de maintenance retirée" "$(find "$T/run/scanoria/maintenance" -mindepth 1 2> /dev/null | wc -l)" 0
# Tâche en attente (modules pas encore publiés) ou analyse d'un autre module : aucun effet.
echo '{"id": "x", "modules": []}' > "$MK"
echo '{"id": "y", "modules": ["trivy"]}' > "$WORKD/$(cat /proc/sys/kernel/random/uuid).running"
# Image tirée absente sous sa référence épinglée : refusée avant tout changement.
touch "$FIX/podman-fail-exists"
hx update-module '{"id": "gitleaks", "version": "8.1.0"}'
expect "update : image sans l'empreinte du catalogue refusée, rien changé" "$(code)/$(mstate gitleaks)/$(jq -r '.operations[-1].step' "$STATE")" E_DIGEST/healthy/true/8.0.0/pull
rm "$FIX/podman-fail-exists"
# Index installé dont la signature ne vérifie plus : aucun tirage.
cp "$T/var/lib/scanoria/catalog/SHA256SUMS.sig" "$TMP/sig.bak"
head -c 64 /dev/zero > "$T/var/lib/scanoria/catalog/SHA256SUMS.sig"
: > "$CALLS"
hx update-module '{"id": "gitleaks", "version": "8.1.0"}'
expect "update : signature de l'index revérifiée avant le tirage" "$(code)/$(called '"pull"')" E_SIGNATURE/0
cp "$TMP/sig.bak" "$T/var/lib/scanoria/catalog/SHA256SUMS.sig"
rm -f "$WORKD"/*.running
hx update-module '{"id": "gitleaks", "version": "8.1.0"}'
expect "update d'un scanner (banc d'essai rejoué)" "$(code)/$(mstate gitleaks)" OK/healthy/true/8.1.0

# 1.1 : mise à jour automatique dans la fenêtre, gel d'un module à sa version.
GL3=$(module gitleaks 8.2.0 scanner)
SVC3=$(jq -c '.version = "1.2.0"' <<< "$SVC2")
publish 9 "$(jq -c --argjson a "[$GL3,$SVC3]" '. + $a' <<< "$ALL")"
hx refresh-catalog '{}'
expect "politique par défaut publiée (tout automatique, nuit, aucun gel)" "$(jq -c '.policy | [.auto, .window_default, .window.start, .frozen, .last_run]' "$STATE")" '["all",true,"03:00",[],null]'
hx set-module-update-policy '{"auto": "scanners", "window": null, "frozen": ["absent"]}'
expect "gel d'un module non installé refusé" "$(code)" E_NOT_FOUND
hx set-module-update-policy '{"auto": "scanners", "window": null, "frozen": ["gitleaks"]}'
expect "gel de gitleaks" "$(code)/$(jq -c .policy.frozen "$STATE")" 'OK/["gitleaks"]'
hx update-module '{"id": "gitleaks", "version": "8.2.0"}'
expect "module gelé : mise à jour à la main refusée" "$(code)/$(mstate gitleaks)" E_PRECONDITION/healthy/true/8.1.0
# Fenêtre ouverte maintenant (heure locale de la machine de test, tous les jours).
WIN=$(jq -cn --arg s "$(date -d '-1 min' +%H:%M)" '{days: ["mon","tue","wed","thu","fri","sat","sun"], start: $s, duration_minutes: 30}')
hx set-module-update-policy "$(jq -cn --argjson w "$WIN" '{auto: "scanners", window: $w, frozen: ["gitleaks"]}')"
"$HELPER" scheduled module-update > /dev/null 2> "$TMP/helper.err" || true
expect "passage automatique : gelé et service différés, rien changé" \
	"$(jq -c '[.policy.last_run.updated, (.policy.last_run.deferred | map(.id + ":" + .reason))]' "$STATE")/$(mstate gitleaks)/$(mstate svc)" \
	'[[],["gitleaks:frozen","svc:manual"]]/healthy/true/8.1.0/healthy/true/1.1.0'
expect "état conforme avec la politique" "$(state_valid)" ok
hx set-module-update-policy "$(jq -cn --argjson w "$WIN" '{auto: "scanners", window: $w, frozen: []}')"
"$HELPER" scheduled module-update > /dev/null 2> "$TMP/helper.err" || true
expect "passage automatique : scanner mis à jour, service laissé à la main" \
	"$(jq -c '[.policy.last_run.updated[].id, (.policy.last_run.deferred | map(.id + ":" + .reason))]' "$STATE")/$(mstate gitleaks)/$(mstate svc)" \
	'["gitleaks",["svc:manual"]]/healthy/true/8.2.0/healthy/true/1.1.0'
expect "mise à jour automatique : opération ordinaire (origine timer)" "$(jq -r '.operations[-1] | .kind + "/" + .module + "/" + .result' "$STATE")" update/gitleaks/ok
# Hors fenêtre, ou mode arrêté : rien n'est tenté.
hx set-module-update-policy '{"auto": "off", "window": null, "frozen": []}'
: > "$CALLS"
"$HELPER" scheduled module-update > /dev/null 2> "$TMP/helper.err" || true
expect "mode arrêté : aucun passage" "$(called '"pull"')/$(jq -r .policy.last_run.at "$STATE" | cut -c1-4)" "0/$(date -u +%Y)"
OUT=$(jq -cn --arg s "$(date -d '+3 hours' +%H:%M)" '{auto: "all", window: {days: ["mon","tue","wed","thu","fri","sat","sun"], start: $s, duration_minutes: 30}, frozen: []}')
hx set-module-update-policy "$OUT"
"$HELPER" scheduled module-update > /dev/null 2> "$TMP/helper.err" || true
expect "hors fenêtre : service non mis à jour" "$(code)/$(mstate svc)" OK/healthy/true/1.1.0
hx set-module-update-policy '{"auto": "all", "window": {"days": ["mon"], "start": "25:00", "duration_minutes": 30}, "frozen": []}'
expect "fenêtre invalide refusée par le schéma" "$(code)" E_SCHEMA
# Fichier de politique invalide (édité à la main) : échec fermé, jamais un gel perdu.
printf '{"auto": "all", "window": null, "frozen": ["gitleaks"],' > "$T/etc/scanoria/module-update.json"
hx update-module '{"id": "svc", "version": "1.2.0"}'
expect "politique invalide : mise à jour à la main refusée" "$(code)/$(mstate svc)" E_PRECONDITION/healthy/true/1.1.0
hx refresh-catalog '{}'
expect "politique invalide : publiée en erreur, rien d'office" "$(jq -c '.policy | [.auto, .error]' "$STATE")" '["off",true]'
hx set-module-update-policy '{"auto": "scanners", "window": null, "frozen": ["svc"]}'
expect "politique réenregistrée depuis la console" "$(code)/$(jq -c '.policy | [.auto, .error, .frozen]' "$STATE")" 'OK/["scanners",false,["svc"]]'
# Un passage interrompu par le verrou, une précondition ou une mise à jour déjà
# faite à la main n'est jamais noté comme un échec de la version.
expect "passage : verrou occupé, déjà fait, fin de fenêtre" "$(python3 -I - "$PYLIB" <<-'PY'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import autoupdate, common, modules
	reg = {"modules": {m: {"manifest": {"id": m, "type": "scanner", "version": "1.0.0", "license": {"spdx": "MIT", "restrictions": "none"}},
	                       "status": "healthy", "enabled": True} for m in ("ma", "mb", "mc")}}
	cat = [dict(e["manifest"], version="1.1.0") for e in reg["modules"].values()]
	modules.load_registry = lambda: reg
	modules.catalog = lambda: cat
	autoupdate._catalog_stale = lambda: False
	autoupdate.load_policy = lambda: {"auto": "scanners", "window": None, "frozen": [], "error": False}
	ends = iter([1, 1, 1, None])
	autoupdate.window_end = lambda w, n: next(ends)
	def run(t, p):
	    if p["id"] == "ma":
	        raise common.Fail("E_PRECONDITION", "helper busy")
	    return {"code": "E_VERSION"}
	autoupdate.scheduled(run, lambda: None)
	last = autoupdate.load_last()
	print([(i["id"], i["reason"]) for i in last["deferred"]], last["failed"],
	      autoupdate.deferral(reg["modules"]["ma"], cat[0], autoupdate.load_policy(), last["attempts"]))
	PY
)" "[('ma', 'busy'), ('mc', 'window')] [] None"
hx set-module-update-policy '{"auto": "scanners", "window": null, "frozen": []}'
# Ce qui demande une personne n'est jamais appliqué d'office.
expect "raisons de report" "$(python3 -I - "$PYLIB" <<-'PY'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import autoupdate
	old = {"id": "m", "type": "scanner", "version": "1.0.0", "license": {"spdx": "MIT", "restrictions": "none"}, "needs": {"sysctl": {}, "postgres": False}}
	e = {"manifest": old, "status": "healthy", "enabled": True}
	pol = {"auto": "scanners", "window": None, "frozen": []}
	def new(**kw):
	    m = dict(old, version="1.1.0")
	    m.update(kw)
	    return m
	out = [autoupdate.deferral(e, new(), pol, {}),
	       autoupdate.deferral(e, new(license={"spdx": "AGPL-3.0", "restrictions": "none"}), pol, {}),
	       autoupdate.deferral(e, new(upgrade={"notes": {"risk": "high"}}), pol, {}),
	       autoupdate.deferral(e, new(upgrade={"notes": {"risk": "low", "breaking": True}}), pol, {}),
	       autoupdate.deferral(e, new(needs={"sysctl": {"vm.max_map_count": 1}, "postgres": False}), pol, {}),
	       autoupdate.deferral(e, new(), pol, {"m": {"version": "1.1.0", "code": "E_TESTBED"}}),
	       autoupdate.deferral(e, new(), pol, {"m": {"version": "1.1.0", "code": "E_MODULE_BUSY"}}),
	       autoupdate.deferral(e, new(), pol, {"m": {"version": "1.0.5", "code": "E_TESTBED"}}),
	       autoupdate.deferral(dict(e, status="failed"), new(), pol, {}),
	       autoupdate.deferral(e, new(), dict(pol, auto="off"), {})]
	print(" ".join(str(x) for x in out))
	PY
)" "None license breaking breaking system failed None None status manual"
# Même version, variante devenue compatible (plugin de branches) : appliquée
# d'office comme une mise à jour, une seule fois (échec noté, réussite = variante active).
expect "variante à la même version : candidate une seule fois" "$(python3 -I - "$PYLIB" <<-'PY'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import autoupdate
	D = "sha256:" + "1" * 64
	V = "sha256:" + "2" * 64
	cat = {"id": "sq", "type": "service", "version": "26.11.0.1", "image": "exemple.test/sq@" + D,
	       "license": {"spdx": "LGPL-3.0-only", "restrictions": "none"}, "needs": {"sysctl": {}, "postgres": True},
	       "options": {"type": "object", "properties": {"branches": {"type": "boolean", "default": True}}},
	       "service": {"features": ["branches"], "volumes": [{"name": "extensions", "path": "/x"}],
	                   "variants": [{"feature": "branches", "option": "branches", "image": "exemple.test/sqb@" + V,
	                                 "version": "26.11.0", "base_version": "26.11.0.1",
	                                 "license": {"spdx": "LGPL-3.0-only", "restrictions": "none"}}]}}
	old = dict(cat, service=dict(cat["service"], variants=[]))
	e = {"manifest": old, "status": "healthy", "enabled": True, "options": {}}
	pol = {"auto": "all", "window": None, "frozen": []}
	reg = {"modules": {"sq": e}}
	out = [autoupdate.variant_pending(e, cat),
	       autoupdate.candidates(reg, [cat], pol, {})[0],
	       autoupdate.candidates(reg, [cat], pol, {"sq": {"version": "26.11.0.1", "code": "E_HEALTH_ROLLED_BACK"}})[1],
	       autoupdate.variant_pending(dict(e, options={"branches": False}), cat),
	       autoupdate.variant_pending(dict(e, manifest=dict(cat, image="exemple.test/sqb@" + V,
	                                  active_variant={"feature": "branches", "version": "26.11.0", "option": "branches"})), cat)]
	# Variante active, nouvelle version sans plugin compatible : attend une personne.
	act = dict(e, manifest=dict(cat, image="exemple.test/sqb@" + V, active_variant={"feature": "branches", "version": "26.11.0", "option": "branches"}))
	out.append(autoupdate.deferral(act, dict(cat, version="26.12.0.1"), pol, {}))
	print(out)
	PY
)" "[True, [('sq', '26.11.0.1')], [{'id': 'sq', 'version': '26.11.0.1', 'reason': 'failed'}], False, False, 'feature']"
hx uninstall-module '{"id": "svc", "keep_data": true}'
expect "uninstall svc en gardant les données" "$(code)/$(mstate svc)" OK/absent
expect "données gardées : mot de passe conservé" "$([[ -f "$SECRET" ]] && echo oui)" oui
PW_BEFORE=$(cat "$SECRET")
expect "unités retirées" "$(find "$UNITS" -maxdepth 1 -name 'scanoria-mod-svc*' | wc -l)" 0
hx install-modules "$(inst svc 1.1.0)"
expect "réinstallation : base gardée reprise (même mot de passe)" "$(code)/$([[ "$(cat "$SECRET")" == "$PW_BEFORE" ]] && echo même)" OK/même
touch "$FIX/systemctl-fail-start"
hx uninstall-module '{"id": "svc", "keep_data": false}'
expect "uninstall svc en supprimant les données" "$(code)/$(mstate svc)" OK/absent
expect "données supprimées : base et rôle détruits" "$(grep -c -F 'DROP ROLE' "$TMP/stdin-runuser.log")" 1
expect "données supprimées : volume détruit" "$(called '"volume","rm","--force","scanoria-mod-svc_data"')" 1
expect "données supprimées : secrets effacés" "$([[ -e "$T/etc/scanoria/modules/svc" || -e "$T/var/lib/scanoria/modules/svc" ]] && echo présent || echo effacé)" effacé
hx install-modules "$(inst svc 1.0.0)"
expect "install service en échec de démarrage → retour arrière" "$(code)/$(mstate svc)" E_INTERNAL/absent
expect "retour arrière : unités retirées" "$(find "$UNITS" -maxdepth 1 -name 'scanoria-mod-svc*' | wc -l)" 0
expect "retour arrière : base créée puis détruite" "$([[ -e "$T/etc/scanoria/modules/svc" || -e "$T/var/lib/scanoria/modules/svc" ]] && echo présent || echo effacé)/$(grep -c -F 'DROP ROLE' "$TMP/stdin-runuser.log")" effacé/2
expect "retour arrière : sysctl retiré" "$([[ -e "$T/etc/sysctl.d/60-scanoria-svc.conf" ]] && echo présent || echo retiré)" retiré
rm "$FIX/systemctl-fail-start"

# === 6. File de demandes (chemin console) ===================================
ID=$(cat /proc/sys/kernel/random/uuid)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
NAME="$(date -u -d "$NOW" +%Y%m%dT%H%M%SZ)-$ID.json"
jq -cn --arg id "$ID" --arg c "$NOW" '{version: 1, id: $id, type: "uninstall-module", created_at: $c,
	requested_by: {user_id: 1, username: "admin"}, params: {id: "deptop", keep_data: false}}' \
	> "$T/var/lib/scanoria/requests/incoming/$NAME"
"$HELPER" run 2> "$TMP/helper.err" || ko "scanoria-helper run"
expect "file : désinstallation déposée par la console" "$(jq -r .code "$T/var/lib/scanoria/requests/done/$NAME")/$(mstate deptop)" OK/absent
hx uninstall-module '{"id": "absent", "keep_data": false}'
expect "uninstall d'un module absent" "$(code)" E_NOT_FOUND
expect "state.json conforme en fin de batterie" "$(state_valid)" ok
expect "20 opérations au plus" "$(jq '.operations | length <= 20' "$STATE")" true
# Arrêt brutal pendant une installation : opération close au démarrage suivant.
REG="$T/var/lib/scanoria/modules/installed.json"
jq '.operations[-1] |= (.finished_at = null | .result = null | .items = [
	{id: "aa-run", state: "running", step: "pull", started_at: .started_at, finished_at: null, code: null, message: null},
	{id: "aa-wait", state: "pending", step: null, started_at: null, finished_at: null, code: null, message: null}])' "$REG" > "$TMP/reg.json"
cat "$TMP/reg.json" > "$REG"
python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from scanoria import modules; modules.close_interrupted()' "$PYLIB"
expect "arrêt brutal : opération close en échec" "$(jq -r '.operations[-1] | .result + "/" + (.finished_at != null | tostring)' "$STATE")" failed/true
expect "arrêt brutal : modules en cours en échec, en attente non tentés" "$(jq -r '.operations[-1].items | map(.state + "/" + (.code // "-")) | join(",")' "$STATE")" failed/E_INTERRUPTED,cancelled/-
expect "arrêt brutal : state.json conforme" "$(state_valid)" ok
expect "journal gardé pour les 3 dernières opérations" "$(jq '[.operations[:-3][] | select(has("log"))] | length' "$STATE")" 0

# 1.1 : côté runner, une tâche attend la fin de la maintenance d'un module
# qu'elle utilise, même indirectement (module requis), avant de publier ses modules.
expect "runner : tâche retenue pendant la mise à jour d'un module requis" "$(python3 -I - "$PYLIB" <<-'PY'
	import sys, threading, time
	sys.path.insert(0, sys.argv[1])
	from scanoria import maintenance
	maintenance.POLL_S = 0.05
	reg = {"modules": {"scan": {"manifest": {"requires": {"modules": ["svc"]}}}, "svc": {"manifest": {}}}}
	seen = []
	maintenance.begin("svc")
	t = threading.Timer(0.3, maintenance.end, ["svc"])
	t.start()
	t0 = time.monotonic()
	maintenance.hold(["scan"], reg, seen.append)
	held = time.monotonic() - t0 >= 0.25
	# Tâche sans rapport : aucune attente ; marques orphelines retirées au démarrage du helper.
	maintenance.begin("autre")
	t1 = time.monotonic()
	maintenance.hold(["scan"], reg, seen.append)
	quick = time.monotonic() - t1 < 0.2
	# Maintenance trop longue : la tâche n'est jamais lancée, elle est rendue (E_MODULE_BUSY).
	maintenance.HOLD_MAX_S = 0.1
	maintenance.begin("svc")
	try:
	    maintenance.hold(["svc"], reg, seen.append)
	    late = "lancée"
	except maintenance.common.Fail as f:
	    late = f.code
	maintenance.clear_all()
	print(held, quick, late, seen, sorted(maintenance.closure(reg, ["scan"])), maintenance.active())
	PY
)" "True True E_MODULE_BUSY [['scan'], ['scan']] ['scan', 'svc'] set()"

# === 7. Fichiers livrés ======================================================
for f in refresh-catalog install-modules uninstall-module set-module-state update-module set-module-update-policy; do
	expect "schéma de demande $f présent et chargeable" "$(python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
from scanoria import schema
schema.load("requests", sys.argv[2]); print("ok")' "$PYLIB" "$f")" ok
done
expect "timer de rafraîchissement du catalogue" "$(grep -c -x 'OnCalendar=daily' "$ROOT/src/rootfs/usr/lib/systemd/system/scanoria-catalog-refresh.timer")" 1

# --- Installation groupée : module d'IA écarté seul, noms DNS du catalogue (0.8.1) ---------------
aside=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules, dns, catalogverify, routing
	from scanoria.common import Fail
	undone = []
	modules.rollback_installs = lambda reg, done: undone.extend(done) or True
	ai = {"id": "fraim", "scan": {"network": "ai-relay"}, "requires": {"modules": ["git-fetch"]}}
	plain = {"id": "gitleaks", "scan": {"network": "none"}}
	dep = {"id": "needs-fraim", "scan": {"network": "none"}, "requires": {"modules": ["fraim"]}}
	f = lambda code: Fail(code, "x")
	res = [
	    modules.ai_module_set_aside({}, [ai, plain], ai, f("E_RELAY_UNAVAILABLE")),
	    modules.ai_module_set_aside({}, [ai, plain], ai, f("E_TESTBED")),
	    modules.ai_module_set_aside({}, [ai, plain], plain, f("E_TESTBED")),
	    modules.ai_module_set_aside({}, [ai], ai, f("E_TESTBED")),
	    modules.ai_module_set_aside({}, [ai, dep], ai, f("E_TESTBED")),
	    modules.ai_module_set_aside({}, [ai, plain], ai, f("E_RESOURCES")),
	]
	catalogverify.installed_index = lambda: {"modules": [
	    {"id": "sonarqube", "type": "service", "hostname": "sonarqube"},
	    {"id": "dependency-track", "type": "service", "hostname": "dtrack"},
	    {"id": "evil", "type": "service", "hostname": "bad name"},
	    {"id": "gitleaks", "type": "scanner", "hostname": None}]}
	routing.recorded = lambda: {"services": [{"hostname": "dtrack"}]}
	names = [n for n, _ in dns.names_to_check("analyse.exemple.test")]
	print("%s|%s|%s" % (res, undone, ",".join(names[2:])))
EOF
)
expect "module d'IA en échec de banc d'essai : écarté seul, sauf seul, requis ou autre cause" \
	"${aside%%|*}" "[True, True, False, False, False, False]"
expect "module d'IA écarté : lui seul est retiré" "$(cut -d'|' -f2 <<< "$aside")" "['fraim', 'fraim']"
expect "DNS : noms des services du catalogue vérifiés, sans doublon ni libellé invalide" \
	"$(cut -d'|' -f3 <<< "$aside")" "dtrack.analyse.exemple.test,sonarqube.analyse.exemple.test"

# Installation groupée : les modules d'IA passent en dernier, banc d'essai d'IA borné (0.9.2)
order=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules, testbed
	ai = lambda i, req=(): {"id": i, "scan": {"network": "ai-relay"}, "requires": {"modules": list(req)}}
	pl = lambda i, req=(): {"id": i, "scan": {"network": "none"}, "requires": {"modules": list(req)}}
	ids = lambda l: ",".join(m["id"] for m in l)
	a = modules.ai_modules_last([pl("git-fetch"), ai("fraim", ["git-fetch"]), pl("gitleaks"), ai("vulnhuntr"), pl("bandit")])
	b = modules.ai_modules_last([ai("base-ia"), pl("dependant", ["base-ia"]), pl("x")])
	c = modules.ai_modules_last([pl("a"), pl("b")])
	print("%s|%s|%s|%s" % (ids(a), ids(b), ids(c), testbed.AI_TESTBED_TIMEOUT))
EOF
)
expect "installation groupée : modules d'IA en dernier, ordre et dépendances conservés" \
	"$(cut -d'|' -f1 <<< "$order")" "git-fetch,gitleaks,bandit,fraim,vulnhuntr"
expect "installation groupée : module d'IA requis par un autre non déplacé" "$(cut -d'|' -f2 <<< "$order")" "base-ia,dependant,x"
expect "installation groupée : sans module d'IA, ordre inchangé" "$(cut -d'|' -f3 <<< "$order")" "a,b"
expect "banc d'essai d'un module d'IA : 10 minutes au plus" "$(cut -d'|' -f4 <<< "$order")" 600

# Santé d'un scanner : même environnement que l'analyse (0.9.3)
henv=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules, testbed
	seen = []
	testbed.run_confined = lambda m, cmd, **kw: seen.append((cmd, kw.get("env"))) or 0
	modules.scanner_health({"id": "s", "health": {"command": ["semgrep", "--version"]},
	                        "scan": {"env": {"SEMGREP_ENABLE_VERSION_CHECK": "0"}}}, 100)
	modules.scanner_health({"id": "t", "health": {"command": ["t", "-v"]}, "scan": {}}, 100)
	print(seen)
EOF
)
expect "santé d'un scanner : scan.env transmis, vide sinon" "$henv" \
	"[(['semgrep', '--version'], {'SEMGREP_ENABLE_VERSION_CHECK': '0'}), (['t', '-v'], {})]"

# Service pas sain : la dernière sortie du conteneur est jointe à l'erreur, secrets masqués
hint=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules, common
	from scanoria.common import Fail
	class R:
	    def __init__(self, rc, out, err): self.returncode, self.stdout, self.stderr = rc, out, err
	calls = []
	def run(name, args, **kw):
	    calls.append(name)
	    return R(0, b"", b"ERROR bootstrap checks failed\nERROR max virtual memory areas vm.max_map_count [65530] too low\nERROR password=hunter2\n")
	common.run = run
	modules.systemctl = lambda *a, **k: 0
	def boom(*a, **k): raise Fail("E_HEALTH_ROLLED_BACK", "service did not become healthy")
	modules.wait_http = boom
	try:
	    modules.start_service({"id": "svc", "type": "service", "service": {}}, {"host_port": 1}, 100)
	except Fail as f:
	    print(f.code, "max_map_count" in f.message, "hunter2" in f.message, "password=***" in f.message)
EOF
)
expect "service pas sain : sortie du conteneur jointe, secret masqué" "$hint" "E_HEALTH_ROLLED_BACK True False True"

# Le diagnostic d'un service lit journalctl : la commande doit être déclarée (sinon KeyError avalée)
jc=$(python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); from scanoria import common; print(common.SYSTEM_CMDS.get("journalctl"))' "$ROOT/src/rootfs/usr/lib/scanoria/py")
expect "diagnostic de service : journalctl déclaré" "$jc" "/usr/bin/journalctl"

# Attente de santé : unité arrêtée → échec immédiat, sans attendre le délai
dead=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules, common
	from scanoria.common import Fail
	class R:
	    returncode, stdout, stderr, text = 7, b"", b"", ""
	common.run = lambda *a, **k: R()
	modules.systemctl = lambda *a, **k: 3
	try:
	    modules.wait_http(1, "/", 600, unit="scanoria-mod-x.service")
	except Fail as f:
	    print(f.code, f.message)
EOF
)
expect "attente de santé : unité arrêtée, échec immédiat" "$dead" "E_HEALTH_ROLLED_BACK service stopped before becoming healthy"

# Installation groupée : délai presque épuisé → modules suivants reportés, les installés restent (0.9.2)
budget=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules
	class Op:
	    def __init__(self, *a): self.rec = {"id": "op1", "items": [], "progress": 0}; self.ev = []
	    def step(self, *a): pass
	    def item_end(self, mid, state, code=None, msg=None): self.ev.append((mid, state, code))
	    def finish(self, ok, msg, code=None): self.ev.append(("finish", ok, msg))
	ops = []
	def mk(*a):
	    o = Op(); ops.append(o); return o
	left = iter([3000, 3000, 200])      # secondes restantes avant chaque module
	class Ctx:
	    params = {"modules": [{"id": "a"}, {"id": "b"}, {"id": "svc"}, {"id": "c"}], "accept_licenses": []}
	    req = {"id": "r"}
	    def left(self): return next(left)
	mods = [{"id": "a", "type": "scanner", "version": "1"}, {"id": "b", "type": "scanner", "version": "1"},
	        {"id": "svc", "type": "service", "version": "1"}, {"id": "c", "type": "scanner", "version": "1"}]
	installed = []
	modules.load_registry = lambda: {"modules": {}}
	modules.fresh_catalog = lambda: None
	modules.catalog = lambda: {}
	modules.plan_install = lambda reg, cat, wanted, acc: (list(mods), {m["id"]: {} for m in mods}, [])
	modules.Op = mk
	modules.install_one = lambda c, reg, op, m, opts, frac: installed.append(m["id"])
	modules.route = lambda reg: None
	out = modules.act_install_modules(Ctx())
	print("%s|%s|%s" % (installed, [(x["id"], x["code"]) for x in out["not_installed"]], ops[0].ev))
EOF
)
expect "installation groupée : délai épuisé, service et modules suivants reportés, installés conservés" \
	"$(cut -d'|' -f1,2 <<< "$budget")" "['a', 'b']|[('svc', 'E_BUDGET'), ('c', 'E_BUDGET')]"
expect "installation groupée : modules reportés marqués annulés, demande réussie" \
	"$(cut -d'|' -f3 <<< "$budget" | grep -o "('svc', 'cancelled', 'E_BUDGET')\|('c', 'cancelled', 'E_BUDGET')\|('finish', True" | tr '\n' ' ')" "('svc', 'cancelled', 'E_BUDGET') ('c', 'cancelled', 'E_BUDGET') ('finish', True "

# Installation groupée : un module en échec est retiré seul, les installés restent (0.9.5)
solo=$(python3 -I -B - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF'
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules
	from scanoria.common import Fail
	class Op:
	    def __init__(self, *a): self.rec = {"id": "op1", "items": [], "progress": 0}; self.ev = []
	    def step(self, *a): pass
	    def item_end(self, mid, state, code=None, msg=None): self.ev.append((mid, state, code))
	    def finish(self, ok, msg, code=None): self.ev.append(("finish", ok))
	class Ctx:
	    params = {"modules": [], "accept_licenses": []}
	    req = {"id": "r"}
	    def left(self): return 3000
	def sc(i, req=()): return {"id": i, "type": "scanner", "version": "1", "scan": {"network": "none"}, "requires": {"modules": list(req)}}
	def run(mods, boom, single_fail=False):
	    ops, installed, undone = [], [], []
	    modules.load_registry = lambda: {"modules": {}}
	    modules.fresh_catalog = lambda: None
	    modules.catalog = lambda: {}
	    modules.plan_install = lambda reg, cat, wanted, acc: (list(mods), {m["id"]: {} for m in mods}, [])
	    modules.Op = lambda *a: ops.append(Op()) or ops[-1]
	    def inst(c, reg, op, m, opts, frac):
	        if m["id"] == boom: raise Fail("E_HEALTH_ROLLED_BACK", "service did not become healthy")
	        installed.append(m["id"])
	    modules.install_one = inst
	    modules.rollback_installs = lambda reg, done: undone.extend(done) or True
	    modules.route = lambda reg: None
	    try:
	        out = modules.act_install_modules(Ctx())
	        return "%s %s %s" % (installed, undone, [(x["id"], x["code"]) for x in out["not_installed"]])
	    except Fail as f:
	        return "FAIL %s %s %s" % (f.code, installed, undone)
	a = run([sc("a"), sc("svc"), sc("dep", ["svc"]), sc("b")], "svc")
	b = run([sc("svc")], "svc")
	print("%s|%s" % (a, b))
EOF
)
expect "installation groupée : module en échec retiré seul, installés conservés, dépendant reporté" \
	"${solo%%|*}" "['a', 'b'] ['svc'] [('svc', 'E_HEALTH_ROLLED_BACK'), ('dep', 'E_DEPENDENCY')]"
expect "installation d'un module seul qui échoue : échec de la demande" "${solo#*|}" "FAIL E_HEALTH_ROLLED_BACK [] ['svc']"

echo
echo "b12 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
