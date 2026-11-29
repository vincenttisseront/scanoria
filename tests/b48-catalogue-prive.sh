#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b48 — catalogue privé et SDK de scanner (0.10, chantier C, F15, contrat 52),
# sans root.
#  1. SDK de bout en bout : init (squelette refusé tant que l'image n'est pas
#     épinglée), validate, test (banc d'essai dans un conteneur confiné, podman
#     ou docker), pack et sign (clé Ed25519 fournie, jamais générée par le SDK)
#     sur l'exemple tools/sdk/example/demo-eval et sur un squelette construit.
#  2. Demandes set-private-catalog au vrai helper (SCANORIA_TEST_ROOT), ligne
#     private_catalogs servie par un faux psql : schéma piégé, ligne absente,
#     clé mal formée, clé privée collée, empreinte substituée, clé officielle,
#     signature par une autre clé, identifiant officiel ou d'un autre catalogue
#     privé, image sans empreinte, manifeste hors schéma, scanner sans banc
#     d'essai, régression de version, numéro republié, archive avec « .. »,
#     lien ou fichier non listé ; publication par fichier et par URL (signature
#     vérifiée avant tout autre téléchargement) ; changement de clé ; retrait
#     bloqué tant qu'un module installé en vient ; vue fusionnée lue par le
#     moteur de modules, origine « private:<nom> », identifiant officiel jamais
#     remplacé.
# Dépendances : bash, python3 (PyYAML), jq, openssl, zstd, tar ; podman ou docker
# pour la partie 1 (test), sinon SCANORIA_B48_NO_ENGINE=1 l'omet en le disant.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
SDK="$ROOT/tools/sdk/scanoria-sdk"
EXAMPLE="$ROOT/tools/sdk/example/demo-eval"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq openssl zstd tar sha256sum; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
python3 -c 'import yaml' || { echo "PyYAML manquant (python3-yaml)" >&2; exit 2; }
ENGINE=""
for e in podman docker; do if command -v "$e" > /dev/null && "$e" info > /dev/null 2>&1; then ENGINE=$e; break; fi; done
if [[ -z "$ENGINE" && "${SCANORIA_B48_NO_ENGINE:-}" != 1 ]]; then echo "podman ou docker requis (ou SCANORIA_B48_NO_ENGINE=1)" >&2; exit 2; fi

sdk() { python3 -I "$SDK" "$@"; }
DATE=1764460800

# Clés générées à l'exécution : rien de secret dans le dépôt.
openssl genpkey -algorithm ed25519 -out "$TMP/ent.key" 2> /dev/null
openssl genpkey -algorithm ed25519 -out "$TMP/autre.key" 2> /dev/null
openssl genpkey -algorithm ed25519 -out "$TMP/officielle.key" 2> /dev/null
chmod 0600 "$TMP"/*.key
pub() { openssl pkey -in "$1" -pubout 2> /dev/null; }
fp() { openssl pkey -in "$1" -pubout -outform DER 2> /dev/null | tail -c 32 | sha256sum | cut -d' ' -f1; }

# === 1. SDK de bout en bout ===========================================================
sdk validate "$EXAMPLE" > "$TMP/v.out" 2>&1 && ok "exemple : validate" || { ko "exemple : validate"; cat "$TMP/v.out"; }
if [[ -n "$ENGINE" ]]; then
	sdk test "$EXAMPLE" --engine "$ENGINE" > "$TMP/t.out" 2>&1 && grep -q "banc d'essai réussi" "$TMP/t.out" \
		&& ok "exemple : test confiné ($ENGINE)" || { ko "exemple : test"; cat "$TMP/t.out"; }
	grep -q "trouvé 2" "$TMP/t.out" && ok "exemple : deux appels à eval() trouvés" || ko "exemple : résultats attendus"
else
	echo "info : partie « test » omise (aucun moteur de conteneurs, SCANORIA_B48_NO_ENGINE=1)"
fi

sdk init "$TMP/maison" --id outil-maison --name "Outil maison" > /dev/null && ok "init : squelette" || ko "init"
for f in module.yaml image/Containerfile image/scan.sh image/sarif.awk testbed/src/piege.txt; do
	[[ -f "$TMP/maison/$f" ]] || ko "init : $f absent"
done
sdk init "$TMP/maison" --id outil-maison > /dev/null 2>&1 && ko "init : dossier non vide écrasé" || ok "init : jamais d'écrasement"
sdk init "$TMP/x" --id '../x' > /dev/null 2>&1 && ko "init : identifiant piégé accepté" || ok "init : identifiant piégé refusé"
sdk validate "$TMP/maison" > "$TMP/v.out" 2>&1 && ko "validate : empreinte factice acceptée" || \
	{ grep -q "empreinte d'image encore factice" "$TMP/v.out" && ok "validate : empreinte factice refusée" || ko "validate : message"; }
if [[ -n "$ENGINE" ]]; then
	if "$ENGINE" build -q -t localhost/scanoria-b48-maison -f "$TMP/maison/image/Containerfile" "$TMP/maison/image" > "$TMP/build.out" 2>&1; then
		sdk test "$TMP/maison" --engine "$ENGINE" --image localhost/scanoria-b48-maison --no-pull > "$TMP/t.out" 2>&1 \
			&& ok "squelette : image construite, banc d'essai réussi" || { ko "squelette : test"; cat "$TMP/t.out"; }
		"$ENGINE" rmi -f localhost/scanoria-b48-maison > /dev/null 2>&1 || true
	else
		ko "squelette : construction de l'image"; tail -5 "$TMP/build.out"
	fi
fi
# Contrat de sortie (G2) et banc d'essai obligatoires.
cp -r "$EXAMPLE" "$TMP/sans-sortie"
python3 - "$TMP/sans-sortie/module.yaml" <<-'EOF'
	import sys, re
	p = sys.argv[1]; s = open(p).read()
	s = re.sub(r"outputs:\n  sarif: .*\n", "outputs:\n  json: { path: /out/x.json }\n", s)
	open(p, "w").write(s)
EOF
sdk validate "$TMP/sans-sortie" > "$TMP/v.out" 2>&1 && ko "validate : sortie hors contrat acceptée" || ok "validate : sortie hors contrat (G2) refusée"
cp -r "$EXAMPLE" "$TMP/sans-banc"
rm -rf "$TMP/sans-banc/testbed"
sdk validate "$TMP/sans-banc" > /dev/null 2>&1 && ko "validate : banc d'essai absent accepté" || ok "validate : banc d'essai absent refusé"
cp -r "$EXAMPLE" "$TMP/lien"
ln -s /etc/passwd "$TMP/lien/testbed/src/passwd"
sdk validate "$TMP/lien" > /dev/null 2>&1 && ko "validate : lien dans le banc accepté" || ok "validate : lien dans le banc refusé"

# Index officiel réduit (vrais manifestes git-fetch et gitleaks), construit par catalog/build.py.
mkdir -p "$TMP/off/modules"
cp -r "$ROOT/modules/git-fetch" "$ROOT/modules/gitleaks" "$TMP/off/modules/"
printf 'packs:\n  - { id: base, name: Base, modules: [gitleaks], technologies: [] }\n' > "$TMP/off/packs.yaml"
python3 "$ROOT/catalog/build.py" build --root "$ROOT" --modules "$TMP/off/modules" --packs "$TMP/off/packs.yaml" \
	--version 30 --date "$DATE" --out "$TMP/off/out" > /dev/null
OFFICIAL="$TMP/off/out/catalog-index.json"
sdk validate "$EXAMPLE" --official "$OFFICIAL" > "$TMP/v.out" 2>&1 && ! grep -q avertissement "$TMP/v.out" \
	&& ok "validate --official : dépendance git-fetch vérifiée" || ko "validate --official"
cp -r "$EXAMPLE" "$TMP/gitleaks"
sed -i 's/^id: demo-eval$/id: gitleaks/' "$TMP/gitleaks/module.yaml"
sdk validate "$TMP/gitleaks" --official "$OFFICIAL" > /dev/null 2>&1 && ko "validate : identifiant officiel accepté" || ok "validate : identifiant officiel refusé"

sdk pack "$EXAMPLE" --version 1 --out "$TMP/v1" --official "$OFFICIAL" --date "$DATE" > /dev/null && ok "pack : index privé 1" || ko "pack"
jq -e '.schema == 1 and .version == 1 and .packs == [] and (.modules | length) == 1 and .modules[0].testbed_archive == "testbed-demo-eval-1.0.0.tar.zst"' \
	"$TMP/v1/catalog-index.json" > /dev/null && ok "pack : format de l'index officiel" || ko "pack : format"
sdk pack "$EXAMPLE" --version 1 --out "$TMP/v1b" --official "$OFFICIAL" --date "$DATE" > /dev/null
cmp -s "$TMP/v1/SHA256SUMS" "$TMP/v1b/SHA256SUMS" && ok "pack : reproductible" || ko "pack : non reproductible"
sdk sign "$TMP/v1" --key "$TMP/sans-cle.key" > /dev/null 2>&1 && ko "sign : clé absente acceptée" || ok "sign : aucune clé générée en silence"
cp "$TMP/ent.key" "$TMP/v1/ent.key"
sdk sign "$TMP/v1" --key "$TMP/v1/ent.key" > /dev/null 2>&1 && ko "sign : clé dans le répertoire publié" || ok "sign : clé hors du répertoire publié exigée"
rm "$TMP/v1/ent.key"
sdk sign "$TMP/v1" --key "$TMP/ent.key" --pubout "$TMP/ent.pub" --tar "$TMP/v1.tar" > "$TMP/s.out" 2>&1 && ok "sign" || { ko "sign"; cat "$TMP/s.out"; }
grep -q "$(fp "$TMP/ent.key")" "$TMP/s.out" && ok "sign : empreinte SHA-256 affichée" || ko "sign : empreinte"
openssl pkeyutl -verify -pubin -inkey "$TMP/ent.pub" -rawin -in "$TMP/v1/SHA256SUMS" -sigfile "$TMP/v1/SHA256SUMS.sig" > /dev/null 2>&1 \
	&& ok "sign : signature vérifiable par openssl" || ko "sign : signature"
grep -rlq "PRIVATE KEY" "$TMP/v1" "$TMP/v1.tar" "$TMP/s.out" && ko "sign : clé privée publiée" || ok "sign : aucune clé privée publiée"
grep -rlq "PRIVATE KEY" "$ROOT/tools/sdk" && ko "SDK : contient une clé privée" || ok "SDK : aucune clé"

# === 2. Helper : set-private-catalog ==================================================
T="$TMP/root"
STUBS="$TMP/stubs"
mkdir -p "$T"/var/lib/scanoria/{requests/{tmp,incoming,work,done,failed},catalog,modules,uploads,staging} "$T/run/scanoria" \
	"$T/etc/scanoria" "$STUBS" "$TMP/www"
pub "$TMP/officielle.key" > "$T/etc/scanoria/update-pubkey.pem"
cp "$OFFICIAL" "$T/var/lib/scanoria/catalog/catalog-index.json"
echo '{"modules": {}, "operations": []}' > "$T/var/lib/scanoria/modules/installed.json"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW
cat > "$STUBS/runuser" <<-EOF
	#!/bin/bash
	if [[ " \$* " == *" -d scanoria "* ]]; then cat > "$TMP/psql.in"; cat "$TMP/row.json" 2> /dev/null; exit 0; fi
	exit 0
EOF
# curl : sert $TMP/www/<chemin> pour https://catalogue.exemple.test/<chemin>, journalise chaque URL.
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	out=""; url="\${!#}"
	while [[ \$# -gt 0 ]]; do [[ "\$1" == --output ]] && { out=\$2; shift; }; shift; done
	echo "\$url" >> "$TMP/curl.log"
	rel=\${url#https://catalogue.exemple.test/}
	if [[ "\$rel" != "\$url" && -f "$TMP/www/\$rel" ]]; then cp "$TMP/www/\$rel" "\$out"; printf '200 '; else printf '404 '; fi
EOF
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
chmod 0755 "$STUBS"/*

CAT=7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f
CAT2=8d2e3f4a-5b6c-4d7e-9f0a-1b2c3d4e5f60
PEM=$(pub "$TMP/ent.key")
FP=$(fp "$TMP/ent.key")
row() { # MODIFICATION_JQ
	jq -cn --arg id "$CAT" --arg pem "$PEM" --arg fp "$FP" "
	{id: \$id, name: \"entreprise\", public_key: \$pem, fingerprint: \$fp, index_url: null,
	 enabled: true, index_version: null} | ${1:-.}" > "$TMP/row.json"
}
hx() { # PARAMS : résultat dans $R
	R=$("$HELPER" exec --origin cli --type set-private-catalog --params "$1" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
code() { jq -r .code <<< "$R"; }
upload() { # ARCHIVE : identifiant de téléversement
	local id
	id=$(python3 -c 'import uuid; print(uuid.uuid4())')
	mkdir -p "$T/var/lib/scanoria/uploads/$id"
	cp "$1" "$T/var/lib/scanoria/uploads/$id/catalog.tar"
	printf '%s' "$id"
}
publish() { # ARCHIVE [CATALOGUE]
	hx "{\"catalog_id\":\"${2:-$CAT}\",\"upload_id\":\"$(upload "$1")\"}"
}
variant() { # NOM MODIFICATION_JQ [CLÉ] : archive re-signée d'un index modifié
	local d="$TMP/var-$1"
	rm -rf "$d"; cp -r "$TMP/v1" "$d"
	jq -S "$2" "$TMP/v1/catalog-index.json" > "$d/catalog-index.json"
	(cd "$d" && { sha256sum catalog-index.json | sed 's/ \*/  /'; sha256sum testbed-*.tar.zst 2> /dev/null | sed 's/ \*/  /'; } > SHA256SUMS)
	rm -f "$d/SHA256SUMS.sig"
	openssl pkeyutl -sign -rawin -inkey "${3:-$TMP/ent.key}" -in "$d/SHA256SUMS" -out "$d/SHA256SUMS.sig"
	(cd "$d" && tar -cf "$TMP/var-$1.tar" -- *)
}
MERGED="$T/var/lib/scanoria/catalog/private/modules.json"

# --- 2.1 Schéma de la demande ---
hx '{}'
expect "catalog_id manquant refusé" "$(code)" E_SCHEMA
hx '{"catalog_id":"1 OR 1=1"}'
expect "identifiant SQL piégé refusé" "$(code)" E_SCHEMA
hx "{\"catalog_id\":\"$CAT\",\"public_key\":\"x\"}"
expect "clé dans la demande refusée" "$(code)" E_SCHEMA
hx "{\"catalog_id\":\"$CAT\",\"upload_id\":\"../../etc\"}"
expect "upload_id piégé refusé" "$(code)" E_SCHEMA

# --- 2.2 Ligne relue, clé ---
: > "$TMP/row.json"
hx "{\"catalog_id\":\"$CAT\"}"
expect "ligne absente : rien à retirer" "$(code)/$(jq -r .output.action <<< "$R")" OK/removed
grep -q "\\\\set cat '$CAT'" "$TMP/psql.in" && grep -q ":'cat'::uuid" "$TMP/psql.in" \
	&& ok "identifiant passé en variable psql" || ko "requête psql inattendue"
row '.public_key = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"'
publish "$TMP/v1.tar"
expect "clé mal formée refusée" "$(code)" E_PRIVCAT_KEY
row ".public_key = $(openssl pkey -in "$TMP/ent.key" 2> /dev/null | jq -Rs .)"
publish "$TMP/v1.tar"
expect "clé privée collée refusée" "$(code)" E_PRIVCAT_KEY
row ".fingerprint = \"$(fp "$TMP/autre.key")\""
publish "$TMP/v1.tar"
expect "empreinte confirmée différente : refus" "$(code)" E_PRIVCAT_KEY
row ".public_key = $(pub "$TMP/officielle.key" | jq -Rs .) | .fingerprint = \"$(fp "$TMP/officielle.key")\""
publish "$TMP/v1.tar"
expect "clé officielle comme clé privée refusée" "$(code)" E_PRIVCAT_KEY
row
hx "{\"catalog_id\":\"$CAT\"}"
expect "ni URL ni fichier : refus" "$(code)" E_PRIVCAT_SOURCE

# --- 2.3 Index hostiles ---
variant autre-cle '.' "$TMP/autre.key"
publish "$TMP/var-autre-cle.tar"
expect "index signé par une autre clé refusé" "$(code)" E_PRIVCAT_SIGNATURE
variant officiel '.modules[0].id = "gitleaks" | .modules[0].testbed_archive = "testbed-demo-eval-1.0.0.tar.zst"'
publish "$TMP/var-officiel.tar"
expect "identifiant du catalogue officiel refusé" "$(code)" E_PRIVCAT_OFFICIAL_ID
variant sans-empreinte '.modules[0].image = "mirror.gcr.io/library/busybox:latest"'
publish "$TMP/var-sans-empreinte.tar"
expect "image sans empreinte refusée" "$(code)" E_PRIVCAT_IMAGE
variant hors-schema '.modules[0].scan.privileged = true'
publish "$TMP/var-hors-schema.tar"
expect "manifeste hors schéma refusé" "$(code)" E_PRIVCAT_SCHEMA
variant origine '.modules[0].origin = "private:autre"'
publish "$TMP/var-origine.tar"
expect "origine fixée par l'index refusée" "$(code)" E_PRIVCAT_SCHEMA
variant dependance '.modules[0].requires.modules = ["inconnu"]'
publish "$TMP/var-dependance.tar"
expect "dépendance introuvable refusée" "$(code)" E_PRIVCAT_SCHEMA
variant sans-banc '.modules[0].testbed_archive = null | .modules[0].testbed_sha256 = null'
publish "$TMP/var-sans-banc.tar"
expect "scanner sans banc d'essai refusé" "$(code)" E_PRIVCAT_TESTBED
variant packs '.packs = [{"id": "p1", "name": "P", "modules": ["demo-eval"], "technologies": []}]'
publish "$TMP/var-packs.tar"
expect "packs refusés dans un catalogue privé" "$(code)" E_PRIVCAT_SCHEMA
# Archives piégées (chemins, liens, fichier non listé).
mkdir -p "$TMP/piege"
python3 - "$TMP/v1" "$TMP/piege" <<-'EOF'
	import io, os, sys, tarfile
	src, out = sys.argv[1], sys.argv[2]
	def build(name, extra):
	    with tarfile.open(os.path.join(out, name), "w") as tf:
	        for n in sorted(os.listdir(src)):
	            tf.add(os.path.join(src, n), arcname=n)
	        extra(tf)
	def dotdot(tf):
	    ti = tarfile.TarInfo("../evil"); ti.size = 1; tf.addfile(ti, io.BytesIO(b"x"))
	def link(tf):
	    ti = tarfile.TarInfo("testbed-x-1.0.0.tar.zst"); ti.type = tarfile.SYMTYPE; ti.linkname = "/etc/shadow"; tf.addfile(ti)
	def unlisted(tf):
	    ti = tarfile.TarInfo("testbed-autre-1.0.0.tar.zst"); ti.size = 1; tf.addfile(ti, io.BytesIO(b"x"))
	def subdir(tf):
	    ti = tarfile.TarInfo("sous/SHA256SUMS"); ti.size = 1; tf.addfile(ti, io.BytesIO(b"x"))
	for n, f in (("dotdot.tar", dotdot), ("lien.tar", link), ("non-liste.tar", unlisted), ("sous.tar", subdir)):
	    build(n, f)
EOF
publish "$TMP/piege/dotdot.tar"
expect "archive avec « .. » refusée" "$(code)" E_PRIVCAT_ARCHIVE
[[ ! -e "$T/var/lib/scanoria/evil" && ! -e "$T/var/lib/scanoria/staging/evil" ]] && ok "rien écrit hors du répertoire de travail" || ko "fichier sorti de la zone"
publish "$TMP/piege/lien.tar"
expect "lien dans l'archive refusé" "$(code)" E_PRIVCAT_ARCHIVE
publish "$TMP/piege/sous.tar"
expect "sous-répertoire dans l'archive refusé" "$(code)" E_PRIVCAT_ARCHIVE
publish "$TMP/piege/non-liste.tar"
expect "fichier non listé dans SHA256SUMS refusé" "$(code)" E_PRIVCAT_CHECKSUM
gzip -c "$TMP/v1.tar" > "$TMP/v1.tar.gz"
publish "$TMP/v1.tar.gz"
expect "archive compressée refusée (tar à plat)" "$(code)" E_PRIVCAT_ARCHIVE
id=$(python3 -c 'import uuid; print(uuid.uuid4())')
mkdir -p "$T/var/lib/scanoria/uploads/$id"
ln -s "$TMP/v1.tar" "$T/var/lib/scanoria/uploads/$id/catalog.tar"
hx "{\"catalog_id\":\"$CAT\",\"upload_id\":\"$id\"}"
expect "téléversement par lien symbolique refusé" "$(code)" E_PRIVCAT_ARCHIVE
[[ ! -e "$MERGED" ]] || [[ "$(jq '.modules | length' "$MERGED")" == 0 ]] && ok "aucun échec n'a publié" || ko "publication après un échec"

# --- 2.4 Publication par fichier ---
publish "$TMP/v1.tar"
expect "publication par fichier" "$(code)/$(jq -r .output.action <<< "$R")/$(jq -r .output.version <<< "$R")" OK/published/1
jq -e --arg c "$CAT" '.modules[0].id == "demo-eval" and .modules[0].origin == "private:entreprise" and .modules[0].catalog_id == $c
	and .catalogs[0].name == "entreprise" and .catalogs[0].version == 1' "$MERGED" > /dev/null \
	&& ok "vue fusionnée : origine private:entreprise" || ko "vue fusionnée"
[[ "$(stat -c %a "$MERGED")" == 640 ]] && ok "vue fusionnée en 0640" || ko "droits de la vue fusionnée"
TB=$(jq -r .modules[0].testbed_sha256 "$TMP/v1/catalog-index.json")
[[ -f "$T/var/lib/scanoria/modules/testbeds/$TB.tar.zst" ]] && ok "banc d'essai rangé dans le cache par empreinte" || ko "cache du banc d'essai"
[[ -z "$(find "$T/var/lib/scanoria/uploads/" -mindepth 1 -print -quit)" ]] && ok "téléversements supprimés après lecture" || ko "téléversements non nettoyés"
grep -rq "PRIVATE KEY" "$T/var/lib/scanoria" && ko "clé privée sur l'appliance" || ok "aucune clé privée sur l'appliance"
publish "$TMP/v1.tar"
expect "même index : inchangé" "$(code)/$(jq -r .output.action <<< "$R")" OK/unchanged
python3 -I - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF' > "$TMP/cat.out" && ok "moteur de modules : module privé dans le catalogue" || { ko "moteur de modules"; cat "$TMP/cat.out"; }
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules
	mods = modules.catalog()
	m = modules.lookup(mods, "demo-eval")
	assert m["origin"] == "private:entreprise", m.get("origin")
	assert modules.lookup(mods, "gitleaks").get("origin") is None
	print("ok")
EOF

# --- 2.5 Versions ---
variant v2 '.version = 2'
publish "$TMP/var-v2.tar"
expect "index 2 publié" "$(code)/$(jq -r .output.previous <<< "$R")" OK/1
publish "$TMP/v1.tar"
expect "régression de version refusée" "$(code)" E_PRIVCAT_VERSION
row '.index_version = 2'
variant v2b '.version = 2 | .generated_at = "2026-12-01T00:00:00Z"'
publish "$TMP/var-v2b.tar"
expect "numéro republié avec un autre contenu refusé" "$(code)" E_PRIVCAT_VERSION
jq -e '.catalogs[0].version == 2' "$MERGED" > /dev/null && ok "la publication en place reste la version 2" || ko "publication altérée"

# --- 2.6 Second catalogue privé : pas de doublon d'identifiant ---
PEM2=$(pub "$TMP/autre.key"); FP2=$(fp "$TMP/autre.key")
row2() { jq -cn --arg id "$CAT2" --arg pem "$PEM2" --arg fp "$FP2" "{id: \$id, name: \"equipe\", public_key: \$pem,
	fingerprint: \$fp, index_url: \"https://catalogue.exemple.test/equipe\", enabled: true, index_version: null} | ${1:-.}" > "$TMP/row.json"; }
variant equipe '.' "$TMP/autre.key"
row2
publish "$TMP/var-equipe.tar" "$CAT2"
expect "identifiant d'un autre catalogue privé refusé" "$(code)" E_PRIVCAT_CONFLICT
# Par URL : signature vérifiée avant de télécharger les bancs d'essai.
variant equipe-ok '.modules[0].id = "demo-equipe" | .modules[0].testbed_archive = "testbed-demo-equipe-1.0.0.tar.zst"' "$TMP/autre.key"
mkdir -p "$TMP/www/equipe"
cp "$TMP/var-equipe-ok"/SHA256SUMS "$TMP/var-equipe-ok"/catalog-index.json "$TMP/www/equipe/"
cp "$TMP/var-equipe-ok/testbed-demo-eval-1.0.0.tar.zst" "$TMP/www/equipe/testbed-demo-equipe-1.0.0.tar.zst"
# SHA256SUMS de l'équipe : archive renommée, même contenu.
(cd "$TMP/www/equipe" && { sha256sum catalog-index.json; sha256sum testbed-demo-equipe-1.0.0.tar.zst; } | sed 's/ \*/  /' > SHA256SUMS)
openssl pkeyutl -sign -rawin -inkey "$TMP/ent.key" -in "$TMP/www/equipe/SHA256SUMS" -out "$TMP/www/equipe/SHA256SUMS.sig"
: > "$TMP/curl.log"
hx "{\"catalog_id\":\"$CAT2\"}"
expect "URL : index signé par une autre clé refusé" "$(code)" E_PRIVCAT_SIGNATURE
grep -q testbed- "$TMP/curl.log" && ko "banc d'essai téléchargé avant la signature" || ok "URL : rien d'autre téléchargé sans signature valide"
openssl pkeyutl -sign -rawin -inkey "$TMP/autre.key" -in "$TMP/www/equipe/SHA256SUMS" -out "$TMP/www/equipe/SHA256SUMS.sig"
hx "{\"catalog_id\":\"$CAT2\"}"
expect "publication par URL" "$(code)/$(jq -r .output.action <<< "$R")" OK/published
jq -e '[.modules[].origin] | sort == ["private:entreprise", "private:equipe"]' "$MERGED" > /dev/null \
	&& ok "deux catalogues, chacun son origine" || ko "vue fusionnée à deux catalogues"
grep -q "catalogue.exemple.test/equipe/testbed-demo-equipe-1.0.0.tar.zst" "$TMP/curl.log" && ok "URL : banc d'essai téléchargé ensuite" || ko "URL : banc d'essai"

# --- 2.7 Changement de clé ---
openssl genpkey -algorithm ed25519 -out "$TMP/nouvelle.key" 2> /dev/null
variant v3 '.version = 3' "$TMP/nouvelle.key"
row ".public_key = $(pub "$TMP/nouvelle.key" | jq -Rs .) | .fingerprint = \"$(fp "$TMP/nouvelle.key")\" | .index_version = 2"
publish "$TMP/var-v3.tar"
expect "nouvelle clé : publication signalée" "$(code)/$(jq -r .output.key_changed <<< "$R")" OK/true
publish "$TMP/var-v2.tar"
expect "ancienne clé refusée après changement" "$(code)" E_PRIVCAT_SIGNATURE

# --- 2.8 Retrait bloqué par un module installé ---
jq -n --arg c "$CAT" '{modules: {"demo-eval": {manifest: {id: "demo-eval", type: "scanner", version: "1.0.0",
	origin: "private:entreprise"}, status: "healthy", enabled: true, options: {}}}, operations: []}' \
	> "$T/var/lib/scanoria/modules/installed.json"
row '.enabled = false'
hx "{\"catalog_id\":\"$CAT\"}"
expect "désactivation bloquée par un module installé" "$(code)/$(jq -r '.output.modules[0]' <<< "$R")" E_PRIVCAT_IN_USE/demo-eval
: > "$TMP/row.json"
hx "{\"catalog_id\":\"$CAT\"}"
expect "retrait bloqué par un module installé" "$(code)" E_PRIVCAT_IN_USE
jq -e '.catalogs | length == 2' "$MERGED" > /dev/null && ok "publication conservée" || ko "publication perdue"
echo '{"modules": {}, "operations": []}' > "$T/var/lib/scanoria/modules/installed.json"
hx "{\"catalog_id\":\"$CAT\"}"
expect "retrait une fois le module désinstallé" "$(code)/$(jq -r .output.removed <<< "$R")" OK/true
jq -e '[.modules[].origin] == ["private:equipe"]' "$MERGED" > /dev/null && ok "vue fusionnée sans le catalogue retiré" || ko "vue après retrait"
[[ ! -e "$T/var/lib/scanoria/catalog/private/$CAT" ]] && ok "répertoire du catalogue retiré" || ko "répertoire restant"

# --- 2.9 Identifiant officiel jamais remplacé (index officiel enrichi après coup) ---
jq '.modules += [(.modules[] | select(.id == "gitleaks") | .id = "demo-equipe")] | .modules |= sort_by(.id)' "$OFFICIAL" \
	> "$T/var/lib/scanoria/catalog/catalog-index.json"
python3 -I - "$ROOT/src/rootfs/usr/lib/scanoria/py" <<-'EOF' > "$TMP/cat.out" && ok "identifiant devenu officiel : le privé est écarté" || { ko "identifiant officiel écrasé"; cat "$TMP/cat.out"; }
	import sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import modules
	mods = [m for m in modules.catalog() if m["id"] == "demo-equipe"]
	assert len(mods) == 1 and mods[0].get("origin") is None, mods
EOF

# --- 2.10 Contrats ---
python3 - "$ROOT" <<-'EOF' && ok "codes E_PRIVCAT_* : helper, result.schema.json et console alignés" || ko "codes E_PRIVCAT_* désalignés"
	import json, re, sys
	root = sys.argv[1]
	src = open(root + "/src/rootfs/usr/lib/scanoria/py/scanoria/privcatalog.py").read()
	used = set(re.findall(r"E_PRIVCAT_[A-Z_]+", src))
	common = set(re.findall(r"E_PRIVCAT_[A-Z_]+", open(root + "/src/rootfs/usr/lib/scanoria/py/scanoria/common.py").read()))
	res = set(re.findall(r"E_PRIVCAT_[A-Z_]+", open(root + "/src/rootfs/usr/share/scanoria/requests/result.schema.json").read()))
	ts = set(re.findall(r"E_PRIVCAT_[A-Z_]+", open(root + "/webui/shared/schemas.ts").read()))
	assert used <= common == res == ts, (used - common, common ^ res, res ^ ts)
EOF
cmp -s "$ROOT/catalog/schema/module.schema.json" "$ROOT/src/rootfs/usr/share/scanoria/schemas/module.schema.json" \
	&& ok "schéma des manifestes déployé identique à catalog/schema" || ko "copie du schéma des manifestes différente"

echo "b48 : $PASS ok, $FAIL échec(s)"
[[ $FAIL -eq 0 ]]
