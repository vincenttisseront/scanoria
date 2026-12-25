#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b53 — sauvegardes globales (1.0, chantier C, CLAUDE.md § 10, contrat 57),
# sans root : demandes run-backup, restore-backup et test-backup-destination
# du vrai helper en mode test (SCANORIA_TEST_ROOT). Base servie par un faux
# runuser (tests/lib/fake_backupdb.py : psql, pg_dump, pg_restore), DNS par un
# faux resolvectl, adresses de l'appliance par un faux ip, montages par le
# bouchon du mode test (journalisés), S3 par un faux serveur HTTPS qui vérifie
# la signature v4 (tests/lib/fake_s3.py). Chiffrement par le vrai crypt.mjs
# (Node.js), compression par le vrai zstd.
# Cas :
#   - demandes hostiles (schéma) ; clé de sauvegarde absente ;
#   - sauvegarde locale : archive chiffrée (aucun marqueur en clair), empreinte
#     enregistrée, inventaire sans secret, compagnon sans secret ;
#   - déchiffrement indépendant (crypt.mjs, zstd, tar) et manifeste ;
#   - vérification (restauration d'essai) ; archive altérée ; clé erronée ;
#     archive piégée (chemin « .. », lien symbolique, fichier inattendu) ;
#     schéma plus récent que l'appliance ;
#   - rétention par nombre et par jours, jamais la dernière sauvegarde ;
#   - destinations SMB et NFS : adresses interdites, nom qui ne résout pas,
#     épinglage, nftables, options de montage, configuration changée,
#     chemins « .. » et liens symboliques ; aucun mot de passe journalisé ;
#   - S3 : envoi, liste, vérification, rétention, plusieurs parties,
#     signature fausse refusée ;
#   - restauration confirmée : clé de la console remise ; échec de santé →
#     retour arrière ;
#   - tâche planifiée : rien sans destination ; sauvegarde puis essai mensuel ;
#   - aucun secret dans les résultats, les journaux ni les destinations.
# Dépendances : bash, python3, jq, node (22), zstd, openssl, tar.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
PY="$ROOT/src/rootfs/usr/lib/scanoria/py"
CRYPT="$ROOT/src/rootfs/usr/lib/scanoria/backup/crypt.mjs"
TMP=$(mktemp -d)
S3PID=
cleanup() { [[ -z "$S3PID" ]] || kill "$S3PID" 2> /dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq node zstd openssl tar; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

T="$TMP/root"
STUBS="$TMP/stubs"
export B53_DB="$TMP/db.json"
mkdir -p "$T"/var/lib/scanoria/{requests/{tmp,incoming,work,done,failed},console} "$T/run/scanoria" "$T/etc/scanoria/pki/ca" \
	"$T/opt/scanoria/current" "$STUBS" "$TMP/dns"
echo 1.0.0 > "$T/opt/scanoria/current/VERSION"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
echo "CA-DE-TEST" > "$T/etc/scanoria/pki/ca/ca.crt"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" SCANORIA_TEST_HEALTH_TIMEOUT=2
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW

# Faux outils : base (runuser), adresses (ip), DNS (resolvectl), santé (curl, selftest).
# Le helper ne transmet pas l'environnement aux commandes : réglages du faux runuser dans $TMP/b53.env.
printf '#!/bin/bash\nset -a\n. %q\nexec python3 -I %q "$@"\n' "$TMP/b53.env" "$ROOT/tests/lib/fake_backupdb.py" > "$STUBS/runuser"
cat > "$STUBS/ip" <<-'EOF'
	#!/bin/bash
	if [[ "$2" == addr ]]; then
		printf '[{"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},{"ifname":"eth0","addr_info":[{"local":"192.0.2.5"}]}]\n'
		exit 0
	fi
	exit 2
EOF
cat > "$STUBS/resolvectl" <<-EOF
	#!/bin/bash
	name=\${!#}; type=\${*: -2:1}
	if [[ -f "$TMP/dns/\$name.\$type" ]]; then cat "$TMP/dns/\$name.\$type"
	else echo "\$name: resource record not found" >&2; exit 1; fi
EOF
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	if [[ -f "$TMP/unhealthy" ]]; then echo '{"status":"down"}'; else echo '{"status":"ok","version":"1.0.0"}'; fi
EOF
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-selftest"
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
printf '#!/bin/bash\necho "$*" >> %q\nexit 0\n' "$TMP/systemctl.log" > "$STUBS/systemctl"
ln -s "$(command -v node)" "$STUBS/node"
chmod 0755 "$STUBS"/*
LOG="$T/test-commands.log"

dns() { # nom type adresse...
	local n=$1 t=$2; shift 2
	: > "$TMP/dns/$n.$t"
	for a in "$@"; do printf '%s IN %s %s  -- link: eth0\n' "$n" "$t" "$a" >> "$TMP/dns/$n.$t"; done
}
dns smb.exemple.test A 198.51.100.30
dns nfs.exemple.test A 198.51.100.31
dns boucle.exemple.test A 127.0.0.1
dns appliance.exemple.test A 192.0.2.5
dns podman.exemple.test A 10.89.3.4
dns lien.exemple.test A 169.254.169.254
dns mixte.exemple.test A 198.51.100.32 127.0.0.2

# Clé de la console et secrets scellés au format de la console (contrat 2).
head -c 32 /dev/urandom > "$T/var/lib/scanoria/console/secret.key"
cp "$T/var/lib/scanoria/console/secret.key" "$TMP/console-key.orig"
cat > "$TMP/seal.mjs" <<-'EOF'
	import { createCipheriv, randomBytes } from 'node:crypto'
	import { readFileSync } from 'node:fs'
	const [keyFile, id, value] = process.argv.slice(2)
	const key = readFileSync(keyFile), n = randomBytes(12)
	const c = createCipheriv('aes-256-gcm', key, n); c.setAAD(Buffer.from(id))
	const enc = Buffer.concat([c.update(value, 'utf8'), c.final()])
	process.stdout.write(Buffer.concat([Buffer.from([1]), n, enc, c.getAuthTag()]).toString('base64'))
EOF
seal() { node "$TMP/seal.mjs" "$T/var/lib/scanoria/console/secret.key" "$1" "$2"; }
rnd() { python3 -c 'import secrets,sys; print(secrets.token_urlsafe(int(sys.argv[1])), end="")' "$1"; }

KEY1=$(python3 -c 'import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="), end="")')
KEY2=$(python3 -c 'import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="), end="")')
SMBPW="pw-$(rnd 18)"
S3SK="sk-$(rnd 30)"
K1=0a1b2c3d-1111-4222-8333-444455556661
K2=0a1b2c3d-1111-4222-8333-444455556662
CSMB=0a1b2c3d-1111-4222-8333-444455556663
CS3=0a1b2c3d-1111-4222-8333-444455556664
LOCALD=5e6f7a8b-0000-4000-8000-00000000000a
SMBD=5e6f7a8b-0000-4000-8000-00000000000b
NFSD=5e6f7a8b-0000-4000-8000-00000000000c
S3D=5e6f7a8b-0000-4000-8000-00000000000d
B53_DUMP_MARK="MARQUEUR-EN-CLAIR-$(rnd 9)"
printf 'B53_DB=%q\nB53_DUMP_MARK=%q\n' "$B53_DB" "$B53_DUMP_MARK" > "$TMP/b53.env"

db() { python3 - "$B53_DB" "$@"; }
db_init() {
	jq -n --arg k1 "$K1" --arg k2 "$K2" --arg csmb "$CSMB" --arg cs3 "$CS3" \
		--arg b1 "$(seal "$K1" "$KEY1")" --arg b2 "$(seal "$K2" "$KEY2")" \
		--arg bsmb "$(seal "$CSMB" "$SMBPW")" --arg bs3 "$(seal "$CS3" "$S3SK")" \
		--arg l "$LOCALD" --arg s "$SMBD" --arg n "$NFSD" '
	{settings: {"backup.key_credential_id": $k1},
	 credentials: {($k1): {kind: "backup-key", secret_b64: $b1}, ($k2): {kind: "backup-key", secret_b64: $b2},
	               ($csmb): {kind: "smb-password", username: "sauvegarde", secret_b64: $bsmb},
	               ($cs3): {kind: "s3-secret", username: "scn-ak-test", secret_b64: $bs3}},
	 destinations: {
	   ($l): {id: $l, name: "locale", kind: "local", config: {}, enabled: true, retention_days: 30, retention_count: 7, credential_id: null},
	   ($s): {id: $s, name: "partage", kind: "smb", config: {host: "smb.exemple.test", share: "sauvegardes", path: "scanoria"}, enabled: false,
	          retention_days: 30, retention_count: 7, credential_id: $csmb},
	   ($n): {id: $n, name: "nfs", kind: "nfs", config: {host: "nfs.exemple.test", export: "/srv/sauvegardes"}, enabled: false,
	          retention_days: 30, retention_count: 7, credential_id: null}},
	 runs: {}}' > "$B53_DB"
}
jqdb() { jq -c "$@" "$B53_DB"; }
setdb() { local t; t=$(mktemp); jq "$1" "$B53_DB" > "$t" && mv "$t" "$B53_DB"; }
new_run() { # destination -> identifiant d'une exécution « pending »
	local id
	id=$(python3 -c 'import uuid; print(uuid.uuid4())')
	setdb ".runs[\"$id\"] = {id: \"$id\", destination_id: \"$1\", trigger: \"manual\", status: \"pending\", created_at: \"2026-11-30T00:00:00Z\", restore_tested_at: null}"
	echo "$id"
}
hx() { # TYPE PARAMS : résultat dans $R
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
	cat "$TMP/helper.err" >> "$TMP/helper.all"
	[[ -z "${B53_DEBUG:-}" ]] || [[ "$(jq -r .code <<< "$R")" == OK ]] || { jq -c '{code, message}' <<< "$R"; tail -5 "$TMP/helper.err"; }
}
code() { jq -r .code <<< "$R"; }
run_status() { jqdb -r ".runs[\"$1\"].status"; }

db_init

# === 1. Demandes hostiles (schéma) ======================================================
hx run-backup '{}'
expect "run-backup sans paramètre refusé" "$(code)" E_SCHEMA
hx run-backup "{\"run_id\":\"$LOCALD\",\"trigger\":\"schedule\"}"
expect "run_id et trigger ensemble refusés" "$(code)" E_SCHEMA
hx run-backup '{"trigger":"manual"}'
expect "déclencheur manual refusé sans ligne" "$(code)" E_SCHEMA
hx run-backup '{"run_id":"1 OR 1=1"}'
expect "identifiant piégé refusé" "$(code)" E_SCHEMA
hx restore-backup "{\"run_id\":\"$LOCALD\"}"
expect "restore-backup sans mode refusé" "$(code)" E_SCHEMA
hx restore-backup "{\"run_id\":\"$LOCALD\",\"mode\":\"restore\",\"confirm\":false}"
expect "confirmation fausse refusée" "$(code)" E_SCHEMA
hx test-backup-destination '{"destination_id":"../../etc"}'
expect "destination piégée refusée" "$(code)" E_SCHEMA
hx test-backup-destination "{\"destination_id\":\"$LOCALD\",\"host\":\"smb.exemple.test\"}"
expect "adresse dans la demande refusée (relue en base)" "$(code)" E_SCHEMA

# === 2. Clé de sauvegarde absente ========================================================
setdb '.settings = {}'
RID=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID\"}"
expect "sans clé de sauvegarde : refus" "$(code)" E_BACKUP_KEY
expect "sans clé : exécution marquée en échec" "$(run_status "$RID")" failed
db_init

# === 3. Sauvegarde locale ==============================================================
mkdir -p "$T/var/lib/scanoria/backups/stage/reste-d-un-arret"
echo "$B53_DUMP_MARK" > "$T/var/lib/scanoria/backups/stage/reste-d-un-arret/console.dump"
RID=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID\"}"
expect "sauvegarde locale réussie" "$(code)" OK
expect "exécution réussie en base" "$(run_status "$RID")" succeeded
LD="$T/var/lib/scanoria/backups/local/$LOCALD"
ARCH=$(jqdb -r ".runs[\"$RID\"].contents.archive")
[[ -f "$LD/$ARCH" && -f "$LD/$ARCH.json" ]] && ok "archive et compagnon écrits ($ARCH)" || ko "archive absente"
expect "droits de l'archive" "$(stat -c %a "$LD/$ARCH")" 600
expect "empreinte enregistrée = fichier" "$(jqdb -r ".runs[\"$RID\"].sha256")" "$(sha256sum "$LD/$ARCH" | cut -d' ' -f1)"
expect "taille enregistrée = fichier" "$(jqdb -r ".runs[\"$RID\"].size_bytes")" "$(stat -c %s "$LD/$ARCH")"
! grep -qa "$B53_DUMP_MARK" "$LD/$ARCH" && ok "aucun marqueur de la base en clair dans l'archive" || ko "base en clair dans l'archive"
! grep -qa "CA-DE-TEST" "$LD/$ARCH" && ok "aucun fichier de /etc/scanoria en clair" || ko "configuration en clair"
python3 -c 'import sys; k=open(sys.argv[1],"rb").read(); sys.exit(1 if k in open(sys.argv[2],"rb").read() else 0)' \
	"$T/var/lib/scanoria/console/secret.key" "$LD/$ARCH" && ok "clé de la console absente en clair" || ko "clé de la console en clair"
[[ ! -e "$T/var/lib/scanoria/backups/stage/reste-d-un-arret" ]] && ok "préparation interrompue retirée" || ko "préparation en clair laissée"
[[ -z "$(ls -A "$T/var/lib/scanoria/backups/stage")" ]] && ok "répertoire de préparation vide après la sauvegarde" || ko "préparation non nettoyée"
expect "compagnon : format et empreinte" "$(jq -c '[.format, .run_id, .sha256 == $s]' --arg s "$(jqdb -r ".runs[\"$RID\"].sha256")" "$LD/$ARCH.json")" "[1,\"$RID\",true]"
expect "inventaire : base, clé IA absente, fichiers" "$(jqdb -c ".runs[\"$RID\"].contents | [.format, .console.ai_token_key, .files, .schema_version]")" '[1,false,3,25]'
jqdb ".runs[\"$RID\"].contents" | grep -qiE 'secret_b64|password|"key":|BEGIN' && ko "secret dans l'inventaire" || ok "inventaire sans secret"
expect "rétention des modules écrite" "$(jq -c . "$T/var/lib/scanoria/backups/retention.json")" '{"module_keep":7}'

# === 4. Déchiffrement indépendant ======================================================
jqdb -r ".credentials[\"$K1\"].secret_b64" > "$TMP/k1.b64"
mkdir "$TMP/clair"
node "$CRYPT" decrypt "$T/var/lib/scanoria/console/secret.key" "$K1" "$TMP/k1.b64" < "$LD/$ARCH" | zstd -q -d -c | tar -x -C "$TMP/clair"
grep -q "$B53_DUMP_MARK" "$TMP/clair/console.dump" && ok "archive déchiffrable par la clé : base présente" || ko "base absente après déchiffrement"
cmp -s "$TMP/clair/keys/secret.key" "$T/var/lib/scanoria/console/secret.key" && ok "clé de la console sauvegardée" || ko "clé de la console absente"
tar -tf "$TMP/clair/etc.tar" | grep -qx 'pki/ca/ca.crt' && ok "AC interne dans etc.tar" || ko "AC interne absente"
expect "manifeste : empreintes justes" "$(cd "$TMP/clair" && jq -r '.files[] | "\(.sha256)  \(.name)"' manifest.json | sha256sum -c --quiet - && echo oui)" oui
node "$CRYPT" decrypt "$T/var/lib/scanoria/console/secret.key" "$K2" <(jqdb -r ".credentials[\"$K2\"].secret_b64") < "$LD/$ARCH" > /dev/null 2>&1 \
	&& ko "autre clé acceptée par crypt.mjs" || ok "crypt.mjs refuse une autre clé"

# === 5. Vérification (restauration d'essai) ============================================
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "vérification réussie" "$(code)" OK
[[ "$(jqdb -r ".runs[\"$RID\"].restore_tested_at")" != null ]] && ok "restore_tested_at rempli" || ko "restore_tested_at vide"
expect "inventaire marqué vérifié" "$(jqdb -r ".runs[\"$RID\"].contents.verified")" true
grep -q '"db": "scanoria_restore_check"' "$B53_DB.sql" && ok "base restaurée dans une base jetable" || ko "base jetable non utilisée"
grep -q "DROP DATABASE IF EXISTS scanoria_restore_check" "$B53_DB.sql" && ok "base jetable supprimée" || ko "base jetable gardée"
! grep -q "systemctl stop" "$TMP/systemctl.log" 2> /dev/null && ok "vérification sans arrêt de la console" || ko "console arrêtée par une vérification"
echo B53_CHECK_SCHEMA=99 >> "$TMP/b53.env"
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "schéma plus récent que l'appliance refusé" "$(code)" E_BACKUP_SCHEMA
sed -i '/^B53_CHECK_SCHEMA=/d' "$TMP/b53.env"

cp "$LD/$ARCH" "$TMP/arch.orig"
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p,"wb").write(b)' "$LD/$ARCH"
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "archive altérée : empreinte refusée" "$(code)" E_BACKUP_INVALID
setdb ".runs[\"$RID\"].sha256 = \"$(sha256sum "$LD/$ARCH" | cut -d' ' -f1)\""
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "archive altérée même avec son empreinte : déchiffrement refusé" "$(code)" E_BACKUP_DECRYPT
cp "$TMP/arch.orig" "$LD/$ARCH"
setdb ".runs[\"$RID\"].sha256 = \"$(sha256sum "$LD/$ARCH" | cut -d' ' -f1)\""
setdb ".settings[\"backup.key_credential_id\"] = \"$K2\""
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "clé erronée : signalée par l'empreinte de clé" "$(code)" E_BACKUP_KEY
mv "$LD/$ARCH.json" "$TMP/side.json"
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "clé erronée sans compagnon : déchiffrement refusé" "$(code)" E_BACKUP_DECRYPT
mv "$TMP/side.json" "$LD/$ARCH.json"
setdb ".settings[\"backup.key_credential_id\"] = \"$K1\""
setdb ".runs[\"$RID\"].contents.archive = \"../../../etc/passwd\""
hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
expect "nom d'archive piégé refusé" "$(code)" E_BACKUP_INVALID
setdb ".runs[\"$RID\"].contents.archive = \"$ARCH\""

# Archives piégées, chiffrées par la bonne clé : entrée « .. », lien, fichier inattendu.
trap_archive() { # NOM_CAS SCRIPT_PYTHON(tar dans $1) -> archive chiffrée $LD/$ARCH
	python3 - "$TMP/piege.tar" "$TMP/clair" <<< "$2"
	zstd -q -c "$TMP/piege.tar" | node "$CRYPT" encrypt "$T/var/lib/scanoria/console/secret.key" "$K1" "$TMP/k1.b64" > "$LD/$ARCH"
	setdb ".runs[\"$RID\"].sha256 = \"$(sha256sum "$LD/$ARCH" | cut -d' ' -f1)\" | .runs[\"$RID\"].size_bytes = $(stat -c %s "$LD/$ARCH")"
	hx restore-backup "{\"run_id\":\"$RID\",\"mode\":\"verify\"}"
	expect "archive piégée refusée : $1" "$(code)" E_BACKUP_INVALID
	[[ ! -e "$T/var/lib/scanoria/evil" && ! -e "$T/evil" ]] && ok "rien écrit hors de la préparation : $1" || ko "écriture hors de la préparation : $1"
}
trap_archive "chemin .." 'import sys,tarfile,io
t=tarfile.open(sys.argv[1],"w"); d=b"x"; i=tarfile.TarInfo("../../evil"); i.size=1; t.addfile(i, io.BytesIO(d)); t.close()'
trap_archive "lien symbolique" 'import sys,tarfile
t=tarfile.open(sys.argv[1],"w"); i=tarfile.TarInfo("keys"); i.type=tarfile.SYMTYPE; i.linkname="/"; t.addfile(i); t.close()'
trap_archive "fichier inattendu" 'import sys,tarfile,os
t=tarfile.open(sys.argv[1],"w")
for n in ("manifest.json","console.dump","etc.tar"): t.add(os.path.join(sys.argv[2],n), n)
t.add(os.path.join(sys.argv[2],"console.dump"), "modules/x/run.sh"); t.close()'
trap_archive "fichier hors manifeste" 'import sys,tarfile,os,io
t=tarfile.open(sys.argv[1],"w"); t.add(os.path.join(sys.argv[2],"keys"), "keys", recursive=False)
for n in ("manifest.json","console.dump","etc.tar","keys/secret.key"): t.add(os.path.join(sys.argv[2],n), n)
i=tarfile.TarInfo("keys/ai-token.key"); i.size=32; t.addfile(i, io.BytesIO(b"k"*32)); t.close()'
cp "$TMP/arch.orig" "$LD/$ARCH"
setdb ".runs[\"$RID\"].sha256 = \"$(sha256sum "$LD/$ARCH" | cut -d' ' -f1)\" | .runs[\"$RID\"].size_bytes = $(stat -c %s "$LD/$ARCH")"

# === 6. Rétention ======================================================================
# Dates relatives au jour du test : fixes, elles finissent par dépasser retention_days (30).
for s in 20250101T000000Z $(for d in 20 10 5; do date -u -d "$d days ago" +%Y%m%dT000000Z; done); do
	: > "$LD/scanoria-$s-0000000${s:7:1}.scnbk"; echo '{}' > "$LD/scanoria-$s-0000000${s:7:1}.scnbk.json"
done
: > "$LD/autre-fichier.txt"
setdb ".destinations[\"$LOCALD\"].retention_count = 3"
RID2=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID2\"}"
expect "deuxième sauvegarde locale" "$(code)" OK
mapfile -t LEFT < <(find "$LD" -maxdepth 1 -name "scanoria-*.scnbk" -printf "%f\n" | sort)
expect "rétention par nombre : 3 archives gardées" "${#LEFT[@]}" 3
[[ ! -e "$LD/scanoria-20250101T000000Z-00000001.scnbk" && ! -e "$LD/scanoria-20250101T000000Z-00000001.scnbk.json" ]] \
	&& ok "plus ancienne retirée avec son compagnon" || ko "plus ancienne gardée"
[[ -e "$LD/autre-fichier.txt" ]] && ok "fichier étranger jamais supprimé" || ko "fichier étranger supprimé"
setdb ".destinations[\"$LOCALD\"].retention_count = 1000 | .destinations[\"$LOCALD\"].retention_days = 1"
RID3=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID3\"}"
mapfile -t LEFT < <(find "$LD" -maxdepth 1 -name "scanoria-*.scnbk" -printf "%f\n" | sort)
expect "rétention par jours : seules les archives du jour restent" "$(printf '%s\n' "${LEFT[@]}" | grep -c "$(date -u +%Y%m%d)")" "${#LEFT[@]}"
setdb ".destinations[\"$LOCALD\"].retention_count = 1"
RID4=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID4\"}"
ARCH4=$(jqdb -r ".runs[\"$RID4\"].contents.archive")
[[ -f "$LD/$ARCH4" ]] && ok "la dernière sauvegarde réussie n'est jamais retirée" || ko "dernière sauvegarde retirée"
setdb ".destinations[\"$LOCALD\"].retention_count = 7 | .destinations[\"$LOCALD\"].retention_days = 30"

# Liens symboliques et chemins piégés côté local.
mv "$LD" "$TMP/ld.saved"; ln -s /tmp "$LD"
RID5=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID5\"}"
[[ "$(code)" != OK ]] && ok "répertoire local remplacé par un lien : refus ($(code))" || ko "lien symbolique suivi"
rm "$LD"; mv "$TMP/ld.saved" "$LD"
setdb ".destinations[\"$LOCALD\"].config = {path: \"../../etc\"}"
RID5=$(new_run "$LOCALD")
hx run-backup "{\"run_id\":\"$RID5\"}"
expect "chemin local hors de la destination refusé" "$(code)" E_BACKUP_DESTINATION
setdb ".destinations[\"$LOCALD\"].config = {}"

# === 7. SMB et NFS : adresses, épinglage, nftables, montages ===========================
for h in boucle appliance podman lien mixte; do
	setdb ".destinations[\"$SMBD\"].config.host = \"$h.exemple.test\""
	hx test-backup-destination "{\"destination_id\":\"$SMBD\"}"
	expect "SMB vers $h refusé" "$(code)" E_BACKUP_FORBIDDEN_ADDRESS
done
setdb ".destinations[\"$SMBD\"].config.host = \"absent.exemple.test\""
hx test-backup-destination "{\"destination_id\":\"$SMBD\"}"
expect "nom qui ne résout pas" "$(code)" E_BACKUP_UNRESOLVED
[[ "$(jqdb -r ".destinations[\"$SMBD\"].last_error")" == E_BACKUP_UNRESOLVED* ]] && ok "erreur notée sur la destination" || ko "erreur non notée"
for bad in '{host: "smb.exemple.test", share: "a/../b"}' '{host: "smb.exemple.test", share: "s", path: "../x"}' \
	'{host: "user@smb.exemple.test", share: "s"}' '{host: "smb.exemple.test", share: "s", version: "1.0"}' \
	'{host: "smb.exemple.test", share: "s", options: "exec"}' '{host: "010.0.0.1", share: "s"}'; do
	setdb ".destinations[\"$SMBD\"].config = $bad"
	hx test-backup-destination "{\"destination_id\":\"$SMBD\"}"
	expect "configuration SMB refusée : $bad" "$(code)" E_BACKUP_DESTINATION
done
setdb ".destinations[\"$SMBD\"].config = {host: \"smb.exemple.test\", share: \"sauvegardes\", path: \"scanoria\"}"
: > "$LOG"
hx test-backup-destination "{\"destination_id\":\"$SMBD\"}"
expect "essai SMB réussi" "$(code)" OK
expect "adresse épinglée" "$(jq -c .addresses "$T/var/lib/scanoria/backups/destinations/$SMBD.json")" '["198.51.100.30"]'
NFT="$T/etc/scanoria/nftables/backup.nft"
grep -q 'ip daddr . tcp dport { 198.51.100.30 . 445 } accept' "$NFT" && ok "nftables : SMB vers le seul serveur épinglé" || ko "règle SMB absente"
grep -q 'tcp dport { 445, 2049 } counter reject' "$NFT" && ok "nftables : SMB et NFS refusés ailleurs" || ko "refus SMB/NFS absent"
grep -q 'meta skuid 64992 counter reject' "$NFT" && ok "nftables : compte S3 fermé sans destination S3" || ko "compte S3 non fermé"
MOUNT=$(grep '^\["mount"' "$LOG" | head -1)
jq -e '.[2] == "cifs" and .[3] == "//smb.exemple.test/sauvegardes"' <<< "$MOUNT" > /dev/null && ok "montage cifs du partage déclaré" || ko "montage inattendu : $MOUNT"
OPTS=$(jq -r '.[-1]' <<< "$MOUNT")
for o in nosuid nodev noexec ip=198.51.100.30 vers=3.1.1; do
	[[ ",$OPTS," == *",$o,"* ]] && ok "option de montage $o" || ko "option $o absente ($OPTS)"
done
[[ ",$OPTS," != *",exec,"* && ",$OPTS," != *",suid,"* ]] && ok "jamais exec ni suid" || ko "option dangereuse"
compgen -G "$T/run/scanoria/backup/.cred*" > /dev/null && ko "fichier d'identifiants SMB laissé" || ok "fichier d'identifiants SMB retiré après le montage"
grep -q '^\["umount"' "$LOG" && ok "partage démonté après l'essai" || ko "partage resté monté"
setdb ".destinations[\"$SMBD\"].enabled = true"
RID6=$(new_run "$SMBD")
hx run-backup "{\"run_id\":\"$RID6\"}"
expect "sauvegarde sur le partage SMB" "$(code)" OK
ARCH6=$(jqdb -r ".runs[\"$RID6\"].contents.archive")
[[ -f "$T/run/scanoria/backup/$SMBD/scanoria/$ARCH6" ]] && ok "archive écrite dans le sous-répertoire du partage" || ko "archive SMB absente"
setdb ".destinations[\"$SMBD\"].config.path = \"autre\""
RID7=$(new_run "$SMBD")
hx run-backup "{\"run_id\":\"$RID7\"}"
expect "configuration changée depuis l'essai : refus" "$(code)" E_BACKUP_DESTINATION
expect "exécution refusée marquée en échec" "$(run_status "$RID7")" failed
setdb ".destinations[\"$SMBD\"].config.path = \"scanoria\" | .destinations[\"$SMBD\"].enabled = false"
mkdir -p "$TMP/ailleurs"; rm -rf "$T/run/scanoria/backup/$SMBD/scanoria"; ln -s "$TMP/ailleurs" "$T/run/scanoria/backup/$SMBD/scanoria"
RID8=$(new_run "$SMBD")
hx run-backup "{\"run_id\":\"$RID8\"}"
[[ "$(code)" != OK && -z "$(ls -A "$TMP/ailleurs")" ]] && ok "lien symbolique sur le partage jamais suivi ($(code))" || ko "lien suivi sur le partage"
rm -f "$T/run/scanoria/backup/$SMBD/scanoria"

: > "$LOG"
hx test-backup-destination "{\"destination_id\":\"$NFSD\"}"
expect "essai NFS réussi" "$(code)" OK
MOUNT=$(grep '^\["mount"' "$LOG" | head -1)
jq -e '.[2] == "nfs4" and .[3] == "198.51.100.31:/srv/sauvegardes"' <<< "$MOUNT" > /dev/null && ok "montage NFS 4 vers l'adresse épinglée" || ko "montage NFS inattendu : $MOUNT"
OPTS=$(jq -r '.[-1]' <<< "$MOUNT")
for o in nosuid nodev noexec vers=4.2 proto=tcp port=2049; do
	[[ ",$OPTS," == *",$o,"* ]] && ok "option NFS $o" || ko "option NFS $o absente ($OPTS)"
done
grep -q '198.51.100.31 . 2049' "$NFT" && grep -q '198.51.100.30 . 445' "$NFT" && ok "nftables : les deux serveurs épinglés" || ko "épinglages incomplets"
setdb ".destinations[\"$NFSD\"].credential_id = \"$CSMB\""
hx test-backup-destination "{\"destination_id\":\"$NFSD\"}"
expect "NFS avec un identifiant refusé" "$(code)" E_BACKUP_DESTINATION
setdb ".destinations[\"$NFSD\"].credential_id = null"
setdb "del(.destinations[\"$NFSD\"])"
hx test-backup-destination "{\"destination_id\":\"$NFSD\"}"
expect "destination supprimée" "$(code)" E_BACKUP_NOT_FOUND
[[ ! -e "$T/var/lib/scanoria/backups/destinations/$NFSD.json" ]] && ! grep -q 198.51.100.31 "$NFT" \
	&& ok "épinglage et règle retirés avec la destination" || ko "règle d'une destination supprimée gardée"
grep -rqF "$SMBPW" "$LOG" "$T/var/lib/scanoria/requests" "$TMP/helper.all" "$B53_DB.sql" && ko "mot de passe SMB journalisé" \
	|| ok "mot de passe SMB absent des journaux, résultats et requêtes"

# === 8. S3 (faux serveur HTTPS, signature v4 vérifiée) ================================
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=s3.exemple.test" \
	-addext "subjectAltName=DNS:s3.exemple.test" -keyout "$TMP/s3.key" -out "$TMP/s3.crt" 2> /dev/null
printf '%s' "$S3SK" > "$TMP/s3.secret"
mkdir -p "$TMP/s3"
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
python3 -I "$ROOT/tests/lib/fake_s3.py" "$PORT" "$TMP/s3.crt" "$TMP/s3.key" "$TMP/s3" sauvegardes scn-ak-test "$TMP/s3.secret" &
S3PID=$!
for _ in $(seq 50); do python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1",int(sys.argv[1])),1)' "$PORT" 2> /dev/null && break; sleep 0.1; done
t=$(mktemp); jq --arg ca "$(cat "$TMP/s3.crt")" --arg id "$S3D" --arg c "$CS3" --arg ep "https://s3.exemple.test:$PORT" \
	'.destinations[$id] = {id: $id, name: "objets", kind: "s3", enabled: true, retention_days: 30, retention_count: 2, credential_id: $c,
	 config: {endpoint: $ep, bucket: "sauvegardes", prefix: "appliance", ca_pem: $ca}}' "$B53_DB" > "$t" && mv "$t" "$B53_DB"
dns s3.exemple.test A 127.0.0.1
hx test-backup-destination "{\"destination_id\":\"$S3D\"}"
expect "S3 vers le bouclage refusé" "$(code)" E_BACKUP_FORBIDDEN_ADDRESS
# Épinglage posé à la main sur le bouclage (le faux serveur ne peut écouter ailleurs sans root).
python3 - "$T" "$S3D" "$PORT" "$B53_DB" <<-'EOF'
	import hashlib, json, sys
	root, did, port, db = sys.argv[1:]
	d = json.load(open(db))["destinations"][did]
	h = hashlib.sha256(json.dumps(["s3", d["config"], d["credential_id"]], sort_keys=True).encode()).hexdigest()
	json.dump({"version": 1, "id": did, "kind": "s3", "config_sha256": h, "host": "s3.exemple.test", "port": int(port),
	           "addresses": ["127.0.0.1"], "pinned_at": "2026-11-30T00:00:00Z"},
	          open("%s/var/lib/scanoria/backups/destinations/%s.json" % (root, did), "w"))
EOF
setdb ".destinations[\"$LOCALD\"].enabled = false"
RS=$(new_run "$S3D")
hx run-backup "{\"run_id\":\"$RS\"}"
expect "sauvegarde S3 réussie" "$(code)" OK
ARCHS=$(jqdb -r ".runs[\"$RS\"].contents.archive")
[[ -f "$TMP/s3/objects/appliance%2F$ARCHS" && -f "$TMP/s3/objects/appliance%2F$ARCHS.json" ]] && ok "objet et compagnon sous le préfixe" || ko "objet S3 absent"
expect "objet S3 = archive enregistrée" "$(sha256sum "$TMP/s3/objects/appliance%2F$ARCHS" | cut -d' ' -f1)" "$(jqdb -r ".runs[\"$RS\"].sha256")"
! grep -qa "$B53_DUMP_MARK" "$TMP/s3/objects/appliance%2F$ARCHS" && ok "objet S3 chiffré" || ko "objet S3 en clair"
hx restore-backup "{\"run_id\":\"$RS\",\"mode\":\"verify\"}"
expect "vérification depuis S3" "$(code)" OK
for _ in 1 2; do r=$(new_run "$S3D"); hx run-backup "{\"run_id\":\"$r\"}"; done
expect "rétention S3 : 2 archives" "$(find "$TMP/s3/objects" -name '*.scnbk' | wc -l)" 2
grep -q "^GET /sauvegardes?.*list-type=2" "$TMP/s3/requests.log" && grep -q "^DELETE /sauvegardes/appliance/" "$TMP/s3/requests.log" \
	&& ok "liste et suppression S3 signées" || ko "liste ou suppression S3 absentes"
! grep -q ' 403$' "$TMP/s3/requests.log" && ok "toutes les signatures v4 acceptées par le serveur" || ko "signature v4 refusée"
grep -q 'meta skuid 64992 ip daddr . tcp dport { 127.0.0.1 . '"$PORT"' } accept' "$NFT" && ok "nftables : compte S3 vers le seul serveur épinglé" || ko "règle S3 absente"
# Plusieurs parties et signature fausse : client s3.py appelé directement.
PYTHONPATH="$PY" python3 - "$PORT" "$TMP/s3.crt" "$S3SK" <<-'EOF' && ok "S3 : envoi en plusieurs parties relu à l'identique" || ko "S3 : plusieurs parties"
	import io, os, sys
	from scanoria import s3
	s3.PART_SIZE = 64 << 10
	conf = {"host": "s3.exemple.test", "port": sys.argv[1], "addresses": ["127.0.0.1"], "bucket": "sauvegardes",
	        "access_key": "scn-ak-test", "secret_key": sys.argv[3], "ca_pem": open(sys.argv[2]).read()}
	data = os.urandom(200 << 10)
	c = s3.Client(conf)
	c.put_file("essai/grand", io.BytesIO(data), len(data))
	out = io.BytesIO(); c.get_file("essai/grand", out, len(data))
	assert out.getvalue() == data
	bad = s3.Client(dict(conf, secret_key="faux-" + sys.argv[3]))
	try:
	    bad.head_bucket(); sys.exit(1)
	except s3.S3Error as e:
	    assert e.status == 403, e.status
	try:
	    s3.Client(dict(conf, ca_pem=None, ca_file="/dev/null")).head_bucket(); sys.exit(1)
	except s3.S3Error as e:
	    assert e.code == "tls", e.code
EOF
grep -rqF "$S3SK" "$LOG" "$T/var/lib/scanoria/requests" "$TMP/helper.all" "$B53_DB.sql" "$TMP/s3/requests.log" && ko "secret S3 journalisé" \
	|| ok "secret S3 absent des journaux, résultats et requêtes"
setdb ".destinations[\"$S3D\"].enabled = false | .destinations[\"$LOCALD\"].enabled = true"

# === 9. Appliance neuve : archives retrouvées sur la destination =======================
NEWRUN=$(python3 -c 'import uuid; print(uuid.uuid4())')
NEWDAY=$(date -u -d "2 days ago" +%Y-%m-%d) # relatif au jour du test (rétention de 30 jours)
cp "$LD/$ARCH4" "$LD/scanoria-${NEWDAY//-/}T000000Z-${NEWRUN:0:8}.scnbk"
jq --arg id "$NEWRUN" '.run_id = $id | .created_at = "'"$NEWDAY"'T00:00:00Z"' "$LD/$ARCH4.json" > "$LD/scanoria-${NEWDAY//-/}T000000Z-${NEWRUN:0:8}.scnbk.json"
hx test-backup-destination "{\"destination_id\":\"$LOCALD\"}"
expect "essai local" "$(code)" OK
expect "archive inconnue enregistrée comme importée" "$(jqdb -c ".runs[\"$NEWRUN\"] | [.status, .contents.imported, .contents.same_key]")" '["succeeded",true,true]'

# === 10. Restauration confirmée, puis échec de santé et retour arrière =================
hx restore-backup "{\"run_id\":\"$RID4\",\"mode\":\"restore\"}"
expect "restauration sans confirmation refusée" "$(code)" E_INVALID_PARAM
# Nouvelle clé de la console (appliance réinstallée) : la clé de sauvegarde y est rescellée,
# comme quand l'administrateur la saisit dans la console d'une appliance neuve.
head -c 32 /dev/urandom > "$T/var/lib/scanoria/console/secret.key"
cp "$T/var/lib/scanoria/console/secret.key" "$TMP/console-key.new"
setdb ".credentials[\"$K1\"].secret_b64 = \"$(seal "$K1" "$KEY1")\""
: > "$TMP/systemctl.log"; : > "$B53_DB.restored"
hx restore-backup "{\"run_id\":\"$RID4\",\"mode\":\"restore\",\"confirm\":true}"
expect "restauration confirmée" "$(code)" OK
cmp -s "$T/var/lib/scanoria/console/secret.key" "$TMP/console-key.orig" && ok "clé de la console remise depuis la sauvegarde" || ko "clé non restaurée"
grep -q "^stop scanoria-console.service" "$TMP/systemctl.log" && grep -q "^start scanoria-console.service" "$TMP/systemctl.log" \
	&& ok "console arrêtée puis redémarrée" || ko "console non arrêtée"
grep -q "PGDMP$B53_DUMP_MARK" "$B53_DB.restored" && ok "base de la console restaurée" || ko "base non restaurée"
expect "AC interne restaurée (même nom)" "$(cat "$T/etc/scanoria/pki/ca/ca.crt")" CA-DE-TEST
[[ -z "$(ls -A "$T/var/lib/scanoria/backups/pre-restore")" ]] && ok "copie de sécurité retirée après succès" || ko "copie de sécurité laissée"
tail -n 40 "$B53_DB.sql" | grep -F "DELETE FROM backup_runs WHERE status IN ('pending', 'running') AND id <>" | grep -qF "$RID4" \
	&& ok "historique restauré réconcilié (cette sauvegarde réussie, exécutions en cours retirées)" || ko "historique restauré non réconcilié"
cp "$TMP/console-key.new" "$T/var/lib/scanoria/console/secret.key"
echo "CA-NOUVELLE" > "$T/etc/scanoria/pki/ca/ca.crt"
touch "$TMP/unhealthy"
hx restore-backup "{\"run_id\":\"$RID4\",\"mode\":\"restore\",\"confirm\":true}"
expect "santé absente : retour arrière" "$(code)" E_BACKUP_ROLLED_BACK
cmp -s "$T/var/lib/scanoria/console/secret.key" "$TMP/console-key.new" && ok "état d'avant remis (clé de la console)" || ko "retour arrière incomplet"
expect "retour arrière : AC interne d'avant remise" "$(cat "$T/etc/scanoria/pki/ca/ca.crt")" CA-NOUVELLE
[[ -z "$(ls -A "$T/var/lib/scanoria/backups/pre-restore")" ]] && ok "copie de sécurité en clair retirée après le retour arrière" || ko "copie de sécurité laissée après le retour arrière"
rm -f "$TMP/unhealthy"
# Interruption hors erreur prévue (écriture impossible dans /etc/scanoria) : retour arrière aussi.
rm "$T/etc/scanoria/pki/ca/ca.crt"; mkdir "$T/etc/scanoria/pki/ca/ca.crt"
hx restore-backup "{\"run_id\":\"$RID4\",\"mode\":\"restore\",\"confirm\":true}"
expect "écriture impossible pendant la restauration : retour arrière" "$(code)" E_BACKUP_ROLLED_BACK
cmp -s "$T/var/lib/scanoria/console/secret.key" "$TMP/console-key.new" && ok "interruption : clé de la console d'avant remise" || ko "interruption : clé non remise"
grep -q "^start scanoria-console.service" <(tail -n 3 "$TMP/systemctl.log") && ok "interruption : console redémarrée" || ko "interruption : console laissée arrêtée"
rmdir "$T/etc/scanoria/pki/ca/ca.crt"; echo "CA-DE-TEST" > "$T/etc/scanoria/pki/ca/ca.crt"
cp "$TMP/console-key.orig" "$T/var/lib/scanoria/console/secret.key"
setdb ".credentials[\"$K1\"].secret_b64 = \"$(seal "$K1" "$KEY1")\""

# === 11. Tâche planifiée ===============================================================
setdb '.destinations |= map_values(.enabled = false)'
N0=$(jqdb '.runs | length')
"$HELPER" scheduled backup > /dev/null 2>&1 && ok "tâche planifiée sans destination : sans effet" || ko "tâche planifiée en échec sans destination"
expect "aucune exécution créée sans destination" "$(jqdb '.runs | length')" "$N0"
setdb ".destinations[\"$LOCALD\"].enabled = true | .runs |= map_values(.restore_tested_at = null)"
"$HELPER" scheduled backup > "$TMP/sched.out" 2>&1 && ok "tâche planifiée réussie" || { ko "tâche planifiée en échec"; sed 's/^/     /' "$TMP/sched.out" | head -30; }
expect "exécution planifiée créée" "$(jqdb '[.runs[] | select(.trigger == "schedule" and .status == "succeeded")] | length')" 1
[[ "$(jqdb -r "[.runs[] | select(.destination_id == \"$LOCALD\" and .restore_tested_at != null)] | length")" -ge 1 ]] \
	&& ok "restauration d'essai mensuelle faite" || ko "pas de restauration d'essai"

# Restauration de /etc/scanoria : un lien symbolique en route n'est jamais suivi.
mkdir -p "$TMP/etcroot/etc/scanoria" "$TMP/etcailleurs"
ln -s "$TMP/etcailleurs" "$TMP/etcroot/etc/scanoria/pki"
SCANORIA_TEST_ROOT="$TMP/etcroot" PYTHONPATH="$PY" python3 - "$TMP/etc-lien.tar" "$TMP/etcailleurs" <<-'EOF' \
	&& ok "restauration de /etc : lien symbolique refusé, rien écrit hors de /etc/scanoria" || ko "lien suivi à la restauration de /etc"
	import io, os, sys, tarfile
	from scanoria import gbackup
	with tarfile.open(sys.argv[1], "w") as t:
	    ti = tarfile.TarInfo("pki/ca.crt"); ti.size = 2; t.addfile(ti, io.BytesIO(b"AC"))
	try:
	    gbackup.restore_etc(sys.argv[1], True); sys.exit(1)
	except gbackup.Fail as e:
	    assert e.code == "E_BACKUP_FAILED", e.code
	assert os.listdir(sys.argv[2]) == []
EOF

# === 12. Aucun secret dans les résultats ================================================
for s in "$KEY1" "$KEY2" "$SMBPW" "$S3SK"; do
	grep -rqF "$s" "$T/var/lib/scanoria/requests" "$TMP/helper.all" "$LOG" "$B53_DB.sql" "$T/var/lib/scanoria/backups/local" && { ko "secret retrouvé"; break; }
done && ok "ni clé de sauvegarde ni secret de destination dans les résultats, journaux ou destinations" || true

echo
echo "b53-sauvegardes : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
