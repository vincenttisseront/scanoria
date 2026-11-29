#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b44 — runners CI (0.9, chantier D, § 8, contrat 48), sans root : demandes
# register-runner et unregister-runner du vrai helper en mode test
# (SCANORIA_TEST_ROOT), ligne runner_registrations servie par un faux psql,
# jeton chiffré au format de la console (AES-256-GCM) et déchiffré par
# unseal.mjs. Cas hostiles : paramètres piégés, ligne absente ou d'un autre
# module, état interdit, module absent ou d'une autre forge, facturation
# GitHub non acceptée, jeton absent, d'un autre type, altéré ou d'une autre
# ligne, forge http, en bouclage ou de l'appliance, étiquettes et portée
# piégées, lien symbolique posé à la place d'un répertoire. Succès Forgejo et
# GitHub : unité sans privilège, aucun jeton hors du fichier 0600 prévu (ni
# résultat, ni configuration, ni argv), table nftables limitée à la forge ;
# désenregistrement complet et idempotent ; point d'entrée GitHub qui refuse un
# dépôt public (fausse API).
# Dépendances : bash, python3, jq, node.

# Les motifs jq et les programmes sont volontairement entre apostrophes.
# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="$ROOT/src/rootfs/usr/sbin/scanoria-helper"
ENTRY="$ROOT/src/rootfs/usr/lib/scanoria/runners/github-entrypoint.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq node; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

T="$TMP/root"
STUBS="$TMP/stubs"
CALLS="$TMP/calls.log"
mkdir -p "$T"/var/lib/scanoria/requests/{tmp,incoming,work,done,failed} "$T/run/scanoria" \
	"$T/etc/scanoria/nftables" "$T/var/lib/scanoria/console" "$T/var/lib/scanoria/modules" "$STUBS" "$TMP/dns"
echo '{"fqdn": "analyse.exemple.test"}' > "$T/etc/scanoria/appliance.json"
: > "$T/etc/passwd"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW

log_call() { printf 'jq -cn --arg c %s %s >> "%s"\n' "$1" "'[\$c] + \$ARGS.positional' --args -- \"\$@\"" "$CALLS"; }
for c in systemctl loginctl usermod; do
	cat > "$STUBS/$c" <<-EOF
		#!/bin/bash
		$(log_call "$c")
		exit 0
	EOF
done
cat > "$STUBS/nft" <<-EOF
	#!/bin/bash
	$(log_call nft)
	exit 0
EOF
# useradd / userdel : passwd de la racine de test.
cat > "$STUBS/groupadd" <<-EOF
	#!/bin/bash
	$(log_call groupadd)
	exit 0
EOF
cat > "$STUBS/useradd" <<-EOF
	#!/bin/bash
	$(log_call useradd)
	echo "\${!#}:x:64991:64991::/nonexistent:/usr/sbin/nologin" >> "$T/etc/passwd"
EOF
cat > "$STUBS/userdel" <<-EOF
	#!/bin/bash
	$(log_call userdel)
	grep -v "^\${!#}:" "$T/etc/passwd" > "$T/etc/passwd.new" || true
	mv "$T/etc/passwd.new" "$T/etc/passwd"
EOF
# runuser : psql sert la ligne ($TMP/row.json, vide = absente) ; le reste est journalisé.
cat > "$STUBS/runuser" <<-EOF
	#!/bin/bash
	$(log_call runuser)
	if [[ " \$* " == *" -d scanoria "* ]]; then cat > "$TMP/psql.in"; cat "$TMP/row.json" 2> /dev/null; exit 0; fi
	exit "\$(cat "$TMP/user-rc" 2> /dev/null || echo 0)"
EOF
cat > "$STUBS/podman" <<-EOF
	#!/bin/bash
	$(log_call podman)
	if [[ "\$1" == image && "\$2" == inspect ]]; then printf '%064d\n' 7; fi
	if [[ "\$1" == save ]]; then : > "\${*: -2:1}"; fi
	exit 0
EOF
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
printf '#!/bin/bash\nexit 0\n' > "$STUBS/scanoria-state"
chmod 0755 "$STUBS"/*
# Lien posé après le chmod : chmod suivrait le lien jusqu'au node du système.
ln -s "$(command -v node)" "$STUBS/node"
: > "$CALLS"

dns() { # nom type adresse...
	local n=$1 t=$2; shift 2
	: > "$TMP/dns/$n.$t"
	for a in "$@"; do printf '%s IN %s %s  -- link: eth0\n' "$n" "$t" "$a" >> "$TMP/dns/$n.$t"; done
}
dns forge.exemple.test A 198.51.100.10
dns github.com A 203.0.113.20
for h in api.github.com codeload.github.com pipelines.actions.githubusercontent.com broker.actions.githubusercontent.com \
	results-receiver.actions.githubusercontent.com objects.githubusercontent.com pkg.actions.githubusercontent.com \
	github-releases.githubusercontent.com; do dns "$h" A 203.0.113.21; done
dns boucle.exemple.test A 127.0.0.1
dns appliance.exemple.test A 192.0.2.5

# --- Clé de la console et jetons chiffrés (format de webui/server/utils/secrets.ts) ---
head -c 32 /dev/urandom > "$T/var/lib/scanoria/console/secret.key"
chmod 0600 "$T/var/lib/scanoria/console/secret.key"
# Jeton factice généré à l'exécution (jamais en clair dans le dépôt).
TOKEN="scn_$(head -c 60 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)"
CRED=6a1c0e8e-5d1b-4c8f-9a2e-3b4c5d6e7f80
seal() { # VALEUR AAD [CLÉ] : base64 du chiffré
	node -e '
const { createCipheriv, randomBytes } = require("node:crypto")
const fs = require("node:fs")
const [value, aad, keyFile] = process.argv.slice(1)
const key = fs.readFileSync(keyFile), nonce = randomBytes(12)
const c = createCipheriv("aes-256-gcm", key, nonce); c.setAAD(Buffer.from(aad))
const enc = Buffer.concat([c.update(value, "utf8"), c.final()])
process.stdout.write(Buffer.concat([Buffer.from([1]), nonce, enc, c.getAuthTag()]).toString("base64"))' "$1" "$2" "${3:-$T/var/lib/scanoria/console/secret.key}"
}
SEALED=$(seal "$TOKEN" "$CRED")

REG=0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0
row() { # MODIFICATION_JQ : ligne servie par le faux psql
	jq -cn --arg reg "$REG" --arg cred "$CRED" --arg s "$SEALED" "
	{id: \$reg, module_id: \"forgejo-runner\", scope: \"equipe/app\", labels: [\"scanoria\"], status: \"pending\",
	 credential_id: \$cred, forge_kind: \"forgejo\", base_url: \"https://forge.exemple.test\",
	 cred_kind: \"runner-token\", secret_b64: \$s, billing: null} | ${1:-.}" > "$TMP/row.json"
}
DIGEST=sha256:$(printf 'image runner' | sha256sum | cut -d' ' -f1)
JOBD=sha256:$(printf 'image jobs' | sha256sum | cut -d' ' -f1)
registry() { # MODIFICATION_JQ : registre des modules installés
	jq -n --arg d "$DIGEST" --arg j "$JOBD" "
	{modules: {
	  \"forgejo-runner\": {manifest: {id: \"forgejo-runner\", type: \"runner\", version: \"13.1.0\",
	     image: (\"data.forgejo.org/forgejo/runner@\" + \$d), runner: {forge: \"forgejo\", job_image: (\"docker.io/library/node@\" + \$j)}},
	     status: \"healthy\", enabled: true, options: {}},
	  \"github-runner\": {manifest: {id: \"github-runner\", type: \"runner\", version: \"2.338.2\",
	     image: (\"ghcr.io/actions/actions-runner@\" + \$d), runner: {forge: \"github\", private_repositories_only: true}},
	     status: \"healthy\", enabled: true, options: {}}},
	 operations: []} | ${1:-.}" > "$T/var/lib/scanoria/modules/installed.json"
}
registry

hx() { # TYPE PARAMS : résultat dans $R
	R=$("$HELPER" exec --origin cli --type "$1" --params "$2" 2> "$TMP/helper.err") || true
	[[ -n "$R" ]] || { R='{"code":"NO_OUTPUT"}'; sed 's/^/     /' "$TMP/helper.err"; }
}
code() { jq -r .code <<< "$R"; }
reg() { hx register-runner "{\"module_id\":\"${1:-forgejo-runner}\",\"registration_id\":\"${2:-$REG}\"}"; }
unreg() { hx unregister-runner "{\"module_id\":\"${1:-forgejo-runner}\",\"registration_id\":\"${2:-$REG}\"}"; }
leaks() { # le jeton ne figure nulle part hors du fichier prévu (ni journal d'appels, ni résultat)
	local where
	where=$( { grep -rlF -- "$TOKEN" "$T" "$CALLS" 2> /dev/null || true; printf '%s' "$R" | grep -lF -- "$TOKEN" || true; } | grep -v '/etc/token$' || true)
	printf '%s' "$where"
}
CONF="$T/etc/scanoria/runners.json"
NFT="$T/etc/scanoria/nftables/runners.nft"
UNIT_DIR="$T/etc/containers/systemd/users/64991"

# === 1. Demandes hostiles (schéma) ====================================================
hx register-runner '{"module_id":"forgejo-runner"}'
expect "registration_id manquant refusé" "$(code)" E_SCHEMA
hx register-runner "{\"module_id\":\"../etc\",\"registration_id\":\"$REG\"}"
expect "module_id piégé refusé" "$(code)" E_SCHEMA
hx register-runner '{"module_id":"forgejo-runner","registration_id":"1 OR 1=1"}'
expect "identifiant SQL piégé refusé" "$(code)" E_SCHEMA
hx register-runner "{\"module_id\":\"forgejo-runner\",\"registration_id\":\"$REG\",\"token\":\"x\"}"
expect "jeton dans la demande refusé" "$(code)" E_SCHEMA
hx unregister-runner '{"module_id":"forgejo-runner","registration_id":"0f1e2d3c"}'
expect "unregister : identifiant tronqué refusé" "$(code)" E_SCHEMA

# === 2. Ligne relue en base ===========================================================
: > "$TMP/row.json"
reg
expect "ligne absente" "$(code)" E_RUNNER_NOT_FOUND
grep -q "\\\\set reg '$REG'" "$TMP/psql.in" && grep -q ":'reg'::uuid" "$TMP/psql.in" \
	&& ok "identifiant passé en variable psql, jamais dans le SQL" || ko "requête psql inattendue"
row '.module_id = "github-runner"'
reg
expect "ligne d'un autre module" "$(code)" E_RUNNER_NOT_FOUND
row ".id = \"11111111-2222-4333-8444-555555555555\""
reg
expect "ligne d'un autre identifiant" "$(code)" E_RUNNER_NOT_FOUND
for st in refused removed; do
	row ".status = \"$st\""
	reg
	expect "état $st interdit" "$(code)" E_RUNNER_STATE
done
row '.status = "hacked"'
reg
expect "état inconnu" "$(code)" E_RUNNER_STATE

# === 3. Module installé =================================================================
row
registry 'del(.modules["forgejo-runner"])'
reg
expect "module non installé" "$(code)" E_RUNNER_MODULE
registry '.modules["forgejo-runner"].enabled = false'
reg
expect "module désactivé" "$(code)" E_RUNNER_MODULE
registry '.modules["forgejo-runner"].manifest.type = "service"'
reg
expect "module d'un autre type" "$(code)" E_RUNNER_MODULE
registry '.modules["forgejo-runner"].manifest.image = "data.forgejo.org/forgejo/runner:latest"'
reg
expect "image non épinglée" "$(code)" E_RUNNER_MODULE
registry
row '.forge_kind = "github"'
reg
expect "forge d'un autre type que le module" "$(code)" E_RUNNER_MODULE

# === 4. Facturation GitHub ==============================================================
GH='.module_id = "github-runner" | .forge_kind = "github" | .base_url = "https://github.com" | .scope = "entreprise/prive"'
row "$GH"
reg github-runner
expect "GitHub sans acceptation de la facturation" "$(code)" E_RUNNER_BILLING
row "$GH | .billing = {version: \"2025-01-01\", accepted: true}"
reg github-runner
expect "acceptation d'une ancienne note" "$(code)" E_RUNNER_BILLING
row "$GH | .billing = {version: \"2026-11-29\", accepted: false}"
reg github-runner
expect "note lue mais non acceptée" "$(code)" E_RUNNER_BILLING

# === 5. Jeton ==========================================================================
row '.credential_id = null | .cred_kind = null | .secret_b64 = null'
reg
expect "jeton absent" "$(code)" E_RUNNER_TOKEN
row '.cred_kind = "token"'
reg
expect "jeton d'un autre type (forge)" "$(code)" E_RUNNER_TOKEN
row ".secret_b64 = \"$(seal "$TOKEN" "11111111-2222-4333-8444-555555555555")\""
reg
expect "jeton chiffré pour une autre ligne" "$(code)" E_RUNNER_TOKEN
head -c 32 /dev/urandom > "$TMP/other.key"
row ".secret_b64 = \"$(seal "$TOKEN" "$CRED" "$TMP/other.key")\""
reg
expect "jeton chiffré par une autre clé" "$(code)" E_RUNNER_TOKEN
row '.secret_b64 = (.secret_b64[0:-6] + "AAAAAA")'
reg
expect "jeton altéré" "$(code)" E_RUNNER_TOKEN
row '.secret_b64 = "$(id)"'
reg
expect "base64 piégé" "$(code)" E_RUNNER_TOKEN
row ".secret_b64 = \"$(seal $'abc\ndef ghi jkl mno pqr stu' "$CRED")\""
reg
expect "jeton de forme inattendue (saut de ligne)" "$(code)" E_RUNNER_TOKEN

# === 6. Forge, portée et étiquettes ====================================================
for u in "http://forge.exemple.test" "https://admin:x@forge.exemple.test" "https://forge.exemple.test/../x" "https://forge.exemple.test?a=1"; do
	row ".base_url = \"$u\""
	reg
	expect "adresse de forge refusée : $u" "$(code)" E_RUNNER_FORGE
done
row '.base_url = "https://boucle.exemple.test"'
reg
expect "forge en bouclage" "$(code)" E_RUNNER_FORGE
row '.base_url = "https://appliance.exemple.test"'
reg
expect "forge sur l'adresse de l'appliance" "$(code)" E_RUNNER_FORGE
row '.base_url = "https://inconnue.exemple.test"'
reg
expect "forge qui ne résout pas" "$(code)" E_RUNNER_FORGE
row '.labels = ["ok", "a b"]'
reg
expect "étiquette piégée" "$(code)" E_RUNNER_FORGE
row '.labels = ["x:docker://evil"]'
reg
expect "étiquette avec image imposée" "$(code)" E_RUNNER_FORGE
row '.scope = "../../etc"'
reg
expect "portée piégée" "$(code)" E_RUNNER_FORGE
[[ ! -e "$CONF" && ! -e "$NFT" ]] && ok "aucun refus n'a rien écrit" || ko "un refus a laissé une configuration"

# === 7. Lien symbolique posé à la place d'un répertoire =================================
row
mkdir -p "$T/var/lib/scanoria/runners/$REG" "$TMP/ailleurs"
ln -s "$TMP/ailleurs" "$T/var/lib/scanoria/runners/$REG/etc"
reg
expect "lien symbolique refusé" "$(code)" E_INTERNAL
[[ -z "$(ls -A "$TMP/ailleurs")" ]] && ok "rien écrit au bout du lien" || ko "fichier écrit au bout du lien"
grep -q '^scnr-' "$T/etc/passwd" && ko "utilisateur laissé après l'échec" || ok "échec : utilisateur retiré"
rm -rf "$T/var/lib/scanoria/runners/$REG"

# === 8. Succès Forgejo =================================================================
row
: > "$CALLS"
reg
expect "enregistrement Forgejo" "$(code)" OK
USER=$(jq -r .output.user <<< "$R")
expect "utilisateur dédié" "$USER" "scnr-0f1e2d3c4b5a"
expect "adresses épinglées" "$(jq -c .output.addresses <<< "$R")" '["198.51.100.10"]'
grep -q '"groupadd","--system","--force","scanoria-runners"' "$CALLS" && ok "groupe commun des runners créé" || ko "groupadd attendu"
grep -q '"useradd","--system","--user-group","--groups","scanoria-runners"' "$CALLS" && ok "utilisateur système créé (groupe commun des runners)" || ko "useradd attendu"
grep -q '"usermod","--add-subuids","1000000000-1000065535"' "$CALLS" && ok "plage subuid dédiée" || ko "subuid attendus"
grep -q '"loginctl","enable-linger","scnr-0f1e2d3c4b5a"' "$CALLS" && ok "session persistante" || ko "linger attendu"
grep -q '"enable","--now","podman.socket"' "$CALLS" && ok "socket Podman de l'utilisateur (pas de l'hôte)" || ko "podman.socket utilisateur attendu"
UNIT="$UNIT_DIR/scanoria-ci-runner.container"
[[ -f "$UNIT" ]] && ok "unité Quadlet sans privilège écrite" || ko "unité absente"
quadlet_keys() { # UNITÉ : clés de [Container] inconnues de Quadlet (Podman 4.9 de l'appliance)
	awk '/^\[/{sec=$0} sec=="[Container]" && /^[A-Za-z]+=/{split($0,k,"="); print k[1]}' "$1" \
		| grep -vxE 'Image|ContainerName|User|DropCapability|NoNewPrivileges|Volume|Environment|EnvironmentFile|Exec|PodmanArgs' || true
}
expect "unité : clés Quadlet connues de Podman 4.9" "$(quadlet_keys "$UNIT")" ""
grep -qxF 'Environment=HOME=%h XDG_RUNTIME_DIR=%t' "$UNIT" && grep -q '^UnsetEnvironment=XDG_CONFIG_HOME ' "$UNIT" \
	&& ok "unité : environnement propre à l'utilisateur, jamais hérité de la session" || ko "environnement de l'unité hérité"
for want in 'PodmanArgs=--pull=never' 'DropCapability=ALL' 'NoNewPrivileges=true' 'User=0:0' 'PodmanArgs=--add-host=forge.exemple.test:198.51.100.10' \
	'Volume=%t/podman/podman.sock:/var/run/docker.sock' 'PodmanArgs=--entrypoint=/bin/sh' 'Exec=-c "exec forgejo-runner daemon --config /scanoria/config.yml"'; do
	grep -qxF -- "$want" "$UNIT" && ok "unité : $want" || ko "unité sans « $want »"
done
grep -q 'run/podman/podman.sock\|/var/run/podman' "$UNIT" && ko "socket de l'hôte monté" || ok "socket Podman de l'hôte jamais monté"
CFG="$T/var/lib/scanoria/runners/$REG/etc/config.yml"
grep -qxF '  docker_host: "-"' "$CFG" && ok "socket jamais monté dans les jobs" || ko "docker_host « - » attendu"
grep -qxF '  privileged: false' "$CFG" && ok "jobs sans privilège" || ko "privileged false attendu"
grep -q -- '--cap-drop=ALL' "$CFG" && grep -q -- '--memory=4096m' "$CFG" && grep -q -- '--pids-limit=2048' "$CFG" \
	&& ok "jobs bornés et sans capacité" || ko "limites des jobs attendues"
grep -q 'scanoria:docker://localhost/scanoria-job/forgejo-runner:' "$CFG" && ok "image des jobs préchargée" || ko "étiquette des jobs attendue"
[[ ! -e "$T/var/lib/scanoria/runners/$REG/etc/registration-token" ]] && ok "jeton d'enregistrement supprimé après usage" || ko "jeton d'enregistrement laissé"
expect "aucune fuite du jeton (Forgejo)" "$(leaks)" ""
grep -q 'cat /scanoria/registration-token' "$CALLS" && ok "jeton lu dans un fichier (ni demande, ni journal ; argv du conteneur d'enregistrement : limite connue)" || ko "lecture du jeton attendue"
grep -qF "meta skuid 64991 ip daddr { 198.51.100.10 } tcp dport 443 accept" "$NFT" && ok "nftables : sortie vers la forge seulement" || ko "règle d'accès à la forge attendue"
grep -qF "meta skuid 64991 counter reject" "$NFT" && ok "nftables : tout le reste refusé pour l'utilisateur" || ko "rejet attendu"
[[ "$(stat -c %a "$CONF")" == 600 ]] && ok "configuration root 0600" || ko "droits de runners.json"
jq -e --arg r "$REG" '.registrations[$r].active == true and (.registrations[$r] | has("pins") | not)' "$T/run/scanoria/runners.json" > /dev/null \
	&& ok "état publié sans détail interne" || ko "état publié inattendu"
grep -qF 'ExecStartPre=+/usr/sbin/nft list table inet scanoria_runners' "$T/etc/systemd/system/user@64991.service.d/scanoria-runner.conf" \
	&& ok "échec fermé : gestionnaire de l'utilisateur sans la table" || ko "dépôt systemd attendu"

# Réenregistrement en échec : l'entrée retirée ne revient pas du disque (UID supprimé).
echo 1 > "$TMP/user-rc"
reg
rm -f "$TMP/user-rc"
[[ "$(code)" != OK ]] && ok "réenregistrement en échec signalé" || ko "échec attendu"
jq -e --arg r "$REG" '.registrations | has($r) | not' "$CONF" > /dev/null && ok "échec : configuration sur disque sans l'entrée" || ko "entrée restée dans runners.json"
grep -q skuid "$NFT" && ko "échec : règle nftables d'un UID supprimé" || ok "échec : aucune règle pour l'UID supprimé"
row
reg
expect "réenregistrement après l'échec" "$(code)" OK

# Mise à jour du module : nouvelle image des jobs transférée et config.yml réécrit.
JOB2=sha256:$(printf 'image jobs 2' | sha256sum | cut -d' ' -f1)
: > "$CALLS"
PYTHONPATH="$ROOT/src/rootfs/usr/lib/scanoria/py" python3 -c '
import sys
from scanoria import runners
runners.reload_module({"id": "forgejo-runner", "version": "13.1.0", "image": sys.argv[1],
    "runner": {"forge": "forgejo", "job_image": "docker.io/library/node@" + sys.argv[2]}}, 300)
' "data.forgejo.org/forgejo/runner@$DIGEST" "$JOB2" 2> "$TMP/reload.err" && ok "mise à jour du module runner" || { ko "reload_module"; sed 's/^/     /' "$TMP/reload.err"; }
grep -q "localhost/scanoria-job/forgejo-runner:$(cut -c8-19 <<< "$JOB2")" "$CFG" && ok "mise à jour : config.yml vers la nouvelle image des jobs" || ko "config.yml non réécrit"
grep -qF "node@$JOB2" "$CALLS" && ok "mise à jour : nouvelle image des jobs transférée" || ko "image des jobs non transférée"
jq -e --arg r "$REG" --arg j "docker.io/library/node@$JOB2" '.registrations[$r].job_image == $j' "$CONF" > /dev/null && ok "mise à jour : empreinte des jobs retenue" || ko "job_image non enregistré"

# === 9. Désenregistrement ==============================================================
unreg github-runner
expect "désenregistrement par un autre module" "$(code)" E_RUNNER_NOT_FOUND
unreg
expect "désenregistrement" "$(code)" OK
expect "retiré" "$(jq -r .output.removed <<< "$R")" true
[[ ! -e "$UNIT_DIR" && ! -e "$T/var/lib/scanoria/runners/$REG" ]] && ok "unité et données supprimées" || ko "restes après retrait"
grep -q skuid "$NFT" && ko "règle nftables laissée" || ok "règle nftables refermée"
grep -q '^scnr-' "$T/etc/passwd" && ko "utilisateur laissé" || ok "utilisateur supprimé"
unreg
expect "désenregistrement idempotent" "$(jq -r '.code + " " + (.output.removed|tostring)' <<< "$R")" "OK false"

# === 10. Succès GitHub ==================================================================
row "$GH | .billing = {version: \"2026-11-29\", accepted: true}"
: > "$CALLS"
reg github-runner
expect "enregistrement GitHub (facturation acceptée)" "$(code)" OK
UNIT="$UNIT_DIR/scanoria-ci-runner.container"
grep -qxF 'Environment=SCANORIA_SCOPE=entreprise/prive' "$UNIT" && grep -qxF 'Environment=SCANORIA_API=https://api.github.com' "$UNIT" \
	&& ok "unité GitHub : portée et API" || ko "unité GitHub inattendue"
expect "unité GitHub : clés Quadlet connues de Podman 4.9" "$(quadlet_keys "$UNIT")" ""
grep -q 'docker.sock' "$UNIT" && ko "socket monté pour GitHub" || ok "GitHub : aucun socket de moteur"
grep -qxF 'PodmanArgs=--add-host=pipelines.actions.githubusercontent.com:203.0.113.21' "$UNIT" && ok "noms GitHub épinglés" || ko "AddHost GitHub attendus"
grep -qxF "Volume=$T/var/lib/scanoria/runners/$REG/etc/github:/scanoria:ro" "$UNIT" && ! grep -qxF "Volume=$T/var/lib/scanoria/runners/$REG/etc:/scanoria:ro" "$UNIT" \
	&& ok "GitHub : jeton du runner jamais monté dans le conteneur" || ko "montage GitHub inattendu"
grep -q '^ExecStartPre=/bin/bash .*github-prestart.sh$' "$UNIT" && grep -q '^EnvironmentFile=.*/home/run/registration.env$' "$UNIT" \
	&& grep -q '^ExecStartPost=/bin/rm -f .*/registration.env$' "$UNIT" && ok "GitHub : visibilité et jeton éphémère sur l'hôte" || ko "ExecStartPre / EnvironmentFile attendus"
grep -q '^Environment="SCANORIA_RESOLVE=.*api.github.com:443:203.0.113.21' "$UNIT" && ok "GitHub : adresses épinglées pour l'hôte" || ko "SCANORIA_RESOLVE attendu"
[[ -x "$T/var/lib/scanoria/runners/$REG/etc/github/entrypoint.sh" && -x "$T/var/lib/scanoria/runners/$REG/etc/github/job-started.sh" && ! -e "$T/var/lib/scanoria/runners/$REG/etc/github/token" ]] \
	&& ok "GitHub : scripts du conteneur seuls dans le montage" || ko "contenu du montage GitHub"
TOKF="$T/var/lib/scanoria/runners/$REG/etc/token"
[[ -f "$TOKF" && "$(stat -c %a "$TOKF")" == 600 && "$(cat "$TOKF")" == "$TOKEN" ]] && ok "jeton dans son fichier 0600" || ko "fichier du jeton"
expect "aucune fuite du jeton (GitHub)" "$(leaks)" ""
grep -qF "tcp dport 443 accept" "$NFT" && ok "nftables GitHub" || ko "règle GitHub attendue"
unreg github-runner
expect "désenregistrement GitHub" "$(code)" OK
[[ ! -e "$TOKF" ]] && ok "jeton supprimé" || ko "jeton laissé"

# === 11. GitHub : visibilité relue sur l'hôte, puis à chaque job ======================
PRE="$ROOT/src/rootfs/usr/lib/scanoria/runners/github-prestart.sh"
HOOK="$ROOT/src/rootfs/usr/lib/scanoria/runners/github-job-started.sh"
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	echo "\$*" >> "$TMP/curl.log"
	url=\${!#}
	case "\$url" in
		*/repos/*/registration-token|*/orgs/*/registration-token) echo '{"token":"AAAABBBBCCCCDDDD","expires_at":"x"}';;
		*/repos/*) if [[ "\$*" == *http_code* ]]; then printf '%s' "\$(cat "$TMP/anon.code")"; else cat "$TMP/repo.json"; fi;;
		*/orgs/*/repos*) cat "$TMP/org.json";;
	esac
EOF
chmod 0755 "$STUBS/curl"
mkdir -p "$TMP/host" "$TMP/runner"
printf '%s' "$TOKEN" > "$TMP/host/token"
printf '#!/bin/bash\necho "config $*" >> %q\nenv >> %q\n' "$TMP/runner.log" "$TMP/runner.env" > "$TMP/runner/config.sh"
printf '#!/bin/bash\necho run >> %q\nenv >> %q\n' "$TMP/runner.log" "$TMP/runner.env" > "$TMP/runner/run.sh"
chmod 0755 "$TMP/runner"/*.sh
pre() { # PORTÉE : code de sortie du script lancé sur l'hôte avant le conteneur
	rm -rf "$TMP/run"
	PATH="$STUBS:$PATH" SCANORIA_API=https://api.github.com SCANORIA_SCOPE="$1" SCANORIA_TOKEN_FILE="$TMP/host/token" \
		SCANORIA_RUN_DIR="$TMP/run" SCANORIA_RESOLVE="api.github.com:443:203.0.113.21" bash "$PRE" > /dev/null 2>&1; echo $?
}
entry() { # code de sortie du point d'entrée du conteneur (jeton éphémère dans l'environnement)
	: > "$TMP/runner.log"; : > "$TMP/runner.env"
	( cd "$TMP/runner" && sed -e 's|^cd /home/runner.*$|true|' "$ENTRY" > "$TMP/entry.sh"
	  SCANORIA_WEB=https://github.com SCANORIA_SCOPE="$1" SCANORIA_LABELS=scanoria SCANORIA_NAME=scanoria-test \
		SCANORIA_REG_TOKEN="${2-AAAABBBBCCCCDDDD}" bash "$TMP/entry.sh" > /dev/null 2>&1 ); echo $?
}
: > "$TMP/curl.log"
echo '{"id": 1, "private": false, "visibility": "public"}' > "$TMP/repo.json"
expect "dépôt public : runner arrêté avant le conteneur" "$(pre entreprise/public)" 3
[[ ! -e "$TMP/run/registration.env" ]] && ok "dépôt public : aucun jeton d'enregistrement" || ko "jeton demandé pour un dépôt public"
echo '{"id": 1, "private": true, "visibility": "private"}' > "$TMP/repo.json"
expect "dépôt privé : jeton d'enregistrement obtenu" "$(pre entreprise/prive)" 0
[[ "$(cat "$TMP/run/registration.env")" == "SCANORIA_REG_TOKEN=AAAABBBBCCCCDDDD" && "$(stat -c %a "$TMP/run/registration.env")" == 600 ]] \
	&& ok "jeton éphémère dans un fichier 0600" || ko "fichier d'environnement du conteneur"
grep -qF -- "--resolve api.github.com:443:203.0.113.21" "$TMP/curl.log" && ok "noms résolus vers les adresses épinglées" || ko "--resolve attendu"
grep -qF -- "$TOKEN" "$TMP/curl.log" && ko "jeton en argv de curl" || ok "jeton jamais en argv de curl"
echo '[{"id": 2, "private": false}]' > "$TMP/org.json"
expect "organisation avec un dépôt public : refusée" "$(pre entreprise)" 3
echo '[]' > "$TMP/org.json"
expect "organisation sans dépôt public : acceptée" "$(pre entreprise)" 0
expect "portée piégée refusée sur l'hôte" "$(pre 'a/b/../c')" 2
expect "adresse épinglée piégée refusée" "$(rm -rf "$TMP/run"; PATH="$STUBS:$PATH" SCANORIA_API=https://api.github.com SCANORIA_SCOPE=a/b \
	SCANORIA_TOKEN_FILE="$TMP/host/token" SCANORIA_RUN_DIR="$TMP/run" SCANORIA_RESOLVE='x:443:1.2.3.4;id' bash "$PRE" > /dev/null 2>&1; echo $?)" 2

expect "conteneur : runner éphémère lancé" "$(entry entreprise/prive)" 0
grep -q -- '--ephemeral' "$TMP/runner.log" && grep -qx run "$TMP/runner.log" && ok "config.sh --ephemeral puis run.sh" || ko "séquence du runner"
grep -q 'SCANORIA_REG_TOKEN' "$TMP/runner.env" && ko "jeton d'enregistrement visible des jobs" || ok "jeton d'enregistrement retiré avant run.sh"
grep -qx 'ACTIONS_RUNNER_HOOK_JOB_STARTED=/scanoria/job-started.sh' "$TMP/runner.env" && ok "crochet de début de job déclaré" || ko "crochet de job attendu"
expect "conteneur sans jeton d'enregistrement : arrêt" "$(entry entreprise/prive '')" 4
expect "portée piégée refusée par le conteneur" "$(entry 'a/b/../c')" 2

hook() { # ÉVÉNEMENT CODE_API : code de sortie du crochet de début de job
	printf '%s' "$1" > "$TMP/event.json"; printf '%s' "$2" > "$TMP/anon.code"
	PATH="$STUBS:$PATH" SCANORIA_API=https://api.github.com GITHUB_REPOSITORY=entreprise/prive GITHUB_EVENT_PATH="$TMP/event.json" \
		bash "$HOOK" > /dev/null 2>&1; echo $?
}
expect "job d'un dépôt privé accepté" "$(hook '{"repository": {"private": true}}' 404)" 0
expect "job : dépôt public d'après l'API" "$(hook '{"repository": {"private": true}}' 200)" 1
expect "job : événement d'un dépôt public" "$(hook '{"repository": {"private": false}}' 404)" 1
expect "job : fourche publique dans l'événement" "$(hook '{"repository": {"private": true}, "pull_request": {"head": {"repo": {"private": false}}}}' 404)" 1
expect "job : visibilité illisible, refusé" "$(hook '{"repository": {"private": true}}' 000)" 1
expect "job : dépôt inconnu refusé" "$(printf '{}' > "$TMP/event.json"; PATH="$STUBS:$PATH" GITHUB_REPOSITORY='../x' GITHUB_EVENT_PATH="$TMP/event.json" bash "$HOOK" > /dev/null 2>&1; echo $?)" 1

echo
echo "b44-runners : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
