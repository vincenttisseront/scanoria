#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b55 — durcissement de l'appliance (1.0, chantier E, contrat 59), sans root :
#   1. contrôles statiques de l'arbre source (scanoria-selftest --hardening
#      --source) : tous verts, rapport conforme au schéma de selftest ;
#   2. chaque contrôle échoue si l'on retire le durcissement qu'il garde
#      (copie de l'arbre, une mutation à la fois) ;
#   3. contrôles sur l'appliance en mode test (SCANORIA_TEST_ROOT, bouchons
#      sshd, nft, curl, systemd-analyze) : cas sain, puis chaque écart ;
#   4. scanoria-hardening apply / remove : fichiers d'appoint marqués, posés
#      puis retirés ; fichier étranger jamais écrasé ; « sshd -t » refusé →
#      configuration précédente gardée ; gabarit nginx cassé (« nginx -t » en
#      échec) → site précédent gardé, étape signalée, code de sortie 0 ;
#   5. syntaxe : « sshd -t » réel sur le fichier d'appoint SSH si sshd est
#      présent, « nginx -t » réel si root et nginx présents.
# Dépendances : bash, python3, jq.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RF="$ROOT/src/rootfs"
PY="$RF/usr/lib/scanoria/py/run.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi; }
for t in python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

selftest() { python3 -I -B "$PY" selftest "$@"; }
# Statut d'un contrôle dans un rapport JSON.
status_of() { jq -r --arg id "$2" '[.checks[] | select(.id == $id) | .status][0] // "absent"' "$1"; }

# --- 1. Arbre source ----------------------------------------------------------------
rc=0
selftest --hardening --json --source "$RF" > "$TMP/src.json" || rc=$?
expect "arbre source : code de sortie 0" "$rc" 0
expect "arbre source : statut pass" "$(jq -r .status "$TMP/src.json")" pass
expect "arbre source : 8 contrôles statiques" "$(jq '.checks | length' "$TMP/src.json")" 8
expect "arbre source : aucun contrôle en échec" "$(jq -r '[.checks[] | select(.status != "pass") | .id] | join(",")' "$TMP/src.json")" ""
rc=0
selftest --hardening --source relative/path > /dev/null 2>&1 || rc=$?
expect "--source relatif refusé (code 2)" "$rc" 2
rc=0
selftest --source "$RF" > /dev/null 2>&1 || rc=$?
expect "--source sans --hardening refusé (code 2)" "$rc" 2
rc=0
selftest --hardening --quick > /dev/null 2>&1 || rc=$?
expect "--hardening et --quick incompatibles (code 2)" "$rc" 2

# --- 2. Mutations : chaque contrôle garde son durcissement -----------------------
# mutate <contrôle> <fichier relatif à src/rootfs> <programme sed>
mutate() {
	local check=$1 file=$2 prog=$3 m="$TMP/mut"
	rm -rf "$m"
	mkdir -p "$m/usr/lib" "$m/usr/share/scanoria"
	cp -a "$RF/usr/lib/systemd" "$RF/usr/lib/tmpfiles.d" "$RF/usr/lib/sysusers.d" "$m/usr/lib/"
	cp -a "$RF/usr/share/scanoria/nginx" "$RF/usr/share/scanoria/hardening" "$m/usr/share/scanoria/"
	sed -i -e "$prog" "$m/$file"
	if cmp -s "$RF/$file" "$m/$file"; then
		ko "mutation sans effet : $check ($file, $prog)"
		return
	fi
	selftest --hardening --json --source "$m" > "$TMP/mut.json" || true
	expect "sans durcissement → $check en échec ($(basename "$file") : $prog)" "$(status_of "$TMP/mut.json" "$check")" fail
}
U=usr/lib/systemd/system
mutate hardening.units-unprivileged "$U/scanoria-console.service" '/^NoNewPrivileges=yes$/d'
mutate hardening.units-unprivileged "$U/scanoria-worker.service" 's/^User=scanoria$/User=root/'
mutate hardening.units-unprivileged "$U/scanoria-ai.service" '/^SystemCallFilter=~@privileged$/d'
mutate hardening.units-unprivileged "$U/scanoria-console.service" 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_ADMIN/'
mutate hardening.units-root "$U/scanoria-helper.service" '/^ProtectClock=yes$/d'
mutate hardening.units-root "$U/scanoria-runner.service" 's/^UMask=0027$/UMask=0020/'
mutate hardening.units-root "$U/scanoria-update-apply.service" '/^PrivateTmp=yes$/d'
mutate hardening.units-root "$U/scanoria-hardening.service" '/^ProtectHome=read-only$/d'
mutate hardening.state-dirs usr/lib/tmpfiles.d/scanoria.conf 's#^d /etc/scanoria/keys                    0700#d /etc/scanoria/keys                    0707#'
mutate hardening.state-dirs usr/lib/tmpfiles.d/scanoria.conf 's#^d /var/lib/scanoria/updates             0700 root#d /var/lib/scanoria/updates             0700 nobody#'
mutate hardening.nginx-tls usr/share/scanoria/nginx/modules/tls.inc.tmpl 's/ssl_protocols TLSv1.2 TLSv1.3;/ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;/'
mutate hardening.nginx-tls usr/share/scanoria/nginx/scanoria.conf.tmpl '0,/ssl_ciphers ECDHE/s/ssl_ciphers ECDHE/ssl_ciphers AES128-SHA:ECDHE/'
mutate hardening.nginx-tls usr/share/scanoria/nginx/modules/feeds-mirror.conf.tmpl '/ssl_ciphers/d'
mutate hardening.nginx-tls usr/share/scanoria/nginx/scanoria.conf.tmpl '0,/ssl_session_tickets off;/s/ssl_session_tickets off;/ssl_session_tickets on;/'
mutate hardening.nginx-headers usr/share/scanoria/nginx/scanoria.conf.tmpl 's/max-age=31536000; includeSubDomains/max-age=31536000/'
mutate hardening.nginx-headers usr/share/scanoria/nginx/modules/tls.inc.tmpl '/X-Content-Type-Options nosniff/d'
mutate hardening.nginx-headers usr/share/scanoria/nginx/scanoria.conf.tmpl '/add_header X-Frame-Options DENY always;/d'
mutate hardening.nginx-headers usr/share/scanoria/nginx/modules/feeds-mirror.conf.tmpl '/server_tokens off;/d'
mutate hardening.nginx-limits usr/share/scanoria/nginx/scanoria.conf.tmpl '/limit_req zone=scanoria_auth/d'
mutate hardening.nginx-limits usr/share/scanoria/nginx/scanoria.conf.tmpl '/^limit_req_zone/d'
mutate hardening.nginx-limits usr/share/scanoria/nginx/scanoria.conf.tmpl '/client_header_timeout/d'
mutate hardening.nginx-limits usr/share/scanoria/nginx/scanoria.conf.tmpl 's/^\tclient_max_body_size 1m;/\tclient_max_body_size 100m;/'
mutate hardening.templates usr/share/scanoria/hardening/sshd.conf 's/^PermitRootLogin no$/PermitRootLogin yes/'
mutate hardening.templates usr/share/scanoria/hardening/sshd.conf 's/^MaxAuthTries 4$/MaxAuthTries 10/'
mutate hardening.templates usr/share/scanoria/hardening/sshd.conf '$a PasswordAuthentication no'
mutate hardening.templates usr/share/scanoria/hardening/sshd.conf 's/^Ciphers /Ciphers aes128-cbc,/'
mutate hardening.templates usr/share/scanoria/hardening/sshd.conf '/managed-by: scanoria-hardening/d'
mutate hardening.templates usr/share/scanoria/hardening/sysctl.conf '/^kernel.kptr_restrict/d'
mutate hardening.templates usr/share/scanoria/hardening/sysctl.conf '$a net.ipv4.ip_forward = 0'
mutate hardening.templates usr/share/scanoria/hardening/journald.conf '/^Storage=persistent$/d'
mutate hardening.templates usr/share/scanoria/hardening/apt-auto-upgrades.conf '/Unattended-Upgrade/d'
mutate hardening.accounts usr/lib/sysusers.d/scanoria.conf 's#^\(u scanoria .*\) /usr/sbin/nologin$#\1 /bin/bash#'

# --- 3. Contrôles sur l'appliance (mode test) --------------------------------------
T="$TMP/root"
STUBS="$TMP/stubs"
N=analyse.exemple.test
mkdir -p "$T"/{etc/scanoria/pki/active,etc/scanoria/pki/ca,etc/scanoria/keys,etc/sudoers.d,usr/sbin} \
	"$T"/{var/lib/scanoria/console,var/lib/scanoria/selftest,run/scanoria,proc/self,opt/scanoria} \
	"$T/etc/ssh/sshd_config.d" "$T/etc/sysctl.d" "$T/etc/systemd" "$T/etc/nginx/sites-available" "$STUBS"
chmod 0700 "$T/etc/scanoria/pki" "$T/etc/scanoria/keys"
printf '{"fqdn":"%s"}\n' "$N" > "$T/etc/scanoria/appliance.json"
: > "$T/usr/sbin/sshd"
umask 077
: > "$T/var/lib/scanoria/console/secret.key"
: > "$T/etc/scanoria/pki/active/privkey.pem"
umask 022
cat > "$T/etc/passwd" <<-'EOF'
	root:x:0:0:root:/root:/bin/bash
	sysadmin:x:1000:1000:Scanoria maintenance:/home/sysadmin:/bin/bash
	scanoria:x:997:997:Scanoria console:/var/lib/scanoria/console:/usr/sbin/nologin
	scanoria-ai:x:996:996:Scanoria AI connector:/nonexistent:/usr/sbin/nologin
EOF
printf 'root:!:20000::::::\nsysadmin:$6$exemple:20000::::::\n' > "$T/etc/shadow"
printf 'Defaults use_pty\n%%sudo ALL=(ALL:ALL) ALL\n' > "$T/etc/sudoers"
: > "$T/proc/self/mounts"
# /proc/sys : valeurs du gabarit (cas sain).
sed -n 's/^\([a-z0-9_.]*\) = \(.*\)$/\1 \2/p' "$RF/usr/share/scanoria/hardening/sysctl.conf" | while read -r k v; do
	f="$T/proc/sys/${k//.//}"
	mkdir -p "$(dirname "$f")"
	printf '%s\n' "$v" > "$f"
done
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
unset SCANORIA_TEST_OWNER_UID SCANORIA_TEST_NOW

# Bouchons : sortie lue dans $TMP/<commande>.out, code dans $TMP/<commande>.rc.
for c in sshd nft curl systemd-analyze nginx systemctl sysctl; do
	cat > "$STUBS/$c" <<-EOF
		#!/bin/bash
		echo "$c \$*" >> "$TMP/calls.log"
		[[ -f "$TMP/$c.out" ]] && cat "$TMP/$c.out"
		exit "\$(cat "$TMP/$c.rc" 2> /dev/null || echo 0)"
	EOF
	chmod +x "$STUBS/$c"
done
cat > "$TMP/sshd.out" <<-'EOF'
	port 22
	permitrootlogin no
	permitemptypasswords no
	maxauthtries 4
	logingracetime 30
	x11forwarding no
	allowagentforwarding no
	allowtcpforwarding no
	permittunnel no
	permituserenvironment no
	gatewayports no
	passwordauthentication yes
	kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
	ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
	macs hmac-sha2-256-etm@openssh.com
EOF
printf 'table inet scanoria {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n' > "$TMP/nft.out"
cat > "$TMP/curl.out" <<-'EOF'
	HTTP/2 200
	server: nginx
	strict-transport-security: max-age=31536000; includeSubDomains
	x-content-type-options: nosniff
	content-security-policy: default-src 'self'; script-src 'self' 'sha256-AAAA'; object-src 'none'; frame-ancestors 'none'
EOF
printf '→ Overall exposure level for scanoria-console.service: 1.4 OK :-)\n' > "$TMP/systemd-analyze.out"
printf '{"applied_at":"2026-11-30T00:00:00Z","items":[{"id":"sshd","status":"pass","message":"ok"}]}\n' \
	> "$T/var/lib/scanoria/selftest/hardening.json"

# Fichiers d'appoint en place (journal, mises à jour automatiques).
mkdir -p "$T/usr/bin" "$T/var/log/journal" "$T/etc/systemd/journald.conf.d" "$T/etc/apt/apt.conf.d"
: > "$T/usr/bin/unattended-upgrade"
cp "$RF/usr/share/scanoria/hardening/journald.conf" "$T/etc/systemd/journald.conf.d/60-scanoria.conf"
cp "$RF/usr/share/scanoria/hardening/apt-auto-upgrades.conf" "$T/etc/apt/apt.conf.d/52scanoria-auto-upgrades"
live() {
	selftest --hardening --json > "$TMP/live.json" || true
}
live
expect "appliance saine : statut pass" "$(jq -r .status "$TMP/live.json")" pass
expect "appliance saine : aucun contrôle en échec" \
	"$(jq -r '[.checks[] | select(.status == "fail" or .status == "warn") | .id] | join(",")' "$TMP/live.json")" ""
expect "appliance saine : 20 contrôles" "$(jq '.checks | length' "$TMP/live.json")" 20

# live_case <contrôle> <libellé> <préparation> <remise en état>
live_case() {
	local check=$1 label=$2
	eval "$3"
	live
	expect "$label → $check en échec" "$(status_of "$TMP/live.json" "$check")" fail
	eval "$4"
}
cp "$TMP/sshd.out" "$TMP/sshd.ok"
live_case hardening.ssh "connexion root permise" "sed -i 's/^permitrootlogin no/permitrootlogin yes/' '$TMP/sshd.out'" "cp '$TMP/sshd.ok' '$TMP/sshd.out'"
live_case hardening.ssh "transfert TCP permis" "sed -i 's/^allowtcpforwarding no/allowtcpforwarding yes/' '$TMP/sshd.out'" "cp '$TMP/sshd.ok' '$TMP/sshd.out'"
live_case hardening.ssh "chiffrement CBC" "sed -i 's/^ciphers /ciphers aes128-cbc,/' '$TMP/sshd.out'" "cp '$TMP/sshd.ok' '$TMP/sshd.out'"
live_case hardening.ssh "sshd -T illisible" "echo 1 > '$TMP/sshd.rc'" "rm -f '$TMP/sshd.rc'"
# SSH activé par socket : /run/sshd n'existe qu'après une première session ; le
# contrôle le crée (sinon sshd -t et -T échouent, cas vu au démarrage de l'ISO).
rm -rf "$T/run/sshd"
selftest --hardening --json > "$TMP/r-sshd.json" 2> /dev/null || true
if [[ -d "$T/run/sshd" ]]; then ok "répertoire /run/sshd créé avant sshd -T"; else ko "répertoire /run/sshd créé avant sshd -T"; fi
live_case hardening.sysctl "kptr_restrict à 0" "echo 0 > '$T/proc/sys/kernel/kptr_restrict'" "echo 2 > '$T/proc/sys/kernel/kptr_restrict'"
live_case hardening.accounts-live "uid 0 supplémentaire" "echo 'toor:x:0:0::/root:/bin/bash' >> '$T/etc/passwd'" "sed -i '/^toor:/d' '$T/etc/passwd'"
live_case hardening.accounts-live "compte de service avec shell" "sed -i 's#^\(scanoria:.*\):/usr/sbin/nologin#\1:/bin/bash#' '$T/etc/passwd'" "sed -i 's#^\(scanoria:.*\):/bin/bash#\1:/usr/sbin/nologin#' '$T/etc/passwd'"
live_case hardening.accounts-live "mot de passe vide" "echo 'vide::20000::::::' >> '$T/etc/shadow'" "sed -i '/^vide:/d' '$T/etc/shadow'"
live_case hardening.accounts-live "sudo sans mot de passe" "echo 'sysadmin ALL=(ALL) NOPASSWD: ALL' > '$T/etc/sudoers.d/90-test'" "rm -f '$T/etc/sudoers.d/90-test'"
live_case hardening.secrets "clé de la console lisible par le groupe" "chmod 0640 '$T/var/lib/scanoria/console/secret.key'" "chmod 0600 '$T/var/lib/scanoria/console/secret.key'"
live_case hardening.secrets "répertoire des clés ouvert" "chmod 0755 '$T/etc/scanoria/keys'" "chmod 0700 '$T/etc/scanoria/keys'"
live_case hardening.world-writable "fichier inscriptible par tous" "touch '$T/opt/scanoria/x' && chmod 0666 '$T/opt/scanoria/x'" "rm -f '$T/opt/scanoria/x'"
live_case hardening.firewall-input "politique d'entrée accept" "sed -i 's/policy drop/policy accept/' '$TMP/nft.out'" "sed -i 's/policy accept/policy drop/' '$TMP/nft.out'"
live_case hardening.residual "montage de sauvegarde resté en place" "echo 'srv:/b /run/scanoria/backup/1 nfs rw 0 0' > '$T/proc/self/mounts'" ": > '$T/proc/self/mounts'"
live_case hardening.http-headers "CSP avec unsafe-inline" "sed -i \"s/script-src 'self'/script-src 'self' 'unsafe-inline'/\" '$TMP/curl.out'" "sed -i \"s/ 'unsafe-inline'//\" '$TMP/curl.out'"
live_case hardening.http-headers "HSTS sans sous-domaines" "sed -i 's/; includeSubDomains//' '$TMP/curl.out'" "sed -i 's/max-age=31536000$/max-age=31536000; includeSubDomains/' '$TMP/curl.out'"
live_case hardening.http-headers "version du serveur affichée" "sed -i 's/^server: nginx$/server: nginx\/1.24.0/' '$TMP/curl.out'" "sed -i 's/^server: nginx\/1.24.0$/server: nginx/' '$TMP/curl.out'"
live_case hardening.auto-updates "unattended-upgrades absent" "rm '$T/usr/bin/unattended-upgrade'" ": > '$T/usr/bin/unattended-upgrade'"
live_case hardening.auto-updates "mises à jour automatiques non configurées" "sed -i 's/Unattended-Upgrade \"1\"/Unattended-Upgrade \"0\"/' '$T/etc/apt/apt.conf.d/52scanoria-auto-upgrades'" "cp '$RF/usr/share/scanoria/hardening/apt-auto-upgrades.conf' '$T/etc/apt/apt.conf.d/52scanoria-auto-upgrades'"
live_case hardening.journal "journal non persistant" "rmdir '$T/var/log/journal'" "mkdir '$T/var/log/journal'"
live_case hardening.exposure "unité plus exposée que documenté" "sed -i 's/1.4 OK/4.9 OK/' '$TMP/systemd-analyze.out'" "sed -i 's/4.9 OK/1.4 OK/' '$TMP/systemd-analyze.out'"
live
expect "remise en état : statut pass" "$(jq -r .status "$TMP/live.json")" pass

# Règles DAST résiduelles : seulement quand le runner est inoccupé.
printf '{"nftables":[{"set":{"name":"allow4","elem":[{"concat":["10.89.0.2","192.0.2.10",443]}]}}]}\n' > "$TMP/nft.out"
live
expect "règle DAST restée après l'analyse → hardening.residual en échec" "$(status_of "$TMP/live.json" hardening.residual)" fail
printf '{"slots":2,"busy":1,"updated_at":"2026-11-30T00:00:00Z"}\n' > "$T/run/scanoria/runner.json"
live
expect "règle DAST pendant une analyse → hardening.residual vert" "$(status_of "$TMP/live.json" hardening.residual)" pass
rm -f "$T/run/scanoria/runner.json"
printf 'table inet scanoria {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n' > "$TMP/nft.out"

# hardening.applied : avertissement (jamais un échec, aucun retour arrière n'en dépend).
printf '{"applied_at":"2026-11-30T00:00:00Z","items":[{"id":"nginx","status":"fail","message":"x"}]}\n' \
	> "$T/var/lib/scanoria/selftest/hardening.json"
live
expect "étape refusée → hardening.applied en avertissement" "$(status_of "$TMP/live.json" hardening.applied)" warn
expect "étape refusée → rapport en avertissement, pas en échec" "$(jq -r .status "$TMP/live.json")" warn
rm -f "$T/var/lib/scanoria/selftest/hardening.json"
live
expect "jamais appliqué → hardening.applied en avertissement" "$(status_of "$TMP/live.json" hardening.applied)" warn

# --- 4. scanoria-hardening apply / remove ------------------------------------------
H="$RF/usr/sbin/scanoria-hardening"
harden() { python3 -I -B "$PY" hardening "$@"; }
: > "$TMP/calls.log"
rc=0
harden apply > /dev/null 2> "$TMP/apply.err" || rc=$?
expect "apply : code de sortie 0" "$rc" 0
for f in etc/ssh/sshd_config.d/50-scanoria.conf etc/sysctl.d/99-scanoria.conf \
	etc/systemd/journald.conf.d/60-scanoria.conf etc/apt/apt.conf.d/52scanoria-auto-upgrades; do
	if [[ -f "$T/$f" ]] && grep -q 'managed-by: scanoria-hardening' "$T/$f"; then ok "apply : /$f posé et marqué"; else ko "apply : /$f posé et marqué"; fi
done
expect "apply : sshd -t avant rechargement" "$(grep -c '^sshd -t' "$TMP/calls.log")" 1
expect "apply : ssh rechargé (sans coupure)" "$(grep -c '^systemctl try-reload-or-restart ssh.service' "$TMP/calls.log")" 1
expect "apply : site nginx de la console généré" "$(grep -c 'server_name analyse.exemple.test;' "$T/etc/nginx/sites-available/scanoria.conf" 2> /dev/null || echo 0)" 1
expect "apply : état publié, toutes les étapes vertes" \
	"$(jq -r '[.items[] | select(.status != "pass") | .id] | join(",")' "$T/var/lib/scanoria/selftest/hardening.json")" ""
: > "$TMP/calls.log"
harden apply > /dev/null 2>&1
expect "apply idempotent : rien de rechargé la seconde fois" "$(grep -c -E 'try-reload|try-restart|^sysctl|^nginx' "$TMP/calls.log" || true)" 0

# Fichier étranger : jamais écrasé.
rm "$T/etc/sysctl.d/99-scanoria.conf"
printf 'vm.swappiness = 10\n' > "$T/etc/sysctl.d/99-scanoria.conf"
harden apply > /dev/null 2>&1
expect "fichier étranger de même nom laissé intact" "$(cat "$T/etc/sysctl.d/99-scanoria.conf")" "vm.swappiness = 10"
expect "fichier étranger : étape signalée" "$(jq -r '.items[] | select(.id == "sysctl") | .status' "$T/var/lib/scanoria/selftest/hardening.json")" fail
rm "$T/etc/sysctl.d/99-scanoria.conf"

# sshd -t refuse le fichier d'appoint : ancienne configuration gardée.
rm "$T/etc/ssh/sshd_config.d/50-scanoria.conf"
echo 1 > "$TMP/sshd.rc"
rc=0
harden apply > /dev/null 2>&1 || rc=$?
expect "sshd -t refusé : code de sortie 0 (démarrage jamais bloqué)" "$rc" 0
expect "sshd -t refusé : fichier d'appoint retiré" "$(test -e "$T/etc/ssh/sshd_config.d/50-scanoria.conf" && echo present || echo absent)" absent
expect "sshd -t refusé : étape signalée" "$(jq -r '.items[] | select(.id == "sshd") | .status' "$T/var/lib/scanoria/selftest/hardening.json")" fail
rm -f "$TMP/sshd.rc"

# Gabarit nginx cassé : « nginx -t » échoue, l'ancien site reste en place.
printf '# ancien site\nserver { listen 443; }\n' > "$T/etc/nginx/sites-available/scanoria.conf"
cp "$T/etc/nginx/sites-available/scanoria.conf" "$TMP/old-site"
echo 1 > "$TMP/nginx.rc"
: > "$TMP/calls.log"
rc=0
harden apply > /dev/null 2>&1 || rc=$?
expect "gabarit nginx cassé : code de sortie 0" "$rc" 0
if cmp -s "$TMP/old-site" "$T/etc/nginx/sites-available/scanoria.conf"; then ok "gabarit nginx cassé : site précédent remis"; else ko "gabarit nginx cassé : site précédent remis"; fi
expect "gabarit nginx cassé : aucun rechargement de nginx" "$(grep -c 'try-reload-or-restart nginx' "$TMP/calls.log" || true)" 0
expect "gabarit nginx cassé : étape signalée" "$(jq -r '.items[] | select(.id == "nginx") | .status' "$T/var/lib/scanoria/selftest/hardening.json")" fail
rm -f "$TMP/nginx.rc"
harden apply > /dev/null 2>&1
expect "gabarit réparé : site régénéré" "$(grep -c 'server_name analyse.exemple.test;' "$T/etc/nginx/sites-available/scanoria.conf")" 1

# Désinstallation propre : seuls les fichiers marqués sont retirés.
printf 'vm.swappiness = 10\n' > "$T/etc/sysctl.d/99-local.conf"
harden remove > "$TMP/remove.out"
expect "remove : 4 fichiers d'appoint retirés" "$(grep -c '^removed ' "$TMP/remove.out")" 4
expect "remove : plus aucun fichier marqué" "$(grep -rl 'managed-by: scanoria-hardening' "$T/etc" | wc -l)" 0
expect "remove : fichier local conservé" "$(cat "$T/etc/sysctl.d/99-local.conf")" "vm.swappiness = 10"
rc=0
harden nimporte > /dev/null 2>&1 || rc=$?
expect "commande inconnue : code 2" "$rc" 2
[[ -x "$H" ]] && ok "scanoria-hardening exécutable" || ko "scanoria-hardening exécutable"
expect "unité scanoria-hardening.service listée dans units.list" "$(grep -c '^scanoria-hardening.service$' "$RF/usr/share/scanoria/units.list")" 1
unset SCANORIA_TEST_ROOT SCANORIA_TEST_BIN

# --- 5. Syntaxe réelle --------------------------------------------------------------
if { command -v sshd > /dev/null 2>&1 || [[ -x /usr/sbin/sshd ]]; } && [[ -d /run/sshd ]]; then
	SSHD=$(command -v sshd || echo /usr/sbin/sshd)
	ssh-keygen -q -t ed25519 -N '' -f "$TMP/hostkey" > /dev/null
	{ printf 'HostKey %s\nPidFile none\n' "$TMP/hostkey"; grep -v '^#' "$RF/usr/share/scanoria/hardening/sshd.conf"; } > "$TMP/sshd_config"
	if "$SSHD" -t -f "$TMP/sshd_config" > "$TMP/sshd-t.log" 2>&1; then ok "sshd -t accepte le fichier d'appoint SSH"; else ko "sshd -t accepte le fichier d'appoint SSH"; sed 's/^/     /' "$TMP/sshd-t.log"; fi
else
	echo "skip sshd absent (ou /run/sshd absent) : syntaxe SSH non vérifiée"
fi
if [[ "$(id -u)" -eq 0 ]] && command -v nginx > /dev/null 2>&1; then
	mkdir -p "$TMP/nginx/conf.d"
	sed "s/@FQDN@/$N/g; s#/etc/scanoria/pki/active#$TMP/pki#g; s#include /etc/nginx/scanoria.d/\*.conf;##" \
		"$RF/usr/share/scanoria/nginx/scanoria.conf.tmpl" > "$TMP/nginx/conf.d/scanoria.conf"
	# IPv6 désactivé : pas d'écoute [::], comme le helper (nginx_apply).
	[[ -e /proc/net/if_inet6 ]] || sed -i '/listen \[::\]/d' "$TMP/nginx/conf.d/scanoria.conf"
	mkdir -p "$TMP/pki"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$N" -days 1 \
		-keyout "$TMP/pki/privkey.pem" -out "$TMP/pki/fullchain.pem" > /dev/null 2>&1
	printf 'events {}\nhttp {\n include %s/nginx/conf.d/*.conf;\n}\n' "$TMP" > "$TMP/nginx/nginx.conf"
	if nginx -t -q -c "$TMP/nginx/nginx.conf" > "$TMP/nginx-t.log" 2>&1; then ok "nginx -t accepte le site de la console (limites de débit)"; else ko "nginx -t accepte le site de la console"; sed 's/^/     /' "$TMP/nginx-t.log"; fi
fi

# ── Contrôle automatique de la documentation (check-docs.py) ────────────────
DOCS="$ROOT/.github/scripts/check-docs.py"
if python3 -I -B "$DOCS" "$ROOT" > "$TMP/docs.log" 2>&1; then ok "check-docs : documentation du dépôt conforme"; else ko "check-docs : documentation du dépôt"; sed 's/^/     /' "$TMP/docs.log"; fi
# Chaque contrôle échoue quand on le casse : dépôt Git minimal de documentation.
D="$TMP/docs-repo"
docs_case() { # libellé, motif attendu dans la sortie, fichier, contenu
	rm -rf "$D"; mkdir -p "$D/docs" "$D/src/rootfs/usr/sbin"
	cp "$ROOT/docs/scanoria-config.schema.json" "$D/docs/"
	: > "$D/src/rootfs/usr/sbin/scanoria-selftest"
	printf '# Titre\n\n## Section `code` (0.1)\n' > "$D/docs/CIBLE.md"
	printf '%s\n' "$4" > "$D/$3"
	git -C "$D" init -q && git -C "$D" add -A
	if python3 -I -B "$DOCS" "$D" > "$TMP/docs-case.log" 2>&1; then
		ko "check-docs refuse : $1 (accepté)"
	elif grep -q -- "$2" "$TMP/docs-case.log"; then ok "check-docs refuse : $1"
	else ko "check-docs refuse : $1 (motif « $2 » absent)"; sed 's/^/     /' "$TMP/docs-case.log"; fi
}
docs_case "lien cassé" "broken link" docs/A.md '[x](ABSENT.md)'
docs_case "ancre inconnue" "unknown anchor" docs/A.md '[x](CIBLE.md#nulle-part)'
docs_case "commande inexistante" "unknown command" docs/A.md $'```\nscanoria-inexistant --x\n```'
docs_case "exemple .scanoria.yml invalide" "invalid against" docs/A.md $'```yaml\nversion: 1\nprofils: {}\n```'
# Adresse et domaine construits à l'exécution : aucune valeur réelle dans le dépôt.
docs_case "adresse publique" "public IPv4" docs/A.md "serveur $((200 + 3)).0.114.1 (hors RFC 5737)"
docs_case "domaine de courriel réel" "e-mail domain" docs/A.md "contact : jean@societe-$$.$(printf fr)"
docs_case "distribution nommée dans un guide" "underlying distribution" docs/GUIDE-UTILISATEUR.md 'Installé sur Ubuntu.'
# Le témoin : les mêmes fichiers corrects passent (ancre avec code et parenthèses).
rm -rf "$D"; mkdir -p "$D/docs" "$D/src/rootfs/usr/sbin"
cp "$ROOT/docs/scanoria-config.schema.json" "$D/docs/"; : > "$D/src/rootfs/usr/sbin/scanoria-selftest"
printf '# Titre\n\n## Section `code` (0.1)\n' > "$D/docs/CIBLE.md"
printf '[x](CIBLE.md#section-code-01)\n\n```\nscanoria-selftest --quick\n```\n\n```yaml\nversion: 1\n```\n\nhttps://192.0.2.10 jean@exemple.test\n' > "$D/docs/GUIDE-UTILISATEUR.md"
git -C "$D" init -q && git -C "$D" add -A
if python3 -I -B "$DOCS" "$D" > "$TMP/docs-case.log" 2>&1; then ok "check-docs accepte une documentation correcte"; else ko "check-docs accepte une documentation correcte"; sed 's/^/     /' "$TMP/docs-case.log"; fi

echo
echo "b55 : $PASS ok, $FAIL en échec"
[[ "$FAIL" -eq 0 ]]
