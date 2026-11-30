#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b51-identite — identité de la console (1.0, chantier A), sans root ni
# conteneur :
#   - contrôles statiques : LDAPS seulement (aucune URL ldap:// ni http:// dans
#     le code d'identité), ldapts épinglé à une version exacte, secrets
#     chiffrés (genres ldap-bind et idp-secret), aucune journalisation de mot
#     de passe ni de jeton, chaque route d'identité documentée dans OpenAPI,
#     tri toujours avec comparateur, job identity-live requis par ci-ok ;
#   - règles pures exécutées par node (sans dépendance) : échappement des
#     filtres LDAP (RFC 4515) contre une liste d'identifiants hostiles,
#     gabarits de filtre, correspondance groupes → rôles (aucun rôle
#     implicite, rôle le plus élevé) ;
#   - tests Vitest auth-ext-rules et auth-ext-providers (faux annuaire, faux
#     fournisseur OIDC : jetons falsifiés, rejeu, PKCE, découverte hostile).
# Les parcours contre PostgreSQL sont dans tests/integration/auth-ext-login.test.ts
# (job console) ; les vrais serveurs dans tests/b51-live.sh (job identity-live).
# Dépendances : bash, jq, node (≥ 22.6) et npm.

# shellcheck disable=SC2015
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
W="$ROOT/webui"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in jq node npm; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }

AUTH_CODE=("$W/server/auth" "$W/server/api/auth" "$W/server/api/system/identity" "$W/server/plugins/identity.ts" "$W/app/pages/system/identity.vue")

# --- 1. Contrôles statiques ---------------------------------------------------------------------
if grep -rnE "['\"\`]ldap://" "${AUTH_CODE[@]}" > "$TMP/ldap.txt"; then ko "URL ldap:// dans le code d'identité : $(head -n 3 "$TMP/ldap.txt")"; else ok "aucune URL ldap:// (LDAPS seulement)"; fi
if grep -rnE "http://" "${AUTH_CODE[@]}" > "$TMP/http.txt"; then ko "URL http:// dans le code d'identité : $(head -n 3 "$TMP/http.txt")"; else ok "aucune URL http://"; fi
v=$(jq -r '.dependencies.ldapts // empty' "$W/package.json")
[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && ok "ldapts épinglé à une version exacte ($v)" || ko "ldapts non épinglé : « $v »"
lock=$(jq -r '.packages["node_modules/ldapts"].version // empty' "$W/package-lock.json")
[[ "$lock" == "$v" ]] && ok "package-lock cohérent (ldapts $lock)" || ko "package-lock : ldapts « $lock »"
for k in ldap-bind idp-secret; do
	grep -q "'$k'" "$W/server/utils/secrets.ts" && ok "genre de secret chiffré « $k » déclaré" || ko "genre de secret « $k » absent"
done
if grep -rnE "console\.(log|info|warn|error|debug)\([^)]*(password|secret|token|bindPassword|id_token|code_verifier)" "${AUTH_CODE[@]}" > "$TMP/log.txt"; then
	ko "journalisation d'un secret : $(head -n 3 "$TMP/log.txt")"
else
	ok "aucun mot de passe, secret ni jeton journalisé"
fi
if grep -rnE "\.sort\(\)" "${AUTH_CODE[@]}" > "$TMP/sort.txt"; then ko "tri sans comparateur : $(head -n 3 "$TMP/sort.txt")"; else ok "tris avec comparateur"; fi
# Toute route d'identité est documentée (chemin dérivé du nom de fichier).
missing=()
while IFS= read -r f; do
	p=${f#"$W/server"}
	p=${p%.*.ts}
	p=${p%/index}
	p=$(sed -E 's/\[([a-z_]+)\]/{\1}/g' <<< "$p")
	grep -qF "'$p'" "$W/server/auth/openapi.ts" || missing+=("$p")
done < <(find "$W/server/api/system/identity" "$W/server/api/auth/oidc" -name '*.ts' -print; printf '%s\n' "$W/server/api/auth/providers.get.ts")
[[ ${#missing[@]} -eq 0 ]] && ok "toutes les routes d'identité documentées dans OpenAPI" || ko "routes non documentées : ${missing[*]}"
grep -q "IDENTITY_OPS" "$W/server/api/openapi.json.get.ts" && ok "OpenAPI : opérations d'identité publiées" || ko "IDENTITY_OPS non publié"
# Les fournisseurs (et donc leurs secrets) ne sont jamais exportés par J8.
if grep -nE "auth_providers|user_identities|ldap-bind|idp-secret" "$W/server/config/appliance.ts" > "$TMP/j8.txt"; then ko "export J8 touche aux fournisseurs : $(head -n 3 "$TMP/j8.txt")"; else ok "export J8 : aucun fournisseur ni secret d'identité"; fi
CI="$ROOT/.github/workflows/ci.yml"
grep -q '^  identity-live:' "$CI" && grep -E '^    needs: \[' "$CI" | grep -q 'identity-live' && ok "job identity-live requis par ci-ok" || ko "job identity-live absent ou non requis"
grep -q 'bash tests/b51-live.sh' "$CI" && ok "identity-live lance tests/b51-live.sh" || ko "b51-live.sh non lancé en CI"

# --- 2. Règles pures exécutées sans dépendance --------------------------------------------------
cat > "$TMP/rules.mjs" <<'JS'
const [filterMod, rolesMod] = process.argv.slice(2)
const { escapeFilterValue, isValidFilterTemplate, buildFilter } = await import(filterMod)
const { resolveRole, groupMatches, normalizeUsername } = await import(rolesMod)
const out = []
const check = (name, cond) => out.push([name, !!cond])
// RFC 4515 : * ( ) \ NUL toujours échappés ; aucun identifiant hostile ne garde un métacaractère.
const hostile = ['*', 'alice)(uid=*', 'a*', '*)(|(objectClass=*', 'alice\\', 'x\u0000y', ')(cn=admin', '(&)', 'é(*)']
for (const h of hostile) {
  const e = escapeFilterValue(h)
  check(`échappé : ${JSON.stringify(h)}`, !/[*()\u0000]/.test(e) && !/\\(?![0-9a-f]{2})/i.test(e))
}
check('« * » → \\2a', escapeFilterValue('*') === '\\2a')
check('non-ASCII échappé octet par octet (UTF-8)', escapeFilterValue('éloïse') === '\\c3\\a9lo\\c3\\afse')
check('octets binaires tous échappés', escapeFilterValue(Buffer.from([0x00, 0xff, 0x41])) === '\\00\\ff\\41')
const tpl = '(&(objectClass=person)(uid={username}))'
check('gabarit valide', isValidFilterTemplate(tpl, 'username'))
check('gabarit sans jeton refusé', !isValidFilterTemplate('(objectClass=person)', 'username'))
check('gabarit déséquilibré refusé', !isValidFilterTemplate('(&(uid={username})', 'username'))
check('jeton inconnu refusé', !isValidFilterTemplate('(uid={user})', 'username'))
check('filtre construit échappé', buildFilter(tpl, { username: 'a)(uid=*' }) === '(&(objectClass=person)(uid=a\\29\\28uid=\\2a))')
const map = [{ group: 'cn=scanoria-admins,ou=groupes,dc=exemple,dc=test', role: 'admin' }, { group: 'scanoria-ops', role: 'operator' }, { group: 'lecture', role: 'viewer' }]
check('aucun groupe → aucun rôle', resolveRole([], map) === null)
check('groupe inconnu → aucun rôle', resolveRole(['cn=autre,dc=exemple,dc=test'], map) === null)
check('correspondance vide → aucun rôle', resolveRole(['scanoria-ops'], []) === null)
check('rôle le plus élevé', resolveRole(['lecture', 'CN=Scanoria-Admins,OU=Groupes,DC=exemple,DC=test'], map) === 'admin')
check('nom court contre DN', resolveRole(['cn=scanoria-ops,ou=groupes,dc=exemple,dc=test'], map) === 'operator')
check('aucune correspondance par préfixe', !groupMatches('scanoria-ops-ext', 'scanoria-ops'))
check('identifiant normalisé', normalizeUsername('  Alice ') === 'alice')
for (const [name, pass] of out) console.log(`${pass ? 'ok  ' : 'FAIL'} ${name}`)
process.exit(out.every(([, p]) => p) ? 0 : 1)
JS
if node --experimental-strip-types --no-warnings "$TMP/rules.mjs" "$W/server/auth/ldap-filter.ts" "$W/server/auth/roles.ts" > "$TMP/rules.txt" 2>&1; then
	ok "règles pures : $(grep -c '^ok' "$TMP/rules.txt") cas (échappement RFC 4515, gabarits, groupes → rôles)"
else
	cat "$TMP/rules.txt" >&2
	ko "règles pures en échec"
fi

# --- 3. Vitest : règles et fournisseurs (faux annuaire, faux OIDC) -----------------------------
if [[ ! -d "$W/node_modules" ]]; then
	echo "b51 : installation des dépendances de la console (npm ci)"
	(cd "$W" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error > "$TMP/npm.log" 2>&1 && npm run postinstall >> "$TMP/npm.log" 2>&1) || { cat "$TMP/npm.log" >&2; exit 2; }
fi
(cd "$W" && NO_COLOR=1 FORCE_COLOR=0 npx --no-install vitest run --project server tests/unit/auth-ext-rules.test.ts tests/unit/auth-ext-providers.test.ts 2>&1) | sed -E 's/\x1b\[[0-9;]*m//g' > "$TMP/vitest.log" || true
if grep -qE 'Tests +[0-9]+ passed' "$TMP/vitest.log" && ! grep -qE '[0-9]+ failed' "$TMP/vitest.log"; then
	ok "fournisseurs : $(grep -oE 'Tests +[0-9]+ passed' "$TMP/vitest.log" | grep -oE '[0-9]+') tests (jetons falsifiés, rejeu, PKCE, découverte hostile, annuaire)"
else
	cat "$TMP/vitest.log" >&2
	ko "tests des fournisseurs en échec"
fi

echo
echo "b51-identite : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
