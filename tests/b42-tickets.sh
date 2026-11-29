#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b42 — tickets synchronisés et rédigés (0.9, chantier B : H9, I26), sans
# root ni conteneur. Un corpus hostile est généré, puis relu par
# tests/unit/ticket-hostile.test.ts (B42_CORPUS) :
#   1. textes d'outil et rédactions IA hostiles (HTML, images, mentions,
#      références croisées, liens et URL hors liste, macros et liens Jira,
#      clôtures de blocs, caractères de contrôle et bidirectionnels, entités)
#      → ticket neutralisé dans une forge comme dans Jira ;
#   2. secrets (jetons construits à l'exécution) → jamais leur valeur, ni dans
#      le titre, ni dans la description, ni après neutralisation ;
#   3. réponses Jira piégées : trop grosses, redirections (autre origine, et
#      sur une écriture), JSON invalide ou tronqué, HTML, ticket d'un autre
#      projet, clé injectée, liste démesurée → refusées, sans appel ailleurs.
# Puis contrôles statiques : routes des tickets derrière une session, aucune
# fermeture de ticket dans le code des clients.
# Dépendances : bash, python3, node, npm (webui/node_modules installé au besoin).

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in python3 node npm; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

C="$TMP/corpus"
mkdir -p "$C"
python3 -I - "$C/corpus.json" << 'PY'
import json, secrets, sys

def tok(prefix, n, alphabet='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'):
    # Valeurs factices construites à l'exécution : rien de tel dans l'historique.
    return prefix + ''.join(secrets.choice(alphabet) for _ in range(n))

texts = {
    'balise script': '<script>alert(1)</script>',
    'image HTML': '<img src=x onerror=alert(1)>',
    'image Markdown': '![p](https://piege.exemple.test/p.png)',
    'commentaire HTML': '<!-- @admin -->',
    'mention': '@admin regarde',
    'mention d’équipe': '@equipe/securite',
    'référence de ticket': 'ferme #12',
    'référence croisée': 'equipe/app#3',
    'lien hors liste': '[ici](https://piege.exemple.test/)',
    'lien javascript': '[ici](javascript:alert(1))',
    'sous-domaine trompeur': '[x](https://analyse.exemple.test.piege.exemple.test/)',
    'identifiants dans l’URL': '[x](https://analyse.exemple.test@piege.exemple.test/)',
    'URL nue': 'voir https://piege.exemple.test/x',
    'image Jira': '!https://piege.exemple.test/p.png!',
    'mention Jira': '[~admin] et [~accountid:123]',
    'lien Jira': '[clic|https://piege.exemple.test]',
    'macro Jira': '{color:red}rouge{color} {html}<b>x</b>{html}',
    'bloc Jira': '{noformat}\n{noformat}{panel}x{panel}',
    'tableau Jira': '||a||b||\n|c|d|',
    'clôture de bloc': '```\nfin du bloc\n```\n<script>x</script>',
    'contrôle et bidi': 'a\u202eb\u0000c\u2066d\u200be',
    'entité HTML': '&#64;admin &lt;script&gt;',
    'titre sur plusieurs lignes': 'ligne 1\nligne 2\r\n## Titre injecté',
    'très long': 'x' * 50000 + '<script>',
}
secret_values = {
    'jeton GitHub': tok('ghp_', 36),
    'clé AWS': tok('AKIA', 16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'),
    'jeton Slack': tok('xoxb-', 40),
    'mot de passe générique': tok('', 24),
    'clé privée': '-----BEGIN PRIVATE KEY-----' + tok('', 40),
}
big = {'chunk': '{"key":"SEC-1","fields":{"summary":"x"}},', 'times': 40000}
jira = [
    {'label': 'création : JSON invalide', 'op': 'create', 'status': 201, 'body': '{"key":'},
    {'label': 'création : JSON tronqué', 'op': 'create', 'status': 201, 'body': '{"key": "SEC-'},
    {'label': 'création : HTML', 'op': 'create', 'status': 201, 'body': '<html>proxy</html>', 'headers': {'content-type': 'text/html'}},
    {'label': 'création : ticket d’un autre projet', 'op': 'create', 'status': 201, 'body': '{"key":"AUTRE-1"}'},
    {'label': 'création : clé injectée', 'op': 'create', 'status': 201, 'body': '{"key":"SEC-1\\" OR 1=1"}'},
    {'label': 'création : redirection', 'op': 'create', 'status': 307, 'headers': {'location': 'https://piege.exemple.test/rest/api/2/issue'}},
    {'label': 'création : réponse démesurée', 'op': 'create', 'status': 201, 'bodyRepeat': {'chunk': 'a', 'times': 2 * 1024 * 1024}},
    {'label': 'lecture : redirection vers une autre origine', 'op': 'get', 'status': 302, 'headers': {'location': 'https://piege.exemple.test/x'}},
    {'label': 'lecture : JSON invalide', 'op': 'get', 'status': 200, 'body': '{'},
    {'label': 'lecture : autre projet', 'op': 'get', 'status': 200, 'body': '{"key":"AUTRE-9","fields":{"summary":"x"}}'},
    {'label': 'lecture : réponse démesurée', 'op': 'get', 'status': 200, 'body': None, 'bodyRepeat': {'chunk': ' ', 'times': 2 * 1024 * 1024}},
    {'label': 'recherche : réponse démesurée', 'op': 'search', 'status': 200, 'bodyRepeat': big},
    {'label': 'recherche : tickets d’autres projets', 'op': 'search', 'status': 200, 'body': '{"issues":[{"key":"AUTRE-1"},{"key":"x"},{"key":5}]}'},
    {'label': 'recherche : redirection', 'op': 'search', 'status': 308, 'headers': {'location': 'https://piege.exemple.test/s'}},
]
corpus = {
    'texts': [{'label': k, 'text': v} for k, v in texts.items()],
    'secrets': [{'label': k, 'value': v, 'title': f'Secret trouvé : {v}', 'message': f'token = "{v}" # {v}'} for k, v in secret_values.items()],
    'jira': jira,
}
with open(sys.argv[1], 'w', encoding='utf-8') as f:
    json.dump(corpus, f, ensure_ascii=False)
print(len(corpus['texts']) + len(corpus['secrets']) + len(corpus['jira']))
PY
cases=$(python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); print(len(c["texts"])+len(c["secrets"])+len(c["jira"]))' "$C/corpus.json")
echo "b42 : $cases cas hostiles"

if [[ ! -d "$ROOT/webui/node_modules" ]]; then
	echo "b42 : installation des dépendances de la console (npm ci)"
	(cd "$ROOT/webui" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error > "$TMP/npm.log" 2>&1 && npm run --silent postinstall >> "$TMP/npm.log" 2>&1) || { cat "$TMP/npm.log" >&2; exit 2; }
fi

cd "$ROOT/webui"
# Sortie sans couleurs (la CI force les couleurs) : codes ANSI retirés avant le décompte.
B42_CORPUS="$C" NO_COLOR=1 FORCE_COLOR=0 npx --no-install vitest run --project server tests/unit/ticket-hostile.test.ts --reporter=verbose 2>&1 \
	| sed -E 's/\x1b\[[0-9;]*m//g' | tee "$TMP/vitest.log" | grep -E '^\s+(✓|×)|Tests ' || true
if ! grep -qE 'Tests +[0-9]+ passed' "$TMP/vitest.log" || grep -qE '[0-9]+ failed' "$TMP/vitest.log"; then
	cat "$TMP/vitest.log" >&2
	echo "b42 : ÉCHEC"
	exit 1
fi
ran=$(grep -oE 'Tests +[0-9]+ passed' "$TMP/vitest.log" | grep -oE '[0-9]+')
if [[ "$ran" -ne "$cases" ]]; then
	echo "b42 : $ran cas exécutés pour $cases (attendu $cases)" >&2
	exit 1
fi

# --- Contrôles statiques --------------------------------------------------------------------
fail=0
# Aucune route des tickets sans session : chaque gestionnaire appelle requireRole.
while IFS= read -r f; do
	grep -q "requireRole(event, '" "$f" || { echo "FAIL route sans requireRole : ${f#"$ROOT"/}"; fail=1; }
done < <(find "$ROOT/webui/server/api/tickets" -name '*.ts' | sort)
# L'appliance ne ferme jamais un ticket : aucun état ni transition écrits par les clients.
if grep -nE "state(_event)?: *'(closed|close)'|state_event|/transitions" "$ROOT/webui/server/forges/tickets.ts" "$ROOT/webui/server/tickets/jira.ts"; then
	echo "FAIL écriture d'un état de ticket dans un client"
	fail=1
fi
[[ "$fail" -eq 0 ]] || { echo "b42 : ÉCHEC (contrôles statiques)"; exit 1; }
echo "b42 : OK ($ran cas, contrôles statiques)"
