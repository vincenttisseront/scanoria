#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b10 — modules du catalogue (docs/MODULES.md), sans root ni conteneur :
#   - catalog/schema/module.schema.json : draft 2020-12 valide, et chargé par le
#     validateur de l'appliance (sous-ensemble de scanoria/schema.py) ;
#   - chaque modules/<id>/module.yaml : conforme, id = dossier, en-tête SPDX,
#     défauts d'options conformes, requires/conflicts cohérents, banc d'essai
#     sans lien ni fichier spécial ;
#   - manifestes hostiles refusés (image par étiquette, champ inconnu, option
#     sans défaut, id avec « .. »…) par les deux validateurs ;
#   - sorties natives enregistrées (modules/<id>/tests/recorded.sarif) :
#     structure SARIF 2.1.0 et attentes testbed.expect satisfaites ;
#   - .gitleaks.toml : seule exception, modules/<id>/testbed/ ;
#   - images d'outils construites par la CI (0.7) : Containerfile (FROM
#     épinglés, USER 65534, étiquettes OCI, pip --require-hashes, sha256sum),
#     image_pending exclusif avec image.
# Le passage réel des scanners en conteneur confiné est dans b10-live.sh
# (job CI modules-testbed-live).
# Dépendances : bash, python3, python3-yaml, python3-jsonschema, jq.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MC="$ROOT/tests/lib/modcheck.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
check() {
	local label=$1
	shift
	if "$@" > "$TMP/last.log" 2>&1; then ok "$label"; else ko "$label"; sed 's/^/     /' "$TMP/last.log" | head -n 30; fi
}
refused() { # libellé fichier motif-attendu
	if python3 "$MC" manifest "$2" > "$TMP/last.log" 2>&1; then
		ko "$1 : accepté à tort"
	elif sed 's/^[^:]*: //' "$TMP/last.log" | grep -qF -- "$3"; then
		ok "$1"
	else
		ko "$1 : refusé, mais sans le motif « $3 »"
		sed 's/^/     /' "$TMP/last.log" | head -n 10
	fi
}
for t in python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
python3 -c 'import yaml, jsonschema' 2> /dev/null || { echo "python3-yaml et python3-jsonschema requis" >&2; exit 2; }

# --- 1. Schéma ---------------------------------------------------------------------------
check "module.schema.json : draft 2020-12 et sous-ensemble de l'appliance" python3 -c '
import sys; sys.path.insert(0, sys.argv[1]); import modcheck; modcheck.load_schema()' "$ROOT/tests/lib"
check "module.schema.json : en-tête SPDX dans \$comment" \
	jq -e '."$comment" | test("SPDX-License-Identifier: AGPL-3.0-or-later")' "$ROOT/catalog/schema/module.schema.json"

# --- 2. Modules du dépôt -----------------------------------------------------------------
check "modules du dépôt conformes (schéma, liens, bancs d'essai)" python3 "$MC" repo "$ROOT"
for id in gitleaks osv-scanner trivy trivy-db osv-db; do
	[[ -f "$ROOT/modules/$id/module.yaml" ]] && ok "module présent : $id" || ko "module absent : $id"
done
for f in "$ROOT"/modules/*/module.yaml; do
	id=$(basename "$(dirname "$f")")
	python3 - "$f" > "$TMP/m.json" <<'EOF'
import json, sys, yaml
print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))
EOF
	type=$(jq -r .type "$TMP/m.json")
	if [[ "$type" == scanner ]]; then
		# Sortie SBOM (CycloneDX, 0.5) : recorded.cdx.json ; sinon recorded.sarif.
		# 1.1.24 : un module qui rend les deux (dtrack-upload) est vérifié sur les deux additionnés.
		rec=()
		[[ "$(jq -r '.outputs.cyclonedx != null' "$TMP/m.json")" == true ]] && rec+=("$ROOT/modules/$id/tests/recorded.cdx.json")
		[[ "$(jq -r '.outputs.sarif != null' "$TMP/m.json")" == true || ${#rec[@]} -eq 0 ]] && rec+=("$ROOT/modules/$id/tests/recorded.sarif")
		check "$id : sortie native enregistrée conforme aux attentes du banc d'essai" \
			python3 "$MC" expect "$f" "${rec[@]}"
		# Seule exception hors DAST : le réseau interne d'un service (contrat 12 de la 0.4, b17).
		# 0.9 (H8) : seul renovate joint la forge et les registres déclarés (network: forge,
		# scanoria/forgenet.py) ; son réseau est couvert par tests/b43-remediation.sh et b43-live.sh.
		# 0.10 (A, contrat 50) : un module DAST (catégorie dast seule) ne joint que la cible
		# autorisée de l'analyse (network: target, scanoria/dastnet.py ; tests/b46-dast.sh, b46-live.sh).
		# 0.10 (D) : un module DAST par IA ne joint que la cible et le relais (network: target+ai-relay,
		# scanoria/aidast.py ; tests/b49-dast-ia.sh, b49-live.sh).
		check "$id : réseau coupé pendant l'analyse (hors relais IA)" jq -e '.scan.network == "none" or (.scan.network | startswith("service:")) or .scan.network == "ai-relay" or (.scan.network == "forge" and .id == "renovate") or ((.scan.network == "target" or .scan.network == "target+ai-relay" or .scan.network == "browser+ai-relay") and .categories == ["dast"])' "$TMP/m.json"
		check "$id : réseau « forge » réservé à renovate, module système" jq -e '(.scan.network != "forge") or (.id == "renovate" and .categories == ["system"])' "$TMP/m.json"
		check "$id : licence vérifiée en amont (date)" jq -e '.license.verified_at | test("^2026-")' "$TMP/m.json"
	fi
done
# « .claude/ » est un nom de fichier analysé par agent-check : seuls les chemins de la machine d'enregistrement comptent.
leak=$(grep -rlE '/tmp/|claude\.ai|/home/|/Users/' "$ROOT"/modules/*/tests/ 2> /dev/null || true)
[[ -z "$leak" ]] && ok "sorties enregistrées sans chemin local" || ko "chemins locaux dans : $leak"

# Options de ligne de commande relevées par sous-commande (tests/cli-flags.json, 1.1.27) :
# « trivy sbom » refuse --skip-check-update, que « trivy fs » et « trivy image » acceptent.
check "trivy : options de chaque sous-commande acceptées par la version épinglée" python3 -c '
import sys, yaml; sys.path.insert(0, sys.argv[1]); import modcheck
m = yaml.safe_load(open(sys.argv[2] + "/module.yaml", encoding="utf-8"))
assert not modcheck.cli_flag_errors(sys.argv[2], m)
assert "--skip-check-update" not in m["scan"]["sbom_command"]
bad = dict(m, scan=dict(m["scan"], sbom_command=m["scan"]["sbom_command"][:2] + ["--skip-check-update"] + m["scan"]["sbom_command"][2:]))
assert modcheck.cli_flag_errors(sys.argv[2], bad) == ["scan.sbom_command: option --skip-check-update refusée par « sbom »"]
assert any("réenregistrer" in e for e in modcheck.cli_flag_errors(sys.argv[2], dict(m, version="9.9.9")))
' "$ROOT/tests/lib" "$ROOT/modules/trivy"
# « osv-scanner scan source » (sous-commande en deux mots, 1.1.28) : --no-resolve garde
# l'analyse hors ligne (sinon api.deps.dev, puis sortie en 127 sans réseau).
check "osv-scanner : options de « scan source » acceptées, hors ligne par défaut, résolution limitée à deps.dev" python3 -c '
import sys, yaml; sys.path.insert(0, sys.argv[1]); import modcheck
m = yaml.safe_load(open(sys.argv[2] + "/module.yaml", encoding="utf-8"))
assert not modcheck.cli_flag_errors(sys.argv[2], m)
for key in ("command", "sbom_command"):
    assert "--no-resolve" in m["scan"][key] and "--offline-vulnerabilities" in m["scan"][key], key
# 1.1.29 : résolution en ligne vers deps.dev seulement, vulnérabilités toujours lues hors ligne.
r = m["scan"]["resolution"]
assert r["hosts"] == ["api.deps.dev"] and "--no-resolve" not in r["command"] and "--offline-vulnerabilities" in r["command"], r
assert m["options"]["properties"]["online_resolution"]["default"] is True
bad = dict(m, scan=dict(m["scan"], resolution=dict(r, command=r["command"] + ["--skip-db-update"])))
assert modcheck.cli_flag_errors(sys.argv[2], bad) == ["scan.resolution.command: option --skip-db-update refusée par « scan source »"]
bad = dict(m, scan=dict(m["scan"], command=m["scan"]["command"][:3] + ["--skip-db-update"] + m["scan"]["command"][3:]))
assert modcheck.cli_flag_errors(sys.argv[2], bad) == ["scan.command: option --skip-db-update refusée par « scan source »"]
' "$ROOT/tests/lib" "$ROOT/modules/osv-scanner"

# --- 3. Manifestes hostiles --------------------------------------------------------------
# Chaque cas part du manifeste gitleaks (valide) et y applique une mutation.
python3 - "$ROOT/modules/gitleaks/module.yaml" "$ROOT/modules/trivy-db/module.yaml" "$TMP" <<'EOF'
import copy, json, sys, yaml
base = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
feed = yaml.safe_load(open(sys.argv[2], encoding="utf-8"))
out = sys.argv[3]
DIG = "@sha256:" + "a" * 64

def mut(name, fn, src=base):
    m = copy.deepcopy(src)
    fn(m)
    with open(f"{out}/hostile-{name}.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(m, f, allow_unicode=True)

def setp(path, value):
    def fn(m):
        cur = m
        for k in path[:-1]:
            cur = cur[k]
        cur[path[-1]] = value
    return fn

def delp(path):
    def fn(m):
        cur = m
        for k in path[:-1]:
            cur = cur[k]
        del cur[path[-1]]
    return fn

mut("image-etiquette", setp(["image"], "ghcr.io/gitleaks/gitleaks:v8.30.1"))
mut("image-etiquette-et-empreinte", setp(["image"], "ghcr.io/gitleaks/gitleaks:latest" + DIG))
mut("image-nom-court", setp(["image"], "gitleaks/gitleaks" + DIG))
mut("image-empreinte-courte", setp(["image"], "ghcr.io/gitleaks/gitleaks@sha256:abc"))
mut("champ-inconnu", setp(["post_install"], "curl https://exemple.test | sh"))
mut("champ-inconnu-scan", setp(["scan", "privileged"], True))
mut("champ-inconnu-licence", setp(["license", "accepted"], True))
mut("option-sans-defaut", setp(["options", "properties", "seuil"], {"type": "integer"}))
mut("option-defaut-hors-type", setp(["options", "properties", "seuil"], {"type": "integer", "default": "dix"}))
mut("option-defaut-hors-bornes", setp(["options", "properties", "seuil"], {"type": "integer", "default": 0, "minimum": 1}))
mut("option-objet-imbrique", setp(["options", "properties", "sous"], {"type": "object", "default": {}}))
mut("option-ref", setp(["options", "properties", "seuil"], {"$ref": "#/x", "type": "integer", "default": 1}))
mut("option-nom-invalide", setp(["options", "properties", "Seuil-Max"], {"type": "integer", "default": 1}))
mut("options-ouvertes", setp(["options", "additionalProperties"], True))
mut("i18n-option-inconnue", setp(["options_i18n", "fantome"], {"fr": {"title": "x"}}))
mut("id-point-point", setp(["id"], "../gitleaks"))
mut("id-majuscules", setp(["id"], "GitLeaks"))
mut("id-trop-long", setp(["id"], "g" * 60))
mut("restriction-inconnue", setp(["license", "restrictions"], "aucune"))
mut("licence-url-http", setp(["license", "url"], "http://exemple.test/LICENSE"))
mut("type-inconnu", setp(["type"], "plugin"))
mut("categorie-inconnue", setp(["categories"], ["magie"]))
mut("scanner-sans-banc", delp(["testbed"]))
mut("scanner-sans-sortie", delp(["outputs"]))
mut("sarif-mauvaise-version", setp(["outputs", "sarif", "version"], "2.0.0"))
mut("sortie-hors-out", setp(["outputs", "sarif", "path"], "/etc/passwd"))
mut("sortie-absente-commande", setp(["outputs", "sarif", "path"], "/out/autre.sarif"))
mut("reseau-cible-hors-dast", setp(["scan", "network"], "target"))
mut("reseau-hote", setp(["scan", "network"], "host"))
mut("banc-attente-vide", setp(["testbed", "expect"], []))
mut("banc-attente-sans-regle", setp(["testbed", "expect"], [{"min": 1}]))
mut("feed-https-sans-https", setp(["feed", "source"], {"kind": "https", "ref": "ftp://exemple.test/x.zip"}), feed)
mut("banc-attente-zero", setp(["testbed", "expect"], [{"rule": "jwt", "min": 0}]))
mut("banc-chemin-sortant", setp(["testbed", "path"], "../trivy/testbed"))
mut("banc-chemin-absolu", setp(["testbed", "path"], "/etc"))
mut("appliance-sans-operateur", setp(["requires", "appliance"], "0.2.0"))
mut("requires-incomplet", delp(["requires", "feeds"]))
mut("needs-feeds", setp(["needs", "feeds"], ["trivy-db"]))
mut("env-nom-invalide", setp(["scan", "env"], {"LD_PRELOAD;x": "1"}))
mut("commande-point-point", setp(["scan", "command"], ["gitleaks", "dir", "/src/../etc", "--report-path", "/out/result.sarif"]))
mut("ressources-negatives", setp(["resources", "min_ram_mb"], -1))
mut("scanner-avec-hostname", setp(["hostname"], "gitleaks"))
mut("feed-avec-scan", setp(["scan"], base["scan"]), feed)
mut("feed-sans-bloc-feed", delp(["feed"]), feed)
mut("feed-montage-hors-feeds", setp(["feed", "mount"], "/etc/trivy"), feed)
EOF
declare -A WHY=(
	[image-etiquette]=@sha256 [image-etiquette-et-empreinte]=@sha256 [image-nom-court]=@sha256
	[image-empreinte-courte]=@sha256 [champ-inconnu]=post_install [champ-inconnu-scan]=privileged
	[champ-inconnu-licence]=accepted [option-sans-defaut]=default [option-defaut-hors-type]="défaut non conforme"
	[option-defaut-hors-bornes]="défaut non conforme" [option-objet-imbrique]=object [option-ref]='$ref'
	[option-nom-invalide]="nom d'option" [options-ouvertes]=False [i18n-option-inconnue]=fantome
	[id-point-point]=gitleaks [id-majuscules]=GitLeaks [id-trop-long]=ggg [restriction-inconnue]=aucune
	[licence-url-http]=https [type-inconnu]=plugin [categorie-inconnue]=magie [scanner-sans-banc]=testbed
	[scanner-sans-sortie]=outputs [sarif-mauvaise-version]=2.1.0 [sortie-hors-out]=passwd
	[sortie-absente-commande]="absent de scan.command" [reseau-cible-hors-dast]=dast [reseau-hote]=network
	[banc-attente-vide]=expect [banc-attente-sans-regle]=anyOf [feed-https-sans-https]=https [banc-attente-zero]=minimum [banc-chemin-sortant]=trivy [banc-chemin-absolu]=/etc
	[appliance-sans-operateur]=0.2.0 [requires-incomplet]=feeds [needs-feeds]="Additional properties" [env-nom-invalide]=LD_PRELOAD
	[commande-point-point]="chemin avec" [ressources-negatives]=minimum [scanner-avec-hostname]=null
	[feed-avec-scan]=schéma [feed-sans-bloc-feed]="'feed' is a required" [feed-montage-hors-feeds]=/etc/trivy
)
n=0
for f in "$TMP"/hostile-*.yaml; do
	name=$(basename "$f" .yaml)
	name=${name#hostile-}
	n=$((n + 1))
	refused "manifeste hostile refusé : $name" "$f" "${WHY[$name]:-schéma}"
done
[[ "$n" -eq "${#WHY[@]}" ]] && ok "tous les cas hostiles ont été joués ($n)" || ko "cas hostiles : $n joués, ${#WHY[@]} attendus"

# Les mêmes cas sont refusés par le validateur de l'appliance seul (celui de
# catalog/build.py et du helper), pas seulement par python3-jsonschema.
python3 - "$ROOT" "$TMP" > "$TMP/appliance.log" <<'EOF'
import glob, json, sys, yaml
sys.path.insert(0, sys.argv[1] + "/src/rootfs/usr/lib/scanoria/py")
from scanoria import schema
v = schema.Validator(json.load(open(sys.argv[1] + "/catalog/schema/module.schema.json")))
# Règles hors schéma (défaut d'option, nom d'option, env, commande) : modcheck seul.
semantic = {"option-defaut-hors-type", "option-defaut-hors-bornes", "option-nom-invalide",
            "i18n-option-inconnue", "env-nom-invalide", "commande-point-point", "sortie-absente-commande"}
for f in sorted(glob.glob(sys.argv[2] + "/hostile-*.yaml")):
    name = f.rsplit("hostile-", 1)[1][:-5]
    if name in semantic:
        continue
    if v.valid(yaml.safe_load(open(f, encoding="utf-8"))):
        print(name)
EOF
[[ ! -s "$TMP/appliance.log" ]] && ok "validateur de l'appliance : cas hostiles du schéma refusés" \
	|| ko "validateur de l'appliance : accepté à tort : $(tr '\n' ' ' < "$TMP/appliance.log")"

# --- 4. Attentes du banc d'essai sur des sorties falsifiées ------------------------------
jq '.runs[0].results = []' "$ROOT/modules/gitleaks/tests/recorded.sarif" > "$TMP/vide.sarif"
if python3 "$MC" expect "$ROOT/modules/gitleaks/module.yaml" "$TMP/vide.sarif" > /dev/null 2>&1; then
	ko "banc d'essai : une sortie sans résultat est refusée"
else ok "banc d'essai : une sortie sans résultat est refusée"; fi
jq '.version = "2.0.0"' "$ROOT/modules/gitleaks/tests/recorded.sarif" > "$TMP/v2.sarif"
if python3 "$MC" expect "$ROOT/modules/gitleaks/module.yaml" "$TMP/v2.sarif" > /dev/null 2>&1; then
	ko "banc d'essai : une sortie SARIF d'une autre version est refusée"
else ok "banc d'essai : une sortie SARIF d'une autre version est refusée"; fi
jq 'del(.runs[0].tool)' "$ROOT/modules/trivy/tests/recorded.sarif" > "$TMP/sans-outil.sarif"
if python3 "$MC" expect "$ROOT/modules/trivy/module.yaml" "$TMP/sans-outil.sarif" > /dev/null 2>&1; then
	ko "banc d'essai : une sortie sans tool.driver est refusée"
else ok "banc d'essai : une sortie sans tool.driver est refusée"; fi

# --- 5. Bancs d'essai et exceptions des contrôles du dépôt ------------------------------
mkdir -p "$TMP/mod/x/testbed"
ln -s /etc/passwd "$TMP/mod/x/testbed/lien"
check "banc d'essai : lien symbolique refusé" python3 -c '
import sys; sys.path.insert(0, sys.argv[1]); import modcheck
errs = modcheck.testbed_errors(sys.argv[2], {"testbed": {"path": "testbed/"}})
sys.exit(0 if any("lien symbolique" in e for e in errs) else 1)' "$ROOT/tests/lib" "$TMP/mod/x"
check "gitleaks : exception par chemin limitée aux bancs d'essai, plus les seuls commits 06363d5 et 6a32343" python3 -c '
import re, sys, tomllib
c = tomllib.load(open(sys.argv[1], "rb"))
al = c.get("allowlists", [])
assert "allowlist" not in c, "ancienne syntaxe [allowlist]"
assert 1 <= len(al) <= 2 and set(al[0]) <= {"description", "paths"}, al
# Décision de Vincent du 2026-12-19 : faux positif GHSA dans un commit non réécrivable, lui seul.
assert al[1:] in ([], [al[-1]]) and all(set(a) <= {"description", "commits"} and a["commits"] == ["06363d5b5f50b16e6dd57ffc32cb43f532228f5e", "6a32343b132da76ed10d0eb8e0f3bfc473e9fbe1"] for a in al[1:]), al
assert al[0]["paths"] == ["^modules/[^/]+/testbed/"], al[0]["paths"]
for p, expected in [("modules/gitleaks/testbed/.env", True), ("modules/gitleaks/module.yaml", False),
                    ("src/modules/x/testbed/a", False), ("webui/testbed/a", False)]:
    assert bool(re.search(al[0]["paths"][0], p)) == expected, p' "$ROOT/.gitleaks.toml"
check "SonarQube Cloud : bancs d'essai exclus" grep -q '^sonar.exclusions=.*modules/\*/testbed/\*\*' "$ROOT/sonar-project.properties"
check "ci.yml : osv-scanner exclut les bancs d'essai seulement" \
	grep -qF -- "--x-exclude 'r:/modules/[^/]+/testbed\$'" "$ROOT/.github/workflows/ci.yml"

# --- 6. Images d'outils construites par la CI de Scanoria (0.7, image/Containerfile) -----
D64=$(printf '0%.0s' {1..64})
cf_good() {
	cat <<CF
# SPDX-License-Identifier: AGPL-3.0-or-later
ARG SOURCE_DATE_EPOCH=0
FROM docker.io/library/python@sha256:$D64 AS build
COPY requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes --no-deps \\
      -r /tmp/requirements.lock
FROM docker.io/library/python@sha256:$D64
RUN curl -fsSLo /tmp/t.tgz https://exemple.test/t.tgz \\
 && echo "$D64  /tmp/t.tgz" | sha256sum -c -
LABEL org.opencontainers.image.source="https://exemple.test/outil" \\
      org.opencontainers.image.revision="v1.0.0" \\
      org.opencontainers.image.version="1.0.0" \\
      org.opencontainers.image.licenses="Apache-2.0" \\
      io.scanoria.module="essai"
USER 65534:65534
CF
}
cf_case() { # libellé attendu(ok|ko) motif sed
	cf_good | sed -e "$4" > "$TMP/Containerfile"
	if python3 "$MC" containerfile "$TMP/Containerfile" essai > "$TMP/last.log" 2>&1; then
		[[ $2 == ok ]] && ok "Containerfile : $1" || ko "Containerfile : $1 (accepté à tort)"
	elif [[ $2 == ko ]] && grep -qF -- "$3" "$TMP/last.log"; then
		ok "Containerfile : $1"
	else
		ko "Containerfile : $1"
		sed 's/^/     /' "$TMP/last.log" | head -n 10
	fi
}
cf_case "gabarit conforme accepté" ok "" 's/^$//'
cf_case "FROM par étiquette refusé" ko "non épinglé" "s|python@sha256:$D64 AS build|python:3.13-slim AS build|"
cf_case "FROM sans registre explicite refusé" ko "non épinglé" "s|FROM docker.io/library/python@sha256:$D64\$|FROM python@sha256:$D64|"
cf_case "utilisateur root refusé" ko "étape finale doit être 65534:65534" 's/^USER 65534:65534$/USER root/'
cf_case "USER absent refusé" ko "étape finale doit être 65534:65534" '/^USER /d'
cf_case "pip install sans --require-hashes refusé" ko "require-hashes" 's/--require-hashes //'
cf_case "téléchargement sans sha256sum refusé" ko "sha256sum" 's/sha256sum -c -/true/'
cf_case "ADD d'une URL refusé" ko "ADD d'une URL" 's|^COPY requirements.lock|ADD https://exemple.test/r.lock|'
cf_case "étiquette de licence absente refusée" ko "org.opencontainers.image.licenses" '/image.licenses=/d'
cf_case "étiquette du module absente refusée" ko "io.scanoria.module=essai" 's/io.scanoria.module="essai"/io.scanoria.module="autre"/'
cf_case "étiquette du module préfixe refusée" ko "io.scanoria.module=essai" 's/io.scanoria.module="essai"/io.scanoria.module="essai-bis"/'
cf_case "étiquette vide refusée" ko "org.opencontainers.image.licenses" 's/image.licenses="Apache-2.0"/image.licenses=""/'
cf_case "empreinte en majuscules refusée" ko "non épinglé" "s|python@sha256:$D64 AS build|python@sha256:${D64//0/A} AS build|"
cf_case "USER 65534 dans une étape intermédiaire seulement refusé" ko "étape finale doit être 65534:65534" 's/^COPY requirements.lock/USER 65534:65534\nCOPY requirements.lock/;$d'
cf_case "FROM d'une étape déclarée accepté" ok "" 's|^FROM docker.io/library/python@sha256:0*$|FROM build|'
cf_case "FROM d'une étape inconnue refusé" ko "non épinglé" 's|^FROM docker.io/library/python@sha256:0*$|FROM inconnue|'
mkdir -p "$TMP/pend/m"
check "image en attente sans Containerfile refusée" python3 -c '
import sys; sys.path.insert(0, sys.argv[1]); import modcheck
errs = modcheck.image_errors(sys.argv[2], {"id": "m", "image_pending": True})
sys.exit(0 if any("Containerfile absent" in e for e in errs) else 1)' "$ROOT/tests/lib" "$TMP/pend/m"
mkdir -p "$TMP/pend/m/image" && cf_good | sed 's/io.scanoria.module="essai"/io.scanoria.module="m"/' > "$TMP/pend/m/image/Containerfile"
check "image construite ici publiée sous ghcr.io/vincenttisseront/scanoria-<id> seulement" python3 -c '
import sys; sys.path.insert(0, sys.argv[1]); import modcheck
d = "0" * 64
assert not modcheck.image_errors(sys.argv[2], {"id": "m", "image_pending": True})
assert not modcheck.image_errors(sys.argv[2], {"id": "m", "image": "ghcr.io/vincenttisseront/scanoria-m@sha256:" + d})
errs = modcheck.image_errors(sys.argv[2], {"id": "m", "image": "ghcr.io/vincenttisseront/scanoria-autre@sha256:" + d})
sys.exit(0 if any("publiée sous" in e for e in errs) else 1)' "$ROOT/tests/lib" "$TMP/pend/m"
ln -s /etc/passwd "$TMP/pend/m/image/lien"
check "lien symbolique dans image/ refusé" python3 -c '
import sys; sys.path.insert(0, sys.argv[1]); import modcheck
errs = modcheck.image_errors(sys.argv[2], {"id": "m", "image_pending": True})
sys.exit(0 if any("lien symbolique" in e for e in errs) else 1)' "$ROOT/tests/lib" "$TMP/pend/m"
rm -f "$TMP/pend/m/image/lien"
check "manifeste en attente d’image accepté par le schéma (sans image)" python3 -c '
import sys, yaml; sys.path.insert(0, sys.argv[1]); import modcheck
m = yaml.safe_load(open(sys.argv[2])); del m["image"]; m["image_pending"] = True
sys.exit(1 if modcheck.manifest_errors(m, modcheck.load_schema()) else 0)' "$ROOT/tests/lib" "$ROOT/modules/gitleaks/module.yaml"
check "scanner sans image ni image_pending refusé" python3 -c '
import sys, yaml; sys.path.insert(0, sys.argv[1]); import modcheck
m = yaml.safe_load(open(sys.argv[2])); del m["image"]
sys.exit(0 if modcheck.manifest_errors(m, modcheck.load_schema()) else 1)' "$ROOT/tests/lib" "$ROOT/modules/gitleaks/module.yaml"
for cf in "$ROOT"/modules/*/image/Containerfile; do
	[[ -f "$cf" ]] || continue
	id=$(basename "$(dirname "$(dirname "$cf")")")
	check "Containerfile du module $id conforme" python3 "$MC" containerfile "$cf" "$id"
done

hors=$(cd "$ROOT" && git ls-files -z -- '*package-lock.json' | python3 -c '
import json, sys
for name in sys.stdin.read().split("\0"):
    if name and not name.startswith("modules/"):
        pkgs = json.load(open(name, encoding="utf-8")).get("packages", {})
        if any(k.endswith("node_modules/minimist") and v.get("version") == "1.2.5" for k, v in pkgs.items()):
            print(name)')
[[ -z "$hors" ]] && ok "minimist 1.2.5 (exception dependency-review) absent hors des bancs d'essai" \
	|| ko "minimist présent hors des bancs d'essai : $hors (l'exception allow-ghsas ne le couvre pas)"
printf '\nb10 : %d réussis, %d échecs\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
