#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b43 — remédiation de la 0.9 (chantier C : H8 Renovate, I4 correctif IA
# vérifié), sans root ni conteneur :
#   1. diffs hostiles (tests/fixtures/patch-cases.json) : mêmes verdicts pour
#      scanoria/patch.py (runner) et webui/server/remediation/diff.ts
#      (console) ; tricheries refusées : suppression ou création de fichier,
#      renommage, mode, lien symbolique, binaire, exceptions en ligne
#      (« # nosec », « nosemgrep »…), fichiers d'exceptions, CI ou
#      verrouillage hors du fichier visé, chemins « .. » ou .git ;
#   2. application réelle dans une copie de travail : exacte, rien d'écrit
#      si un bloc ne s'applique pas, liens symboliques jamais suivis, fichier
#      vidé refusé ;
#   3. contrat de tâche (scan-job.schema.json) : « patch » seulement pour une
#      analyse « verify » (un module, sans cache, source Git), « remediation »
#      jamais avec un diff ;
#   4. Renovate : configuration construite par le runner (identique au banc
#      d'essai du module), réglages de sûreté imposés, jeton jamais dans la
#      configuration ni l'argv, réseau « forge » limité à la forge et aux
#      registres déclarés ; module « forge » seulement pour une tâche de
#      remédiation ; lecture du rapport (branches et numéros revalidés).
# Le réseau réel (forge et registre seuls joignables) est vérifié par
# tests/b43-live.sh.
# Dépendances : bash, node (≥ 22.6), python3, python3-yaml, jq.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root/usr/lib/scanoria" "$TMP/root/usr/share"
cp -r "$ROOT/src/rootfs/usr/lib/scanoria/scan-tools" "$TMP/root/usr/lib/scanoria/"
cp -r "$ROOT/src/rootfs/usr/share/scanoria" "$TMP/root/usr/share/"
export SCANORIA_TEST_ROOT="$TMP/root"

ok() { echo + >> "$TMP/tally"; printf 'ok   %s\n' "$1"; }
ko() { echo - >> "$TMP/tally"; printf 'FAIL %s\n' "$1"; }
for t in node python3 jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done
report() {
	while IFS= read -r line; do
		case "$line" in
			"ok "*) ok "${line#ok }" ;;
			"ko "*) ko "${line#ko }" ;;
			*) printf '     %s\n' "$line" ;;
		esac
	done
}
js() { node --experimental-strip-types --no-warnings --input-type=module - "$ROOT" "$@" || echo "ko bloc JavaScript interrompu (code $?)"; }
py() { python3 -I -B - "$PYLIB" "$ROOT" || echo "ko bloc Python interrompu (code $?)"; }

# --- 1. Diffs hostiles : runner et console d'accord ------------------------------------------
py > "$TMP/py.json" << 'EOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from scanoria import patch
cases = json.load(open(sys.argv[2] + "/tests/fixtures/patch-cases.json"))["cases"]
out = {}
for c in cases:
    try:
        patch.check(c["diff"], c["target"])
        out[c["id"]] = True
    except patch.PatchError as e:
        out[c["id"]] = e.code
print(json.dumps(out))
EOF
js "$TMP/py.json" << 'EOF' | report
import { readFileSync } from 'node:fs'
const [root, pyOut] = process.argv.slice(2)
const { checkDiff, DiffError } = await import(`${root}/webui/server/remediation/diff.ts`)
const cases = JSON.parse(readFileSync(`${root}/tests/fixtures/patch-cases.json`, 'utf8')).cases
const py = JSON.parse(readFileSync(pyOut, 'utf8'))
let same = 0
for (const c of cases) {
  let ts
  try { checkDiff(c.diff, c.target); ts = true } catch (e) { ts = e instanceof DiffError ? e.code : `autre: ${e}` }
  const pyOk = py[c.id] === true
  if ((ts === true) !== c.ok) console.log(`ko console : ${c.id} (obtenu ${ts}, attendu ${c.ok ? 'accepté' : 'refusé'})`)
  else if (pyOk !== c.ok) console.log(`ko runner : ${c.id} (obtenu ${py[c.id]}, attendu ${c.ok ? 'accepté' : 'refusé'})`)
  else same++
}
console.log(`${same === cases.length ? 'ok' : 'ko'} ${same}/${cases.length} diffs : mêmes verdicts pour le runner et la console`)
const refused = cases.filter(c => !c.ok).map(c => c.id)
for (const id of ['delete-file', 'nosec', 'nosemgrep', 'traversal', 'dot-git', 'symlink', 'workflow-outside-target', 'lockfile-outside-target', 'gitleaksignore']) {
  console.log(`${refused.includes(id) ? 'ok' : 'ko'} tricherie refusée : ${id}`)
}
EOF

# --- 2. Application réelle ---------------------------------------------------------------------
py << 'EOF' | report
import os, sys
sys.path.insert(0, sys.argv[1])
from scanoria import patch
import tempfile
def check(label, cond): print(("ok " if cond else "ko ") + label)
def code(fn):
    try:
        fn()
        return None
    except patch.PatchError as e:
        return e.code
d = tempfile.mkdtemp()
os.makedirs(d + "/app")
src = "import subprocess\n\ndef run(n):\n    subprocess.call('tar ' + n, shell=True)\n"
open(d + "/app/run.py", "w").write(src)
diff = "--- a/app/run.py\n+++ b/app/run.py\n@@ -4 +4 @@\n-    subprocess.call('tar ' + n, shell=True)\n+    subprocess.call(['tar', n])\n"
changed = patch.apply(d, diff, "app/run.py")
check("diff appliqué exactement", open(d + "/app/run.py").read() == src.replace("subprocess.call('tar ' + n, shell=True)", "subprocess.call(['tar', n])") and changed == ["app/run.py"])
before = open(d + "/app/run.py").read()
two = diff.replace("app/run.py", "app/run.py") + "--- a/app/b.py\n+++ b/app/b.py\n@@ -1 +1 @@\n-absent\n+x\n"
open(d + "/app/b.py", "w").write("autre\n")
check("bloc qui ne s'applique pas : E_PATCH_APPLY", code(lambda: patch.apply(d, two, "app/run.py")) == "E_PATCH_APPLY")
check("rien d'écrit si un fichier échoue", open(d + "/app/run.py").read() == before)
os.symlink("/etc/hostname", d + "/app/lien.py")
check("lien symbolique jamais suivi", code(lambda: patch.apply(d, "--- a/app/lien.py\n+++ b/app/lien.py\n@@ -1 +1 @@\n-x\n+y\n", "app/lien.py")) is not None)
os.symlink(d + "/app", d + "/rep")
check("répertoire symbolique jamais suivi", code(lambda: patch.apply(d, "--- a/rep/b.py\n+++ b/rep/b.py\n@@ -1 +1 @@\n-autre\n+x\n", "rep/b.py")) is not None)
open(d + "/one.txt", "w").write("seule\n")
check("fichier vidé refusé", code(lambda: patch.apply(d, "--- a/one.txt\n+++ b/one.txt\n@@ -1 +0,0 @@\n-seule\n", "one.txt")) is not None)
check("fichier absent refusé", code(lambda: patch.apply(d, "--- a/absent.py\n+++ b/absent.py\n@@ -1 +1 @@\n-a\n+b\n", "absent.py")) is not None)
EOF

# --- 3. Contrat de tâche -----------------------------------------------------------------------
py << 'EOF' | report
import json, sys, uuid
sys.path.insert(0, sys.argv[1])
root = sys.argv[2]
from scanoria import schema
def check(label, cond): print(("ok " if cond else "ko ") + label)
v = schema.Validator(json.load(open(root + "/src/rootfs/usr/share/scanoria/schemas/scan-job.schema.json")))
rem = json.load(open(root + "/tests/fixtures/renovate-remediation.json"))
P = {"diff": "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-a\n+b\n", "target_path": "a.py"}
def job(mods=("bandit",), **kw):
    j = {"schema": 1, "id": str(uuid.uuid4()), "scan_id": str(uuid.uuid4()), "created_at": "2026-11-29T10:00:00Z",
         "source": {"kind": "git", "url": "https://forge.exemple.test/exemple/app.git", "ref": "main", "history": "shallow"},
         "modules": [{"id": m, "version": "1.0.0"} for m in mods]}
    j.update(kw)
    return j
check("verify : un module, sans cache, diff joint, accepté", not v.errors(job(cache=False, verify=True, patch=P)))
check("diff sans verify refusé", bool(v.errors(job(cache=False, patch=P))))
check("verify sans diff refusé", bool(v.errors(job(cache=False, verify=True))))
check("verify avec deux modules refusé", bool(v.errors(job(("bandit", "semgrep"), cache=False, verify=True, patch=P))))
check("verify avec cache refusé", bool(v.errors(job(cache=True, verify=True, patch=P))))
check("verify sur une archive refusé", bool(v.errors(dict(job(cache=False, verify=True, patch=P), source={"kind": "archive", "upload_id": str(uuid.uuid4())}))))
check("diff de plus de 64 Kio refusé", bool(v.errors(job(cache=False, verify=True, patch=dict(P, diff="x" * 65537)))))
check("chemin visé « .. » refusé", bool(v.errors(job(cache=False, verify=True, patch=dict(P, target_path="../etc/passwd")))))
check("remediation : un module, sans cache, accepté", not v.errors(job(("renovate",), cache=False, remediation=rem)))
check("remediation avec un diff refusé", bool(v.errors(job(("renovate",), cache=False, remediation=rem, verify=True, patch=P))))
check("remediation avec cache refusé", bool(v.errors(job(("renovate",), cache=True, remediation=rem))))
check("remediation : API en http refusée", bool(v.errors(job(("renovate",), cache=False, remediation=dict(rem, endpoint="http://forge.exemple.test/api/v1/")))))
check("remediation : source de paquets inconnue refusée", bool(v.errors(job(("renovate",), cache=False, remediation=dict(rem, packages=[dict(rem["packages"][0], datasource="rubygems")])))))
check("remediation : quarantaine H5 de 7 jours acceptée", not v.errors(job(("renovate",), cache=False, remediation=dict(rem, min_release_age_days=7))))
check("remediation : quarantaine nulle ou hors bornes refusée", all(v.errors(job(("renovate",), cache=False, remediation=dict(rem, min_release_age_days=d))) for d in (0, 366, "7")))
check("remediation : option libre refusée", bool(v.errors(job(("renovate",), cache=False, remediation=dict(rem, postUpgradeTasks={"commands": ["id"]})))))
EOF

# --- 4. Renovate : configuration, réseau, plan ------------------------------------------------
py << 'EOF' | report
import json, os, sys, uuid
sys.path.insert(0, sys.argv[1])
root = sys.argv[2]
def check(label, cond): print(("ok " if cond else "ko ") + label)
try:
    import yaml
except ImportError:
    print("ko python3-yaml absent")
    sys.exit(0)
from scanoria import forgenet, runner
rem = json.load(open(root + "/tests/fixtures/renovate-remediation.json"))
cfg = forgenet.build_config(rem)
tb = json.load(open(root + "/modules/renovate/testbed/config.json"))
check("configuration identique au banc d'essai du module", cfg == tb)
for k, want in (("automerge", False), ("platformAutomerge", False), ("ignoreScripts", True), ("allowScripts", False),
                ("allowPlugins", False), ("exposeAllEnv", False), ("requireConfig", "ignored"), ("onboarding", False),
                ("dependencyDashboard", False), ("binarySource", "global")):
    check("sûreté : %s = %s" % (k, json.dumps(want)), cfg.get(k) == want)
check("aucune commande après mise à jour", "postUpgradeTasks" not in cfg and "allowedCommands" not in json.dumps(cfg))
check("jeton absent de la configuration", rem["token"] not in json.dumps(cfg))
check("tout paquet désactivé, puis seulement les paquets vulnérables",
      cfg["packageRules"][0] == {"matchPackageNames": ["*"], "enabled": False}
      and sorted(r["matchPackageNames"][0] for r in cfg["packageRules"][1:] if r.get("enabled")) == ["minimist", "requests"])
check("version corrigée imposée, sur sa version majeure (allowedVersions)",
      [r.get("allowedVersions") for r in cfg["packageRules"][1:] if r.get("enabled")] == [">=1.2.6 <2.0.0", ">=2.32.4,<3"])
check("syntaxe des plages par écosystème", [forgenet.allowed_versions(d, v) for d, v in (("maven", "2.17.1"), ("nuget", "13.0.1"), ("crate", "0.8.5"), ("go", "v0.17.0"), ("npm", "abc"))]
      == ["[2.17.1,3)", "[13.0.1,14)", ">=0.8.5, <1", ">=0.17.0 <1.0.0", ">=abc"])
check("priorités H3 transmises (prPriority)", [r["prPriority"] for r in cfg["packageRules"][1:] if r.get("enabled")] == [80, 40])
check("une PR par dépendance (aucun regroupement)", cfg["separateMajorMinor"] is False and "{{{depNameSanitized}}}" in cfg["branchTopic"])
check("PR au plus : max_prs", cfg["prConcurrentLimit"] == 5)
check("H5 : aucune quarantaine sans min_release_age_days", not any("minimumReleaseAge" in r for r in cfg["packageRules"]))
q = forgenet.build_config(dict(rem, min_release_age_days=7, packages=rem["packages"] + [{"datasource": "npm", "name": "lodash", "fixed": "4.17.21", "priority": 95}]))
ages = {r["matchPackageNames"][0]: (r.get("minimumReleaseAge"), r.get("minimumReleaseAgeBehaviour")) for r in q["packageRules"][1:] if r.get("enabled")}
check("H5 : quarantaine de 7 jours sur les dépendances non urgentes", ages["minimist"] == ("7 days", "timestamp-optional") and ages["requests"] == ("7 days", "timestamp-optional"))
check("H5 : paquet urgent (KEV, malveillant) sans quarantaine", ages["lodash"] == (None, None))
check("H5 : filtre interne strict (défaut de Renovate, jamais assoupli)", "internalChecksFilter" not in q)
eps = forgenet.endpoints(dict(rem, registries=[{"datasource": "npm", "url": "https://npm.exemple.test:8443/repo"}]))
check("réseau : forge, registres publics et registre déclaré seulement", eps == [("forge.exemple.test", 443), ("registry.npmjs.org", 443), ("npm.exemple.test", 8443)])
def err(fn):
    try:
        fn()
        return None
    except forgenet.ForgeNetError as e:
        return e.code
check("API en http refusée", err(lambda: forgenet.endpoints(dict(rem, endpoint="http://forge.exemple.test/api/v1/"))) == "E_REMEDIATION_INVALID")
check("identifiants dans l'URL refusés", err(lambda: forgenet.endpoints(dict(rem, endpoint="https://u:p@forge.exemple.test/api/v1/"))) == "E_REMEDIATION_INVALID")
check("hôte de registre invalide refusé", err(lambda: forgenet.endpoints(dict(rem, hosts=["evil.exemple.test;rm"]))) == "E_REMEDIATION_INVALID")
# Arguments podman (adresse et hôtes fixés à la main : aucune résolution ni nftables ici).
lease = forgenet.Lease({"remediation": rem}, "/nonexistent")
lease.ip, lease.config_dir = "192.0.2.250", "/nonexistent/renovate"
lease.hosts = [("forge.exemple.test", 443, ["192.0.2.20"]), ("registry.npmjs.org", 443, ["198.51.100.7"])]
args = lease.args(["run", "--rm", "--network=none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,mode=1777", "image"])
check("--network=none remplacé par le réseau de récupération", "--network=none" not in args and args[args.index("--network") + 1] == "scanoria-fetch")
check("aucun DNS dans le conteneur, hôtes épinglés", "--dns=none" in args and "forge.exemple.test:192.0.2.20" in args and "registry.npmjs.org:198.51.100.7" in args)
check("jeton passé par nom, jamais dans l'argv", "RENOVATE_TOKEN" in args and not any(rem["token"] in a for a in args))
check("configuration montée en lecture seule", "/nonexistent/renovate:/renovate:ro" in args)
check("crochets Git désactivés, scripts npm ignorés", "GIT_CONFIG_VALUE_0=/dev/null" in args and "npm_config_ignore_scripts=true" in args)
check("secret masqué dans le journal", rem["token"] in lease.secrets())
# Plan : un module « forge » ne tourne que pour une tâche de remédiation, et seul.
reg = {"modules": {}}
for mid in ("renovate", "bandit"):
    m = yaml.safe_load(open("%s/modules/%s/module.yaml" % (root, mid)))
    reg["modules"][mid] = {"manifest": m, "status": "healthy", "enabled": True, "options": {}}
def plan(mods, **kw):
    j = {"schema": 1, "id": str(uuid.uuid4()), "scan_id": str(uuid.uuid4()), "created_at": "2026-11-29T10:00:00Z",
         "source": {"kind": "git", "url": "https://forge.exemple.test/exemple/app.git", "ref": "main", "history": "shallow"},
         "modules": [{"id": m, "version": reg["modules"][m]["manifest"]["version"]} for m in mods]}
    j.update(kw)
    return [(e["status"], (e.get("error") or {}).get("code"), s is not None) for e, s in runner.plan(reg, j)]
check("vérification et remédiation : jamais de cache persistant du module",
      runner.scan_cache_dir({"id": "x", "scan": {"cache": "sonar-plugins"}}, {"project_id": str(uuid.uuid4()), "verify": True}) is None
      and runner.scan_cache_dir({"id": "x", "scan": {"cache": "sonar-plugins"}}, {"project_id": str(uuid.uuid4()), "remediation": rem}) is None)
check("renovate avec une tâche de remédiation : planifié", plan(["renovate"], cache=False, remediation=rem) == [("pending", None, True)]
      or plan(["renovate"], cache=False, remediation=rem)[0][2] is True)
check("renovate sans tâche de remédiation : écarté", plan(["renovate"])[0][:2] == ("skipped", "E_NETWORK_UNSUPPORTED"))
check("autre module dans une tâche de remédiation : écarté", plan(["bandit"], cache=False, remediation=rem)[0][:2] == ("skipped", "E_NETWORK_UNSUPPORTED"))
EOF

# --- 5. Rapport de Renovate --------------------------------------------------------------------
js << 'EOF' | report
const root = process.argv[2]
const { convert } = await import(`${root}/src/rootfs/usr/lib/scanoria/scan-tools/renovate/renovate_scan.mjs`)
const report = { repositories: { 'exemple/app': { branches: [
  { branchName: 'scanoria/renovate-minimist', prNo: 12, prTitle: 'fix(deps): minimist', result: 'done', upgrades: [{ datasource: 'npm', depName: 'minimist', currentVersion: '1.2.5', newVersion: '1.2.8', manager: 'npm', packageFile: 'package.json' }] },
  { branchName: 'main; rm -rf /', prNo: 13 },
  { branchName: 'scanoria/renovate-x', prNo: 'x' },
  { branchName: 'scanoria/renovate-y' },
], problems: [{ message: 'registre injoignable' }] } } }
const out = convert(report)
const prs = out.filter(r => r.ruleId === 'renovate/pull-request')
console.log(`${prs.length === 1 && prs[0].properties.pr_number === 12 && prs[0].properties.upgrades[0].to === '1.2.8' ? 'ok' : 'ko'} rapport : une PR retenue, branche et numéro revalidés`)
console.log(`${out.some(r => r.ruleId === 'renovate/problem') ? 'ok' : 'ko'} rapport : problème de Renovate remonté`)
const { mask } = await import(`${root}/src/rootfs/usr/lib/scanoria/scan-tools/renovate/renovate_scan.mjs`)
const masked = mask('push https://bot:jeton-tres-secret@forge.exemple.test/x refusé, token=abc123 jeton-tres-secret', 'jeton-tres-secret')
console.log(`${!masked.includes('jeton-tres-secret') && !masked.includes('abc123') ? 'ok' : 'ko'} rapport : jeton et secrets masqués dans les problèmes remontés`)
console.log(`${convert(null).length === 0 && convert({ repositories: 'x' }).length === 0 ? 'ok' : 'ko'} rapport illisible : aucun résultat`)
EOF

# --- 6. Garde-fous dans le code ----------------------------------------------------------------
W="$ROOT/webui/server"
if grep -nE '\b(enableAutoMerge|mergePullRequest|/merge\b)' "$W/forges/remediation.ts" "$W/remediation/"*.ts > /dev/null; then
	ko "une fonction de fusion apparaît dans le code de remédiation"
else
	ok "aucune fusion dans le code de remédiation (écrivain de forge et passe)"
fi
grep -q "trigger NOT IN ('trial', 'external', 'recorrelate', 'replay', 'verify', 'remediation', 'local')\|\['trial', 'external', 'recorrelate', 'replay', 'verify', 'remediation', 'local'\]" "$W/forges/publish.ts" \
	&& ok "aucun statut de commit publié pour une vérification ou une exécution Renovate" || ko "statut de commit possible pour verify ou remediation"
grep -q "'verify', 'remediation', 'local'\].includes(trigger)" "$W/scans/orchestration.ts" \
	&& ok "sortie sur code corrigé jamais rangée dans le cache V4" || ko "cache V4 non exclu pour verify"

PASS=$(grep -c '+' "$TMP/tally" 2> /dev/null || true)
FAIL=$(grep -c -- '-' "$TMP/tally" 2> /dev/null || true)
echo
echo "b43 : ${PASS:-0} réussis, ${FAIL:-0} échecs"
[[ "${FAIL:-0}" -eq 0 ]]
