#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b14 — scanoria-runner (ARCHITECTURE § 12, CLAUDE.md § 6.4), sans root. Le
# runner tourne en mode test (SCANORIA_TEST_ROOT) ; podman et nft sont des
# bouchons qui simulent le clone, les scanners et le cgroup du conteneur.
# Couvre : tâches hostiles (propriétaire, mode, lien, taille, JSON piégé, champ
# imposé, URL file:// et ext::, ref --upload-pack, nom invalide), module non
# installé ou hors schéma d'options, clone confiné (réseau dédié, règle nftables
# posée puis retirée, jeton hors de l'argv, du journal et de result.json),
# historique complet, archive piégée (« .. », liens, fichiers spéciaux), bornes
# de taille, classes d'erreur (infra, tool, input), mesures, redémarrage,
# purge, capacité, espace de travail supprimé, résultats conformes au schéma.
# Dépendances : bash, python3, jq, tar.

# shellcheck disable=SC2016,SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RUNNER="$ROOT/src/rootfs/usr/sbin/scanoria-runner"
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
trap 'chmod -R u+rwX "$TMP" 2> /dev/null; rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() { # libellé valeur_obtenue valeur_attendue
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
for t in python3 jq tar; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

T="$TMP/root"
STUBS="$TMP/stubs"
SCANS="$T/var/lib/scanoria/scans"
mkdir -p "$T/var/lib/scanoria/modules" "$T/var/lib/scanoria/uploads" "$T/run/scanoria" "$T/proc" \
	"$T/sys/fs/cgroup/fake.scope/container" "$T/etc/ssl/certs" "$STUBS"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"
export SCANORIA_TEST_RESOLVE="forge.exemple.test=192.0.2.10;deps.exemple.test=192.0.2.20;boucle.exemple.test=127.0.0.1;meta.exemple.test=169.254.169.254"
unset SCANORIA_TEST_OWNER_UID SCANORIA_SCANS_DIR SCANORIA_RUNNER_STATE
printf 'MemTotal:       16384000 kB\n' > "$T/proc/meminfo"
for i in 0 1 2 3; do printf 'processor\t: %d\n' "$i"; done > "$T/proc/cpuinfo"
echo "52428800" > "$T/sys/fs/cgroup/fake.scope/container/memory.peak"
printf 'usage_usec 1234000\nuser_usec 1000000\n' > "$T/sys/fs/cgroup/fake.scope/container/cpu.stat"
echo "AC de test" > "$T/etc/ssl/certs/ca-certificates.crt"

# Jeton de test : forme manifestement fausse, générée à l'exécution (jamais dans le dépôt).
TOKEN="scn_$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)"
COMMIT=$(printf 'b14' | sha256sum | cut -c1-40)
SCEN="$TMP/scenario"
echo ok > "$SCEN"

# --- Bouchons ------------------------------------------------------------------------------
cat > "$STUBS/podman" <<EOF
#!/usr/bin/env python3
# Bouchon de podman : journal des arguments, clone et scanners simulés.
import json, os, sys, time
a = sys.argv[1:]
with open("$TMP/podman.log", "a") as f:
    f.write(json.dumps(a) + "\n")
scen = open("$SCEN").read().strip()
if a[:2] == ["image", "exists"]:
    sys.exit(1 if "absent" in a[2] else 0)
if a[:2] == ["network", "exists"]:
    sys.exit(0 if os.path.exists("$TMP/net") else 1)
if a[:2] == ["network", "create"]:
    open("$TMP/net", "w").close(); sys.exit(0)
if a[:1] == ["inspect"]:
    fmt = a[a.index("--format") + 1]
    print("/fake.scope" if "Cgroup" in fmt else ("true" if scen == "scan-oom-flag" else "false"))
    sys.exit(0)
if a[:1] == ["ps"]:
    print("0123456789ab" if scen == "orphans" else ""); sys.exit(0)
if a[:1] in (["rm"], ["unshare"], ["kill"]):
    sys.exit(0)
if a[:1] != ["run"]:
    sys.exit(0)
vols = {}
for i, x in enumerate(a):
    if x == "--volume":
        host, target, mode = a[i + 1].rsplit(":", 2)
        vols[target] = host
ep = json.loads(a[a.index("--entrypoint") + 1])
img_i = a.index("--entrypoint") + 2
image, rest = a[img_i], a[img_i + 1:]
if ep == ["/bin/sh"]:   # git-fetch
    print("remote: echo " + os.environ.get("SCANORIA_GIT_TOKEN", "-"), file=sys.stderr)
    if scen == "fetch-auth":
        print("fatal: Authentication failed for 'https://forge.exemple.test/'", file=sys.stderr); sys.exit(128)
    if scen == "fetch-slow":
        time.sleep(30)
    src = vols["/src"]
    os.makedirs(src + "/lib", exist_ok=True)
    open(src + "/.git", "w").write("gitdir: /git\n")
    open(src + "/README.md", "w").write("projet\n")
    open(src + "/lib/app.py", "w").write("print(1)\n")
    if scen.startswith("resol"):
        open(src + "/requirements-outils.txt", "w").write("six>=1.16\n")
    if scen == "resol-lock":
        open(src + "/uv.lock", "w").write("version = 1\n")
    if scen.startswith("pkgs"):
        # 1.2.13 (P4) : une dépendance publique et une d'un registre privé, jamais demandée.
        lock = {"lockfileVersion": 3, "packages": {
            "node_modules/bon": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/bon/-/bon-1.0.0.tgz",
                                 "integrity": "sha512-" + "A" * 86 + "=="},
            "node_modules/@maison/outil": {"version": "1.0.0", "resolved": "https://npm.exemple.test/@maison/outil/-/outil-1.0.0.tgz",
                                           "integrity": "sha512-" + "B" * 86 + "=="}}}
        open(src + "/package-lock.json", "w").write(json.dumps(lock))
    with open(src + "/gros.bin", "wb") as f:
        f.truncate(101 << 20)
    os.mkfifo(src + "/tube")
    print("depth=" + rest[-1])
    print("commit=$COMMIT")
    sys.exit(0)
# scanner
out = vols["/out"]
print("scan de /src avec " + os.environ.get("SCANORIA_GIT_TOKEN", "aucun jeton"))
print("valeur trouvée : $TOKEN")
open("$TMP/last-cmd", "w").write(json.dumps([ep[0]] + rest))
if "/packages" in vols:
    open("$TMP/last-index", "w").write(open(vols["/packages"] + "/index.json").read())
    if scen == "pkgs":
        open(out + "/verdicts.json", "w").write(json.dumps({"verdicts": {"p0001": {"label": "high_risk", "score": 8.0,
                                                                                   "rules": ["threat-process-hooks"], "files": []}}}))
if os.path.isfile(vols.get("/src", "") + "/sbom.cdx.json"):
    open("$TMP/last-sbom", "w").write(open(vols["/src"] + "/sbom.cdx.json").read())
if scen == "scan-exit3":
    sys.stderr.write("sast_run: shellcheck exited with code 3\nsuite sans préfixe\n")
    sys.exit(3)
if scen == "resol-failed" and rest[:1] == ["resolve"]:
    # 1.1.29 : service de résolution injoignable ; OSV-Scanner écrit le SARIF puis sort en 127.
    print("failed resolution for src/requirements-outils.txt: max retries exhausted: dns lookup error", file=sys.stderr)
    print("Error during extraction: (extracting as transitivedependency/requirements) failed resolution for src/requirements-outils.txt: max retries exhausted", file=sys.stderr)
    open(out + "/result.sarif", "w").write(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "faux"}}, "results": []}]}))
    sys.exit(127)
if scen == "resol-nokw127" and rest[:1] == ["resolve"]:
    print("failed resolution for src/requirements-outils.txt: max retries exhausted", file=sys.stderr)
    print("panic: runtime: out of range", file=sys.stderr)
    open(out + "/result.sarif", "w").write(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "faux"}}, "results": []}]}))
    sys.exit(127)
if scen == "resol-other127" and rest[:1] == ["resolve"]:
    print("failed resolution for src/requirements-outils.txt: max retries exhausted", file=sys.stderr)
    print("Error: cannot read the database", file=sys.stderr)
    sys.exit(127)
if scen == "scan-exit127":
    # 1.1.28 : OSV-Scanner sort en 127 de lui-même (erreur générale), conteneur bien démarré.
    print("Error during extraction: failed resolution for src/requirements.txt: lookup deps.exemple.test: connection refused", file=sys.stderr)
    sys.exit(127)
if scen == "scan-noexec":
    print("Error: crun: executable file \`faux\` not found in \$PATH: No such file or directory: OCI runtime attempted to invoke a command that was not found", file=sys.stderr)
    sys.exit(127)
if scen == "scan-exit126":
    sys.exit(126)
if scen == "scan-wrapper127":
    print("ai-relay bridge: cannot start the tool: FileNotFoundError", file=sys.stderr)
    sys.exit(127)
if scen == "scan-oom-events":
    # 1.1.13 : un processus enfant tué par le noyau, le processus principal survit.
    open("$T/sys/fs/cgroup/fake.scope/container/memory.events", "w").write("low 0\nhigh 0\nmax 3\noom 1\noom_kill 1\n")
    sys.exit(2)
if scen == "scan-oom":
    sys.exit(137)
if scen == "scan-oom-flag":
    sys.exit(1)
if scen == "scan-nooutput":
    sys.exit(0)
data = "pas du JSON" if scen == "scan-invalid" else json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "faux"}}, "results": [{"ruleId": "r1", "message": {"text": "m"}}]}]})
if scen == "scan-symlink":
    os.symlink("/etc/passwd", out + "/result.sarif")
else:
    open(out + "/result.sarif", "w").write(data)
sys.exit(0)
EOF
cat > "$STUBS/nft" <<EOF
#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
data = sys.stdin.read() if a[:2] == ["-f", "-"] else ""
with open("$TMP/nft.log", "a") as f:
    f.write(json.dumps(a + ([data] if data else [])) + "\n")
sys.exit(1 if a[:1] == ["list"] and not os.path.exists("$TMP/nft-table") else 0)
EOF
chmod 0755 "$STUBS/podman" "$STUBS/nft"

# --- Registre des modules ------------------------------------------------------------------
IMG="ghcr.io/exemple/faux@sha256:$(printf 'faux' | sha256sum | cut -d' ' -f1)"
GIMG="docker.io/exemple/git@sha256:$(printf 'git' | sha256sum | cut -d' ' -f1)"
python3 - "$T/var/lib/scanoria/modules/installed.json" "$IMG" "$GIMG" <<'EOF'
import json, sys
path, img, gimg = sys.argv[1:4]
def m(mid, image, extra=None, cats=("secrets",), status="healthy", enabled=True):
    man = {"id": mid, "name": mid, "type": "scanner", "version": "1.0.0", "categories": list(cats),
           "license": {"spdx": "MIT", "restrictions": "none"}, "image": image,
           "resources": {"min_ram_mb": 256, "min_cpu": 1, "disk_mb": 10},
           "requires": {"modules": ["git-fetch"], "feeds": []}, "conflicts": [],
           "options": {"type": "object", "additionalProperties": False, "properties": {
               "seuil": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100},
               "history": {"type": "boolean", "default": True}}},
           "scan": {"inputs": ["repo", "archive"], "network": "none", "timeout_s": 60, "exit_codes_ok": [0, 1],
                    "command": ["faux", "dir", "/src", "--seuil", "{opt.seuil}", "--out", "/out/result.sarif"]},
           "outputs": {"sarif": {"path": "/out/result.sarif", "version": "2.1.0"}}}
    if extra:
        man["scan"].update(extra)
    return {"manifest": man, "status": status, "enabled": enabled, "options": {}}
reg = {"modules": {
    "faux": m("faux", img),
    "histo": m("histo", img, {"history": "full", "history_command": ["faux", "git", "/src", "--out", "/out/result.sarif"]}),
    "absent-img": m("absent-img", img.replace("exemple/faux", "exemple/absent")),
    "eteint": m("eteint", img, enabled=False),
    "git-fetch": m("git-fetch", gimg, cats=("system",)),
    # 0.5 (contrat 16) : re-corrélation d'un SBOM.
    "sca-sbom": m("sca-sbom", img, {"inputs": ["repo", "sbom"], "sbom_command": ["faux", "sbom", "/src/sbom.cdx.json", "--out", "/out/result.sarif"]}, cats=("sca",)),
    # 1.1.29 : résolution transitive en ligne (scan.resolution), hôte joignable ou adresse interdite.
    "resol": m("resol", img, {"resolution": {"command": ["faux", "resolve", "/src", "--out", "/out/result.sarif"],
                                             "hosts": ["deps.exemple.test"], "paths": ["**/requirements*.txt"],
                                             "lockfiles": ["uv.lock", "pylock*.toml"]}}, cats=("sca",)),
    # 1.2.13 (P4) : archives des dépendances préparées par le runner (scan.packages, GuardDog).
    "gdog": m("gdog", img, {"packages": {"ecosystems": ["npm", "pypi"]}}, cats=("sca",)),
    "resol-boucle": m("resol-boucle", img, {"resolution": {"command": ["faux", "resolve", "/src", "--out", "/out/result.sarif"],
                                                           "hosts": ["boucle.exemple.test"]}}, cats=("sca",)),
}, "operations": []}
reg["modules"]["resol"]["manifest"]["options"]["properties"]["online_resolution"] = {"type": "boolean", "default": True}
reg["modules"]["git-fetch"]["manifest"]["requires"]["modules"] = []
json.dump(reg, open(path, "w"))
EOF

# --- Outils --------------------------------------------------------------------------------
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }
# job ID [source-json] [modules-json] [extra-jq]
job() {
	local id=$1 src=${2:-} mods=${3:-}
	[[ -n "$src" ]] || src=$(jq -cn --arg t "$TOKEN" '{kind: "git", url: "https://forge.exemple.test/exemple/depot.git", ref: "main", history: "shallow", credential: {kind: "token", token: $t}}')
	[[ -n "$mods" ]] || mods='[{"id": "faux", "version": "1.0.0"}]'
	jq -cn --arg id "$id" --arg sid "$(uuid)" --argjson src "$src" --argjson mods "$mods" \
		'{schema: 1, id: $id, scan_id: $sid, created_at: "2026-11-24T10:00:00Z", source: $src, modules: $mods}'
}
drop() { # ID contenu [mode]
	printf '%s' "$2" > "$SCANS/jobs/incoming/$1.json"
	chmod "${3:-0600}" "$SCANS/jobs/incoming/$1.json"
}
run_runner() { "$RUNNER" --once 2> "$TMP/runner.err" || { echo "runner : code $?"; sed 's/^/     /' "$TMP/runner.err"; }; }
res() { cat "$SCANS/results/$1/result.json" 2> /dev/null || echo '{}'; }
valid() { # ID : result.json conforme à scan-result.schema.json
	python3 -I -B -c 'import json, sys; sys.path.insert(0, sys.argv[1]); from scanoria import schema
errs = schema.load("schemas", "scan-result").errors(json.load(open(sys.argv[2])))
print("; ".join(errs[:3])); sys.exit(1 if errs else 0)' "$PYLIB" "$SCANS/results/$1/result.json"
}

# --- 1. Démarrage : arborescence et capacité -----------------------------------------------
run_runner
for d in jobs/tmp jobs/incoming jobs/work results workspaces; do
	[[ -d "$SCANS/$d" ]] && ok "arborescence : $d" || ko "arborescence : $d absent"
done
expect "jobs/work 0700" "$(stat -c %a "$SCANS/jobs/work")" 700
expect "jobs/incoming 0700" "$(stat -c %a "$SCANS/jobs/incoming")" 700
expect "results 0750" "$(stat -c %a "$SCANS/results")" 750
expect "capacité publiée (16 Go, 4 CPU → 4 places)" "$(jq -c '{slots, busy}' "$T/run/scanoria/runner.json")" '{"slots":4,"busy":0}'
expect "runner.json 0640" "$(stat -c %a "$T/run/scanoria/runner.json")" 640

# --- 2. Tâches hostiles --------------------------------------------------------------------
hostile() { # libellé ID contenu mode motif-du-message
	drop "$2" "$3" "$4"
	run_runner
	local r; r=$(res "$2")
	expect "hostile : $1 → E_JOB_INVALID (input)" "$(jq -r '.error.code + "/" + .error.class' <<< "$r")" "E_JOB_INVALID/input"
	if jq -r .error.message <<< "$r" | grep -qF -- "$5"; then ok "hostile : $1 : motif « $5 »"; else ko "hostile : $1 : motif absent ($(jq -r .error.message <<< "$r"))"; fi
	[[ -e "$SCANS/jobs/incoming/$2.json" || -e "$SCANS/jobs/work/$2.json" ]] && ko "hostile : $1 : fichier laissé" || ok "hostile : $1 : fichier supprimé"
	valid "$2" > /dev/null && ok "hostile : $1 : résultat conforme" || ko "hostile : $1 : résultat non conforme"
}
id=$(uuid); hostile "mode 0644" "$id" "$(job "$id")" 0644 "0600"
id=$(uuid); SCANORIA_TEST_OWNER_UID=4242 hostile "propriétaire autre que scanoria" "$id" "$(job "$id")" 0600 "owned by scanoria"
id=$(uuid); hostile "JSON à clé dupliquée" "$id" '{"schema": 1, "schema": 1}' 0600 "valid JSON"
id=$(uuid); hostile "JSON trop imbriqué" "$id" "$(printf '[%.0s' $(seq 1 40))" 0600 "valid JSON"
id=$(uuid); hostile "taille > 256 Kio" "$id" "$(head -c 300000 /dev/zero | tr '\0' ' ')" 0600 "too large"
id=$(uuid); hostile "image imposée par la tâche" "$id" "$(job "$id" "" '[{"id": "faux", "version": "1.0.0", "image": "docker.io/exemple/pirate:latest"}]')" 0600 "schema"
id=$(uuid); hostile "URL file://" "$id" "$(job "$id" '{"kind": "git", "url": "file:///etc", "ref": "main", "history": "shallow"}')" 0600 "schema"
id=$(uuid); hostile "URL ext::" "$id" "$(job "$id" '{"kind": "git", "url": "ext::sh -c touch% /tmp/pwn", "ref": "main", "history": "shallow"}')" 0600 "schema"
id=$(uuid); hostile "ref --upload-pack" "$id" "$(job "$id" '{"kind": "git", "url": "https://forge.exemple.test/a.git", "ref": "--upload-pack=touch /tmp/pwn", "history": "shallow"}')" 0600 "schema"
id=$(uuid); hostile "identifiant ≠ nom du fichier" "$id" "$(job "$(uuid)")" 0600 "differs"
# Lien symbolique vers un fichier sensible : jamais lu ni supprimé.
id=$(uuid)
echo "contenu sensible" > "$TMP/cible"
ln -s "$TMP/cible" "$SCANS/jobs/incoming/$id.json"
run_runner
expect "hostile : lien symbolique → E_JOB_INVALID" "$(res "$id" | jq -r .error.code)" E_JOB_INVALID
expect "hostile : cible du lien intacte" "$(cat "$TMP/cible")" "contenu sensible"
# Nom invalide : supprimé, sans résultat.
printf '{}' > "$SCANS/jobs/incoming/pas-une-tache.json"
run_runner
expect "nom invalide : fichier supprimé" "$(find "$SCANS/jobs/incoming" -type f | wc -l)" 0

# --- 3. Analyse Git complète ---------------------------------------------------------------
: > "$TMP/podman.log"
id=$(uuid)
drop "$id" "$(job "$id" "" '[{"id": "faux", "version": "1.0.0", "options": {"seuil": 42}}, {"id": "inconnu", "version": "1.0.0"}, {"id": "eteint", "version": "1.0.0"}, {"id": "faux", "version": "9.9.9"}]')"
run_runner
R=$(res "$id")
valid "$id" && ok "git : résultat conforme au schéma" || ko "git : résultat non conforme"
expect "git : statut ok" "$(jq -r .status <<< "$R")" ok
expect "git : commit relevé" "$(jq -r .source.commit <<< "$R")" "$COMMIT"
expect "git : historique superficiel" "$(jq -r .source.history <<< "$R")" shallow
# 0.6 (V2) : le script reçoit le mode d'historique (avant-dernier argument), le miroir fixe la profondeur.
expect "git : historique superficiel demandé au clone" "$(grep '"--name", "scanoria-fetch-' "$TMP/podman.log" | head -n 1 | jq -r '.[-2]')" shallow
expect "git : fichiers comptés (hors .git, gros fichier et tube écartés)" "$(jq -c '.source | {files, skipped: [.skipped[] | .reason] | sort}' <<< "$R")" '{"files":2,"skipped":["size","special"]}'
expect "git : module faux ok" "$(jq -r '.modules[0].status' <<< "$R")" ok
expect "git : sortie SARIF publiée" "$(jq -r '.modules[0].outputs.sarif' <<< "$R")" "faux/result.sarif"
[[ -f "$SCANS/results/$id/faux/result.sarif" ]] && ok "git : fichier SARIF présent" || ko "git : fichier SARIF absent"
expect "git : sortie 0640" "$(stat -c %a "$SCANS/results/$id/faux/result.sarif")" 640
expect "git : option de la tâche substituée ({opt.seuil} → 42)" "$(jq -c . "$TMP/last-cmd")" '["faux","dir","/src","--seuil","42","--out","/out/result.sarif"]'
expect "git : empreinte d'image" "$(jq -r '.modules[0].image_digest' <<< "$R")" "${IMG#*@}"
expect "git : mesures (pic 50 Mo, CPU 1234 ms)" "$(jq -c '.modules[0].stats | {peak_memory_mb, cpu_ms}' <<< "$R")" '{"peak_memory_mb":50,"cpu_ms":1234}'
jq -e '.modules[0].stats.duration_ms >= 0' <<< "$R" > /dev/null && ok "git : durée mesurée" || ko "git : durée absente"
expect "git : module inconnu → missing (input)" "$(jq -r '.modules[1] | .status + "/" + .error.class' <<< "$R")" "missing/input"
expect "git : module désactivé → missing" "$(jq -r '.modules[2].status' <<< "$R")" missing
expect "git : autre version → missing" "$(jq -r '.modules[3].status' <<< "$R")" missing
expect "git : journal du module publié" "$(jq -r '.modules[0].log' <<< "$R")" "faux/module.log"
grep -q "valeur trouvée : \*\*\*" "$SCANS/results/$id/faux/module.log" && ok "git : jeton masqué dans le journal" || ko "git : jeton non masqué"
if grep -rqF -- "$TOKEN" "$SCANS/results/$id"; then ko "git : jeton présent dans les résultats"; else ok "git : jeton absent des résultats et de result.json"; fi
if grep -qF -- "$TOKEN" "$TMP/podman.log"; then ko "git : jeton dans l'argv de podman"; else ok "git : jeton absent de l'argv de podman"; fi
F=$(grep '"--name", "scanoria-fetch-' "$TMP/podman.log" | head -n 1)
S=$(grep '"faux", "dir"\|"--seuil"' "$TMP/podman.log" | grep '"run"' | head -n 1)
for want in '"--network", "scanoria-fetch"' '"--dns=none"' '"--add-host", "forge.exemple.test:192.0.2.10"' '"--cap-drop=ALL"' '"--read-only"' '"--env", "SCANORIA_GIT_TOKEN"' 'GIT_CONFIG_NOSYSTEM=1' 'core.hooksPath' 'protocol.allow' 'core.symlinks'; do
	grep -qF -- "$want" <<< "$F" && ok "clone confiné : $want" || ko "clone confiné : $want absent"
done
grep -qF -- '"--network=none"' <<< "$F" && ko "clone : --network=none non remplacé" || ok "clone : réseau dédié seulement"
for want in '"--network=none"' '"--read-only"' '"--cap-drop=ALL"' '"--security-opt=no-new-privileges"' '"65534:65534"' ':/src:ro"' ':/out:rw"' '"--pids-limit"' '"--memory"' '"HOME=/tmp"' '"TMPDIR=/tmp"'; do
	grep -qF -- "$want" <<< "$S" && ok "scanner confiné : $want" || ko "scanner confiné : $want absent"
done
grep -qF -- ':/git:ro' <<< "$S" && ko "scanner sans historique : /git monté à tort" || ok "scanner sans historique : /git non monté"
grep -q '"add", "element", "inet", "scanoria_fetch", "allow4", "{ 10.89.250.10 . 192.0.2.10 . 443 }"' "$TMP/nft.log" \
	&& ok "nftables : sortie ouverte vers la forge (conteneur . forge . 443)" || ko "nftables : élément non ajouté"
grep -q '"delete", "element", "inet", "scanoria_fetch", "allow4", "{ 10.89.250.10 . 192.0.2.10 . 443 }"' "$TMP/nft.log" \
	&& ok "nftables : sortie refermée après le clone" || ko "nftables : élément non retiré"
grep -q 'ip saddr 10.89.250.0/24 drop' "$TMP/nft.log" && ok "nftables : table chargée, sous-réseau substitué" || ko "nftables : table non chargée"
expect "espace de travail supprimé" "$(find "$SCANS/workspaces" -mindepth 1 | wc -l)" 0
expect "marqueur de tâche retiré" "$(find "$SCANS/jobs/work" -mindepth 1 | wc -l)" 0

# --- 4. Historique complet -----------------------------------------------------------------
: > "$TMP/podman.log"
id=$(uuid)
drop "$id" "$(job "$id" "" '[{"id": "histo", "version": "1.0.0"}]')"
run_runner
R=$(res "$id")
expect "historique : clone complet" "$(jq -r .source.history <<< "$R")" full
grep '"--name", "scanoria-fetch-' "$TMP/podman.log" | head -n 1 | jq -e '.[-2] == "full"' > /dev/null && ok "historique : historique complet demandé" || ko "historique : historique complet non demandé"
expect "historique : history_command lancée" "$(jq -c . "$TMP/last-cmd")" '["faux","git","/src","--out","/out/result.sarif"]'
grep '"--name", "scanoria-scan-' "$TMP/podman.log" | grep -qF ':/git:ro' && ok "historique : dépôt Git monté en lecture seule sur /git" || ko "historique : /git non monté"
id=$(uuid)
drop "$id" "$(job "$id" "" '[{"id": "histo", "version": "1.0.0", "options": {"history": false}}]')"
run_runner
expect "historique : option history=false → clone superficiel" "$(res "$id" | jq -r .source.history)" shallow
expect "historique : option history=false → command" "$(jq -r '.[1]' "$TMP/last-cmd")" dir

# --- 5. Options et modules hors plan -------------------------------------------------------
id=$(uuid)
drop "$id" "$(job "$id" "" '[{"id": "faux", "version": "1.0.0", "options": {"seuil": 1000}}, {"id": "faux", "version": "1.0.0", "options": {"pirate": "x"}}, {"id": "git-fetch", "version": "1.0.0"}]')"
run_runner
R=$(res "$id")
expect "options hors bornes → E_OPTIONS_INVALID (input)" "$(jq -r '.modules[0] | .status + "/" + .error.code + "/" + .error.class' <<< "$R")" "error/E_OPTIONS_INVALID/input"
expect "option inconnue → E_OPTIONS_INVALID" "$(jq -r '.modules[1].error.code' <<< "$R")" E_OPTIONS_INVALID
expect "module système dans une tâche → refusé" "$(jq -r '.modules[2].status' <<< "$R")" missing
expect "aucun module exécutable : pas de clone" "$(jq -r .source.commit <<< "$R")" null

# --- 6. Classes d'erreur -------------------------------------------------------------------
err_case() { # scénario libellé module statut code classe
	echo "$1" > "$SCEN"
	local id; id=$(uuid)
	drop "$id" "$(job "$id" "" "[{\"id\": \"$3\", \"version\": \"1.0.0\"}]")"
	run_runner
	expect "erreur : $2" "$(res "$id" | jq -r '.modules[0] | .status + "/" + .error.code + "/" + .error.class')" "$4/$5/$6"
	valid "$id" > /dev/null && ok "erreur : $2 : résultat conforme" || ko "erreur : $2 : résultat non conforme"
	[[ -z "${7:-}" ]] || expect "erreur : $2 : message" "$(res "$id" | jq -r '.modules[0].error.message')" "$7"
	echo ok > "$SCEN"
}
err_case scan-exit3 "code de sortie inattendu" faux error E_TOOL_EXIT tool
err_case scan-oom "mémoire (137)" faux oom E_MODULE_OOM infra
err_case scan-oom-flag "mémoire (OOMKilled)" faux oom E_MODULE_OOM infra
err_case scan-exit3 "code de sortie inattendu, raison de l'enveloppe" faux error E_TOOL_EXIT tool \
	"module faux exited with code 3: shellcheck exited with code 3"
err_case scan-exit127 "code 127 de l'outil lui-même, raison lue dans son journal" faux error E_TOOL_EXIT tool \
	"module faux exited with code 127: Error during extraction: failed resolution for src/requirements.txt: lookup deps.exemple.test: connection refused"
err_case scan-noexec "conteneur non démarré (127 de Podman)" faux error E_PODMAN infra \
	"container of module faux could not start (exit 127)"
err_case scan-exit126 "code 126 sans erreur de Podman, aucune ligne d'erreur" faux error E_TOOL_EXIT tool \
	"module faux exited with code 126"
err_case scan-wrapper127 "enveloppe dont l'outil ne démarre pas (127)" faux error E_PODMAN infra
err_case scan-oom-events "mémoire (oom_kill du cgroup, enfant tué)" faux oom E_MODULE_OOM infra \
	"module faux ran out of memory (limit 256 MB)"
rm -f "$T/sys/fs/cgroup/fake.scope/container/memory.events"
err_case scan-invalid "sortie invalide" faux invalid-output E_INVALID_OUTPUT tool
err_case scan-nooutput "sortie absente" faux invalid-output E_INVALID_OUTPUT tool
err_case scan-symlink "sortie en lien symbolique" faux invalid-output E_INVALID_OUTPUT tool
err_case ok "image absente" absent-img error E_IMAGE_MISSING infra
echo fetch-auth > "$SCEN"
id=$(uuid)
drop "$id" "$(job "$id")"
run_runner
R=$(res "$id")
expect "clone refusé : E_SOURCE_AUTH (input), tâche en erreur" "$(jq -r '.status + "/" + .error.code + "/" + .error.class' <<< "$R")" "error/E_SOURCE_AUTH/input"
expect "clone refusé : modules sautés" "$(jq -r '.modules[0].status' <<< "$R")" skipped
[[ -f "$SCANS/results/$id/fetch.log" ]] && ok "clone refusé : journal du clone publié" || ko "clone refusé : fetch.log absent"
if grep -qF -- "$TOKEN" "$SCANS/results/$id/fetch.log"; then ko "clone refusé : jeton dans fetch.log"; else ok "clone refusé : jeton masqué dans fetch.log"; fi
grep -q '"delete", "element"' "$TMP/nft.log" && ok "clone refusé : règle retirée" || ko "clone refusé : règle laissée"
# Jeton très court : masqué lui aussi.
id=$(uuid)
drop "$id" "$(job "$id" '{"kind": "git", "url": "https://forge.exemple.test/a.git", "ref": "main", "history": "shallow", "credential": {"kind": "token", "token": "q7z"}}')"
run_runner
if grep -qF -- "q7z" "$SCANS/results/$id/fetch.log"; then ko "jeton de 3 caractères : présent dans fetch.log"; else ok "jeton de 3 caractères : masqué dans fetch.log"; fi
echo ok > "$SCEN"
addr_case() { # hôte code
	local id; id=$(uuid)
	drop "$id" "$(job "$id" "{\"kind\": \"git\", \"url\": \"https://$1/a.git\", \"ref\": \"main\", \"history\": \"shallow\"}")"
	run_runner
	expect "adresse de forge interdite : $1 → $2" "$(res "$id" | jq -r '.error.code + "/" + .error.class')" "$2"
}
addr_case boucle.exemple.test E_SOURCE_ADDRESS/input
addr_case meta.exemple.test E_SOURCE_ADDRESS/input
addr_case 10.89.250.7 E_SOURCE_ADDRESS/input
addr_case inconnu.exemple.test E_SOURCE_RESOLVE/infra
# Forge sur l'appliance elle-même : seul le proxy inverse (443) est joignable.
export SCANORIA_TEST_LOCAL_ADDRS=192.0.2.10
addr_case forge.exemple.test:8443 E_SOURCE_ADDRESS/input
id=$(uuid); drop "$id" "$(job "$id")"; run_runner
expect "forge sur l'appliance, port 443 : acceptée" "$(res "$id" | jq -r .status)" ok
unset SCANORIA_TEST_LOCAL_ADDRS
# Espace disque insuffisant : refus à l'admission, sans clone.
: > "$TMP/podman.log"
id=$(uuid); drop "$id" "$(job "$id")"; SCANORIA_TEST_FREE_MB=100 run_runner
expect "disque plein : E_DISK_FULL (infra)" "$(res "$id" | jq -r '.error.code + "/" + .error.class')" "E_DISK_FULL/infra"
grep -q 'scanoria-fetch-' "$TMP/podman.log" && ko "disque plein : clone lancé" || ok "disque plein : aucun clone"
# Bornes de stockage d'une récupération en cours.
python3 -I -B - "$PYLIB" "$TMP/ws" <<'PY' && ok "stockage : dépôt trop gros et disque plein arrêtent la récupération" || ko "stockage : bornes non appliquées"
import os, sys
sys.path.insert(0, sys.argv[1])
from scanoria import fetch
os.makedirs(sys.argv[2] + "/git")
with open(sys.argv[2] + "/git/pack", "wb") as f:
    f.write(b"x" * 65536)
assert fetch.storage_check(sys.argv[2]) is None
fetch.MAX_CLONE_BYTES = 1024
assert fetch.storage_check(sys.argv[2]).code == "E_SOURCE_TOO_LARGE"
os.environ["SCANORIA_TEST_FREE_MB"] = "1"
assert fetch.storage_check(sys.argv[2]).code == "E_DISK_FULL"
PY
# Doublon d'une tâche en cours : écarté sans toucher à l'original ni publier.
id=$(uuid)
printf '{"id": "%s"}' "$id" > "$SCANS/jobs/work/$id.running"
mkdir -p "$SCANS/workspaces/$id"
python3 -I -B - "$PYLIB" "$id" "$(job "$id")" <<'PY' && ok "doublon en cours : écarté, original intact, aucun résultat" || ko "doublon en cours : mal traité"
import os, sys
sys.path.insert(0, sys.argv[1])
from scanoria import runner
p = os.path.join(runner.INCOMING, sys.argv[2] + ".json")
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, sys.argv[3].encode()); os.close(fd)
r = runner.Runner(); r.slots = 4
assert r.tick([]) == 0
assert not os.path.exists(p)
assert os.path.exists(runner.marker_path(sys.argv[2]))
assert os.path.isdir(os.path.join(runner.WORKSPACES, sys.argv[2]))
assert not os.path.exists(os.path.join(runner.RESULTS, sys.argv[2]))
PY
rm -rf "$SCANS/jobs/work/$id.running" "$SCANS/workspaces/$id"
# Doublon d'une tâche terminée : écarté, résultat inchangé.
id=$(uuid); drop "$id" "$(job "$id")"; run_runner
before=$(sha256sum < "$SCANS/results/$id/result.json")
drop "$id" "$(job "$id" "" '[{"id": "inconnu", "version": "1.0.0"}]')"; run_runner
expect "doublon terminé : résultat inchangé" "$(sha256sum < "$SCANS/results/$id/result.json")" "$before"
[[ -e "$SCANS/jobs/incoming/$id.json" ]] && ko "doublon terminé : fichier laissé" || ok "doublon terminé : fichier supprimé"
mv "$T/var/lib/scanoria/modules/installed.json" "$TMP/reg.json"
jq '.modules["git-fetch"].enabled = false' "$TMP/reg.json" > "$T/var/lib/scanoria/modules/installed.json"
id=$(uuid); drop "$id" "$(job "$id")"; run_runner
expect "git-fetch désactivé : E_FETCH_MODULE_MISSING" "$(res "$id" | jq -r .error.code)" E_FETCH_MODULE_MISSING
mv "$TMP/reg.json" "$T/var/lib/scanoria/modules/installed.json"

# --- 7. Archives téléversées ---------------------------------------------------------------
mkarch() { # upload_id script-python
	mkdir -p "$T/var/lib/scanoria/uploads/$1"
	python3 -c "$2" "$T/var/lib/scanoria/uploads/$1"
}
arch_job() { # upload_id
	local id; id=$(uuid)
	drop "$id" "$(job "$id" "{\"kind\": \"archive\", \"upload_id\": \"$1\"}")"
	run_runner
	res "$id"
}
up=$(uuid)
mkarch "$up" 'import io, sys, tarfile
t = tarfile.open(sys.argv[1] + "/source.tar.gz", "w:gz")
def add(name, data=b"x", **kw):
    i = tarfile.TarInfo(name); i.size = len(data); [setattr(i, k, v) for k, v in kw.items()]
    t.addfile(i, io.BytesIO(data) if i.isreg() else None)
add("./", type=tarfile.DIRTYPE, size=0)
add("./src/app.py", b"print(1)\n")
add("src/lien", type=tarfile.SYMTYPE, linkname="/etc/passwd", size=0)
add("src/dur", type=tarfile.LNKTYPE, linkname="src/app.py", size=0)
add("src/tube", type=tarfile.FIFOTYPE, size=0)
add("src/dev", type=tarfile.CHRTYPE, size=0)
t.close()'
R=$(arch_job "$up")
expect "archive tar.gz : ok, historique « none »" "$(jq -r '.status + "/" + .source.history' <<< "$R")" ok/none
expect "archive tar.gz : 1 fichier, liens et fichiers spéciaux écartés" "$(jq -c '.source | {files, skipped: [.skipped[].reason] | sort}' <<< "$R")" '{"files":1,"skipped":["special","special","symlink","symlink"]}'
expect "archive : aucun commit" "$(jq -r .source.commit <<< "$R")" null
up=$(uuid)
mkarch "$up" 'import sys, zipfile
z = zipfile.ZipFile(sys.argv[1] + "/source.zip", "w")
z.writestr("ok.txt", "bonjour")
z.writestr("../../evasion.txt", "piège")
z.close()'
R=$(arch_job "$up")
expect "archive zip « .. » → E_ARCHIVE_UNSAFE (input)" "$(jq -r '.error.code + "/" + .error.class' <<< "$R")" "E_ARCHIVE_UNSAFE/input"
[[ -e "$T/var/lib/scanoria/scans/evasion.txt" || -e "$T/var/lib/scanoria/evasion.txt" ]] && ko "archive zip : fichier écrit hors de l'espace de travail" || ok "archive zip : rien d'écrit hors de l'espace de travail"
up=$(uuid)
mkarch "$up" 'import sys, zipfile, stat
z = zipfile.ZipFile(sys.argv[1] + "/source.zip", "w")
z.writestr("a.txt", "a")
i = zipfile.ZipInfo("lien"); i.external_attr = (stat.S_IFLNK | 0o777) << 16
z.writestr(i, "/etc/passwd")
z.close()'
R=$(arch_job "$up")
expect "archive zip : lien écarté" "$(jq -c '.source | {files, skipped: [.skipped[].reason]}' <<< "$R")" '{"files":1,"skipped":["symlink"]}'
up=$(uuid)
mkarch "$up" 'import sys; open(sys.argv[1] + "/source.tar", "wb").write(b"pas une archive" * 100)'
expect "archive illisible → E_ARCHIVE_INVALID" "$(arch_job "$up" | jq -r .error.code)" E_ARCHIVE_INVALID
expect "archive absente → E_ARCHIVE_MISSING" "$(arch_job "$(uuid)" | jq -r .error.code)" E_ARCHIVE_MISSING
up=$(uuid)
mkarch "$up" 'import os, sys; os.symlink("/etc/passwd", sys.argv[1] + "/source.tar")'
expect "archive en lien symbolique → refusée" "$(arch_job "$up" | jq -r .error.code)" E_ARCHIVE_INVALID
# Répertoire du téléversement remplacé par un lien : jamais suivi.
up=$(uuid)
mkarch "$(uuid)" 'import sys, tarfile, io
t = tarfile.open(sys.argv[1] + "/source.tar", "w"); i = tarfile.TarInfo("a.txt"); i.size = 1
t.addfile(i, io.BytesIO(b"a")); t.close()'
mkdir -p "$TMP/ailleurs" && cp "$(find "$T/var/lib/scanoria/uploads" -name source.tar | head -1)" "$TMP/ailleurs/"
ln -s "$TMP/ailleurs" "$T/var/lib/scanoria/uploads/$up"
expect "répertoire de téléversement en lien → E_ARCHIVE_MISSING" "$(arch_job "$up" | jq -r .error.code)" E_ARCHIVE_MISSING

# --- 8. Redémarrage, capacité, purge -------------------------------------------------------
id=$(uuid); sid=$(uuid)
printf '{"id": "%s", "scan_id": "%s", "source_kind": "git"}' "$id" "$sid" > "$SCANS/jobs/work/$id.running"
mkdir -p "$SCANS/workspaces/$id/src" && echo reste > "$SCANS/workspaces/$id/src/f"
touch "$TMP/nft-table"; : > "$TMP/nft.log"; : > "$TMP/podman.log"; echo orphans > "$SCEN"
run_runner
echo ok > "$SCEN"; rm -f "$TMP/nft-table"
grep -q '"flush", "set", "inet", "scanoria_fetch", "allow4"' "$TMP/nft.log" && ok "redémarrage : autorisations nftables héritées vidées" || ko "redémarrage : ensemble allow4 non vidé"
grep -q '"rm", "--force", "--ignore", "--time", "0", "0123456789ab"' "$TMP/podman.log" && ok "redémarrage : conteneur orphelin retiré" || ko "redémarrage : conteneur orphelin laissé"
expect "redémarrage : E_RUNNER_RESTARTED (infra)" "$(res "$id" | jq -r '.error.code + "/" + .error.class + "/" + .scan_id')" "E_RUNNER_RESTARTED/infra/$sid"
expect "redémarrage : espace de travail orphelin supprimé" "$(find "$SCANS/workspaces" -mindepth 1 | wc -l)" 0
valid "$id" > /dev/null && ok "redémarrage : résultat conforme" || ko "redémarrage : résultat non conforme"
old=$(uuid); new=$(uuid)
mkdir -p "$SCANS/results/$old" "$SCANS/results/$new"
touch -d '2 days ago' "$SCANS/results/$old"
run_runner
[[ -d "$SCANS/results/$old" ]] && ko "purge : résultat de plus de 24 h gardé" || ok "purge : résultat de plus de 24 h retiré"
[[ -d "$SCANS/results/$new" ]] && ok "purge : résultat récent gardé" || ko "purge : résultat récent retiré"
printf 'MemTotal:       4194304 kB\n' > "$T/proc/meminfo"
run_runner
expect "capacité : 4 Go → 1 place" "$(jq -r .slots "$T/run/scanoria/runner.json")" 1
# Une tâche au-delà de la capacité attend : le runner en traite une seule à la fois.
python3 -I -B - "$PYLIB" "$SCANS" <<'EOF' && ok "capacité : tâche en attente laissée dans incoming/" || ko "capacité : tâche prise au-delà de la capacité"
import os, sys
sys.path.insert(0, sys.argv[1])
from scanoria import runner
r = runner.Runner(); r.slots = 1; r.busy = 1
open(os.path.join(runner.INCOMING, "00000000-0000-4000-8000-00000000000a.json"), "w").close()
taken = r.tick([])
assert taken == 0 and os.path.exists(os.path.join(runner.INCOMING, "00000000-0000-4000-8000-00000000000a.json"))
os.unlink(os.path.join(runner.INCOMING, "00000000-0000-4000-8000-00000000000a.json"))
EOF
printf 'MemTotal:       16384000 kB\n' > "$T/proc/meminfo"

# --- 9. Selftest : runner.alive ------------------------------------------------------------
python3 -I -B - "$PYLIB" <<'EOF' && ok "selftest : runner.alive lit la capacité publiée" || ko "selftest : runner.alive"
import sys
sys.path.insert(0, sys.argv[1])
from scanoria import selftest
rep = selftest.Report()
selftest.check_runner(rep)
c = [x for x in rep.checks if x["id"] == "runner.alive"][0]
# systemctl est un bouchon (sortie vide) : service non actif, mais capacité fraîche.
assert c["status"] == "fail" and "not active" in c["message"] and "capacity fresh" in c["message"], c
EOF

# --- 10. Source SBOM : re-corrélation (0.5, contrat 16) -------------------------------------
SBOM_SRC=$(jq -cn --arg s "$(uuid)" '{kind: "sbom", scan_id: $s, components: ["pkg:npm/minimist@1.2.5", "pkg:npm/%40exemple/outil@2.0.0", "pkg:pypi/requests@2.31.0"]}')
rm -f "$TMP/last-git" "$TMP/last-sbom"
id=$(uuid); drop "$id" "$(job "$id" "$SBOM_SRC" '[{"id": "sca-sbom", "version": "1.0.0"}, {"id": "faux", "version": "1.0.0"}]')"; run_runner
expect "sbom : tâche acceptée" "$(res "$id" | jq -r .status)" ok
expect "sbom : sbom_command lancée" "$(jq -c . "$TMP/last-cmd")" '["faux","sbom","/src/sbom.cdx.json","--out","/out/result.sarif"]'
expect "sbom : module sans sbom_command ignoré" "$(res "$id" | jq -r '.modules[] | select(.id == "faux") | .status')" skipped
expect "sbom : module SCA ok" "$(res "$id" | jq -r '.modules[] | select(.id == "sca-sbom") | .status')" ok
expect "sbom : rien n'est cloné (source sbom, historique none)" "$(res "$id" | jq -c '.source | [.kind, .history, .commit]')" '["sbom","none",null]'
expect "sbom : CycloneDX écrit par le runner" "$(jq -c '[.bomFormat, .specVersion, (.components | length)]' "$TMP/last-sbom" 2> /dev/null)" '["CycloneDX","1.5",3]'
expect "sbom : groupe et nom d'un paquet npm à portée" "$(jq -c '.components[] | select(.purl == "pkg:npm/%40exemple/outil@2.0.0") | [.group, .name, .version]' "$TMP/last-sbom" 2> /dev/null)" '["@exemple","outil","2.0.0"]'
valid "$id" > /dev/null && ok "sbom : résultat conforme au schéma" || ko "sbom : résultat non conforme ($(valid "$id"))"
[[ -z "$(ls -A "$T/var/lib/scanoria/scans/workspaces")" ]] && ok "sbom : espace de travail supprimé" || ko "sbom : espace de travail laissé"
# Demandes hostiles : purl invalide, liste vide, champ inconnu.
for bad in '{"kind": "sbom", "scan_id": "'"$(uuid)"'", "components": []}' \
	'{"kind": "sbom", "scan_id": "'"$(uuid)"'", "components": ["pkg:npm/a b@1"]}' \
	'{"kind": "sbom", "scan_id": "'"$(uuid)"'", "components": ["../../etc/passwd"]}' \
	'{"kind": "sbom", "scan_id": "'"$(uuid)"'", "components": ["pkg:npm/x@1"], "path": "/etc"}'; do
	id=$(uuid); drop "$id" "$(job "$id" "$bad" '[{"id": "sca-sbom", "version": "1.0.0"}]')"; run_runner
	expect "sbom hostile refusée : $(jq -c .components <<< "$bad" | cut -c1-40)" "$(res "$id" | jq -r .error.code)" E_JOB_INVALID
done

# --- 11. Résolution transitive en ligne (1.1.29, scan.resolution) -------------------------
resol_case() { # scénario modules-json
	echo "$1" > "$SCEN"
	: > "$TMP/podman.log"; : > "$TMP/nft.log"
	local id; id=$(uuid)
	drop "$id" "$(job "$id" "" "$2")"
	run_runner
	echo ok > "$SCEN"
	echo "$id"
}
id=$(resol_case resol '[{"id": "resol", "version": "1.0.0"}]')
R=$(res "$id")
expect "résolution : commande en ligne lancée" "$(jq -c . "$TMP/last-cmd")" '["faux","resolve","/src","--out","/out/result.sarif"]'
expect "résolution : module ok, mode en ligne" "$(jq -r '.modules[0] | .status + "/" + .resolution' <<< "$R")" ok/online
grep '"--name", "scanoria-scan-' "$TMP/podman.log" | head -n 1 | jq -e 'index("--network=none") == null and (index("--dns=none") != null) and (index("--add-host") as $i | .[$i + 1] == "deps.exemple.test:192.0.2.20")' > /dev/null \
	&& ok "résolution : réseau de récupération, hôte épinglé, sans DNS" || ko "résolution : arguments réseau inattendus"
grep -q '"add", "element", "inet", "scanoria_fetch", "allow4", "{ 10.89.250.[0-9]* . 192.0.2.20 . 443 }"' "$TMP/nft.log" \
	&& ok "résolution : sortie ouverte vers le seul service (443)" || ko "résolution : élément nftables non ajouté"
grep -q '"delete", "element", "inet", "scanoria_fetch", "allow4", "{ 10.89.250.[0-9]* . 192.0.2.20 . 443 }"' "$TMP/nft.log" \
	&& ok "résolution : sortie refermée après le module" || ko "résolution : élément nftables non retiré"
expect "résolution : résultat jamais repris (V4)" "$(jq -r '.modules[0].cache_key // "aucune"' <<< "$R")" aucune
valid "$id" > /dev/null && ok "résolution : résultat conforme" || ko "résolution : résultat non conforme ($(valid "$id"))"
id=$(resol_case resol '[{"id": "resol", "version": "1.0.0", "options": {"online_resolution": false}}]')
expect "résolution : option coupée → commande hors ligne" "$(jq -r '.[1]' "$TMP/last-cmd")" dir
expect "résolution : option coupée → aucun mode noté" "$(res "$id" | jq -r '.modules[0].resolution // "aucun"')" aucun
id=$(resol_case ok '[{"id": "resol", "version": "1.0.0"}]')
expect "résolution : sans requirements*.txt → hors ligne, aucun réseau" "$(jq -r '.[1]' "$TMP/last-cmd")" dir
grep -q '192.0.2.20' "$TMP/nft.log" && ko "résolution : sortie ouverte sans fichier à résoudre" || ok "résolution : aucune sortie sans fichier à résoudre"
id=$(resol_case resol '[{"id": "resol-boucle", "version": "1.0.0"}]')
expect "résolution : adresse interdite → hors ligne, noté" "$(res "$id" | jq -r '.modules[0] | .status + "/" + .resolution')" ok/offline
expect "résolution : adresse interdite → commande hors ligne" "$(jq -r '.[1]' "$TMP/last-cmd")" dir
id=$(resol_case resol-failed '[{"id": "resol", "version": "1.0.0"}]')
expect "résolution : service en échec, 127 de l'outil → ok, noté" "$(res "$id" | jq -r '.modules[0] | .status + "/" + .resolution')" ok/failed
valid "$id" > /dev/null && ok "résolution en échec : résultat conforme" || ko "résolution en échec : résultat non conforme ($(valid "$id"))"
id=$(resol_case resol-other127 '[{"id": "resol", "version": "1.0.0"}]')
expect "résolution : autre erreur en 127 → E_TOOL_EXIT" "$(res "$id" | jq -r '.modules[0] | .status + "/" + .error.code')" error/E_TOOL_EXIT

# Proxy HTTPS de l'appliance (/etc/environment) : le proxy relaierait n'importe où, donc hors ligne.
mkdir -p "$T/etc"
printf 'https_proxy="http://agent:mot-de-passe-proxy@proxy.exemple.test:3128"\nno_proxy=localhost\n' > "$T/etc/environment"
id=$(resol_case resol '[{"id": "resol", "version": "1.0.0"}]')
expect "résolution derrière un proxy → hors ligne, noté" "$(res "$id" | jq -r '.modules[0] | .status + "/" + .resolution')" ok/offline
grep -q '192.0.2.20 . 443' "$TMP/nft.log" && ko "résolution derrière un proxy : sortie ouverte" || ok "résolution derrière un proxy : aucune sortie ouverte"
printf 'https_proxy=http://proxy.exemple.test:3128\nno_proxy=.exemple.test\n' > "$T/etc/environment"
id=$(resol_case resol '[{"id": "resol", "version": "1.0.0"}]')
grep -q '192.0.2.20 . 443' "$TMP/nft.log" && ok "résolution : hôte dans no_proxy → sortie directe" || ko "résolution : no_proxy ignoré"
rm -f "$T/etc/environment"
# Verrou à côté du manifeste : rien n'est envoyé.
id=$(resol_case resol-lock '[{"id": "resol", "version": "1.0.0"}]')
expect "résolution : verrou présent → commande hors ligne" "$(jq -r '.[1]' "$TMP/last-cmd")" dir
grep -q '192.0.2.20 . 443' "$TMP/nft.log" && ko "résolution : sortie ouverte malgré le verrou" || ok "résolution : aucune sortie avec un verrou"
# Hôte résolu vers une adresse de l'appliance : jamais joint, même sur 443.
export SCANORIA_TEST_LOCAL_ADDRS=192.0.2.20
id=$(resol_case resol '[{"id": "resol", "version": "1.0.0"}]')
unset SCANORIA_TEST_LOCAL_ADDRS
expect "résolution : hôte = appliance → hors ligne" "$(res "$id" | jq -r '.modules[0].resolution')" offline
# Erreur sans mot-clé connu à côté de l'échec de résolution : jamais masquée.
id=$(resol_case resol-nokw127 '[{"id": "resol", "version": "1.0.0"}]')
expect "résolution : autre erreur sans « error » en 127 → E_TOOL_EXIT" "$(res "$id" | jq -r '.modules[0] | .status + "/" + .error.code')" error/E_TOOL_EXIT
python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from scanoria import resolvenet
try:
    resolvenet.Lease({"scan": {"resolution": {"command": ["x"], "hosts": ["192.0.2.20"]}}}); sys.exit(1)
except resolvenet.Unavailable: pass' "$PYLIB" && ok "résolution : adresse IP littérale refusée" || ko "résolution : adresse IP littérale acceptée"

# E_RUNNER_INTERNAL lisible : type de l'exception et lieu dans le runner, jamais son texte.
msg=$(cd "$ROOT/src/rootfs/usr/lib/scanoria/py" && python3 -c '
import scanoria.runner as r
def boom(): raise KeyError("https://jeton@forge.exemple.test/x")
try: boom()
except Exception as e: print(r._internal_error("internal runner error", e)["message"])' 2> /dev/null)
[[ "$msg" == "internal runner error (KeyError; see journalctl -u scanoria-runner)" ]] \
	&& ok "erreur interne : type de l'exception affiché" || ko "erreur interne : message inattendu ($msg)"
[[ "$msg" != *jeton* ]] && ok "erreur interne : texte de l'exception jamais repris" || ko "erreur interne : texte de l'exception repris"

echo
# --- 12. Archives des dépendances (1.2.13, scan.packages, GuardDog) -------------------------
export SCANORIA_TEST_PKGARCHIVE_BASE="https://127.0.0.1:1"
id=$(resol_case pkgs '[{"id": "gdog", "version": "1.0.0"}]')
R=$(res "$id")
expect "paquets : module ok" "$(jq -r '.modules[0].status' <<< "$R")" ok
expect "paquets : hors ligne, noté (registre privé jamais demandé)" "$(jq -c '.modules[0].packages | [.packages, .unfetched, .private, .offline]' <<< "$R")" "[1,1,1,1]"
expect "paquets : incomplet, jamais repris (V4)" "$(jq -r '.modules[0].cache_key // "aucune"' <<< "$R")" aucune
grep '"--name", "scanoria-scan-' "$TMP/podman.log" | head -n 1 | jq -e 'index("--network=none") != null and (map(select(test("/packages/gdog:/packages:ro$"))) | length == 1)' > /dev/null \
	&& ok "paquets : /packages en lecture seule, conteneur sans réseau" || ko "paquets : montage ou réseau inattendu"
expect "paquets : index vide hors ligne" "$(jq -c .packages "$TMP/last-index")" "[]"
valid "$id" > /dev/null && ok "paquets : résultat conforme" || ko "paquets : résultat non conforme ($(valid "$id"))"
KEY=$(python3 -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); from scanoria import pkgarchive
print(pkgarchive.key_of({"ecosystem": "npm", "name": "bon", "version": "1.0.0", "hashes": ["sha512-" + "A" * 86 + "=="]}))' "$PYLIB")
VD="$T/var/lib/scanoria/cache/package-verdicts/gdog/$(printf 'faux' | sha256sum | cut -c1-16)"
mkdir -p "$VD"
jq -n --arg k "$KEY" '{key: $k, verdict: {label: "high_risk", score: 9.0, rules: ["threat-npm-preinstall-script"], files: []}}' > "$VD/$KEY.json"
id=$(resol_case pkgs '[{"id": "gdog", "version": "1.0.0"}]')
R=$(res "$id")
expect "paquets : verdict connu repris du cache, sans téléchargement" "$(jq -c '.modules[0].packages | [.cached, .unfetched]' <<< "$R")" "[1,0]"
expect "paquets : verdict transmis dans l'index" "$(jq -c '.packages[0] | [.name, .file, .verdict.label]' "$TMP/last-index")" '["bon",null,"high_risk"]'
expect "paquets : verdict rendu par le conteneur rangé en cache" "$(jq -r .verdict.score "$VD/$KEY.json")" 8.0
unset SCANORIA_TEST_PKGARCHIVE_BASE

echo "b14 : $PASS réussis, $FAIL échoués"
[[ "$FAIL" -eq 0 ]]
