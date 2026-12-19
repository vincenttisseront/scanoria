#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b65 — GuardDog (1.2.13, P4), sans root : archives des dépendances préparées
# par le runner (py/scanoria/pkgarchive.py) et enveloppe du conteneur
# (scan-tools/guarddog/guarddog_scan.py).
# Mode test (SCANORIA_TEST_ROOT) ; curl est le vrai, qui ne fait confiance
# qu'à une AC jetable ; npm et PyPI sont de faux registres HTTPS locaux
# (tests/lib/fakepkgs.py) ; guarddog est un faux binaire.
# Cas : lockfiles (npm v2/v3, v1 refusé, Pipfile.lock, poetry.lock, uv.lock,
# requirements avec --hash), paquets d'un registre privé jamais demandés,
# empreinte absente, faible ou différente, redirection refusée, liens non
# suivis, borne du nombre de paquets, cache des verdicts (revalidé), mode hors
# ligne, enveloppe (aucun code de paquet recopié, index hostile, échecs).
# Dépendances : bash, python3 (3.11+), curl, openssl, jq.

# shellcheck disable=SC2016
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

for t in python3 curl openssl jq; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TOOL="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools/guarddog/guarddog_scan.py"
TMP=$(mktemp -d)
SRV_PID=
cleanup() {
	[[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2> /dev/null || true
	rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}

T="$TMP/root"
STUBS="$TMP/stubs"
mkdir -p "$T/var/lib/scanoria" "$T/etc" "$STUBS"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS"

openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b65" -addext "subjectAltName=IP:127.0.0.1" \
	-keyout "$TMP/srv.key" -out "$TMP/srv.pem" 2> /dev/null
CURL=$(command -v curl)
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	printf '%s\n' "\$*" >> "$TMP/curl.log"
	exec "$CURL" --cacert "$TMP/srv.pem" --noproxy 127.0.0.1 "\$@"
EOF
chmod 0755 "$STUBS/curl"

# --- Jeux d'essai : archives servies et dépôt analysé -----------------------------------------
SRC="$TMP/src"
REG="$TMP/reg"
python3 -I - "$SRC" "$REG" <<'EOF'
import base64, hashlib, io, json, os, sys, tarfile
src, reg = sys.argv[1], sys.argv[2]

def tgz(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 0
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()

def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())

def sri(data):
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()

bon = tgz({"package/package.json": b'{"name":"bon","version":"1.0.0"}', "package/index.js": b"module.exports = 1;\n"})
faux = tgz({"package/package.json": b'{"name":"faux","version":"1.0.0"}'})
put(reg + "/npm/bon/-/bon-1.0.0.tgz", bon)
put(reg + "/npm/faux/-/faux-1.0.0.tgz", faux)
put(reg + "/npm/@exemple/portee/-/portee-2.0.0.tgz", bon)
sdist = tgz({"bonpy-1.0.0/setup.py": b"from setuptools import setup\nsetup(name='bonpy')\n"})
put(reg + "/files/aa/bb/bonpy-1.0.0.tar.gz", sdist)
sha = hashlib.sha256(sdist).hexdigest()
put(reg + "/pypi/pypi/bonpy/1.0.0/json", json.dumps({"urls": [
    # même empreinte, autre hôte : jamais téléchargé
    {"filename": "bonpy-1.0.0.tar.gz", "url": "https://192.0.2.1/files/bonpy-1.0.0.tar.gz", "packagetype": "sdist",
     "digests": {"sha256": sha}},
    {"filename": "bonpy-1.0.0-py3-none-any.whl", "url": "{BASE}/files/aa/bb/bonpy-1.0.0-py3-none-any.whl",
     "packagetype": "bdist_wheel", "digests": {"sha256": "0" * 64}},
    {"filename": "bonpy-1.0.0.tar.gz", "url": "{BASE}/files/aa/bb/bonpy-1.0.0.tar.gz", "packagetype": "sdist",
     "digests": {"sha256": sha}},
]}))
uvsd = tgz({"uvpkg-3.0.0/setup.py": b"pass\n"})
put(reg + "/files/cc/uvpkg-3.0.0.tar.gz", uvsd)
put(reg + "/pypi/pypi/uvpkg/3.0.0/json", json.dumps({"urls": [
    {"filename": "uvpkg-3.0.0.tar.gz", "url": "{BASE}/files/cc/uvpkg-3.0.0.tar.gz", "packagetype": "sdist",
     "digests": {"sha256": hashlib.sha256(uvsd).hexdigest()}}]}))
pf = tgz({"pipfpkg-4.0.0/setup.py": b"pass\n"})
put(reg + "/files/dd/pipfpkg-4.0.0.tar.gz", pf)
put(reg + "/pypi/pypi/pipfpkg/4.0.0/json", json.dumps({"urls": [
    {"filename": "pipfpkg-4.0.0.tar.gz", "url": "{BASE}/files/dd/pipfpkg-4.0.0.tar.gz", "packagetype": "sdist",
     "digests": {"sha256": hashlib.sha256(pf).hexdigest()}}]}))

R = "https://registry.npmjs.org"
lock = {"name": "web", "lockfileVersion": 3, "packages": {
    "": {"name": "web", "version": "1.0.0"},
    "node_modules/bon": {"version": "1.0.0", "resolved": R + "/bon/-/bon-1.0.0.tgz", "integrity": sri(bon)},
    "node_modules/@exemple/portee": {"version": "2.0.0", "resolved": R + "/@exemple/portee/-/portee-2.0.0.tgz",
                                     "integrity": sri(bon)},
    "node_modules/@exemple/prive": {"version": "1.0.0", "resolved": "https://npm.exemple.test/@exemple/prive/-/prive-1.0.0.tgz",
                                    "integrity": sri(bon)},
    "node_modules/depuis-git": {"version": "1.0.0", "resolved": "git+https://forge.exemple.test/depuis-git.git#abc",
                                "integrity": sri(bon)},
    "node_modules/ancien": {"version": "0.1.0", "resolved": R + "/ancien/-/ancien-0.1.0.tgz",
                            "integrity": "sha1-" + base64.b64encode(hashlib.sha1(b"x").digest()).decode()},
    "node_modules/bon/node_modules/faux": {"version": "1.0.0", "resolved": R + "/faux/-/faux-1.0.0.tgz",
                                           "integrity": sri(b"autre contenu")},
    "node_modules/embarque": {"version": "1.0.0", "inBundle": True, "resolved": R + "/embarque/-/embarque-1.0.0.tgz",
                              "integrity": sri(bon)},
    "node_modules/redirige": {"version": "1.0.0", "resolved": R + "/redirige/-/redirige-1.0.0.tgz", "integrity": sri(bon)},
    "node_modules/../../etc": {"version": "1.0.0", "resolved": R + "/x/-/x-1.0.0.tgz", "integrity": sri(bon)},
    "node_modules/lien-local": {"link": True, "resolved": "../lien-local"},
}}
put(src + "/web/package-lock.json", json.dumps(lock, indent=2))
put(src + "/old/package-lock.json", json.dumps({"lockfileVersion": 1, "dependencies": {"bon": {"version": "1.0.0"}}}))
put(src + "/api/requirements.txt", "# dépendances\nbonpy==1.0.0 \\\n    --hash=sha256:%s\nsanshash==2.0\n" % sha)
put(src + "/priv/requirements.txt", "--extra-index-url https://pypi.exemple.test/simple\ninterne==1.0 --hash=sha256:%s\n" % sha)
put(src + "/py/poetry.lock", '[[package]]\nname = "bonpy"\nversion = "1.0.0"\nfiles = [{file = "bonpy-1.0.0.tar.gz", hash = "sha256:%s"}]\n\n'
    '[[package]]\nname = "maison"\nversion = "1.0.0"\nfiles = []\n[package.source]\ntype = "legacy"\nurl = "https://pypi.exemple.test/simple"\n' % sha)
put(src + "/uvp/uv.lock", 'version = 1\n\n[[package]]\nname = "uvpkg"\nversion = "3.0.0"\nsource = { registry = "https://pypi.org/simple" }\n'
    'sdist = { url = "https://files.pythonhosted.org/packages/cc/uvpkg-3.0.0.tar.gz", hash = "sha256:%s" }\n\n'
    '[[package]]\nname = "uvprive"\nversion = "1.0.0"\nsource = { registry = "https://pypi.exemple.test/simple" }\n'
    % hashlib.sha256(uvsd).hexdigest())
put(src + "/pipf/Pipfile.lock", json.dumps({"_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"},
                                                                    {"name": "interne", "url": "https://pypi.exemple.test/simple"}]},
    "default": {"pipfpkg": {"version": "==4.0.0", "hashes": ["sha256:" + hashlib.sha256(pf).hexdigest()]},
                "pipfprive": {"version": "==1.0.0", "index": "interne", "hashes": ["sha256:" + "1" * 64]},
                "pipfgit": {"git": "https://forge.exemple.test/x.git"}}}, indent=2))
put(src + "/node_modules/cache/package-lock.json", json.dumps(lock))
os.makedirs(src + "/lien", exist_ok=True)
os.symlink(src + "/web/package-lock.json", src + "/lien/package-lock.json")
EOF

python3 "$ROOT/tests/lib/fakepkgs.py" serve "$TMP/srv.pem" "$TMP/srv.key" "$TMP/port" "$TMP/requests.log" "$REG" &
SRV_PID=$!
for _ in $(seq 50); do [[ -s "$TMP/port" ]] && break; sleep 0.1; done
PORT=$(cat "$TMP/port")
export SCANORIA_TEST_PKGARCHIVE_BASE="https://127.0.0.1:$PORT"

MANIFEST='{"id": "guarddog", "image": "ghcr.io/exemple/guarddog@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "scan": {"packages": {"ecosystems": ["npm", "pypi"]}}}'

# py CODE : exécute CODE avec pkgarchive importé, manifeste dans M
py() {
	python3 -I -B - "$PYLIB" "$MANIFEST" "$@" <<-'EOF'
	import json, sys
	sys.path.insert(0, sys.argv[1])
	from scanoria import pkgarchive
	M = json.loads(sys.argv[2])
	exec(sys.argv[3])
	EOF
}

# --- 1. Lockfiles -------------------------------------------------------------------------------
R=$(py 'p, c = pkgarchive.collect(sys.argv[4], ["npm", "pypi"]); print(json.dumps({"p": p, "c": c}))' "$SRC")
names=$(jq -r '[.p[] | .ecosystem + ":" + .name] | sort | join(" ")' <<< "$R")
expect "paquets publics retenus (dédupliqués)" "$names" "npm:@exemple/portee npm:bon npm:faux npm:redirige pypi:bonpy pypi:pipfpkg pypi:uvpkg"
expect "registre privé, Git, index ou source privés : jamais retenus" "$(jq .c.private <<< "$R")" 6
expect "empreinte sha1 seule : non vérifiable" "$(jq .c.unverifiable <<< "$R")" 1
expect "lockfile v1 et nom hostile : non pris en charge" "$(jq .c.unsupported <<< "$R")" 2
expect "lien symbolique vers un lockfile : non lu" "$(jq .c.unreadable <<< "$R")" 1
expect "ligne du lockfile npm" "$(jq -r '.p[] | select(.name == "bon") | .lockfile + ":" + (.line | tostring)' <<< "$R")" \
	"web/package-lock.json:$(grep -n '"node_modules/bon":' "$SRC/web/package-lock.json" | cut -d: -f1)"
expect "requirements : ligne de la dépendance" "$(jq -r '.p[] | select(.name == "bonpy") | .lockfile + ":" + (.line | tostring)' <<< "$R")" \
	"api/requirements.txt:2"
if jq -e '[.p[] | .lockfile] | any(startswith("node_modules"))' <<< "$R" > /dev/null; then
	ko "node_modules parcouru"
else
	ok "node_modules jamais parcouru"
fi
R=$(py 'p, c = pkgarchive.collect(sys.argv[4], ["npm"]); print(len([x for x in p if x["ecosystem"] != "npm"]))' "$SRC")
expect "écosystème non demandé : ignoré" "$R" 0
R=$(py 'pkgarchive.MAX_PACKAGES = 2; p, c = pkgarchive.collect(sys.argv[4], ["npm", "pypi"]); print(len(p), c["truncated"])' "$SRC")
expect "borne du nombre de paquets" "$R" "2 5"

# --- 2. Téléchargement vérifié ----------------------------------------------------------------
DEST="$TMP/ws/packages/guarddog"
R=$(py 'st = pkgarchive.stage(sys.argv[4], sys.argv[5], M); print(json.dumps({"s": st.summary(), "i": st.incomplete}))' "$SRC" "$DEST")
expect "archives récupérées et vérifiées" "$(jq .s.fetched <<< "$R")" 5
expect "empreinte différente, redirection : non récupérées" "$(jq .s.unfetched <<< "$R")" 2
expect "incomplet (noté dans la couverture)" "$(jq .i <<< "$R")" true
IDX="$DEST/index.json"
expect "index : seules les archives gardées" "$(jq -r '[.packages[] | .name] | sort | join(" ")' "$IDX")" "@exemple/portee bon bonpy pipfpkg uvpkg"
expect "PyPI : sdist dont l'empreinte est celle du lockfile" "$(jq -r '.packages[] | select(.name == "bonpy") | .file' "$IDX" | sed 's/^p[0-9]*//')" ".tar.gz"
f=$(jq -r '.packages[] | select(.name == "bon") | .file' "$IDX")
if [[ -f "$DEST/$f" ]] && [[ "$(stat -c %a "$DEST/$f")" == 644 ]]; then ok "archive déposée, lisible par le conteneur"; else ko "archive absente ou droits"; fi
if ls "$DEST" | grep -q '^\.dl-'; then ko "répertoire de téléchargement laissé"; else ok "aucun fichier temporaire laissé"; fi
if [[ -z "$(find "$DEST" -name 'p*' -newer "$IDX" -o -name 'p*' -name '*faux*')" ]] && ! jq -e '.packages[] | select(.name == "faux")' "$IDX" > /dev/null; then
	ok "archive à l'empreinte différente : jamais gardée"
else
	ko "archive à l'empreinte différente gardée"
fi
for leak in prive depuis-git ancien embarque interne maison uvprive pipfprive 192.0.2.1 exemple.test; do
	if grep -q -- "$leak" "$TMP/requests.log" "$TMP/curl.log"; then ko "requête vers « $leak »"; else ok "jamais demandé : $leak"; fi
done
if grep -q -- '--max-redirs 0' "$TMP/curl.log" && grep -q -- '--proto =https' "$TMP/curl.log" && grep -q -- '--disable' "$TMP/curl.log"; then
	ok "curl : HTTPS seul, aucune redirection, .curlrc ignoré"
else
	ko "curl : options de sûreté absentes"
fi

# --- 3. Cache des verdicts --------------------------------------------------------------------
OUT="$TMP/out"
mkdir -p "$OUT"
bon_id=$(jq -r '.packages[] | select(.name == "bon") | .id' "$IDX")
py_id=$(jq -r '.packages[] | select(.name == "bonpy") | .id' "$IDX")
jq -n --arg b "$bon_id" --arg p "$py_id" '{verdicts: {($b): {label: "high_risk", score: 8.6, rules: ["threat-npm-preinstall-script"], files: ["package/index.js"]},
	($p): {label: "pirate", score: 1, rules: [], files: []}, p9999: {label: "low", score: 1, rules: [], files: []}}}' > "$OUT/verdicts.json"
R=$(py 'st = pkgarchive.stage(sys.argv[4], sys.argv[5] + "2", M); print(pkgarchive.remember(st, sys.argv[6]))' "$SRC" "$DEST" "$OUT")
expect "verdicts rangés : seul le valide d'un paquet connu" "$R" 1
before=$(grep -c '/npm/bon/' "$TMP/requests.log")
R=$(py 'st = pkgarchive.stage(sys.argv[4], sys.argv[5] + "3", M); print(json.dumps(st.summary()))' "$SRC" "$DEST")
expect "verdict repris du cache" "$(jq .cached <<< "$R")" 1
expect "paquet connu : jamais retéléchargé" "$(grep -c '/npm/bon/' "$TMP/requests.log")" "$before"
expect "index : verdict repris, sans archive" "$(jq -c '.packages[] | select(.name == "bon") | [.file, .verdict.label]' "$DEST"3/index.json)" '[null,"high_risk"]'
for c in "$T"/var/lib/scanoria/cache/package-verdicts/guarddog/*/*.json; do
	jq '.verdict.label = "pirate"' "$c" > "$c.tmp" && mv "$c.tmp" "$c"
done
R=$(py 'st = pkgarchive.stage(sys.argv[4], sys.argv[5] + "4", M); print(json.dumps(st.summary()))' "$SRC" "$DEST")
expect "verdict altéré en cache : ignoré" "$(jq .cached <<< "$R")" 0
R=$(py 'print(pkgarchive.clean_verdict({"label": "low", "score": 1, "rules": ["../x"], "files": []}), pkgarchive.clean_verdict({"label": "low", "score": 1, "rules": [], "files": ["../../etc/passwd"]}), pkgarchive.clean_verdict({"label": "low", "score": True, "rules": [], "files": []}))')
expect "verdict hostile (règle, chemin, score) : refusé" "$R" "None None None"

# --- 4. Hors ligne ----------------------------------------------------------------------------
R=$(SCANORIA_TEST_PKGARCHIVE_BASE="https://127.0.0.1:1" py 'import time; t = time.monotonic(); st = pkgarchive.stage(sys.argv[4], sys.argv[5] + "5", M); print(json.dumps(dict(st.summary(), t=int(time.monotonic() - t))))' "$SRC" "$DEST")
expect "hors ligne : rien de récupéré" "$(jq .fetched <<< "$R")" 0
expect "hors ligne : signalé" "$(jq .offline <<< "$R")" 1
if (($(jq .t <<< "$R") < 30)); then ok "hors ligne : abandon rapide"; else ko "hors ligne : trop long ($(jq .t <<< "$R") s)"; fi
R=$(py 'print(pkgarchive.spec_of({"scan": {"packages": {"ecosystems": ["maven"]}}}), pkgarchive.spec_of({"scan": {}}))')
expect "scan.packages sans écosystème connu : aucun téléchargement" "$R" "None None"

# --- 5. Enveloppe du conteneur ----------------------------------------------------------------
PK="$TMP/pk"
mkdir -p "$PK" "$TMP/gbin" "$TMP/gout"
printf 'x' > "$PK/p0001.tgz"
printf 'x' > "$PK/p0002.tgz"
printf 'x' > "$PK/p0003.tar.gz"
cat > "$PK/index.json" <<-'EOF'
	{"packages": [
	 {"id": "p0001", "ecosystem": "npm", "name": "piege", "version": "1.0.0", "lockfile": "web/package-lock.json", "line": 42, "file": "p0001.tgz", "verdict": null},
	 {"id": "p0002", "ecosystem": "npm", "name": "douteux", "version": "1.0.0", "lockfile": "web/package-lock.json", "line": 50, "file": "p0002.tgz", "verdict": null},
	 {"id": "p0003", "ecosystem": "pypi", "name": "casse", "version": "1.0.0", "lockfile": "api/requirements.txt", "line": 3, "file": "p0003.tar.gz", "verdict": null},
	 {"id": "p0004", "ecosystem": "npm", "name": "connu", "version": "2.0.0", "lockfile": "web/package-lock.json", "line": 60, "file": null,
	  "verdict": {"label": "high_risk", "score": 9.0, "rules": ["threat-process-hooks"], "files": []}},
	 {"id": "p0005", "ecosystem": "npm", "name": "evasion", "version": "1.0.0", "lockfile": "../../etc/passwd", "line": 1, "file": null, "verdict": null},
	 {"id": "p0006", "ecosystem": "npm", "name": "autre", "version": "1.0.0", "lockfile": "a.json", "line": 1, "file": "../p0001.tgz", "verdict": null},
	 {"id": "x", "ecosystem": "npm", "name": "y", "version": "1", "lockfile": "a.json", "line": 1, "file": null, "verdict": null}
	]}
EOF
cat > "$TMP/gbin/guarddog" <<-'EOF'
	#!/usr/bin/env python3
	import json, os, sys
	assert "--no-sandbox" in sys.argv and sys.argv[2] == "scan" and not os.environ.get("SCANORIA_SECRET")
	name = os.path.basename(sys.argv[3])
	code = "MARQUE_DU_CODE_DU_PAQUET"
	if name.startswith("p0001"):
	    print(json.dumps({"risk_score": {"label": "high_risk", "score": 8.6}, "risks": [
	        {"severity": "high", "threat_rule": "threat-npm-preinstall-script", "threat_code": code, "threat_match": code,
	         "file_path": "package/package.json"},
	        {"severity": "high", "threat_rule": "<img src=x>", "threat_code": code, "file_path": "../../evasion"},
	        {"severity": "low", "threat_rule": "threat-runtime-environment-read", "threat_code": code, "file_path": "package/index.js"}]}))
	elif name.startswith("p0002"):
	    print(json.dumps({"risk_score": {"label": "suspicious", "score": 5.5}, "risks": []}))
	else:
	    sys.exit(1)
EOF
chmod 0755 "$TMP/gbin/guarddog"
# wrap PACKAGES : lance l'enveloppe sur ce répertoire de paquets
wrap() {
	PATH="$TMP/gbin:$PATH" SCANORIA_SECRET=1 SCANORIA_GUARDDOG_VERSION=3.2.0 python3 -I -B - "$TOOL" "$1" "$TMP/gout" <<-'EOF'
	import os, sys
	os.environ.pop("SCANORIA_SECRET")
	sys.path.insert(0, os.path.dirname(sys.argv[1]))
	import guarddog_scan as g
	g.PACKAGES, g.OUT_DIR = sys.argv[2], sys.argv[3]
	sys.exit(g.run(os.path.join(sys.argv[3], "guarddog.sarif")))
	EOF
}
rc=0
wrap "$PK" > "$TMP/wrap.log" 2>&1 || rc=$?
expect "enveloppe : réussie (un échec sur trois)" "$rc" 0
S="$TMP/gout/guarddog.sarif"
expect "high_risk seulement : deux résultats (analysé et repris)" "$(jq '.runs[0].results | length' "$S")" 2
expect "résultat placé sur la ligne du lockfile" "$(jq -r '.runs[0].results[] | select(.properties.package == "piege@1.0.0") | .locations[0].physicalLocation | .artifactLocation.uri + ":" + (.region.startLine | tostring)' "$S")" "web/package-lock.json:42"
expect "gravité medium au plus" "$(jq -r '[.runs[0].results[].properties["security-severity"]] | unique | join(",")' "$S")" "5.5"
if grep -q MARQUE_DU_CODE "$S" "$TMP/gout/verdicts.json" "$TMP/wrap.log"; then ko "code du paquet recopié"; else ok "code du paquet jamais recopié"; fi
if grep -q -e '<img' -e 'evasion' "$S"; then ko "règle ou chemin hostile recopié"; else ok "règle et chemin hostiles écartés"; fi
expect "statistiques" "$(jq -c '.runs[0].properties["scanoria/guarddog"] | [.packages, .invalid, .scanned, .reused, .failed, .suspicious]' "$S")" "[4,3,2,1,1,1]"
expect "verdicts rendus au runner : les paquets analysés" "$(jq -r '.verdicts | keys | join(" ")' "$TMP/gout/verdicts.json")" "p0001 p0002"
printf 'x' > "$PK/p0002.tgz.bak"
jq '.packages |= map(if .id == "p0002" then .file = "p0003.tar.gz" | .ecosystem = "pypi" else . end)' "$PK/index.json" > "$PK/i2" && mv "$PK/i2" "$PK/index.json"
rm -f "$PK/p0002.tgz"
jq '.packages |= map(select(.id != "p0001"))' "$PK/index.json" > "$PK/i2" && mv "$PK/i2" "$PK/index.json"
rc=0
wrap "$PK" > "$TMP/wrap.log" 2>&1 || rc=$?
expect "la plupart des paquets en échec : erreur de l'outil (code 3)" "$rc" 3
rc=0
python3 -I -B "$TOOL" /tmp/x.sarif > /dev/null 2>&1 || rc=$?
expect "sortie hors de /out refusée" "$rc" 2

echo "b65 : $PASS réussis, $FAIL en échec"
((FAIL == 0))
