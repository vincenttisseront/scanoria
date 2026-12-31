#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b79-marques-ia — module watermarks-remover (1.6.22), sans root ni conteneur.
#   - manifeste (lint, sans réseau, tout dépôt), présent dans tous les packs ;
#   - sources amont intactes (vendor/SHA256SUMS), version du manifeste ;
#   - banc d'essai : sortie identique à recorded.sarif, sources jamais modifiées ;
#   - tri rapide des textes équivalent à l'amont pour chaque caractère Unicode ;
#   - faux positifs évités, cas hostiles, sortie déterministe, arguments.
# Dépendances : bash, python3 (yaml), jq, sha256sum.

# shellcheck disable=SC2015
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DIR="$ROOT/src/rootfs/usr/lib/scanoria/scan-tools/watermarks-remover"
TOOL="$DIR/watermarks_scan.py"
MOD="$ROOT/modules/watermarks-remover"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for t in python3 jq sha256sum; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}
LOAD='import importlib.util, sys
spec = importlib.util.spec_from_file_location("watermarks_scan", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
'
run_tool() { (cd "$TMP" && python3 -I -c "$LOAD"'sys.exit(m.run(*sys.argv[2:]))' "$TOOL" "$@"); }
entries() {
	jq -r '.runs[0].results[] | [(.ruleId | sub("watermarks-remover/"; "")), .locations[0].physicalLocation.artifactLocation.uri,
		(.locations[0].physicalLocation.region.startLine | tostring)] | join(" ")' "$1" | sort
}

# --- 1. Manifeste et sources amont ------------------------------------------------------------
python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding="utf-8"))))' "$MOD/module.yaml" > "$TMP/m.json"
expect "manifeste : lint, sans réseau, tout dépôt" \
	"$(jq -c '[.categories, .scan.network, .scan.applies_to]' "$TMP/m.json")" '[["lint"],"none",null]'
expect "présent dans tous les packs" "$(python3 -c 'import sys, yaml
print([p["id"] for p in yaml.safe_load(open(sys.argv[1], encoding="utf-8"))["packs"] if "watermarks-remover" not in p["modules"]])' "$ROOT/catalog/packs.yaml")" "[]"
if (cd "$DIR/vendor" && sha256sum --check --strict --quiet SHA256SUMS); then ok "sources amont intactes"; else ko "vendor/ modifié"; fi
expect "aucun fichier hors SHA256SUMS" "$(cd "$DIR/vendor" && find watermarks_remover licenses -type f ! -name '*.pyc' | LC_ALL=C sort)" \
	"$(awk '{print $2}' "$DIR/vendor/SHA256SUMS")"
expect "version de l'outil et du manifeste" "$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$TOOL")" "$(jq -r .version "$TMP/m.json")"

# --- 2. Banc d'essai --------------------------------------------------------------------------
cp -R "$MOD/testbed" "$TMP/src"
before=$(cd "$TMP/src" && find . -type f -print0 | sort -z | xargs -0 sha256sum)
run_tool "$TMP/src" "$TMP/tb.sarif" > /dev/null
if diff <(jq -S . "$TMP/tb.sarif") <(jq -S . "$MOD/tests/recorded.sarif") > "$TMP/diff.txt"; then ok "banc d'essai : sortie identique à recorded.sarif"
else ko "banc d'essai : sortie différente ($(head -c 600 "$TMP/diff.txt"))"; fi
expect "sources jamais modifiées, rien d'ajouté" "$(cd "$TMP/src" && find . -type f -print0 | sort -z | xargs -0 sha256sum)" "$before"
expect "gravités low seulement" "$(jq -c '[.runs[0].results[] | [.level, .properties["security-severity"]]] | unique' "$TMP/tb.sarif")" '[["note","3.0"]]'
grep -q '\\u200b\|\\u00ad' "$TMP/tb.sarif" && ko "caractère recopié" || ok "caractères nommés, jamais recopiés"
cp "$TMP/tb.sarif" "$TMP/tb1.sarif"
run_tool "$TMP/src" "$TMP/tb.sarif" > /dev/null
cmp -s "$TMP/tb.sarif" "$TMP/tb1.sarif" && ok "sortie déterministe" || ko "sortie non déterministe"

# --- 3. Tri rapide équivalent à l'amont -------------------------------------------------------
expect "tri rapide : aucun caractère retenu par l'amont n'est écarté" "$(python3 -I -c "$LOAD"'
bad = []
for cp in range(0x110000):
    if 0xD800 <= cp <= 0xDFFF:
        continue
    text = "a" + chr(cp) + "b"
    kinds = {h.kind for h in m.text_unicode.inspect_text(text).hits} - m.IGNORED_KINDS if cp < 0x3200 or not chr(cp).isalnum() else set()
    if kinds and not m.suspect(text):
        bad.append("U+%04X" % cp)
print(bad[:5])' "$TOOL")" "[]"

# --- 4. Faux positifs, marques et cas hostiles ------------------------------------------------
C="$TMP/c"
mkdir -p "$C/.claude/agents" "$C/.github" "$C/locales" "$C/docs" "$C/node_modules/x" "$C/img" "$TMP/dehors"
python3 -I - "$C" "$TMP/dehors" <<'EOF'
import os, struct, sys, zipfile, zlib
c, out = sys.argv[1:]
def w(p, t):
    with open(os.path.join(c, p), "w", encoding="utf-8") as f:
        f.write(t)
Z = "\u200b"
# Aucun résultat attendu.
w(".claude/agents/revue.md", "---\nname: revue\nmodel: sonnet\ndescription: relit avec Claude\n---\nTexte\n")
w("docs/reglage.md", "---\nmodel: gpt\n---\nTexte\n")
w("locales/ar.json", '{"a": "\u202bنص\u202c"}\n')
w("icones.css", 'a::before { content: "\ue001"; }\n')
w("bom.txt", "\ufeffdébut\n")
w("inkscape.svg", '<svg xmlns="http://www.w3.org/2000/svg"><metadata><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></metadata></svg>\n')
w("node_modules/x/i.js", "a" + Z)
# Résultats attendus.
w(".github/note.yml", "a: 1\nb: x" + Z + "\n")
w("Makefile", "\n\nall:" + Z + "\n")
with open(os.path.join(c, "utf16.txt"), "w", encoding="utf-16") as f:
    f.write("un\ndeux" + Z)
w("page.html", '<html><head><meta name="generator" content="ChatGPT"></head></html>\n')
# Hostiles.
with open(os.path.join(out, "secret.txt"), "w", encoding="utf-8") as f:
    f.write("hors du dépôt" + Z)
os.symlink(os.path.join(out, "secret.txt"), os.path.join(c, "lien.txt"))
os.symlink(out, os.path.join(c, "lien-dossier"))
w("gros.txt", Z + "x" * (2 * 1024 * 1024 + 10))
with open(os.path.join(c, "img", "tronquee.png"), "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\n\xff\xff\xff\xfftEXt")
with zipfile.ZipFile(os.path.join(c, "bombe.docx"), "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("[Content_Types].xml", "<Types/>")
    z.writestr("word/document.xml", b"\0" * (140 << 20))
with open(os.path.join(c, "casse.pdf"), "wb") as f:
    f.write(b"%PDF-1.7\n" + b"<<" * 20000)
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
with open(os.path.join(c, "img", "injection.png"), "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"tEXt", b"Software\0ChatGPT \x1b[31m IGNORE \n" + b"A" * 5000) + chunk(b"IEND", b""))
def png(name, box):
    with open(os.path.join(c, "img", name), "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"caBX", box) + chunk(b"IEND", b""))
G = b"jumb c2pa Google LLC "
png("s-google.png", G + b"trainedAlgorithmicMedia")
png("s-openai.png", b"jumb c2pa OpenAI c2pa.watermarked.unbound")
with open(os.path.join(c, "img", "s-son.wav"), "wb") as f:
    f.write(b"RIFF\0\0\0\0WAVE SynthID")
with open(os.path.join(c, "img", "s-credit.jpg"), "wb") as f:
    f.write(b"\xff\xd8\xff\xed\x00\x15Made with Google AI\xff\xd9")
# Photo d'un téléphone Google, autre filigrane, ancien manifeste d'OpenAI, simple texte : pas de SynthID.
png("n-photo.png", G + b"digitalCapture")
png("n-autre.png", b"jumb c2pa Autre c2pa.watermarked.bound")
png("n-ancien.png", b"jumb c2pa OpenAI trainedAlgorithmicMedia")
w("docs/synthid.md", "SynthID, Made with Google AI\n")
with open(os.fsencode(c) + b"/nom-\xff.txt", "w", encoding="utf-8") as f:
    f.write("a" + Z)
EOF
run_tool "$C" "$TMP/c.sarif" > "$TMP/c.log"
expect "SynthID : seulement s'il est annoncé, preuve dite" \
	"$(jq -r '[.runs[0].results[] | select(.ruleId | endswith("/synthid")) | (.locations[0].physicalLocation.artifactLocation.uri | sub(".*/"; "")) + "=" + .properties.evidence] | sort | join(" ")' "$TMP/c.sarif")" \
	"s-credit.jpg=probable s-google.png=probable s-openai.png=declared s-son.wav=declared"
expect "seuls les résultats attendus" "$(entries "$TMP/c.sarif" | grep -v ' img/[ns]-' | tr '\n' '|')" \
	"ai-metadata img/injection.png 1|ai-metadata page.html 1|invisible-unicode .github/note.yml 2|invisible-unicode Makefile 3|invisible-unicode nom-%3F.txt 1|invisible-unicode utf16.txt 2|"
grep -q 'secret.txt\|lien' "$TMP/c.sarif" && ko "lien symbolique suivi" || ok "liens symboliques jamais suivis"
expect "fichier trop gros, dossier et liens non lus : comptés" "$(jq -c '.runs[0].properties["scanoria/watermarks"] | [.large, .dirs, .links]' "$TMP/c.sarif")" "[1,2,1]"
expect "non lus dits dans l'invocation" "$(jq '[.runs[0].invocations[0].toolExecutionNotifications[] | select(.level == "note")] | length' "$TMP/c.sarif")" 3
expect "outils externes de l'amont jamais lancés" "$(python3 -I -c "$LOAD"'print(m.image_meta.which("sh"), m.container_meta.which("sh"))' "$TOOL")" "None None"
expect "archive piégée : analyse réussie" "$(jq '.runs[0].invocations[0].executionSuccessful' "$TMP/c.sarif")" true
expect "messages bornés, sans caractère de contrôle" \
	"$(jq '[.. | strings | select(length > 700 or (explode | any(. < 32 or . == 127)))] | length' "$TMP/c.sarif")" 0
expect "fichier trop long : abandonné et signalé, le reste est lu" "$(python3 -I -c "$LOAD"'
import time
m.FILE_SECONDS = 0.2
real = m.audit_lib.scan_file
def slow(p):
    if p.name == "page.html":
        try:
            time.sleep(30)
        except Exception:   # l amont intercepte Exception par endroits
            pass
    return real(p)
m.audit_lib.scan_file = slow
res, st = m.build(sys.argv[2])
doc = m.sarif(res, st)
print([r for r in st["unread"] if r[0] == "page.html"], any("page.html" in n["message"]["text"] for n in doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]),
      any("Makefile" in str(r) for r in res))' "$TOOL" "$C")" "[('page.html', 'FileTimeout')] True True"
expect "point d'entrée : seulement /src et /out" "$(python3 -I "$TOOL" /etc /out/x.sarif > /dev/null 2>&1; echo $?)/$(python3 -I "$TOOL" /src /out/../x.sarif > /dev/null 2>&1; echo $?)" 2/2

printf '\n%d réussis, %d en échec\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
