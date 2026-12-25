#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b74-fonctions-cve — fonctions vulnérables lues dans les avis OSV (Q5), sans
# root ni réseau : listes de Go et de RustSec, noms relevés dans le texte d'un
# avis npm, PyPI ou Maven, index et export pour la console, avis hostiles.
# L'index du code (Rust compris) est vérifié par b24-reach.
# Dépendances : bash, python3.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/t.py" <<'PY'
import datetime, gzip, json, os, sys, time, zipfile
sys.path.insert(0, sys.argv[1])
from scanoria import osvfunctions as of, osvindex as oi

fails = 0
def check(label, got, want):
    global fails
    if got == want:
        print("ok   %s" % label)
    else:
        fails += 1
        print("FAIL %s (obtenu %r, attendu %r)" % (label, got, want))

def go(*imports, pkg="exemple.test/lib"):
    return {"id": "GO-1", "affected": [{"package": {"name": pkg}, "ecosystem_specific": {"imports": list(imports)}}]}
def rust(spec):
    return {"id": "RUSTSEC-1", "affected": [{"package": {"name": "ma-caisse"}, "ecosystem_specific": spec}]}
def text(details, *pkgs, id="GHSA-1"):
    return {"id": id, "details": details, "affected": [{"package": {"name": p}} for p in pkgs or ["outil"]]}
def names(eco, doc):
    r = of.functions_of(eco, doc)
    return r and [f["names"] for f in r["list"]]

r = of.functions_of("Go", go({"path": "exemple.test/lib/a", "symbols": ["Parse", "Reader.Next"]}, {"path": "exemple.test/lib/b"}))
check("Go : symboles par paquet importable, paquet entier sans symbole", r,
      {"source": "advisory", "list": [{"package": "exemple.test/lib", "path": "exemple.test/lib/a", "names": ["Parse", "Reader.Next"]},
                                      {"package": "exemple.test/lib", "path": "exemple.test/lib/b", "names": []}]})
check("Go : même chemin avec et sans symbole = paquet entier", names("Go", go({"path": "x/a", "symbols": ["F"]}, {"path": "x/a"})), [[]])
check("Go : un symbole illisible → aucune liste, jamais une liste coupée", names("Go", go({"path": "x/a", "symbols": ["F", "rm -rf"]})), None)
check("Go : liste trop longue → aucune liste", names("Go", go({"path": "x/a", "symbols": ["F%d" % i for i in range(301)]})), None)
check("Go : sans liste → rien", names("Go", {"id": "GO-1", "affected": [{"package": {"name": "x"}}]}), None)
check("RustSec : affects.functions", names("crates.io", rust({"affected_functions": None, "affects": {"functions": ["ma_caisse::lire", "ma_caisse::T::fermer"]}})),
      [["ma_caisse::T::fermer", "ma_caisse::lire"]])
check("RustSec : ancienne forme affected_functions", names("crates.io", rust({"affected_functions": {"ma_caisse::lire": ["< 1"]}})), [["ma_caisse::lire"]])
check("RustSec : aucune fonction nommée → rien", names("crates.io", rust({"affects": {"functions": []}})), None)

check("texte : `f()`, « the X function », « `f` method »", names("npm", text("Injection via the template function. `merge()` too, and the `clone` method.")), [["clone", "merge", "template"]])
check("texte : source marquée « text »", of.functions_of("PyPI", text("`pkg.load(data)` runs code."))["source"], "text")
check("texte : remplacement conseillé écarté", names("PyPI", text("`outil.load()` runs code. Use `outil.safe_load()` instead.")), [["outil.load"]])
check("texte : fonction citée aussi comme correction = ambiguë, écartée", names("PyPI", text("`outil.load()` runs code.\n\nAvoid `outil.load()`.")), None)
check("texte : blocs de code et section de correction ignorés",
      names("npm", text("`merge()` is unsafe.\n\n```js\napp.use()\n`autre()`\n```\n\n### Workarounds\n\nCall `nettoie()` first.\n\n### Impact\n\n`clone()` too.")), [["clone", "merge"]])
check("texte : nom de fichier et mot courant écartés", names("npm", text("In `utils.js`, this function is unsafe; see `index.js` function.")), None)
check("texte : paquet malveillant et trop de paquets → rien",
      [names("npm", text("`merge()` is bad.", id="MAL-2026-1")), names("npm", text("`merge()` is bad.", *"abcdef"))], [None, None])
check("texte : écosystème sans relevé", names("RubyGems", text("`merge()` is bad.")), None)
check("texte : description absente ou d'un autre type", [names("npm", {"id": "GHSA-1", "details": d, "affected": []}) for d in (None, 3, ["x"])], [None] * 3)
start = time.monotonic()
for hostile in ("`" + "a." * 20000, "the " * 20000, "`a(" * 9000, "function `" * 6000, "** " * 9000, "#" * 20000, "```\n" * 9000, "a. A" * 9000):
    of.functions_of("npm", text(hostile))
check("texte hostile : durée bornée", time.monotonic() - start < 5, True)

# Index et export.
root = os.path.join(sys.argv[2], "base")
docs = {"Go": [dict(go({"path": "exemple.test/lib/a", "symbols": ["Parse"]}), aliases=["CVE-2026-0001"], modified="2026-12-01T00:00:00Z"),
               dict(go({"path": "exemple.test/lib/a", "symbols": ["Vieux"]}), id="GO-2", withdrawn="2026-12-02T00:00:00Z")],
        "npm": [text("Injection via the template function."), dict(text("Rien."), id="GHSA-2")]}
for eco, list_ in docs.items():
    os.makedirs(os.path.join(root, oi.OSV_DIR, eco))
    with zipfile.ZipFile(os.path.join(root, oi.OSV_DIR, eco, "all.zip"), "w") as z:
        for d in list_:
            z.writestr(d["id"] + ".json", json.dumps(d))
oi.finish_full(root, None, datetime.datetime(2026, 12, 12, tzinfo=datetime.timezone.utc))
with gzip.open(os.path.join(root, oi.EXPORT_FILE), "rb") as f:
    lines = [json.loads(x) for x in f]
check("export : état complet des fonctions, sans les avis retirés", [x for x in lines if x["kind"] == "functions"],
      [{"kind": "functions", "eco": "Go", "id": "GO-1", "aliases": ["CVE-2026-0001"], "source": "advisory",
        "list": [{"package": "exemple.test/lib", "path": "exemple.test/lib/a", "names": ["Parse"]}]},
       {"kind": "functions", "eco": "npm", "id": "GHSA-1", "aliases": [], "source": "text", "list": [{"package": "outil", "path": "", "names": ["template"]}]}])
e = oi.entry_of("npm", docs["npm"][0])
check("changements publiés sans les fonctions", "functions" in e and "functions" not in oi.diff(iter([]), iter([e]))[0][0], True)
sys.exit(1 if fails else 0)
PY
python3 -I "$TMP/t.py" "$ROOT/src/rootfs/usr/lib/scanoria/py" "$TMP"
echo "b74 : 0 échec"
