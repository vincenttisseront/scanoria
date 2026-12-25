# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Fonctions vulnérables nommées par un avis OSV (Q5).

Deux origines, jamais confondues :
  - « advisory » : liste tenue par la base elle-même. Go (vuln.go.dev) nomme
    les symboles de chaque paquet importable, RustSec les chemins de fonctions ;
  - « text » : noms relevés dans la description d'un avis npm, PyPI ou Maven.
    Moins fiable : la description cite aussi l'appel de remplacement ou le
    contournement. Les blocs de code, les sections de correction et les phrases
    qui conseillent autre chose sont donc écartés, et la console ne s'en sert
    que pour dire « appelée », jamais pour écarter une CVE.

Le texte d'un avis est une donnée : seuls des identifiants stricts en sortent.
"""

import re

MAX_NAMES = 300         # par avis
MAX_CHARS = 20_000      # par avis : une ligne d'index tient dans MAX_INDEX_LINE
MAX_TEXT_NAMES = 12
MAX_NAME = 600          # même borne que la console (intel/veille.ts)
MAX_DETAILS = 20_000

TEXT_ECOSYSTEMS = ("npm", "PyPI", "Maven")
GO_SYMBOL_RE = re.compile(r"[A-Za-z_]\w{0,150}(?:\.[A-Za-z_]\w{0,150})?\Z", re.A)
GO_PATH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]{0,250}\Z", re.A)
RUST_PATH_RE = re.compile(r"[A-Za-z_]\w{0,99}(?:::[A-Za-z_]\w{0,99}){1,10}\Z", re.A)

FENCE_RE = re.compile(r"^[ \t]*(```|~~~)")
HEADING_RE = re.compile(r"^(?:#{1,6}[ \t]*(.{1,200})|\*\*(.{1,80})\*\*:?[ \t]*)$")
# Sections où une fonction citée est la correction, pas la faille.
FIX_SECTION_RE = re.compile(r"patch|workaround|mitigat|remediat|fix|solution|recommend|upgrad|credit|acknowledg|reference|resource|timeline|for more", re.I)
FIX_SENTENCE_RE = re.compile(r"\b(?:instead|recommend\w*|upgrad\w*|workarounds?|mitigat\w*|patched|fix(?:ed|es)?|replaced?|safe(?:r|ly)?|not (?:affected|vulnerable)|unaffected|avoid)\b", re.I)
SENTENCE_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z`*\"])")
NAME = r"[A-Za-z_$][\w$]{1,80}(?:(?:\.|#|::)[A-Za-z_$][\w$]{1,80}){0,6}"
CODE_CALL_RE = re.compile(r"`(" + NAME + r")\([^`\n]{0,80}\)`", re.A)
CODE_WORD_RE = re.compile(r"`(" + NAME + r")`\s+(?:function|method)\b", re.A)
WORD_CODE_RE = re.compile(r"\b(?:function|method)\s+`(" + NAME + r")`", re.A)
PLAIN_RE = re.compile(r"\b(?:the|in|via)\s+(" + NAME + r")(?:\(\))?\s+(?:function|method)\b", re.A)
# Mots courants devant « function » qui ne sont pas des noms.
NOT_NAMES = {"the", "this", "that", "same", "vulnerable", "affected", "following", "main", "above", "new", "single", "public",
             "private", "static", "async", "helper", "internal", "callback", "constructor", "hash", "hashing", "default", "library",
             "utility", "first", "second", "other", "said", "its", "function", "method", "http", "get", "post", "put", "delete"}
FILE_RE = re.compile(r"\.(?:py|js|ts|mjs|cjs|jsx|tsx|java|json|xml|ya?ml|txt|md|html?|c|h|cc|cpp|go|rs|rb|php|sh|toml|lock|cfg|ini)\Z", re.I)


def _go(affected):
    out = []
    for aff in affected:
        pkg = _package(aff)
        spec = aff.get("ecosystem_specific") if isinstance(aff, dict) else None
        imports = spec.get("imports") if isinstance(spec, dict) else None
        for imp in imports if pkg and isinstance(imports, list) else []:
            path = imp.get("path") if isinstance(imp, dict) else None
            if not isinstance(path, str) or not GO_PATH_RE.match(path):
                return None     # un chemin illisible : la liste n'est plus complète
            raw = imp.get("symbols")
            if raw is not None and not isinstance(raw, list):
                return None
            names = [s for s in raw or [] if isinstance(s, str) and GO_SYMBOL_RE.match(s)]
            if len(names) != len(raw or []):
                return None
            # Sans symbole, tout le paquet importable est visé : liste vide.
            out.append({"package": pkg, "path": path, "names": names})
    return out


def _rust(affected):
    out = []
    for aff in affected:
        pkg = _package(aff)
        spec = aff.get("ecosystem_specific") if isinstance(aff, dict) else None
        if not pkg or not isinstance(spec, dict):
            continue
        affects = spec.get("affects")
        raw = affects.get("functions") if isinstance(affects, dict) else None
        raw = raw or spec.get("affected_functions")
        if isinstance(raw, dict):       # ancienne forme : {fonction: [versions]}
            raw = list(raw)
        if not isinstance(raw, list) or not raw:
            continue
        names = [s for s in raw if isinstance(s, str) and RUST_PATH_RE.match(s) and len(s) <= MAX_NAME]
        if len(names) != len(raw):
            return None
        out.append({"package": pkg, "path": "", "names": names})
    return out


def _package(aff):
    pkg = aff.get("package") if isinstance(aff, dict) else None
    name = pkg.get("name") if isinstance(pkg, dict) else None
    return name if isinstance(name, str) and 0 < len(name) <= 512 and name.isprintable() else None


def _prose(details):
    """Phrases de la description, sans blocs de code ni sections de correction."""
    keep, fenced, skipping = [], False, False
    for line in details[:MAX_DETAILS].splitlines():
        if FENCE_RE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        h = HEADING_RE.match(line.strip())
        if h:
            skipping = bool(FIX_SECTION_RE.search(h.group(1) or h.group(2)))
            keep.append("")
            continue
        if not skipping:
            keep.append(line.strip())
    for block in "\n".join(keep).split("\n\n"):
        for sentence in SENTENCE_RE.split(block.replace("\n", " ")):
            yield sentence


def names_in_text(details):
    """Noms de fonctions que la description présente comme vulnérables."""
    names, denied = [], set()
    for sentence in _prose(details):
        found = [m.group(1) for rx in (CODE_CALL_RE, CODE_WORD_RE, WORD_CODE_RE, PLAIN_RE) for m in rx.finditer(sentence)]
        found = [n for n in found if n.lower() not in NOT_NAMES and not FILE_RE.search(n)]
        if FIX_SENTENCE_RE.search(sentence):
            denied.update(found)
            continue
        names += [n for n in found if n not in names]
    # Un nom cité aussi comme remplacement est ambigu : écarté.
    return [n for n in names if n not in denied][:MAX_TEXT_NAMES]


def _text(doc, affected):
    # Une base de paquets malveillants décrit le paquet entier, pas une fonction.
    if str(doc.get("id", "")).startswith("MAL-") or not isinstance(doc.get("details"), str):
        return []
    names = names_in_text(doc["details"])
    pkgs = []
    for aff in affected:
        p = _package(aff)
        if p and p not in pkgs:
            pkgs.append(p)
    # Trop de paquets : rien ne dit lequel porte la fonction.
    return [{"package": p, "path": "", "names": names} for p in pkgs] if names and len(pkgs) <= 5 else []


def functions_of(eco, doc):
    """{"source", "list"} des fonctions visées par l'avis, ou None si aucune n'est nommée
    (ou si la liste est illisible ou trop longue : une liste coupée tromperait)."""
    affected = [a for a in doc.get("affected") or [] if isinstance(a, dict)]
    source = "advisory"
    if eco == "Go":
        found = _go(affected)
    elif eco == "crates.io":
        found = _rust(affected)
    elif eco in TEXT_ECOSYSTEMS:
        found, source = _text(doc, affected), "text"
    else:
        return None
    if not found:
        return None
    merged = {}
    for f in found:
        merged.setdefault((f["package"], f["path"]), []).append(f["names"])
    out = []
    for (pkg, path), lists in sorted(merged.items()):
        # Une seule entrée sans symbole suffit à viser tout le paquet.
        names = sorted({n for names in lists for n in names}) if all(lists) else []
        out.append({"package": pkg, "path": path, "names": names})
    if sum(max(1, len(f["names"])) for f in out) > MAX_NAMES \
            or sum(len(f["package"]) + len(f["path"]) + sum(len(n) + 3 for n in f["names"]) + 40 for f in out) > MAX_CHARS:
        return None
    return {"source": source, "list": out}
