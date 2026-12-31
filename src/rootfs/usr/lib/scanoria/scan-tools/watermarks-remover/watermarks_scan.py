# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Marques laissées par les IA dans un dépôt (module watermarks-remover, 1.6.22).

Appelle la partie « lecture » de watermarks-remover (MIT, livré tel quel dans
vendor/) sur chaque fichier de /src et écrit un SARIF 2.1.0 dans /out :

  watermarks-remover/invisible-unicode  caractères invisibles ou de direction
                                        dans un texte (espace sans chasse,
                                        étiquettes Unicode, trait d'union
                                        conditionnel…) : low
  watermarks-remover/ai-metadata        métadonnées qui nomment l'IA ayant
                                        produit le fichier (EXIF, XMP, PNG,
                                        propriétés Office, balise generator) : low
  watermarks-remover/c2pa               manifeste C2PA (Content Credentials) : low
  watermarks-remover/synthid            filigrane SynthID annoncé par les métadonnées
                                        d'une image, d'un son ou d'une vidéo : low

SynthID est inscrit dans les pixels ou le son : seuls les services de Google et
d'OpenAI savent le lire, et l'appliance ne leur envoie rien. Cet outil lit donc ce
que le fichier DÉCLARE (« declared »), ou ce que son origine laisse attendre
(« probable »). Un média sans métadonnées n'est jamais dit sans filigrane.

RIEN N'EST MODIFIÉ : les sources sont montées en lecture seule et aucune
fonction de nettoyage de l'amont n'est appelée. Une marque n'est pas une
faille : un résultat de catégorie « lint » ne bloque jamais un verdict (un échec
de l'outil le rend non concluant, comme pour tout module du profil, G13).

Écarts voulus avec l'audit de l'amont, pour limiter le bruit :
  - espaces insécables et assimilés ignorés (typographie française) ;
  - caractères à usage privé ignorés (polices d'icônes) ;
  - contrôles de direction ignorés dans les fichiers de traduction ;
  - « model: » d'un en-tête Markdown ignoré, et tout l'en-tête d'un fichier
    d'agent : c'est un réglage, pas une provenance ;
  - métadonnées XMP qui ne nomment aucune IA ignorées (Inkscape, Adobe) ;
  - dossiers cachés lus (.github, .cursor…), dossiers de dépendances ignorés ;
  - score stylistique non utilisé : c'est une estimation, pas un constat.

Les caractères trouvés sont nommés par leur code, jamais recopiés. Liens
symboliques jamais suivis, fichiers bornés en nombre, en taille et en temps,
sortie déterministe et écrite de façon atomique.
"""

import bisect
import codecs
import json
import os
import re
import signal
import stat
import sys
import time
import unicodedata
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor", "watermarks_remover"))

import audit_lib  # noqa: E402
import text_unicode  # noqa: E402
import container_meta  # noqa: E402
import image_meta  # noqa: E402
from format_dispatch import TEXT_EXTS  # noqa: E402

# Outils externes facultatifs de l'amont (c2patool, exiftool, qpdf) : jamais lancés, même présents.
image_meta.which = container_meta.which = lambda _cmd: None

VERSION = "0.7.0"
MAX_FILES = 50000
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 24
MAX_RESULTS = 2000
# Un fichier hostile ne doit pas retenir l'analyse ; le total reste sous le délai du module (600 s).
FILE_SECONDS = 10
TOTAL_SECONDS = 420

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
             ".venv", "venv", "site-packages", ".tox", "dist", "build", "target", "__pycache__",
             ".next", ".cache", ".mypy_cache", ".pytest_cache"}
SILENT_DIRS = {".git", ".hg", ".svn", "__pycache__"}

CLEAN_HINT = ("If you own this content, the upstream tool can clean it: "
              "python3 service/scripts/clean_file.py <file>. Review the diff before committing.")
RULES = [
    ("invisible-unicode", "Invisible characters left in a text file",
     "Remove the characters unless they are intended: they can carry an AI watermark or hide text from review. "
     + CLEAN_HINT),
    ("ai-metadata", "Metadata naming the AI tool that produced the file",
     "Decide whether this metadata should be published. " + CLEAN_HINT),
    ("c2pa", "C2PA manifest (Content Credentials) in a file",
     "The manifest states where the file comes from. Keep it if you want this traceability. " + CLEAN_HINT),
    ("synthid", "SynthID watermark announced by the metadata of a media file",
     "SynthID is written in the pixels or the sound, not in the metadata: removing the metadata does not remove it. "
     "This tool reads what the file declares, not the watermark itself, and signatures are not verified. "
     "To confirm, a person can use the verification service of Google or OpenAI. "
     "A media file without metadata may still carry the watermark."),
]

IGNORED_KINDS = {"space", "private_use"}
CTRL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u206f\u180e\ufeff\ufff9-\ufffb"
                     "\U000e0000-\U000e0fff]")
LOCALE_RE = re.compile(r"(\.(po|pot|xliff|xlf|resx|strings|arb)\Z)|((^|/)(locales?|i18n|l10n|lang|translations)/)", re.I)
AGENT_RE = re.compile(r"((^|/)\.(claude|cursor|continue|roo|kiro|windsurf|clinerules|gemini|codex)/)"
                      r"|((^|/)\.github/(prompts|instructions|chatmodes|agents)/)|((^|/)(agents|skills|commands|prompts)/)"
                      r"|((^|/)skill\.md\Z)|(\.(prompt|instructions|chatmode|agent)\.md\Z)", re.I)
C2PA_RE = re.compile(r"c2pa|jumb|content.?credential", re.I)
# Structure générique, sans aucune mention d'IA (toute image d'Inkscape ou d'Adobe la porte).
GENERIC_RE = re.compile(r"(?:(?:\AXMP/RDF-like content in SVG)|(?:XMP uuid box))\Z")
MEDIA_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".avif", ".heic", ".heif", ".gif", ".tif", ".tiff",
              ".mp4", ".m4v", ".mov", ".webm", ".mp3", ".m4a", ".wav", ".flac", ".ogg"}
# Seuls Google (tous ses médias générés) et OpenAI (action « watermarked ») posent SynthID : la même
# action chez un autre éditeur désigne un autre filigrane. Google signe aussi des photos d'appareils,
# d'où l'exigence d'une source déclarée générée.
GOOGLE_RE = re.compile(rb"Google (LLC|Media Processing Services|C2PA)")
GENERATED_RE = re.compile(rb"[tT]rainedAlgorithmicMedia")
SETTING_RE = re.compile(r"\Afrontmatter key: (model|llm)\Z")


class FileTimeout(BaseException):
    """Fichier abandonné : trop long à lire (hors d’Exception, que l’amont intercepte par endroits)."""


def on_alarm(_signum, _frame):
    raise FileTimeout()


def clean(text, limit):
    """Texte d'un message : caractères de contrôle et invisibles retirés, longueur bornée."""
    t = CTRL_RE.sub("", str(text))
    return t if len(t) <= limit else t[: limit - 1] + "…"


def suspect(text):
    """Vrai si le texte porte un caractère que l'amont pourrait retenir (tri rapide avant sa boucle, lente)."""
    if text.isascii():
        return False
    for ch in set(text):
        cp = ord(ch)
        if cp >= 0x80 and not text_unicode._is_private_use(cp) \
                and (text_unicode._is_strip_cp(cp) or unicodedata.category(ch) == "Cf"):
            return True
    return False


def unicode_result(rel, text):
    """Résultat « invisible-unicode » d'un texte, ou None."""
    if not suspect(text):
        return None
    ignored = IGNORED_KINDS | ({"bidi"} if LOCALE_RE.search(rel) else set())
    hits = [h for h in text_unicode.inspect_text(text).hits if h.kind not in ignored]
    if not hits:
        return None
    newlines = [m.start() for m in re.finditer("\n", text)]
    first = min(h.samples[0] for h in hits)
    points = sorted({h.codepoint for h in hits})
    shown = ", ".join("U+%04X" % c for c in points[:6]) + (", …" if len(points) > 6 else "")
    total = sum(h.count for h in hits)
    return ("invisible-unicode", bisect.bisect_left(newlines, first) + 1,
            "%d invisible character(s) (%s)." % (total, shown), {"characters": shown})


def container_results(rel, item):
    """Résultats de métadonnées d'un élément rendu par audit_lib.scan_file."""
    marks, hidden = [], []
    for finding, confidence in zip(item.get("findings", []), item.get("confidence", [])):
        text = str(finding)
        if text.lower().startswith("layer-a"):
            # Texte d'un document compressé (docx, pptx, epub) : « layer-a (partie): U+200B … (type) ».
            if text.startswith("layer-a (") and not text.endswith(("(space)", "(private_use)")):
                hidden.append(text[len("layer-a "):])
            continue
        if GENERIC_RE.search(text):
            continue
        if text.startswith("frontmatter") and (SETTING_RE.search(text) or AGENT_RE.search(rel)):
            continue
        # Le manifeste d'une image AVIF ou HEIC est « informational » chez l'amont : has_c2pa fait foi.
        if confidence in ("confirmed", "probable") or (item.get("has_c2pa") and C2PA_RE.search(text)):
            marks.append(text)
    out = []
    kind = clean(item.get("kind", "file"), 20)
    c2pa = [m for m in marks if C2PA_RE.search(m)] if item.get("has_c2pa") else []
    other = [m for m in marks if m not in c2pa] if item.get("has_ai_metadata") else []
    for rule, found, label in (("c2pa", c2pa, "C2PA manifest"), ("ai-metadata", other, "AI provenance metadata"),
                               ("invisible-unicode", hidden, "Invisible characters")):
        if found:
            detail = "; ".join(clean(m, 120) for m in sorted(set(found))[:4])
            more = "; %d more" % (len(set(found)) - 4) if len(set(found)) > 4 else ""
            out.append((rule, 1, "%s in this %s file: %s%s." % (label, kind, detail, more), {"format": kind}))
    return out


def synthid_result(raw):
    """Résultat « synthid » d'un média, d'après ce que ses métadonnées déclarent, ou None."""
    c2pa = b"c2pa" in raw
    if b"SynthID" in raw:
        level, why = "declared", "the metadata names SynthID"
    elif c2pa and b"c2pa.watermarked" in raw and b"OpenAI" in raw:
        level, why = "declared", "the OpenAI C2PA manifest records a watermarking action"
    elif c2pa and GOOGLE_RE.search(raw) and GENERATED_RE.search(raw):
        level, why = "probable", "the Google C2PA manifest says the media is AI-generated"
    elif b"Made with Google AI" in raw:
        level, why = "probable", "the credit line says the media was made with Google AI"
    else:
        return None
    return ("synthid", 1, "SynthID watermark %s: %s. The watermark itself was not read." % (level, why),
            {"evidence": level})


def decode(raw):
    """Texte d'un fichier (UTF-8, ou UTF-16 et UTF-32 avec BOM) ; None pour un binaire."""
    # UTF-32 d'abord : son BOM petit-boutiste commence comme celui d'UTF-16.
    for bom, name in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
                      (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if raw.startswith(bom):
            return raw.decode(name, errors="replace")
    return None if b"\x00" in raw[:8192] else raw.decode("utf-8-sig", errors="replace")


def read_regular(path, limit):
    """Octets d'un fichier ordinaire (jamais un lien) ; None s'il est trop gros ou illisible."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                return None
            return fh.read(limit)
        except OSError:
            return None


def scan(rel, full):
    """Résultats d'un fichier : (règle, ligne, message, propriétés). None s'il n'a pas été lu."""
    ext = os.path.splitext(rel)[1].lower()
    plain = ext in TEXT_EXTS or ext == ""
    raw = read_regular(full, MAX_TEXT_BYTES if plain else MAX_FILE_BYTES)
    if raw is None:
        return None
    out = []
    # Texte brut, y compris Markdown, HTML et fichiers sans extension connue : ligne exacte.
    text = decode(raw) if len(raw) <= MAX_TEXT_BYTES else None
    found = unicode_result(rel, text) if text is not None else None
    if found:
        out.append(found)
    if not plain:
        item = audit_lib.scan_file(Path(full))
        if item["kind"] not in ("text", "unknown"):
            out.extend(container_results(rel, item))
    synthid = synthid_result(raw) if ext in MEDIA_EXTS else None
    if synthid:
        out.append(synthid)
    return out


def walk(root, stats):
    for base, dirs, files in os.walk(root, followlinks=False):
        rel_base = os.path.relpath(base, root)
        depth = 0 if rel_base == "." else rel_base.count(os.sep) + 1
        keep = []
        for d in sorted(dirs):
            if d in SKIP_DIRS or depth >= MAX_DEPTH or os.path.islink(os.path.join(base, d)):
                stats["dirs"] += d not in SILENT_DIRS
                continue
            keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            full = os.path.join(base, f)
            if os.path.islink(full):
                stats["links"] += 1
                continue
            yield (f if rel_base == "." else os.path.join(rel_base, f)).replace(os.sep, "/"), full


def build(root):
    stats = {"files": 0, "large": 0, "dirs": 0, "links": 0, "unread": [], "truncated": False}
    results, seen, start = [], 0, time.monotonic()
    signal.signal(signal.SIGALRM, on_alarm)
    for rel, full in walk(os.path.abspath(root), stats):
        seen += 1
        if seen > MAX_FILES or len(results) >= MAX_RESULTS or time.monotonic() - start > TOTAL_SECONDS:
            stats["truncated"] = True
            break
        try:
            signal.setitimer(signal.ITIMER_REAL, FILE_SECONDS)
            try:
                found = scan(rel, full)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
        except (Exception, FileTimeout) as exc:  # un fichier piégé n'arrête pas l'analyse
            stats["unread"].append((rel, type(exc).__name__))
            continue
        if found is None:
            stats["large"] += 1
            continue
        stats["files"] += 1
        for rule, line, message, props in found:
            results.append({
                "ruleId": "watermarks-remover/" + rule,
                "level": "note",
                "message": {"text": clean(message, 600)},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(rel, safe="/._-~+@", errors="replace")},
                    "region": {"startLine": line},
                }}],
                "properties": dict(props, **{"security-severity": "3.0"}),
            })
    return results, stats


def sarif(results, stats):
    notes = [{"level": "warning", "message": {"text": "File not read (%s): %s" % (why, clean(rel, 200))}}
             for rel, why in stats["unread"][:50]]
    # Ce qui n'a pas été lu est dit, jamais compté comme sain (G15).
    for key, label in (("large", "%d file(s) not read: too large or unreadable."),
                       ("dirs", "%d folder(s) not read: dependencies, build output, link or too deep."),
                       ("links", "%d symbolic link(s) not followed.")):
        if stats[key]:
            notes.append({"level": "note", "message": {"text": label % stats[key]}})
    if stats["truncated"]:
        notes.append({"level": "warning", "message": {"text": "Scan stopped at its limits: part of the files was not read."}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "watermarks-remover",
                "version": VERSION,
                "informationUri": "https://github.com/guillaumemeyer/watermarks-remover",
                "rules": [{
                    "id": "watermarks-remover/" + r,
                    "shortDescription": {"text": t},
                    "help": {"text": h},
                    "defaultConfiguration": {"level": "note"},
                    "properties": {"security-severity": "3.0", "tags": ["provenance", "ai-generated"]},
                } for r, t, h in RULES],
            }},
            "properties": {"scanoria/watermarks": {
                "files": stats["files"], "large": stats["large"], "dirs": stats["dirs"], "links": stats["links"], "unread": len(stats["unread"]),
                "truncated": stats["truncated"],
            }},
            "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notes}],
            "results": results,
        }],
    }


def run(src, out):
    """Analyse de src écrite dans out (écriture atomique) ; 0 si réussie, 2 si src n'est pas un dossier."""
    if not os.path.isdir(src):
        print("watermarks-remover: sources introuvables", file=sys.stderr)
        return 2
    results, stats = build(src)
    tmp = out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sarif(results, stats), fh, ensure_ascii=True, separators=(",", ":"))
    os.replace(tmp, out)
    print("watermarks-remover: %d fichiers, %d résultats, %d non lus%s" % (
        stats["files"], len(results), len(stats["unread"]), ", tronqué" if stats["truncated"] else ""))
    return 0


SRC_DIR = "/src"
OUT_DIR = "/out"
OUT_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\.sarif")


def main(argv):
    """Point d'entrée du conteneur : sources /src, sortie /out/<nom>.sarif, rien d'autre."""
    if len(argv) != 3 or argv[1] != SRC_DIR or os.path.dirname(argv[2]) != OUT_DIR \
            or not OUT_NAME_RE.fullmatch(os.path.basename(argv[2])):
        print("usage: watermarks_scan.py /src /out/<nom>.sarif", file=sys.stderr)
        return 2
    return run(SRC_DIR, os.path.join(OUT_DIR, os.path.basename(argv[2])))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
