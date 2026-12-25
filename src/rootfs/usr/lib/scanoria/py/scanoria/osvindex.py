# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Base OSV : index des avis, changements publiés pour la console et mises à
jour horaires (1.3.0, W1 et W15, docs/VEILLE.md).

Index (osv-index.jsonl.gz, à la racine de chaque version de la base osv-db) :
une ligne par avis et par écosystème, triée par (écosystème, identifiant) :
  {"eco", "id", "modified", "withdrawn", "aliases", "packages"}
et, quand l'avis nomme des fonctions vulnérables (Q5, osvfunctions.py),
"functions": {"source", "list": [{"package", "path", "names"}]}.
Il est construit en lisant les archives all.zip téléchargées, entrée par
entrée (aucun avis n'est gardé en mémoire au-delà d'une ligne), puis comparé à
l'index de la version précédente pour en tirer les changements.

Export pour la console (export.jsonl.gz, publié par feeds.publish_export dans
/var/lib/scanoria/feeds-export/osv-db.jsonl.gz) :
  {"kind": "meta", "generated_at", "baseline", "truncated", "window_days"}
  {"kind": "change", "seen", "eco", "id", "change", "modified", "withdrawn", "aliases", "packages"}
  {"kind": "withdrawn", "eco", "id", "withdrawn", "aliases"}
  {"kind": "functions", "eco", "id", "aliases", "source", "list"}   (Q5, état complet)
Les changements des WINDOW_DAYS derniers jours sont repris d'une version à
l'autre : une console arrêtée quelques heures n'en perd aucun. Un premier index
(aucune version précédente) ne publie aucun changement (« baseline ») : tout
serait nouveau, et la re-corrélation quotidienne couvre déjà ce cas.

Mise à jour horaire (W1) : pour chaque écosystème, OSV publie modified_id.csv
(« horodatage,identifiant », du plus récent au plus ancien) à côté de all.zip,
et chaque avis en <identifiant>.json. Les avis modifiés depuis la dernière
mise à jour sont téléchargés (au plus MAX_DELTA_IDS), validés, puis une
nouvelle version de la base est construite : archives des écosystèmes
inchangés reprises par lien physique, archives modifiées réécrites avec les
avis remplacés, index et export mis à jour. La bascule reste celle de
feeds.py (rename(2)). Rien n'est exécuté : ce sont des documents JSON.
"""

import datetime
import gzip
import json
import os
import re
import urllib.parse
import zipfile

from . import osvfunctions

INDEX_FILE = "osv-index.jsonl.gz"
EXPORT_FILE = "export.jsonl.gz"
OSV_DIR = "osv-scalibr"
WINDOW_DAYS = 7
MAX_ENTRY = 8 << 20
MAX_CHANGES = 200_000
MAX_WITHDRAWN = 200_000
MAX_FUNCTIONS = 100_000
MAX_ALIASES = 20
MAX_PACKAGES = 50
MAX_INDEX_LINE = 64 << 10
MAX_CSV = 128 << 20
MAX_DELTA_IDS = 1500
ADVISORY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{1,127}\Z")
ISO_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,12})?(Z|[+-][0-9]{2}:?[0-9]{2})?\Z")
CSV_TS_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,12})?Z\Z")
# Nom de paquet : texte imprimable, sans caractère de contrôle.
PACKAGE_RE = re.compile(r"[^\x00-\x1f\x7f]{1,512}\Z")
CHANGES = ("new", "modified", "withdrawn", "removed")


class IndexError_(Exception):
    """Index ou document OSV inutilisable."""


# --------------------------------------------------------------------------
# Lecture d'un avis
# --------------------------------------------------------------------------

def norm_time(value):
    """Horodatage RFC 3339 → « AAAA-MM-JJTHH:MM:SSZ » (UTC), ou None."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    mm = ISO_RE.match(value.strip())
    if not mm:
        return None
    tz = mm.group(4) or "Z"
    if tz == "Z":
        tz = "+00:00"
    elif ":" not in tz:
        tz = tz[:3] + ":" + tz[3:]
    try:
        dt = datetime.datetime.fromisoformat("%sT%s%s" % (mm.group(1), mm.group(2), tz))
    except ValueError:
        return None
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def entry_of(eco, doc, expected_id=None):
    """Ligne d'index d'un avis OSV (dict) ; IndexError_ s'il est inutilisable."""
    if not isinstance(doc, dict):
        raise IndexError_("advisory is not an object")
    aid = doc.get("id")
    if not isinstance(aid, str) or not ADVISORY_ID_RE.match(aid):
        raise IndexError_("advisory has an invalid identifier")
    if expected_id is not None and aid != expected_id:
        raise IndexError_("advisory %s answered for %s" % (aid, expected_id))
    for key in ("aliases", "affected"):
        if doc.get(key) is not None and not isinstance(doc.get(key), list):
            raise IndexError_("advisory %s: %s is not a list" % (aid, key))
    aliases = []
    for a in doc.get("aliases") or []:
        if isinstance(a, str) and ADVISORY_ID_RE.match(a) and a != aid and a not in aliases:
            aliases.append(a)
        if len(aliases) >= MAX_ALIASES:
            break
    packages = []
    for aff in doc.get("affected") or []:
        pkg = aff.get("package") if isinstance(aff, dict) else None
        name = pkg.get("name") if isinstance(pkg, dict) else None
        if isinstance(name, str) and PACKAGE_RE.match(name) and name not in packages:
            packages.append(name)
        if len(packages) >= MAX_PACKAGES:
            break
    entry = {"eco": eco, "id": aid, "modified": norm_time(doc.get("modified")),
             "withdrawn": norm_time(doc.get("withdrawn")), "aliases": sorted(aliases), "packages": sorted(packages)}
    functions = None if entry["withdrawn"] else osvfunctions.functions_of(eco, doc)
    if functions:
        entry["functions"] = functions
    return entry


def _line(obj):
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")


# --------------------------------------------------------------------------
# Index
# --------------------------------------------------------------------------

def ecosystems_in(root):
    base = os.path.join(root, OSV_DIR)
    if not os.path.isdir(base):
        return []
    return sorted(e for e in os.listdir(base) if os.path.isfile(os.path.join(base, e, "all.zip")))


def _stem(info):
    return os.path.basename(info.filename)[:-len(".json")]


def zip_entries(path, eco):
    """Avis d'une archive all.zip, par identifiant croissant. OSV nomme chaque
    entrée <identifiant>.json : l'ordre des noms donne celui des identifiants sans
    tout charger en mémoire, et un avis dont l'identifiant ne suit pas son nom est
    ignoré comme une entrée illisible (compté) ; OSV-Scanner lit l'archive telle
    quelle."""
    skipped = 0
    with zipfile.ZipFile(path) as zf:
        infos = sorted((i for i in zf.infolist() if not i.is_dir() and i.filename.endswith(".json")),
                       key=lambda i: (_stem(i), i.filename))
        for info in infos:
            if info.file_size > MAX_ENTRY:
                skipped += 1
                continue
            try:
                doc = json.loads(zf.read(info))
                yield entry_of(eco, doc, _stem(info))
            except (ValueError, UnicodeDecodeError, TypeError, AttributeError, IndexError_, zipfile.BadZipFile, OSError):
                skipped += 1
    if skipped:
        from . import common
        common.log("osv-db: %s: %d unreadable advisories ignored" % (eco, skipped))


def _key(e):
    return (e["eco"], e["id"])


def build_index(root):
    """Écrit <root>/osv-index.jsonl.gz ; retourne {écosystème: dernier « modified »}."""
    latest = {}
    seen = set()
    out = os.path.join(root, INDEX_FILE)
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for eco in ecosystems_in(root):
            last = None
            for e in zip_entries(os.path.join(root, OSV_DIR, eco, "all.zip"), eco):
                if e["id"] == last:
                    continue        # même avis écrit deux fois dans l'archive
                last = e["id"]
                w.write(_line(e))
                if e["modified"] and e["modified"] > latest.get(eco, ""):
                    latest[eco] = e["modified"]
            seen.add(eco)
    return latest


def read_index(path):
    """Lignes de l'index, dans l'ordre ; IndexError_ si l'ordre ou une ligne est faux."""
    prev = None
    with gzip.open(path, "rb") as f:
        for raw in iter(lambda: f.readline(MAX_INDEX_LINE + 1), b""):
            if len(raw) > MAX_INDEX_LINE:
                raise IndexError_("index line too long")
            try:
                e = json.loads(raw)
            except ValueError:
                raise IndexError_("index line is not JSON")
            if not isinstance(e, dict) or not isinstance(e.get("eco"), str) or not isinstance(e.get("id"), str):
                raise IndexError_("unexpected index line")
            k = _key(e)
            if prev is not None and k <= prev:
                raise IndexError_("index is not sorted")
            prev = k
            yield e


def change_of(entry, change):
    """Changement publié : la ligne d'index sans ses fonctions, exportées à part."""
    return {**{k: v for k, v in entry.items() if k != "functions"}, "change": change}


def classify(old, new):
    """Changement entre deux lignes d'index d'un même avis (None : identique)."""
    if new is None:
        return "removed" if old is not None else None
    if old is None:
        return "new"
    if new.get("withdrawn") and not old.get("withdrawn"):
        return "withdrawn"
    if new.get("modified") != old.get("modified") or new.get("withdrawn") != old.get("withdrawn"):
        return "modified"
    return None


def diff(old_iter, new_iter, limit=MAX_CHANGES):
    """Changements entre deux index triés ; (liste, tronquée)."""
    out = []
    truncated = False
    old = next(old_iter, None)
    new = next(new_iter, None)
    while old is not None or new is not None:
        if new is None or (old is not None and _key(old) < _key(new)):
            a, b = old, None
            old = next(old_iter, None)
        elif old is None or _key(new) < _key(old):
            a, b = None, new
            new = next(new_iter, None)
        else:
            a, b = old, new
            old = next(old_iter, None)
            new = next(new_iter, None)
        ch = classify(a, b)
        if ch:
            if len(out) >= limit:
                truncated = True
                continue
            ref = b or a
            out.append(change_of(ref, ch))
    return out, truncated


# --------------------------------------------------------------------------
# Export pour la console
# --------------------------------------------------------------------------

def _carried(prev_export, cutoff, fresh_keys):
    """Changements encore dans la fenêtre, repris de l'export précédent."""
    if not prev_export or not os.path.isfile(prev_export):
        return
    try:
        with gzip.open(prev_export, "rb") as f:
            for raw in iter(lambda: f.readline(MAX_INDEX_LINE + 1), b""):
                if len(raw) > MAX_INDEX_LINE:
                    continue
                try:
                    c = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(c, dict) or c.get("kind") != "change" or c.get("change") not in CHANGES:
                    continue
                seen = c.get("seen")
                if not isinstance(seen, str) or seen < cutoff or not isinstance(c.get("id"), str):
                    continue
                if (c.get("eco"), c.get("id"), c.get("change"), c.get("modified")) in fresh_keys:
                    continue
                yield c
    except (OSError, EOFError, gzip.BadGzipFile):
        return


def write_export(root, changes, truncated, baseline, prev_export, now):
    """Écrit <root>/export.jsonl.gz ; retourne le nombre de changements publiés."""
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    cutoff = (now - datetime.timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh = [dict(c, kind="change", seen=stamp) for c in changes]
    keys = {(c["eco"], c["id"], c["change"], c.get("modified")) for c in fresh}
    count = 0
    withdrawn = 0
    functions = 0
    with gzip.GzipFile(os.path.join(root, EXPORT_FILE), "wb", mtime=0) as w:
        w.write(_line({"kind": "meta", "generated_at": stamp, "baseline": bool(baseline),
                       "truncated": bool(truncated), "window_days": WINDOW_DAYS}))
        for c in fresh:
            w.write(_line(c))
            count += 1
        for c in _carried(prev_export, cutoff, keys):
            if count >= MAX_CHANGES:
                break
            w.write(_line(c))
            count += 1
        for e in read_index(os.path.join(root, INDEX_FILE)):
            if e.get("withdrawn") and withdrawn < MAX_WITHDRAWN:
                w.write(_line({"kind": "withdrawn", "eco": e["eco"], "id": e["id"],
                               "withdrawn": e["withdrawn"], "aliases": e.get("aliases") or []}))
                withdrawn += 1
            elif e.get("functions") and functions < MAX_FUNCTIONS:
                w.write(_line({"kind": "functions", "eco": e["eco"], "id": e["id"], "aliases": e.get("aliases") or [],
                               "source": e["functions"]["source"], "list": e["functions"]["list"]}))
                functions += 1
    return count


def finish_full(root, prev_root, now):
    """Après un téléchargement complet : index, changements et export. Retourne les détails."""
    latest = build_index(root)
    prev_index = os.path.join(prev_root, INDEX_FILE) if prev_root else None
    baseline = not (prev_index and os.path.isfile(prev_index))
    changes, truncated = [], False
    if not baseline:
        try:
            changes, truncated = diff(read_index(prev_index), read_index(os.path.join(root, INDEX_FILE)))
        except (IndexError_, OSError, EOFError, gzip.BadGzipFile):
            baseline = True     # index précédent abîmé : nouveau point de départ
    count = write_export(root, changes, truncated, baseline,
                         os.path.join(prev_root, EXPORT_FILE) if prev_root else None, now)
    return {"osv_latest": latest, "changes": len(changes), "published_changes": count, "baseline": baseline}


# --------------------------------------------------------------------------
# Mise à jour horaire (W1)
# --------------------------------------------------------------------------

def delta_urls(ref, eco):
    """(URL de modified_id.csv, préfixe des URL d'avis) d'un écosystème ; l'URL d'un
    avis est le préfixe suivi de son identifiant encodé et de « .json » (item_url),
    jamais un gabarit « % » : l'écosystème encodé contient des « % » (GitHub%20Actions)."""
    if not isinstance(ref, str):
        raise IndexError_("source does not allow incremental updates")
    if not ref.startswith("https://") or not ref.endswith("/{ecosystem}/all.zip") or ref.count("{ecosystem}") != 1:
        raise IndexError_("source does not allow incremental updates")
    base = ref[:-len("all.zip")].replace("{ecosystem}", urllib.parse.quote(eco, safe=""))
    return base + "modified_id.csv", base


def item_url(prefix, aid):
    return prefix + urllib.parse.quote(aid, safe="") + ".json"


def recent_ids(csv_path, since, limit):
    """Identifiants modifiés depuis since (seconde comprise) ; (liste [(horodatage, id)]
    du plus récent au plus ancien, date jusqu'où la liste est traitée, complète).
    Au-delà de limit, ce sont les plus anciens qui sont gardés et la date retournée
    est celle du plus récent d'entre eux : le passage suivant reprend à partir de
    là (seconde comprise), sans jamais sauter d'avis ni retraiter sans fin les
    mêmes. Une liste plus longue que MAX_CHANGES est coupée à sa lecture."""
    out, newest, complete = [], None, True
    with open(csv_path, "rb") as f:
        for n, raw in enumerate(iter(lambda: f.readline(1024), b""), start=1):
            text = raw.decode("ascii", "replace").strip()
            if not text:
                continue
            ts, sep, aid = text.partition(",")
            mm = CSV_TS_RE.match(ts)
            if not sep or not mm or not ADVISORY_ID_RE.match(aid):
                raise IndexError_("modified_id.csv line %d is not « timestamp,id »" % n)
            sec = mm.group(1) + "Z"
            if newest is None:
                newest = sec
            if since and sec < since:
                break
            if len(out) >= MAX_CHANGES:
                complete = False
                break
            out.append((sec, aid))
    if len(out) > limit:
        out = out[-limit:] if limit > 0 else []
        complete = False
    if not complete:
        newest = out[0][0] if out else None
    return out, newest, complete


def patch_index(old_path, updates, out_path):
    """Recopie l'index en remplaçant ou insérant les lignes de updates
    ({(eco, id): ligne}) ; retourne les changements (liste)."""
    pending = sorted(updates.items())
    i = 0
    changes = []

    def emit(w, old, new):
        ch = classify(old, new)
        if ch:
            changes.append(change_of(new, ch))
        w.write(_line(new))

    with gzip.GzipFile(out_path, "wb", mtime=0) as w:
        for e in read_index(old_path):
            k = _key(e)
            while i < len(pending) and pending[i][0] < k:
                emit(w, None, pending[i][1])
                i += 1
            if i < len(pending) and pending[i][0] == k:
                emit(w, e, pending[i][1])
                i += 1
            else:
                w.write(_line(e))
        while i < len(pending):
            emit(w, None, pending[i][1])
            i += 1
    return changes


def rewrite_zip(old, new, replace):
    """Nouvelle archive : entrées de old sauf celles de replace, puis replace ({nom: octets})."""
    with zipfile.ZipFile(old) as zi, zipfile.ZipFile(new, "w", zipfile.ZIP_DEFLATED) as zo:
        for info in zi.infolist():
            if info.is_dir() or info.filename in replace:
                continue
            zo.writestr(info, zi.read(info))
        for name in sorted(replace):
            zo.writestr(name, replace[name])
    return new


def latest_of(index_path):
    latest = {}
    for e in read_index(index_path):
        m = e.get("modified")
        if isinstance(m, str) and m > latest.get(e["eco"], ""):
            latest[e["eco"]] = m
    return latest
