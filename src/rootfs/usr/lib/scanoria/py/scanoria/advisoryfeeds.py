# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Sources de veille de la 1.3.3 (docs/VEILLE.md) : W5 (CERT-FR) et W3 (NVD).

Les deux sources sont incrémentales : chaque mise à jour repart de la base
active (export et état précédents), ne télécharge que ce qui a changé, puis
publie un export complet trié, que la console importe. Aucune requête ne cite
un composant, un CPE ni une CVE de nos projets : on lit les listes publiées
en entier, puis le détail de chaque avis nouveau ou révisé (CERT-FR), ou les
CVE modifiées depuis la dernière mise à jour (NVD).

- « certfr-json » (W5, feed cert-fr) : API JSON publique du CERT-FR (ANSSI,
  Licence Ouverte 2.0) : listes « avis/json/ » et « alerte/json/ », puis
  « avis/<référence>/json/ » pour un avis nouveau ou révisé. Avis des 365
  derniers jours et toutes les alertes. Une ligne par publication :
  {"ref", "kind", "title", "first", "revised", "rev", "closed", "cves", "products"}.
- « nvd-api » (W3, feed nvd-cpe) : API CVE 2.0 du NVD, sans clé (5 requêtes
  par 30 secondes) : première synchronisation complète par pages, reprise à
  la mise à jour suivante si le temps manque, puis seulement les CVE modifiées
  (lastModStartDate). Une ligne par CVE qui a au moins un CPE vulnérable :
  {"vuln_id", "lm", "status", "cvss", "cvss_version", "m": [{"p", "v", "n",
  "ver", "si", "se", "ei", "ee"}]}. « This product uses data from the NVD API
  but is not endorsed or certified by the NVD » (mention affichée dans la
  page À propos).

Un enregistrement mal formé est ignoré et compté ; un document inutilisable
est refusé et la base précédente reste active. Rien n'est exécuté.
"""

import datetime
import gzip
import json
import os
import re
import sqlite3
import time

from . import common

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}\Z")
CERTFR_REF_RE = re.compile(r"CERTFR-20[0-9]{2}-(AVI|ALE)-[0-9]{1,5}\Z")
DAY_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})")
STAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.+Z-]{0,30}\Z")
NVD_STAMP_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})")
CPE_PART_RE = re.compile(r"[aoh]\Z")
CPE_NAME_RE = re.compile(r"[^\s\x00-\x1f\x7f]{1,100}\Z")
VERSION_RE = re.compile(r"[^\s\x00-\x1f\x7f]{1,64}\Z")

EXPORT_FILE = "export.jsonl.gz"
STATE_FILE = "state.json"
MAX_LINE = 65536
MAX_LIST = 32 << 20
MAX_DETAIL = 2 << 20
MAX_PAGE = 96 << 20
MAX_TITLE = 300
MAX_CVES = 1000
MAX_PRODUCTS = 100
MAX_MATCHES = 500
# Produits dont des critères dépassent MAX_MATCHES : gardés sans version (« u »),
# la console signale alors une version non vérifiée plutôt que de taire la CVE.
MAX_OVERFLOW = 100

CERTFR_WINDOW_DAYS = 365
CERTFR_MAX_DETAILS = 1500
CERTFR_BATCH = 30
CERTFR_PAUSE_S = 1.0
CERTFR_BUDGET_S = 900

NVD_PAGE = 1000
NVD_PAUSE_S = 6.5
NVD_BUDGET_S = 1500
NVD_WINDOW_DAYS = 120
NVD_MARGIN = datetime.timedelta(hours=2)
NVD_STATUS = {"Received": "received", "Awaiting Analysis": "awaiting", "Undergoing Analysis": "undergoing",
              "Analyzed": "analyzed", "Modified": "modified", "Deferred": "deferred", "Rejected": "rejected"}
CVSS_KEYS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


class Invalid(Exception):
    pass


class Stop(Exception):
    """Arrêt propre d'une synchronisation (temps écoulé, limite de débit) : ce qui est déjà lu est gardé."""


def _pause(seconds):
    if not common.TEST_ROOT:
        time.sleep(seconds)


def _day(v):
    if not isinstance(v, str):
        return None
    m = DAY_RE.match(v.strip())
    if not m:
        return None
    try:
        datetime.date.fromisoformat(m.group(1))
    except ValueError:
        return None
    return m.group(1)


def _cve(v):
    if not isinstance(v, str):
        return None
    v = v.strip().upper()
    return v if CVE_RE.match(v) else None


CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\ufeff]")


def utf16_len(s):
    """Longueur comptée comme en JavaScript (unités UTF-16), celle que la console vérifie."""
    return len(s) + sum(1 for c in s if ord(c) > 0xFFFF)


def _text(v, limit):
    """Texte d'une ligne d'export : blancs repliés, caractères de contrôle retirés, au plus
    limit unités UTF-16 (la console refuse sinon la ligne entière)."""
    if not isinstance(v, str):
        return None
    v = " ".join(CONTROL_RE.sub(" ", v).split())
    if utf16_len(v) > limit:
        out, n = [], 0
        for c in v:
            n += 2 if ord(c) > 0xFFFF else 1
            if n > limit:
                break
            out.append(c)
        v = "".join(out).rstrip()
    return v or None


def _line(row):
    line = json.dumps(row, separators=(",", ":"), ensure_ascii=True, sort_keys=True)
    if len(line) > MAX_LINE:
        raise Invalid("line too long")
    return line


def read_export(path, key):
    """Lignes d'un export précédent ({clé: ligne}), illisibles ignorées. {} si absent."""
    rows = {}
    if not path or not os.path.isfile(path):
        return rows
    try:
        with gzip.open(path, "rt", encoding="ascii") as f:
            for line in f:
                if len(line) > MAX_LINE + 1:
                    continue
                try:
                    doc = json.loads(line)
                except ValueError:
                    continue
                if isinstance(doc, dict) and isinstance(doc.get(key), str):
                    rows[doc[key]] = doc
    except (OSError, EOFError, UnicodeDecodeError):
        return {}
    return rows


def read_state(prev_dir):
    if not prev_dir:
        return {}
    try:
        doc = common.load_json_file(os.path.join(prev_dir, STATE_FILE), 1 << 16)
    except (OSError, common.JsonError):
        return {}
    return doc if isinstance(doc, dict) else {}


def write_state(data_dir, state):
    with open(os.path.join(data_dir, STATE_FILE), "w", encoding="ascii") as f:
        json.dump(state, f, sort_keys=True)


# --------------------------------------------------------------------------
# W5 : CERT-FR
# --------------------------------------------------------------------------

def list_items(doc):
    """Liste publiée (tableau, ou objet qui contient le tableau) → [(référence, révision)]."""
    items = doc
    if isinstance(doc, dict):
        lists = [v for v in doc.values() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v[:5])]
        if len(lists) != 1:
            raise Invalid("listing has no item list")
        items = lists[0]
    if not isinstance(items, list):
        raise Invalid("listing is not a list")
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        ref = it.get("reference")
        if not isinstance(ref, str) or not CERTFR_REF_RE.match(ref.strip()):
            continue
        rev = it.get("last_revision_date")
        rev = rev.strip() if isinstance(rev, str) and STAMP_RE.match(rev.strip()) else None
        out.append((ref.strip(), rev))
    return out


def certfr_record(doc, ref, kind, rev):
    """Détail d'un avis ou d'une alerte → ligne d'export (Invalid si inutilisable)."""
    if not isinstance(doc, dict) or doc.get("reference") != ref:
        raise Invalid("%s: unexpected document" % ref)
    title = _text(doc.get("title"), MAX_TITLE)
    if not title:
        raise Invalid("%s: no title" % ref)
    cves = []
    for c in doc.get("cves") or []:
        cve = _cve(c.get("name")) if isinstance(c, dict) else None
        if cve and cve not in cves:
            cves.append(cve)
    products = []
    for s in doc.get("affected_systems") or []:
        p = s.get("product") if isinstance(s, dict) else None
        if not isinstance(p, dict):
            continue
        name = _text(p.get("name"), 200)
        vendor = p.get("vendor")
        vendor = _text(vendor.get("name"), 100) if isinstance(vendor, dict) else None
        if name:
            item = {"product": name, "vendor": vendor} if vendor else {"product": name}
            if item not in products:
                products.append(item)
    days = sorted(d for d in (_day(r.get("revision_date")) for r in (doc.get("revisions") or []) if isinstance(r, dict)) if d)
    revised = _day(rev) or (days[-1] if days else None)
    if not revised:
        raise Invalid("%s: no date" % ref)
    row = {"ref": ref, "kind": kind, "title": title, "first": days[0] if days else revised, "revised": revised,
           "cves": cves[:MAX_CVES], "products": products[:MAX_PRODUCTS]}
    if rev:
        row["rev"] = rev
    if kind == "alerte":
        closed = _day(doc.get("closed_at"))
        if closed:
            row["closed"] = closed
    return row


def certfr_sync(base, work, out, prev_dir, fetch, fetch_many, left, today=None, budget=CERTFR_BUDGET_S):
    """Synchronise le CERT-FR. fetch(url, dest, limit) lève en cas d'échec ;
    fetch_many([(url, dest)], limit) → {dest: code} ; left() lève quand le délai
    est dépassé. Retourne les détails ; écrit out et l'état."""
    if not base.endswith("/"):
        raise Invalid("source must end with /")
    today = today or datetime.date.today()
    started = time.monotonic()
    since = (today - datetime.timedelta(days=CERTFR_WINDOW_DAYS)).isoformat()
    prev = read_export(os.path.join(prev_dir, EXPORT_FILE) if prev_dir else None, "ref")
    wanted, undated = [], 0
    for kind, path in (("avis", "avis/json/"), ("alerte", "alerte/json/")):
        dest = os.path.join(work, "%s-list.json" % kind)
        fetch(base + path, dest, MAX_LIST)
        try:
            doc = common.load_json_file(dest, MAX_LIST)
        except (OSError, common.JsonError):
            raise Invalid("%s listing is not valid JSON" % kind)
        os.unlink(dest)
        for ref, rev in list_items(doc):
            if kind == "avis" and not _day(rev):
                undated += 1
                continue
            if kind == "avis" and _day(rev) < since:
                continue
            if (kind == "alerte") != ("-ALE-" in ref):
                continue
            wanted.append((kind, ref, rev))
    if not wanted:
        raise Invalid("no publication listed")
    rows, todo, reused = {}, [], 0
    for kind, ref, rev in wanted:
        old = prev.get(ref)
        if old and rev and old.get("rev") == rev:
            rows[ref] = old
            reused += 1
        else:
            todo.append((kind, ref, rev))
    fetched = failed = 0
    pending = max(0, len(todo) - CERTFR_MAX_DETAILS)
    later = todo[CERTFR_MAX_DETAILS:]
    todo = todo[:CERTFR_MAX_DETAILS]
    for i in range(0, len(todo), CERTFR_BATCH):
        try:
            if min(left(), budget - (time.monotonic() - started)) < 60:
                raise Stop("time budget reached")
        except Exception:
            pending += len(todo) - i
            break
        batch = todo[i:i + CERTFR_BATCH]
        items = [(base + "%s/%s/json/" % (kind, ref), os.path.join(work, "d-%s.json" % ref)) for kind, ref, _ in batch]
        codes = fetch_many(items, MAX_DETAIL)
        for (kind, ref, rev), (_, dest) in zip(batch, items):
            try:
                if codes.get(dest) != 200:
                    raise Invalid("HTTP %s" % codes.get(dest))
                rows[ref] = certfr_record(common.load_json_file(dest, MAX_DETAIL), ref, kind, rev)
                fetched += 1
            except (Invalid, OSError, common.JsonError, AttributeError, TypeError):
                failed += 1
                if ref in prev:
                    rows[ref] = prev[ref]
            finally:
                try:
                    os.unlink(dest)
                except FileNotFoundError:
                    pass
        if i + CERTFR_BATCH < len(todo):
            _pause(CERTFR_PAUSE_S)
    # Une publication pas encore relue (délai ou limite par passage) garde sa
    # version précédente : la console ne la supprime pas en attendant.
    for kind, ref, _ in todo[fetched + failed:] + later:
        if ref in prev and ref not in rows:
            rows[ref] = prev[ref]
    if not rows:
        raise Invalid("no publication could be read")
    written = 0
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for ref in sorted(rows):
            try:
                w.write((_line(rows[ref]) + "\n").encode("ascii"))
                written += 1
            except Invalid:
                continue
    alerts = [r for r in rows.values() if r.get("kind") == "alerte"]
    return {"rows": written, "avis": written - len(alerts), "alertes": len(alerts),
            "open_alerts": sum(1 for r in alerts if not r.get("closed")),
            "fetched": fetched, "reused": reused, "failed": failed, "pending": pending, "undated": undated}


# --------------------------------------------------------------------------
# W3 : NVD (API CVE 2.0)
# --------------------------------------------------------------------------

def split_cpe(s):
    """« cpe:2.3:a:vendor:product:version:… » → 11 composants (échappements levés), ou None."""
    if not isinstance(s, str) or not s.startswith("cpe:2.3:") or len(s) > 512:
        return None
    parts, cur, esc = [], [], False
    for ch in s[8:]:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts if len(parts) == 11 and not esc else None


def _version(v):
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v if VERSION_RE.match(v) else None


def cpe_matches(configurations):
    """Critères CPE vulnérables d'une CVE (toutes configurations, nœuds non niés).
    Retourne (critères, tronqué) : au plus MAX_MATCHES critères, puis une entrée
    « u » (version non gardée) par produit dont des critères ont été écartés."""
    out, seen, overflow = [], set(), {}
    truncated = False
    for conf in configurations or []:
        if not isinstance(conf, dict):
            continue
        for node in conf.get("nodes") or []:
            if not isinstance(node, dict) or node.get("negate") is True:
                continue
            for cm in node.get("cpeMatch") or []:
                if not isinstance(cm, dict) or cm.get("vulnerable") is not True:
                    continue
                parts = split_cpe(cm.get("criteria"))
                if not parts:
                    continue
                part, vendor, product, version = parts[0], parts[1].lower(), parts[2].lower(), parts[3]
                if not CPE_PART_RE.match(part) or vendor in ("*", "-") or product in ("*", "-") \
                        or not CPE_NAME_RE.match(vendor) or not CPE_NAME_RE.match(product):
                    continue
                m = {"p": part, "v": vendor, "n": product}
                if version == "-":
                    continue
                if version != "*":
                    ver = _version(version)
                    if not ver:
                        continue
                    m["ver"] = ver
                for key, short in (("versionStartIncluding", "si"), ("versionStartExcluding", "se"),
                                   ("versionEndIncluding", "ei"), ("versionEndExcluding", "ee")):
                    if key in cm:
                        val = _version(cm.get(key))
                        if val:
                            m[short] = val
                key = tuple(sorted(m.items()))
                if key in seen:
                    continue
                seen.add(key)
                if len(out) < MAX_MATCHES:
                    out.append(m)
                    continue
                truncated = True
                if len(overflow) < MAX_OVERFLOW:
                    overflow.setdefault((part, vendor, product), None)
    out.extend({"p": p, "v": v, "n": n, "u": True} for p, v, n in overflow)
    return out, truncated


def _cvss(metrics):
    if not isinstance(metrics, dict):
        return None
    for key, version in CVSS_KEYS:
        best = None
        for item in metrics.get(key) or []:
            if not isinstance(item, dict):
                continue
            data = item.get("cvssData")
            score = data.get("baseScore") if isinstance(data, dict) else None
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                continue
            if best is None or item.get("type") == "Primary":
                best = float(score)
        if best is not None:
            return best, version
    return None


def nvd_record(item):
    """Élément « vulnerabilities[] » → (CVE, ligne ou None si rien à garder)."""
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        raise Invalid("not a CVE item")
    vid = _cve(cve.get("id"))
    if not vid:
        raise Invalid("invalid CVE identifier")
    status = NVD_STATUS.get(cve.get("vulnStatus"))
    lm = NVD_STAMP_RE.match(cve.get("lastModified") or "") if isinstance(cve.get("lastModified"), str) else None
    if not status or not lm:
        raise Invalid("%s: unexpected status or date" % vid)
    if status == "rejected":
        return vid, None
    matches, truncated = cpe_matches(cve.get("configurations"))
    if not matches:
        return vid, None
    row = {"vuln_id": vid, "lm": lm.group(1), "status": status, "m": matches}
    if truncated:
        row["truncated"] = True
    cvss = _cvss(cve.get("metrics"))
    if cvss:
        row["cvss"], row["cvss_version"] = cvss
    return vid, row


def _stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000") + "%2B00:00"


def _parse_iso(v):
    try:
        dt = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)


def nvd_sync(ref, work, out, prev_dir, fetch, left, now=None, budget=NVD_BUDGET_S):
    """Synchronise le NVD. fetch(url, dest, limit) → code HTTP (lève si le réseau
    échoue) ; left() → secondes restantes. Retourne les détails ; écrit out et
    l'état. Une synchronisation complète interrompue reprend à la suivante."""
    if "?" in ref or not ref.endswith("/cves/2.0"):
        raise Invalid("source must be the CVE API 2.0 address")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    started = time.monotonic()
    state = read_state(prev_dir)
    sqlite_path = os.path.join(work, "nvd.sqlite")
    db = sqlite3.connect(sqlite_path)
    try:
        db.execute("CREATE TABLE cve (id TEXT PRIMARY KEY, line TEXT NOT NULL)")
        prev_export = os.path.join(prev_dir, EXPORT_FILE) if prev_dir else None
        if prev_export and os.path.isfile(prev_export):
            with gzip.open(prev_export, "rt", encoding="ascii") as f:
                batch = []
                for line in f:
                    try:
                        doc = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(doc, dict) and isinstance(doc.get("vuln_id"), str) and len(line) <= MAX_LINE + 1:
                        batch.append((doc["vuln_id"], line.rstrip("\n")))
                    if len(batch) >= 5000:
                        db.executemany("INSERT OR REPLACE INTO cve VALUES (?, ?)", batch)
                        batch = []
                db.executemany("INSERT OR REPLACE INTO cve VALUES (?, ?)", batch)
        else:
            state = {}
        full = state.get("mode") != "incremental"
        if full and not state.get("full_started"):
            state = {"mode": "full", "full_started": now.isoformat(), "next_index": 0}
        stats = {"requests": 0, "pages": 0, "updated": 0, "removed": 0, "skipped": 0}
        stop = None

        def budget_left():
            remaining = min(left(), budget - (time.monotonic() - started))
            if remaining < 60:
                raise Stop("time budget reached")

        def page(url):
            budget_left()
            if stats["requests"]:
                _pause(NVD_PAUSE_S)
            dest = os.path.join(work, "page.json")
            for attempt in (0, 1):
                code = fetch(url, dest, MAX_PAGE)
                stats["requests"] += 1
                if code == 200:
                    break
                if code in (403, 429, 503) and attempt == 0:
                    _pause(30)
                    continue
                raise Stop("HTTP %d" % code)
            try:
                doc = common.load_json_file(dest, MAX_PAGE)
            except (OSError, common.JsonError):
                raise Invalid("API answer is not valid JSON")
            finally:
                try:
                    os.unlink(dest)
                except FileNotFoundError:
                    pass
            if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
                raise Invalid("API answer has no vulnerability list")
            total = doc.get("totalResults")
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                raise Invalid("API answer has no result count")
            for item in doc["vulnerabilities"]:
                try:
                    vid, row = nvd_record(item)
                except (Invalid, AttributeError, TypeError):
                    stats["skipped"] += 1
                    continue
                if row is None:
                    stats["removed"] += db.execute("DELETE FROM cve WHERE id = ?", (vid,)).rowcount
                else:
                    try:
                        db.execute("INSERT OR REPLACE INTO cve VALUES (?, ?)", (vid, _line(row)))
                        stats["updated"] += 1
                    except Invalid:
                        stats["skipped"] += 1
            stats["pages"] += 1
            return total, len(doc["vulnerabilities"])

        try:
            if full:
                index = int(state.get("next_index") or 0)
                # Une page relue avant la position gardée : une CVE rejetée entre
                # deux passages décale les suivantes (doublons sans effet).
                if index:
                    index = max(0, index - NVD_PAGE)
                while True:
                    total, count = page("%s?resultsPerPage=%d&startIndex=%d&noRejected" % (ref, NVD_PAGE, index))
                    state["total"] = total
                    index += count
                    state["next_index"] = index
                    if count == 0 or index >= total:
                        break
                # Synchronisation complète terminée : la suite ne lit que ce qui a changé
                # depuis son début (CVE modifiées pendant qu'on la lisait comprises).
                state = {"mode": "incremental", "high_water": state["full_started"]}
                full = False
            hw = _parse_iso(state.get("high_water"))
            if not hw:
                raise Invalid("invalid synchronisation state")
            start = hw - NVD_MARGIN
            while start < now:
                end = min(start + datetime.timedelta(days=NVD_WINDOW_DAYS), now)
                index = 0
                while True:
                    total, count = page("%s?resultsPerPage=%d&startIndex=%d&lastModStartDate=%s&lastModEndDate=%s"
                                        % (ref, NVD_PAGE, index, _stamp(start), _stamp(end)))
                    index += count
                    if count == 0 or index >= total:
                        break
                state["high_water"] = end.isoformat()
                start = end
        except Stop as e:
            # Aucune page lue : rien de neuf à publier, la base active reste (échec signalé).
            if not stats["pages"]:
                raise Invalid("NVD API unavailable (%s)" % e)
            stop = str(e)
        rows = 0
        with gzip.GzipFile(out, "wb", mtime=0) as w:
            for (line,) in db.execute("SELECT line FROM cve ORDER BY id"):
                w.write((line + "\n").encode("ascii"))
                rows += 1
        write_state(os.path.dirname(out), state)
        details = dict(stats, rows=rows, mode=state["mode"], complete=state["mode"] == "incremental")
        if full:
            details.update(next_index=state.get("next_index"), total=state.get("total"))
        else:
            details["high_water"] = state.get("high_water")
        if stop:
            details["stopped"] = stop[:200]
        return details
    finally:
        db.close()
        try:
            os.unlink(sqlite_path)
        except FileNotFoundError:
            pass
