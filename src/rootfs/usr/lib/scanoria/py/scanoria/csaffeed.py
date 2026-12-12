# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Avis CSAF 2.0 des éditeurs (1.3.4, W6, docs/VEILLE.md), format « csaf-providers ».

La source est une liste de fournisseurs CSAF (aggregator.json, celle du BSI
par défaut) : chaque fournisseur de confiance publie son provider-metadata.json,
qui désigne ses distributions (répertoire avec changes.csv, ou flux ROLIE).
On lit toutes les distributions publiques (TLP:CLEAR ou WHITE) de tous les
fournisseurs listés, plus ceux que l'administrateur ajoute : aucune sélection
d'après nos SBOM, qui révélerait nos éditeurs, et aucune requête ne cite un
composant ni une CVE de nos projets.

Synchronisation incrémentale, comme le CERT-FR (advisoryfeeds.py) : la base
active (export précédent) sert de point de départ ; seuls les documents des
365 derniers jours dont la date de publication a changé sont relus, les plus
récents d'abord (2 000 au plus par distribution, 3 000 par passage, reprise
au suivant). Un fournisseur injoignable garde ses documents précédents.

Chaque document est réduit à une ligne :
{"url", "ts", "id", "title", "pub", "ns", "rel", "cves", "cpes", "na", "trunc"}
où « cpes » liste les paires éditeur:produit des CPE de l'arbre des produits
et « na » les déclarations « known_not_affected » (VEX éditeur) d'un produit
identifié par un purl : {"c": CVE, "t": type, "ns": espace de noms, "n": nom,
"v": version, "j": justification}. Rien n'est exécuté ; un document mal formé
est ignoré et compté.
"""

import csv
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import time
from urllib.parse import unquote, urlsplit

from . import common
from .advisoryfeeds import CPE_NAME_RE, Invalid, _cve, _day, _pause, _text, split_cpe, utf16_len

EXPORT_FILE = "export.jsonl.gz"
MAX_LINE = 262144
MAX_AGGREGATOR = 4 << 20
MAX_METADATA = 1 << 20
MAX_LISTING = 32 << 20
MAX_DOC = 8 << 20
MAX_PROVIDERS = 60
MAX_EXTRA = 20
MAX_DISTRIBUTIONS = 10
WINDOW_DAYS = 365
MAX_PER_DIST = 2000
MAX_PER_PASS = 3000
BATCH = 20
PAUSE_S = 1.0
BUDGET_S = 1500
MAX_CVES = 200
MAX_CPES = 100
MAX_NA = 500
MAX_NODES = 100000
MAX_DEPTH = 40
TLP_PUBLIC = ("WHITE", "CLEAR")
JUSTIFICATIONS = ("component_not_present", "vulnerable_code_not_present",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "vulnerable_code_not_in_execute_path",
                  "inline_mitigations_already_exist")
URL_RE = re.compile(r"https://[A-Za-z0-9._~%!$&'()*+,;=:@/-]{1,2040}\Z")
HOST_RE = re.compile(r"(?=.{4,253}\Z)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
PATH_RE = re.compile(r"[0-9]{4}/[A-Za-z0-9+_.-]{1,200}\.json\Z")
PURL_RE = re.compile(r"pkg:([A-Za-z][A-Za-z0-9.+-]{0,31})/([^?#]{1,500})")
PURL_PART_RE = re.compile(r"[^\s\x00-\x1f\x7f\ufeff/?#]{1,200}\Z")
VERSION_RE = re.compile(r"[^\s\x00-\x1f\x7f\ufeff]{1,128}\Z")
NAMESPACE_RE = re.compile(r"[\x21-\x7e]{1,200}\Z")
# Noms qui ne désignent jamais un fournisseur public (réseau local, résolution interne).
PRIVATE_SUFFIXES = (".local", ".localhost", ".localdomain", ".internal", ".intranet", ".lan", ".corp", ".home", ".arpa")
REDIRECT_CODES = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 3
STAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9:.+Z-]{0,30})?\Z")


class Skip(Exception):
    """Document lu mais écarté (non public, sans rien d'utile) : compté à part."""


class Unreachable(Exception):
    """Échec réseau d'un téléchargement (feeds.py traduit DownloadError en Unreachable)."""


# --------------------------------------------------------------------------
# Adresses
# --------------------------------------------------------------------------

def safe_url(url):
    """Adresse https d'un nom d'hôte public (ni adresse IP, ni port, ni identifiants)."""
    if not isinstance(url, str) or not URL_RE.match(url):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = parts.netloc.lower()
    return parts.scheme == "https" and HOST_RE.match(host) is not None and not host.endswith(PRIVATE_SUFFIXES)


def host_of(url):
    return urlsplit(url).netloc.lower()


def _list(v):
    """Liste d'un document hostile : toute autre valeur compte comme une liste vide."""
    return v if isinstance(v, list) else []


def _skipped(url, skip):
    return any(url.startswith(p) for p in skip)


def options_of(options):
    """Options du module : fournisseurs ajoutés (provider-metadata.json) et distributions écartées."""
    options = options or {}
    extra, skip = options.get("extra_providers") or [], options.get("skip") or []
    if not isinstance(extra, list) or len(extra) > MAX_EXTRA or not all(safe_url(u) for u in extra):
        raise Invalid("invalid extra_providers option")
    if not isinstance(skip, list) or len(skip) > 50 or not all(safe_url(u) for u in skip):
        raise Invalid("invalid skip option")
    return list(dict.fromkeys(extra)), list(skip)


# --------------------------------------------------------------------------
# Listes : agrégateur, fournisseur, distributions
# --------------------------------------------------------------------------

def aggregator_providers(doc):
    """aggregator.json → adresses des provider-metadata.json (fournisseurs puis éditeurs relayés)."""
    if not isinstance(doc, dict) or not isinstance(doc.get("csaf_providers"), list):
        raise Invalid("not a CSAF aggregator list")
    out = []
    for key in ("csaf_providers", "csaf_publishers"):
        for e in _list(doc.get(key)):
            md = e.get("metadata") if isinstance(e, dict) else None
            url = md.get("url") if isinstance(md, dict) else None
            if safe_url(url) and url not in out:
                out.append(url)
    if not out:
        raise Invalid("aggregator lists no provider")
    return out[:MAX_PROVIDERS]


def provider_distributions(doc, skip=()):
    """provider-metadata.json → (éditeur, [(type, adresse)]) ; flux ROLIE publics seulement."""
    if not isinstance(doc, dict):
        raise Invalid("not a provider metadata document")
    pub = doc.get("publisher") if isinstance(doc.get("publisher"), dict) else {}
    name = _text(pub.get("name"), 100)
    ns = pub.get("namespace")
    if not name or not isinstance(ns, str) or not re.match(r"https?://[^\s]{3,200}\Z", ns):
        raise Invalid("provider metadata has no publisher")
    out = []
    for d in _list(doc.get("distributions")):
        if not isinstance(d, dict):
            continue
        du = d.get("directory_url")
        if isinstance(du, str):
            du = du if du.endswith("/") else du + "/"
            if safe_url(du) and not _skipped(du, skip) and ("dir", du) not in out:
                out.append(("dir", du))
        rolie = d.get("rolie") if isinstance(d.get("rolie"), dict) else {}
        for f in _list(rolie.get("feeds")):
            if not isinstance(f, dict) or str(f.get("tlp_label", "")).upper() not in TLP_PUBLIC:
                continue
            url = f.get("url")
            if safe_url(url) and not _skipped(url, skip) and ("rolie", url) not in out:
                out.append(("rolie", url))
    return {"name": name, "ns": ns.rstrip("/")}, out[:MAX_DISTRIBUTIONS]


def _stamp(v):
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v[:40] if STAMP_RE.match(v) and _day(v) else None


def directory_entries(text, base):
    """changes.csv d'une distribution en répertoire → [(adresse, horodatage)]."""
    out = []
    try:
        for row in csv.reader(io.StringIO(text)):
            if len(row) != 2:
                continue
            path, ts = row[0].strip(), _stamp(row[1])
            if ts and PATH_RE.match(path):
                out.append((base + path, ts))
    except csv.Error as e:
        raise Invalid("changes.csv unreadable (%s)" % str(e)[:80])
    return out


def rolie_entries(doc, feed_url):
    """Flux ROLIE (RFC 8322) → [(adresse, horodatage)], documents du même hôte que le flux."""
    feed = doc.get("feed") if isinstance(doc, dict) else None
    if not isinstance(feed, dict) or not isinstance(feed.get("entry", []), list):
        raise Invalid("not a ROLIE feed")
    host, out = host_of(feed_url), []
    for e in _list(feed.get("entry")):
        if not isinstance(e, dict):
            continue
        href = None
        for link in _list(e.get("link")):
            if isinstance(link, dict) and link.get("rel") == "self":
                href = link.get("href")
        content = e.get("content") if isinstance(e.get("content"), dict) else {}
        href = href or content.get("src")
        ts = _stamp(e.get("updated")) or _stamp(e.get("published"))
        if ts and safe_url(href) and host_of(href) == host and href.endswith(".json"):
            out.append((href, ts))
    return out


def window(entries, since, cap=None):
    """Entrées dont la date est dans la fenêtre, les plus récentes d'abord, sans doublon, bornées."""
    cap = MAX_PER_DIST if cap is None else cap
    seen, out = set(), []
    for url, ts in sorted(entries, key=lambda x: x[1], reverse=True):
        if _day(ts) < since or url in seen:
            continue
        seen.add(url)
        out.append((url, ts))
        if len(out) >= cap:
            break
    return out


# --------------------------------------------------------------------------
# Documents
# --------------------------------------------------------------------------

def cpe_pair(s):
    """CPE 2.3 ou 2.2 → « éditeur:produit » en minuscules, ou None."""
    if not isinstance(s, str) or len(s) > 512:
        return None
    if s.startswith("cpe:2.3:"):
        parts = split_cpe(s)
        if not parts:
            return None
        vendor, product = parts[1], parts[2]
    elif s.startswith("cpe:/"):
        parts = s[5:].split(":")
        if len(parts) < 3:
            return None
        vendor, product = unquote(parts[1]), unquote(parts[2])
    else:
        return None
    vendor, product = vendor.lower(), product.lower()
    if vendor in ("*", "-", "") or product in ("*", "-", "") or not CPE_NAME_RE.match(vendor) \
            or not CPE_NAME_RE.match(product) or ":" in vendor or ":" in product:
        return None
    return "%s:%s" % (vendor, product)


def purl_parts(s):
    """purl → {"t", "ns", "n", "v"} sans qualificatifs ni sous-chemin, ou None."""
    if not isinstance(s, str) or len(s) > 1024:
        return None
    m = PURL_RE.match(s)
    if not m:
        return None
    # La version suit le dernier « @ » (une portée npm « @scope » non encodée en contient un autre).
    rest, at, version = m.group(2).rpartition("@")
    if not at:
        return None
    segs = [unquote(x) for x in rest.split("/") if x]
    version = unquote(version)
    if not segs or not all(PURL_PART_RE.match(x) for x in segs) or not VERSION_RE.match(version):
        return None
    ns = "/".join(segs[:-1]) or None
    # Bornes de la console, comptées en unités UTF-16 comme elle.
    if utf16_len(segs[-1]) > 200 or utf16_len(version) > 128 or (ns and utf16_len(ns) > 300):
        return None
    return {"t": m.group(1).lower(), "ns": ns, "n": segs[-1], "v": version}


def products_of(tree):
    """Arbre des produits → {product_id: {"cpe", "purls"}} ; une relation hérite de son composant."""
    helpers = {}
    if not isinstance(tree, dict):
        return helpers
    nodes = 0

    def take(fpn):
        if not isinstance(fpn, dict) or not isinstance(fpn.get("product_id"), str):
            return
        h = fpn.get("product_identification_helper") if isinstance(fpn.get("product_identification_helper"), dict) else {}
        purls = [h.get("purl")] + (h.get("purls") if isinstance(h.get("purls"), list) else [])
        helpers[fpn["product_id"][:200]] = {"cpe": cpe_pair(h.get("cpe")),
                                            "purls": [p for p in (purl_parts(x) for x in purls[:5]) if p]}

    for fpn in (tree.get("full_product_names") or [])[:MAX_NODES]:
        take(fpn)
    stack = [(b, 0) for b in (tree.get("branches") or []) if isinstance(b, dict)]
    while stack:
        b, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise Invalid("product tree too large")
        take(b.get("product"))
        if depth < MAX_DEPTH:
            stack.extend((c, depth + 1) for c in (b.get("branches") or []) if isinstance(c, dict))
    for r in (tree.get("relationships") or [])[:MAX_NODES]:
        if not isinstance(r, dict):
            continue
        fpn = r.get("full_product_name") if isinstance(r.get("full_product_name"), dict) else {}
        pid, ref = fpn.get("product_id"), r.get("product_reference")
        if isinstance(pid, str) and isinstance(ref, str) and ref[:200] in helpers:
            helpers[pid[:200]] = helpers[ref[:200]]
    return helpers


def csaf_record(doc, url, ts, src=None):
    """Document CSAF → ligne d'export. Invalid : inutilisable ; Skip : non public ou vide."""
    d = doc.get("document") if isinstance(doc, dict) else None
    if not isinstance(d, dict) or d.get("csaf_version") not in ("2.0", "2.1"):
        raise Invalid("not a CSAF 2.x document")
    dist = d.get("distribution") if isinstance(d.get("distribution"), dict) else {}
    tlp = dist.get("tlp") if isinstance(dist.get("tlp"), dict) else {}
    if tlp.get("label") is not None and str(tlp.get("label")).upper() not in TLP_PUBLIC:
        raise Skip("not public")
    tracking = d.get("tracking") if isinstance(d.get("tracking"), dict) else {}
    tid, title = _text(tracking.get("id"), 100), _text(d.get("title"), 300)
    rel = _day(tracking.get("current_release_date"))
    pub = d.get("publisher") if isinstance(d.get("publisher"), dict) else {}
    pname, pns = _text(pub.get("name"), 100), pub.get("namespace")
    if not tid or not title or not rel or not pname or not isinstance(pns, str) or not NAMESPACE_RE.match(pns.rstrip("/")):
        raise Invalid("document without tracking id, title, date or publisher")
    tree = doc.get("product_tree") if isinstance(doc.get("product_tree"), dict) else {}
    helpers = products_of(tree)
    groups = {}
    for g in (tree.get("product_groups") or [])[:MAX_NODES]:
        if isinstance(g, dict) and isinstance(g.get("group_id"), str) and isinstance(g.get("product_ids"), list):
            groups[g["group_id"][:200]] = [x[:200] for x in g["product_ids"][:MAX_NODES] if isinstance(x, str)]
    cpes = sorted({h["cpe"] for h in helpers.values() if h["cpe"]})
    cves, na, seen = [], [], set()
    for v in (doc.get("vulnerabilities") or [])[:MAX_NODES]:
        if not isinstance(v, dict):
            continue
        cve = _cve(v.get("cve"))
        if not cve:
            continue
        if cve not in cves:
            cves.append(cve)
        # Justification VEX (drapeau) d'un produit, cité directement ou par son groupe.
        just = {}
        for f in v.get("flags") or []:
            if not isinstance(f, dict) or f.get("label") not in JUSTIFICATIONS:
                continue
            pids = [x for x in f.get("product_ids") or [] if isinstance(x, str)]
            for gid in f.get("group_ids") or []:
                pids += groups.get(gid[:200], []) if isinstance(gid, str) else []
            for pid in pids:
                just.setdefault(pid[:200], f["label"])
        status = v.get("product_status") if isinstance(v.get("product_status"), dict) else {}
        for pid in status.get("known_not_affected") or []:
            h = helpers.get(pid[:200]) if isinstance(pid, str) else None
            for p in (h or {}).get("purls") or []:
                key = (cve, p["t"], p["ns"], p["n"], p["v"])
                if key in seen:
                    continue
                seen.add(key)
                na.append(dict(p, c=cve, j=just.get(pid[:200])))
    if not cves and not cpes:
        raise Skip("nothing to keep")
    row = {"url": url, "ts": ts, "src": src, "id": tid, "title": title, "pub": pname, "ns": pns.rstrip("/"),
           "rel": rel, "cves": cves[:MAX_CVES], "cpes": cpes[:MAX_CPES], "na": na[:MAX_NA]}
    if len(cves) > MAX_CVES or len(cpes) > MAX_CPES or len(na) > MAX_NA:
        row["trunc"] = True
    # Ligne trop longue : déclarations VEX, puis CPE réduits de moitié tant qu'il le faut.
    while len(_dump(row)) > MAX_LINE:
        if row["na"]:
            row["na"] = row["na"][:len(row["na"]) // 2]
        elif row["cpes"]:
            row["cpes"] = row["cpes"][:len(row["cpes"]) // 2]
        elif row["cves"]:
            row["cves"] = row["cves"][:len(row["cves"]) // 2]
        else:
            raise Invalid("line too long")
        row["trunc"] = True
    return row


def _dump(row):
    return json.dumps(row, separators=(",", ":"), ensure_ascii=True, sort_keys=True)


def read_export(path):
    """Export précédent : {adresse: ligne}. {} si absent ou illisible."""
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
                if isinstance(doc, dict) and isinstance(doc.get("url"), str) and isinstance(doc.get("ts"), str):
                    rows[doc["url"]] = doc
    except (OSError, EOFError, UnicodeDecodeError):
        return {}
    return rows


# --------------------------------------------------------------------------
# Synchronisation
# --------------------------------------------------------------------------

def csaf_sync(ref, options, work, out, prev_dir, fetch, fetch_many, left, today=None, budget=BUDGET_S):
    """fetch(url, dest, limit) → code HTTP (Unreachable si le réseau échoue) ;
    fetch_many([(url, dest)], limit) → {dest: code} ; left() → secondes restantes.
    Écrit out ; retourne les détails."""
    if not safe_url(ref):
        raise Invalid("source must be the https address of an aggregator list")
    extra, skip = options_of(options)
    today = today or datetime.date.today()
    since = (today - datetime.timedelta(days=WINDOW_DAYS)).isoformat()
    started = time.monotonic()
    prev = read_export(os.path.join(prev_dir, EXPORT_FILE) if prev_dir else None)
    # Empreinte des fournisseurs ajoutés et écartés : un changement voulu par
    # l'administrateur peut réduire la base sans être pris pour une panne (check_shrink).
    selection = hashlib.sha256(json.dumps([sorted(extra), sorted(skip)]).encode()).hexdigest()[:16]
    stats = {"providers": 0, "providers_failed": 0, "distributions": 0, "listed": 0, "fetched": 0,
             "reused": 0, "failed": 0, "skipped": 0, "pending": 0, "selection": selection}

    def get_json(url, limit, what):
        dest = os.path.join(work, "get.json")
        try:
            code = fetch(url, dest, limit)
            if code != 200:
                raise Unreachable("%s: HTTP %s" % (what, code))
            return common.load_json_file(dest, limit)
        except (OSError, common.JsonError):
            raise Invalid("%s is not valid JSON" % what)
        finally:
            try:
                os.unlink(dest)
            except FileNotFoundError:
                pass

    def get_text(url, limit, what):
        dest = os.path.join(work, "get.txt")
        try:
            code = fetch(url, dest, limit)
            if code != 200:
                raise Unreachable("%s: HTTP %s" % (what, code))
            with open(dest, "rb") as f:
                return f.read(limit + 1).decode("utf-8", "replace")
        finally:
            try:
                os.unlink(dest)
            except FileNotFoundError:
                pass

    def remaining():
        try:
            return min(left(), budget - (time.monotonic() - started))
        except Exception:
            return 0

    providers = aggregator_providers(get_json(ref, MAX_AGGREGATOR, "aggregator list"))
    providers += [u for u in extra if u not in providers]
    wanted, failed_src = {}, set()
    stats["providers_pending"] = 0
    # Listage borné à la moitié du temps disponible : les fournisseurs suivants gardent
    # leurs documents et seront listés au passage suivant.
    floor = remaining() / 2
    # Point de départ décalé chaque jour : un fournisseur laissé de côté passe en tête ensuite.
    r = today.toordinal() % len(providers)
    providers = providers[r:] + providers[:r]
    for k, src in enumerate(providers):
        stats["providers"] += 1
        if remaining() < floor:
            stats["providers_pending"] += 1
            failed_src.add(src)
            continue
        if k:
            _pause(PAUSE_S)
        try:
            _, dists = provider_distributions(get_json(src, MAX_METADATA, "provider metadata"), skip)
            listed = []
            for kind, durl in dists:
                if kind == "dir":
                    entries = directory_entries(get_text(durl + "changes.csv", MAX_LISTING, "changes.csv"), durl)
                else:
                    entries = rolie_entries(get_json(durl, MAX_LISTING, "ROLIE feed"), durl)
                listed += window(entries, since)
            stats["distributions"] += len(dists)
            for url, ts in listed:
                wanted.setdefault(url, (ts, src))
        except (Invalid, Unreachable, OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError) as e:
            # Fournisseur injoignable ou illisible, quelle que soit la forme de sa réponse :
            # ses documents précédents restent, les autres fournisseurs sont lus.
            stats["providers_failed"] += 1
            failed_src.add(src)
            common.log("csaf: %s: %s" % (host_of(src), str(e)[:200]))
    if stats["providers_failed"] + stats["providers_pending"] == stats["providers"]:
        raise Invalid("no provider could be read")
    stats["listed"] = len(wanted)
    rows, todo = {}, []
    for url, (ts, src) in sorted(wanted.items(), key=lambda x: x[1][0], reverse=True):
        old = prev.get(url)
        if old and old.get("ts") == ts and old.get("src") == src:
            rows[url] = old
            stats["reused"] += 1
        else:
            todo.append((url, ts, src))
    # Documents d'un fournisseur en échec ou pas encore listé : gardés jusqu'au passage
    # suivant, tant qu'ils restent dans la fenêtre.
    for url, old in prev.items():
        if url not in rows and old.get("src") in failed_src and (_day(old.get("ts")) or "") >= since:
            rows[url] = old
    later = todo[MAX_PER_PASS:]
    todo = todo[:MAX_PER_PASS]
    done = 0
    for i in range(0, len(todo), BATCH):
        if remaining() < 60:
            break
        batch = todo[i:i + BATCH]
        items = [(url, os.path.join(work, "d-%d.json" % (i + k))) for k, (url, _, _) in enumerate(batch)]
        codes = fetch_many(items, MAX_DOC)
        for (url, ts, src), (_, dest) in zip(batch, items):
            done += 1
            try:
                if codes.get(dest) != 200:
                    raise Invalid("HTTP %s" % codes.get(dest))
                rows[url] = csaf_record(common.load_json_file(dest, MAX_DOC), url, ts, src)
                stats["fetched"] += 1
            except Skip:
                stats["skipped"] += 1
            except (Invalid, OSError, common.JsonError, AttributeError, TypeError, ValueError):
                stats["failed"] += 1
                if url in prev:
                    rows[url] = prev[url]
            finally:
                try:
                    os.unlink(dest)
                except FileNotFoundError:
                    pass
        if i + BATCH < len(todo):
            _pause(PAUSE_S)
    # Pas encore relus (délai ou limite par passage) : version précédente gardée.
    for url, _, _ in todo[done:] + later:
        stats["pending"] += 1
        if url in prev and url not in rows:
            rows[url] = prev[url]
    written = 0
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for url in sorted(rows):
            line = _dump(rows[url])
            if len(line) > MAX_LINE:
                continue
            w.write((line + "\n").encode("ascii"))
            written += 1
    if not written:
        raise Invalid("no CSAF document could be read")
    return dict(stats, rows=written, publishers=len({r.get("ns") for r in rows.values()}))
