# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Sources de veille de la 1.3.1 (docs/VEILLE.md) : W2, W4 et W7.

Chaque source est un module feed dont le helper télécharge le document complet,
sans jamais citer un composant ni une CVE de nos projets, puis le normalise en
export.jsonl.gz, une ligne par CVE, triée, que la console importe dans
vuln_intel :

- « cvelist-zip » (W2, feed cvelist) : vidage quotidien de CVE.org
  (CVEProject/cvelistV5, archive « AAAA-MM-JJ_all_CVEs_at_midnight.zip »,
  conditions CVE) ; CVSS et CWE de la CNA, SSVC, CVSS et CWE ajoutés par
  l'ADP de la CISA (Vulnrichment, CC0) ;
  {"vuln_id", "state", "cvss", "cvss_version", "cvss_vector", "cvss_by", "cwe",
   "ssvc_exploitation", "ssvc_automatable", "ssvc_impact", "published", "updated"} ;
- « euvd-dumps » (W4, feed euvd) : correspondance CVE → EUVD et vidage KEV
  consolidé de l'ENISA ; {"vuln_id", "euvd_id", "euvd_exploited",
  "euvd_exploited_added", "euvd_sources"} ;
- « exploitdb-csv », « msf-json », « nuclei-cves » (W7, feeds exploitdb,
  metasploit et nuclei-cves) : métadonnées seulement (identifiant, type, date) ;
  aucun code d'exploit n'est téléchargé ni gardé.

Un enregistrement mal formé est ignoré et compté ; un document inutilisable
(type inattendu, aucune ligne valide) est refusé et la base précédente reste
active. Rien n'est exécuté.
"""

import csv
import gzip
import io
import json
import os
import re
import zipfile

from . import common

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}\Z")
EUVD_RE = re.compile(r"EUVD-[0-9]{4}-[0-9]{1,12}\Z")
DAY_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})")
CWE_RE = re.compile(r"CWE-[0-9]{1,6}\Z")
VECTOR_RE = re.compile(r"[A-Za-z0-9:/._()-]{3,200}\Z")
TOKEN_RE = re.compile(r"[a-z0-9_]{1,32}\Z")
MSF_NAME_RE = re.compile(r"[a-z0-9_][a-z0-9_/.-]{0,199}\Z")
NUCLEI_PATH_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}\.ya?ml\Z")
CVE_MEMBER_RE = re.compile(r"(?:\A|/)cves/[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,12})\.json\Z")
BASELINE_RE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})_all_CVEs_at_midnight\.zip(?:\.zip)?\Z")
RELEASES_REF_RE = re.compile(r"https://([A-Za-z0-9.-]+(?::[0-9]{1,5})?)/repos/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/releases(?:/latest|\?per_page=[0-9]{1,3})?\Z")

MAX_RECORD = 4 << 20
MAX_RECORDS = 1_000_000
MAX_INNER_ZIP = 2 << 30
# Somme des tailles décompressées déclarées des enregistrements lus (zipfile ne
# lit jamais au-delà de la taille déclarée d'un membre) : borne la décompression.
MAX_INFLATED = 16 << 30
EDB_ID_RE = re.compile(r"[0-9]{1,9}")  # ASCII seulement (str.isdigit accepte « ² »)
MAX_LINE = 4000
CHECK_EVERY = 1000
MAX_CWE = 5
MAX_LIST = 5
MAX_ROWS = 2_000_000
SSVC_VALUES = {
    "exploitation": {"none", "poc", "active"},
    "automatable": {"yes", "no"},
    "technical impact": {"partial", "total"},
}
SSVC_KEYS = {"exploitation": "ssvc_exploitation", "automatable": "ssvc_automatable",
             "technical impact": "ssvc_impact"}
# Ordre de préférence des métriques CVSS d'un conteneur (la plus récente d'abord).
CVSS_KEYS = (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0"))
MSF_TYPES = {"exploit", "auxiliary", "post"}
MSF_RANKS = {0, 100, 200, 300, 400, 500, 600}


class Invalid(Exception):
    pass


def _day(v):
    """Date AAAA-MM-JJ au début d'une chaîne (horodatage ISO compris), ou None."""
    if not isinstance(v, str):
        return None
    m = DAY_RE.match(v.strip())
    if not m:
        return None
    import datetime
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


def write_rows(out, rows):
    """rows : {vuln_id: dict} → out (jsonl.gz trié, ASCII, une ligne par CVE)."""
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for vid in sorted(rows):
            line = json.dumps(dict(rows[vid], vuln_id=vid), separators=(",", ":"), ensure_ascii=True,
                              sort_keys=True)
            if len(line) > MAX_LINE:
                raise Invalid("%s: line too long" % vid)
            w.write((line + "\n").encode("ascii"))


# --------------------------------------------------------------------------
# W2 : CVE List V5 (CVE.org) et Vulnrichment (CISA ADP)
# --------------------------------------------------------------------------

def release_prefix(ref):
    """Préfixe des liens de téléchargement attendus pour la source ref (API GitHub des
    releases) : https://github.com/<owner>/<repo>/releases/download/, ou le même
    chemin sur l'hôte de ref (miroir ou banc d'essai) ; None si ref ne convient pas."""
    m = RELEASES_REF_RE.match(ref or "")
    if not m:
        return None
    return m.group(1), "/%s/%s/releases/download/" % (m.group(2), m.group(3))


def pick_baseline(doc, ref):
    """Document des releases (liste, ou une release) → (url, jour) du vidage complet le
    plus récent. Invalid si aucun ne convient."""
    expected = release_prefix(ref)
    if expected is None:
        raise Invalid("source is not a release list of the GitHub API")
    ref_host, path = expected
    releases = doc if isinstance(doc, list) else [doc]
    best = None
    for rel in releases[:100]:
        if not isinstance(rel, dict) or rel.get("draft") is True:
            continue
        assets = rel.get("assets")
        if not isinstance(assets, list):
            continue
        for a in assets[:50]:
            if not isinstance(a, dict):
                continue
            name, url = a.get("name"), a.get("browser_download_url")
            m = BASELINE_RE.match(name) if isinstance(name, str) else None
            if not m or not isinstance(url, str) or len(url) > 1000 or not url.endswith("/" + name):
                continue
            ok = any(url.startswith("https://%s%s" % (host, path)) for host in ("github.com", ref_host))
            if not ok or not _day(m.group(1)):
                continue
            if best is None or m.group(1) > best[1]:
                best = (url, m.group(1))
    if best is None:
        raise Invalid("no complete CVE list in the latest releases")
    return best


def _metric_cvss(metrics):
    """Meilleure note CVSS d'une liste « metrics » : (score, version, vecteur) ou None."""
    if not isinstance(metrics, list):
        return None
    found = {}
    for item in metrics[:20]:
        if not isinstance(item, dict):
            continue
        for key, version in CVSS_KEYS:
            c = item.get(key)
            if not isinstance(c, dict):
                continue
            score = c.get("baseScore")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                continue
            vector = c.get("vectorString")
            found.setdefault(version, (round(float(score), 1), version,
                                       vector if isinstance(vector, str) and VECTOR_RE.match(vector) else None))
    for _, version in CVSS_KEYS:
        if version in found:
            return found[version]
    return None


def _metric_ssvc(metrics):
    out = {}
    if not isinstance(metrics, list):
        return out
    for item in metrics[:20]:
        other = item.get("other") if isinstance(item, dict) else None
        if not isinstance(other, dict) or other.get("type") != "ssvc":
            continue
        content = other.get("content")
        options = content.get("options") if isinstance(content, dict) else None
        if not isinstance(options, list):
            continue
        for opt in options[:10]:
            if not isinstance(opt, dict):
                continue
            for k, v in opt.items():
                key = k.strip().lower() if isinstance(k, str) else None
                if key in SSVC_VALUES and isinstance(v, str) and v.strip().lower() in SSVC_VALUES[key]:
                    out[SSVC_KEYS[key]] = v.strip().lower()
    return out


def _cwes(problem_types):
    out = []
    if not isinstance(problem_types, list):
        return out
    for pt in problem_types[:20]:
        descs = pt.get("descriptions") if isinstance(pt, dict) else None
        if not isinstance(descs, list):
            continue
        for d in descs[:20]:
            cwe = d.get("cweId") if isinstance(d, dict) else None
            if isinstance(cwe, str) and CWE_RE.match(cwe.strip()) and cwe.strip() not in out:
                out.append(cwe.strip())
    return out[:MAX_CWE]


def cve_record(doc, expected_id):
    """Enregistrement CVE JSON 5.x → (vuln_id, ligne) ; Invalid si inutilisable."""
    if not isinstance(doc, dict) or doc.get("dataType") != "CVE_RECORD":
        raise Invalid("not a CVE record")
    meta = doc.get("cveMetadata")
    if not isinstance(meta, dict):
        raise Invalid("no cveMetadata")
    vid = _cve(meta.get("cveId"))
    if vid is None or vid != expected_id:
        raise Invalid("identifier does not match the file name")
    state = meta.get("state")
    if state == "REJECTED":
        updated = _day(meta.get("dateUpdated"))
        return vid, {"state": "rejected", **({"updated": updated} if updated else {})}
    if state != "PUBLISHED":
        raise Invalid("unknown state")
    containers = doc.get("containers")
    if not isinstance(containers, dict) or not isinstance(containers.get("cna"), dict):
        raise Invalid("no CNA container")
    cna = containers["cna"]
    adps = [a for a in (containers.get("adp") or [])[:20] if isinstance(a, dict)] \
        if isinstance(containers.get("adp"), list) else []
    row = {"state": "published", "published": _day(meta.get("datePublished")),
           "updated": _day(meta.get("dateUpdated"))}
    cvss = _metric_cvss(cna.get("metrics"))
    by = "cna"
    if cvss is None:
        for a in adps:
            cvss = _metric_cvss(a.get("metrics"))
            if cvss:
                by = "adp"
                break
    if cvss:
        row.update(cvss=cvss[0], cvss_version=cvss[1], cvss_vector=cvss[2], cvss_by=by)
    cwes = _cwes(cna.get("problemTypes"))
    for a in adps:
        for c in _cwes(a.get("problemTypes")):
            if c not in cwes:
                cwes.append(c)
    if cwes:
        row["cwe"] = cwes[:MAX_CWE]
    for a in adps:
        row.update(_metric_ssvc(a.get("metrics")))
    return vid, {k: v for k, v in row.items() if v is not None}


def _inner_zip(path, work):
    """Archive « .zip.zip » : un seul membre .zip, extrait dans work (borné)."""
    with zipfile.ZipFile(path) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) != 1 or not infos[0].filename.endswith(".zip"):
            return None
        if infos[0].file_size > MAX_INNER_ZIP:
            raise Invalid("inner archive too large")
        dest = os.path.join(work, "inner.zip")
        total = 0
        with z.open(infos[0]) as src, open(dest, "wb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_INNER_ZIP:
                    raise Invalid("inner archive too large")
                dst.write(chunk)
    return dest


def parse_cvelist_zip(path, out, work, check=None):
    """Vidage CVE (zip, éventuellement imbriqué) → out ; retourne les détails.
    check : appelé tous les CHECK_EVERY membres (délai), lève pour arrêter."""
    inner = _inner_zip(path, work)
    if inner:
        os.unlink(path)
        path = inner
    rows = {}
    published = rejected = skipped = 0
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        if len(infos) > MAX_RECORDS:
            raise Invalid("too many entries")
        if sum(i.file_size for i in infos if i.file_size <= MAX_RECORD and CVE_MEMBER_RE.search(i.filename)) > MAX_INFLATED:
            raise Invalid("archive inflates too much")
        for n, info in enumerate(infos):
            if check and n % CHECK_EVERY == 0:
                check()
            m = CVE_MEMBER_RE.search(info.filename)
            if not m or info.is_dir():
                continue
            if info.file_size > MAX_RECORD:
                skipped += 1
                continue
            try:
                with z.open(info) as f:
                    data = f.read(MAX_RECORD + 1)
                if len(data) > MAX_RECORD:
                    raise Invalid("record too large")
                vid, row = cve_record(common.loads_strict(data), m.group(1))
            except (Invalid, common.JsonError, zipfile.BadZipFile, OSError, EOFError, TypeError,
                    AttributeError, ValueError, KeyError):
                skipped += 1
                continue
            # Ligne déjà sérialisée : quelques centaines d'octets par CVE en mémoire.
            line = json.dumps(dict(row, vuln_id=vid), separators=(",", ":"), ensure_ascii=True, sort_keys=True)
            if vid in rows or len(line) > MAX_LINE:
                skipped += 1
                continue
            if row["state"] == "rejected":
                rejected += 1
            else:
                published += 1
            rows[vid] = line
    if not published:
        raise Invalid("no published CVE record")
    with gzip.GzipFile(out, "wb", mtime=0) as w:
        for vid in sorted(rows):
            w.write((rows[vid] + "\n").encode("ascii"))
    return {"rows": len(rows), "published": published, "rejected": rejected, "skipped": skipped}


# --------------------------------------------------------------------------
# W4 : EUVD (ENISA)
# --------------------------------------------------------------------------

def _csv_rows(path, limit_bytes):
    with open(path, "rb") as f:
        data = f.read(limit_bytes + 1)
    if len(data) > limit_bytes:
        raise Invalid("file too large")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Invalid("not UTF-8")
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = next(reader)
    except StopIteration:
        raise Invalid("empty file")
    except csv.Error:
        raise Invalid("unreadable CSV")
    return [h.strip().lower() for h in header], reader


def parse_euvd(mapping_path, kev_path, out, limit_bytes):
    """Correspondance CVE → EUVD (CSV) et vidage KEV consolidé (JSON) → out."""
    header, reader = _csv_rows(mapping_path, limit_bytes)
    if "euvd_id" not in header or "cve_id" not in header:
        raise Invalid("mapping has no euvd_id and cve_id columns")
    ie, ic = header.index("euvd_id"), header.index("cve_id")
    rows, skipped, mapped = {}, 0, 0
    try:
        for cols in reader:
            if not cols:
                continue
            if len(cols) != len(header):
                skipped += 1
                continue
            euvd, cve = cols[ie].strip().upper(), _cve(cols[ic])
            if not cve or not EUVD_RE.match(euvd):
                skipped += 1
                continue
            row = rows.setdefault(cve, {})
            # Plusieurs EUVD pour une CVE : le plus ancien numéro est gardé (stable).
            if "euvd_id" not in row or _euvd_key(euvd) < _euvd_key(row["euvd_id"]):
                if "euvd_id" not in row:
                    mapped += 1
                row["euvd_id"] = euvd
            if len(rows) > MAX_ROWS:
                raise Invalid("too many rows")
    except csv.Error:
        raise Invalid("unreadable CSV")
    try:
        doc = common.load_json_file(kev_path, limit_bytes)
    except (OSError, common.JsonError):
        raise Invalid("KEV dump is not valid JSON")
    items = doc
    if isinstance(doc, dict):
        items = next((doc[k] for k in ("items", "vulnerabilities", "data", "kev") if isinstance(doc.get(k), list)), None)
    if not isinstance(items, list):
        raise Invalid("KEV dump has no list")
    exploited = 0
    for it in items:
        if not isinstance(it, dict):
            skipped += 1
            continue
        cve = _cve(it.get("cveId"))
        if not cve:
            skipped += 1
            continue
        row = rows.setdefault(cve, {})
        if not row.get("euvd_exploited"):
            exploited += 1
        row["euvd_exploited"] = True
        added = _day(it.get("dateAdded"))
        if added and (not row.get("euvd_exploited_added") or added < row["euvd_exploited_added"]):
            row["euvd_exploited_added"] = added
        euvd = it.get("euvdId")
        if isinstance(euvd, str) and EUVD_RE.match(euvd.strip().upper()) and "euvd_id" not in row:
            row["euvd_id"] = euvd.strip().upper()
            mapped += 1
        sources = it.get("sources")
        if isinstance(sources, list):
            kept = sorted({s.strip().lower() for s in sources[:10] if isinstance(s, str) and TOKEN_RE.match(s.strip().lower())})
            row["euvd_sources"] = sorted(set(row.get("euvd_sources", [])) | set(kept))[:MAX_LIST]
    if not mapped:
        raise Invalid("no EUVD identifier")
    write_rows(out, rows)
    return {"rows": len(rows), "mapped": mapped, "exploited": exploited, "skipped": skipped}


def _euvd_key(euvd):
    _, year, num = euvd.split("-")
    return (int(year), int(num))


# --------------------------------------------------------------------------
# W7 : maturité d'exploitation (métadonnées seulement)
# --------------------------------------------------------------------------

def parse_exploitdb(path, out, limit_bytes):
    """files_exploits.csv d'Exploit-DB → {edb, edb_verified, edb_first, edb_ids, edb_types}."""
    header, reader = _csv_rows(path, limit_bytes)
    need = ("id", "codes", "verified", "date_published", "type")
    if not all(h in header for h in need):
        raise Invalid("Exploit-DB index lacks columns %s" % ", ".join(need))
    idx = {h: header.index(h) for h in need}
    agg, skipped, entries = {}, 0, 0
    try:
        for cols in reader:
            if not cols:
                continue
            if len(cols) != len(header):
                skipped += 1
                continue
            edb = cols[idx["id"]].strip()
            if not EDB_ID_RE.fullmatch(edb):
                skipped += 1
                continue
            entries += 1
            cves = {c for c in (_cve(x) for x in cols[idx["codes"]].split(";")) if c}
            kind = cols[idx["type"]].strip().lower()
            day = _day(cols[idx["date_published"]])
            for cve in cves:
                a = agg.setdefault(cve, {"edb": 0, "edb_verified": 0, "ids": set(), "types": set(), "first": None})
                a["edb"] += 1
                if cols[idx["verified"]].strip() == "1":
                    a["edb_verified"] += 1
                a["ids"].add(int(edb))
                if TOKEN_RE.match(kind):
                    a["types"].add(kind)
                if day and (a["first"] is None or day < a["first"]):
                    a["first"] = day
            if len(agg) > MAX_ROWS:
                raise Invalid("too many rows")
    except csv.Error:
        raise Invalid("unreadable CSV")
    if not agg:
        raise Invalid("no exploit linked to a CVE")
    rows = {}
    for cve, a in agg.items():
        rows[cve] = {"edb": a["edb"], "edb_verified": a["edb_verified"],
                     "edb_ids": sorted(a["ids"])[:MAX_LIST], "edb_types": sorted(a["types"])[:MAX_LIST]}
        if a["first"]:
            rows[cve]["edb_first"] = a["first"]
    write_rows(out, rows)
    return {"rows": len(rows), "entries": entries, "skipped": skipped}


def parse_metasploit(path, out, limit_bytes):
    """modules_metadata_base.json de Metasploit → {msf_exploit, msf_other, msf_rank, msf_modules}."""
    try:
        doc = common.load_json_file(path, limit_bytes)
    except (OSError, common.JsonError):
        raise Invalid("Metasploit metadata is not valid JSON")
    if not isinstance(doc, dict):
        raise Invalid("Metasploit metadata is not an object")
    agg, skipped, modules = {}, 0, 0
    for mod in doc.values():
        if not isinstance(mod, dict):
            skipped += 1
            continue
        kind, name, refs = mod.get("type"), mod.get("fullname"), mod.get("references")
        if kind not in MSF_TYPES:
            continue
        if not isinstance(name, str) or not MSF_NAME_RE.match(name) or not isinstance(refs, list):
            skipped += 1
            continue
        modules += 1
        rank = mod.get("rank")
        rank = rank if isinstance(rank, int) and not isinstance(rank, bool) and rank in MSF_RANKS else None
        for cve in {c for c in (_cve(r) for r in refs[:200]) if c}:
            a = agg.setdefault(cve, {"msf_exploit": 0, "msf_other": 0, "rank": None, "names": set()})
            if kind == "exploit":
                a["msf_exploit"] += 1
                if rank is not None and (a["rank"] is None or rank > a["rank"]):
                    a["rank"] = rank
            else:
                a["msf_other"] += 1
            a["names"].add(name)
        if len(agg) > MAX_ROWS:
            raise Invalid("too many rows")
    if not agg:
        raise Invalid("no module linked to a CVE")
    rows = {}
    for cve, a in agg.items():
        rows[cve] = {"msf_exploit": a["msf_exploit"], "msf_other": a["msf_other"],
                     "msf_modules": sorted(a["names"])[:MAX_LIST]}
        if a["rank"] is not None:
            rows[cve]["msf_rank"] = a["rank"]
    write_rows(out, rows)
    return {"rows": len(rows), "modules": modules, "skipped": skipped}


def parse_nuclei(path, out, limit_bytes):
    """cves.json de nuclei-templates (une ligne JSON par modèle, ou une liste) →
    {nuclei, nuclei_templates}."""
    with open(path, "rb") as f:
        data = f.read(limit_bytes + 1)
    if len(data) > limit_bytes:
        raise Invalid("file too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("not UTF-8")
    stripped = text.lstrip()
    items = []
    if stripped.startswith("["):
        try:
            doc = common.loads_strict(stripped)
        except common.JsonError:
            raise Invalid("not valid JSON")
        if not isinstance(doc, list):
            raise Invalid("not a list")
        items = doc
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(common.loads_strict(line) if len(line) <= 65536 else None)
            except common.JsonError:
                items.append(None)
    agg, skipped = {}, 0
    for it in items:
        cve = _cve(it.get("ID")) if isinstance(it, dict) else None
        if not cve:
            skipped += 1
            continue
        a = agg.setdefault(cve, {"n": 0, "paths": set()})
        a["n"] += 1
        p = it.get("file_path")
        if isinstance(p, str) and NUCLEI_PATH_RE.match(p) and ".." not in p:
            a["paths"].add(p)
        if len(agg) > MAX_ROWS:
            raise Invalid("too many rows")
    if not agg:
        raise Invalid("no template linked to a CVE")
    rows = {cve: {"nuclei": a["n"], "nuclei_templates": sorted(a["paths"])[:MAX_LIST]} for cve, a in agg.items()}
    write_rows(out, rows)
    return {"rows": len(rows), "templates": sum(a["n"] for a in agg.values()), "skipped": skipped}
