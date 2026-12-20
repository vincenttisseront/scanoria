# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Dates de publication des versions de paquets (H5, quarantaine).

Demande « package-dates » : un lot d'au plus 2 000 purl. Pour chacun, le
helper interroge le registre public de son écosystème en HTTPS (npm, PyPI,
crates.io, proxy Go, Maven Central, RubyGems, NuGet, Packagist) et rend
{"dates": {purl: "AAAA-MM-JJTHH:MM:SSZ" | null}}.

Le helper ne fait confiance à rien :
- chaque purl est analysé strictement (type connu, nom et version au jeu de
  caractères borné) ; un purl hostile ou d'un écosystème inconnu donne null ;
- l'URL est construite ici, composants encodés, vers un hôte fixe par
  écosystème ; aucune redirection n'est suivie (une réponse 3xx donne null) ;
- curl : HTTPS seul, certificat vérifié, taille et délai bornés, proxy de
  /etc/environment s'il existe ; la réponse est lue en JSON strict et seule
  une date bien formée en est retenue ;
- cache root /var/lib/scanoria/cache/package-dates : une date trouvée est
  définitive (une version publiée ne change pas de date), une absence est
  gardée un jour (404 ou réponse inexploitable), une erreur réseau ou une
  erreur passagère du registre (429, 5xx) jamais.
Sans Internet, tout est null : la demande réussit quand même (la console le
signale dans la couverture, G15). Durée bornée : ce qui n'a pas été cherché à
l'échéance, ou en erreur passagère, reste null et compté dans « unfinished » :
la console redépose une demande pour ces purl (deux fois au plus).

1.3.5 (W9) : avec « signals », la même réponse du registre donne aussi les
signaux de la version, rendus dans {"signals": {purl: {...} | null}} :
- yanked : version retirée (PyPI, crates.io, version npm dépubliée, NuGet non listée) ;
- deprecated : paquet ou version déprécié (npm, Packagist « abandoned », statut PyPI) ;
- publisher_changed : version npm publiée par un compte absent des cinq versions
  précédentes (sauf publication de confiance par OIDC) ;
- provenance_lost : version npm sans attestation de provenance alors que la
  précédente en avait une ;
- archived : dépôt GitHub archivé (API publique sans jeton, 40 dépôts au plus par
  demande, arrêt au premier refus de débit) ou projet PyPI archivé ;
- quarantined : projet PyPI en quarantaine (statut PEP 792 de l'index simple) ;
- repo : dépôt github.com déclaré par le registre (« github.com/propriétaire/nom »).
Les signaux sont gardés 7 jours en cache (une version peut être retirée ou
dépréciée après coup), l'état d'un dépôt aussi. Aucune autre requête que celles
des registres et du dépôt déclaré par le registre n'est faite.

1.3.8 (paquets obsolètes) : avec « latest » = N, pour les N premiers purl de
la liste (la console y met les dépendances directes), rend aussi la dernière version stable publiée de leur
paquet, {"latest": {purl: {"version": v, "published": date | null} | null}} :
lue dans la réponse déjà reçue (npm, RubyGems, Packagist), sinon par une
requête de plus au même registre et par paquet (PyPI, crates.io, proxy Go,
Maven Central, NuGet). Gardée un jour en cache. Une version de préversion
(alpha, bêta, rc…) n'est jamais retenue comme dernière version.
"""

import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.parse

from . import advisoryfeeds, common, feeds

CACHE = common.VARLIB + "/cache/package-dates"
MAX_PURLS = 2000
MAX_DOC = {"npm": 32 << 20}          # document complet d'un paquet npm (toutes les versions)
DEFAULT_MAX_DOC = 4 << 20
REQUEST_TIMEOUT = 20
BUDGET_S = 300                       # durée maximale d'une demande
WORKERS = 6
NEGATIVE_TTL = 86400
OFFLINE_AFTER = 3                    # erreurs réseau consécutives avant de conclure « hors ligne »
NETWORK_REASONS = ("proxy unreachable", "host name does not resolve", "connection refused or unreachable",
                   "timed out", "TLS handshake failed")

SIGNALS_TTL = 7 * 86400              # signaux d'une version : relus chaque semaine
MAX_REPO_LOOKUPS = 40                # API GitHub sans jeton : 60 requêtes par heure
PREVIOUS_VERSIONS = 5                # versions précédentes comparées (éditeur npm)
SIGNAL_KEYS = ("yanked", "deprecated", "publisher_changed", "provenance_lost", "archived", "quarantined")
MAX_SIMPLE_DOC = 16 << 20            # index simple PyPI (tous les fichiers du projet)
OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z")
REPO_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")
GITHUB_URL_RES = (
    re.compile(r"(?:git\+)?(?:https?|git|ssh)://(?:[^@/\s]{1,100}@)?(?:www\.)?github\.com(?::[0-9]{1,5})?/([^/?#\s]{1,100})/([^/?#\s]{1,110})"),
    re.compile(r"git@github\.com:([^/?#\s]{1,100})/([^/?#\s]{1,110})"),
    re.compile(r"github:([^/?#\s]{1,100})/([^/?#\s]{1,110})\Z"),
)
NPM_SHORT_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})\Z")
PYPI_STATUSES = ("active", "archived", "quarantined", "deprecated")
LATEST_TTL = 86400                   # dernière version d'un paquet : relue chaque jour
MAX_LATEST_DOC = 32 << 20            # document complet d'un projet PyPI ou d'un crate
LATEST_IN_DOC = ("npm", "gem", "composer")
PRERELEASE_RE = re.compile(r"(?i)(?:^|[0-9.+_~-])(?:alpha|beta|rc|cr|pre|preview|snapshot|dev|nightly|canary|insiders|ea|milestone|m(?=[0-9])|a(?=[0-9])|b(?=[0-9]))")

PURL_RE = re.compile(r"pkg:([a-z][a-z0-9.+-]{0,31})/([^?#@]{1,512})@([^?#@]{1,256})(?:\?[^#]{0,512})?(?:#.{0,256})?\Z")
NAME_PART_RE = re.compile(r"[A-Za-z0-9._~!$*+,;=:@ -]{1,214}\Z")
VERSION_RE = re.compile(r"[A-Za-z0-9.+_~:!-]{1,128}\Z")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:?[0-9]{2})?\Z")

REGISTRIES = {
    "npm": "https://registry.npmjs.org",
    "pypi": "https://pypi.org",
    "cargo": "https://crates.io",
    "golang": "https://proxy.golang.org",
    "maven": "https://search.maven.org",
    "gem": "https://rubygems.org",
    "nuget": "https://api.nuget.org",
    "composer": "https://repo.packagist.org",
}


# Autres hôtes lus pour les signaux (W9) : état du dépôt déclaré, statut PyPI.
AUX = {"github": "https://api.github.com", "pypi-simple": "https://pypi.org"}


def _base(kind):
    # Mode test seulement : tous les registres sont servis par un faux serveur local.
    if common.TEST_ROOT and os.environ.get("SCANORIA_TEST_PKGDATES_BASE"):
        return os.environ["SCANORIA_TEST_PKGDATES_BASE"].rstrip("/") + "/" + kind
    return REGISTRIES[kind] if kind in REGISTRIES else AUX[kind]


def _q(s):
    return urllib.parse.quote(s, safe="")


def parse_purl(purl):
    """(type, [segments du nom], version) ou None si le purl n'est pas sûr."""
    if not isinstance(purl, str) or len(purl) > 1024:
        return None
    m = PURL_RE.match(purl)
    if not m:
        return None
    kind, path, version = m.group(1), m.group(2), m.group(3)
    if kind not in REGISTRIES:
        return None
    try:
        parts = [urllib.parse.unquote(x, errors="strict") for x in path.split("/")]
        version = urllib.parse.unquote(version, errors="strict")
    except UnicodeDecodeError:
        return None
    if not parts or len(parts) > 8 or any(not NAME_PART_RE.match(x) or x in (".", "..") for x in parts):
        return None
    if not VERSION_RE.match(version) or version in (".", ".."):
        return None
    if kind in ("npm", "maven", "composer") and len(parts) > 2:
        return None
    if kind in ("pypi", "cargo", "gem", "nuget") and len(parts) != 1:
        return None
    if kind in ("maven", "composer") and len(parts) != 2:
        return None
    return kind, parts, version


def _go_escape(path):
    """Encodage des chemins de module du proxy Go : majuscule → « ! » + minuscule."""
    return "".join("!" + c.lower() if "A" <= c <= "Z" else c for c in path)


def lookup_url(kind, parts, version):
    b = _base(kind)
    if kind == "npm":
        name = "/".join(parts)
        return b + "/" + (_q(name) if name.startswith("@") else _q(parts[0]))
    if kind == "pypi":
        return "%s/pypi/%s/%s/json" % (b, _q(parts[0]), _q(version))
    if kind == "cargo":
        return "%s/api/v1/crates/%s/%s" % (b, _q(parts[0]), _q(version))
    if kind == "golang":
        mod = "/".join(_q(_go_escape(p)) for p in parts)
        return "%s/%s/@v/%s.info" % (b, mod, _q(_go_escape(version)))
    if kind == "maven":
        q = 'g:"%s" AND a:"%s" AND v:"%s"' % (parts[0], parts[1], version)
        return "%s/solrsearch/select?q=%s&rows=1&wt=json" % (b, _q(q))
    if kind == "gem":
        return "%s/api/v1/versions/%s.json" % (b, _q(parts[0]))
    if kind == "nuget":
        return "%s/v3/registration5-semver1/%s/%s.json" % (b, _q(parts[0].lower()), _q(version.lower()))
    if kind == "composer":
        return "%s/p2/%s/%s.json" % (b, _q(parts[0].lower()), _q(parts[1].lower()))
    return None


def norm_date(value):
    """Date ISO 8601 → « AAAA-MM-JJTHH:MM:SSZ » (UTC), ou None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 4e12:
        d = datetime.datetime.fromtimestamp(value / 1000, tz=datetime.timezone.utc)   # Maven : millisecondes
    elif isinstance(value, str) and len(value) <= 40 and DATE_RE.match(value):
        v = value.replace("Z", "+00:00")
        if re.search(r"[+-][0-9]{4}\Z", v):
            v = v[:-2] + ":" + v[-2:]
        v = re.sub(r"(\.[0-9]{6})[0-9]+", r"\1", v)
        try:
            d = datetime.datetime.fromisoformat(v)
        except ValueError:
            return None
        if d.tzinfo is None:
            d = d.replace(tzinfo=datetime.timezone.utc)
    else:
        return None
    if not 1990 <= d.year <= 2100:
        return None
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract(kind, parts, version, doc):
    """Date de publication tirée de la réponse du registre (JSON déjà lu), ou None."""
    if not isinstance(doc, (dict, list)):
        return None
    if kind == "npm":
        t = doc.get("time") if isinstance(doc, dict) else None
        return norm_date(t.get(version)) if isinstance(t, dict) else None
    if kind == "pypi":
        urls = doc.get("urls") if isinstance(doc, dict) else None
        dates = [norm_date(u.get("upload_time_iso_8601")) for u in urls or [] if isinstance(u, dict)]
        dates = [d for d in dates if d]
        return min(dates) if dates else None
    if kind == "cargo":
        v = doc.get("version") if isinstance(doc, dict) else None
        return norm_date(v.get("created_at")) if isinstance(v, dict) and v.get("num") == version else None
    if kind == "golang":
        return norm_date(doc.get("Time")) if isinstance(doc, dict) and doc.get("Version") == version else None
    if kind == "maven":
        docs = (doc.get("response") or {}).get("docs") if isinstance(doc, dict) else None
        if isinstance(docs, list) and docs and isinstance(docs[0], dict) and docs[0].get("v") == version:
            return norm_date(docs[0].get("timestamp"))
        return None
    if kind == "gem":
        for v in doc if isinstance(doc, list) else []:
            if isinstance(v, dict) and v.get("number") == version and v.get("platform") in (None, "ruby"):
                return norm_date(v.get("created_at"))
        return None
    if kind == "nuget":
        return norm_date(doc.get("published")) if isinstance(doc, dict) else None
    if kind == "composer":
        pk = (doc.get("packages") or {}).get("/".join(parts).lower()) if isinstance(doc, dict) else None
        for v in pk if isinstance(pk, list) else []:
            if isinstance(v, dict) and v.get("version") in (version, "v" + version):
                return norm_date(v.get("time"))
        return None
    return None


# --------------------------------------------------------------------------
# Signaux des registres (W9)
# --------------------------------------------------------------------------

def _text(v, limit):
    return advisoryfeeds._text(v, limit)


def github_repo(url, npm_short=False):
    """« github.com/propriétaire/nom » (minuscules) d'une URL de dépôt, ou None."""
    if not isinstance(url, str) or not 0 < len(url) <= 500:
        return None
    u = url.strip()
    m = None
    for r in GITHUB_URL_RES:
        m = r.match(u)
        if m:
            break
    if m is None and npm_short:
        m = NPM_SHORT_RE.match(u)
    if m is None:
        return None
    owner, name = m.group(1), m.group(2)
    if name.endswith(".git"):
        name = name[:-4]
    if not OWNER_RE.match(owner) or not REPO_NAME_RE.match(name) or name in (".", ".."):
        return None
    return "github.com/%s/%s" % (owner.lower(), name.lower())


def _npm_repo(*objs):
    for o in objs:
        r = o.get("repository") if isinstance(o, dict) else None
        url = r.get("url") if isinstance(r, dict) else r
        repo = github_repo(url, npm_short=True)
        if repo:
            return repo
    return None


def _npm_publisher(v):
    u = v.get("_npmUser") if isinstance(v, dict) else None
    name = u.get("name") if isinstance(u, dict) else None
    if not isinstance(name, str) or not 0 < len(name) <= 214:
        return None, False
    return _text(name, 100), isinstance(u.get("trustedPublisher"), dict)


def _npm_attested(v):
    d = v.get("dist") if isinstance(v, dict) else None
    return isinstance(d, dict) and isinstance(d.get("attestations"), dict)


def _npm_signals(doc, version):
    sig = {}
    vs = doc.get("versions")
    vs = vs if isinstance(vs, dict) else {}
    t = doc.get("time")
    t = t if isinstance(t, dict) else {}
    v = vs.get(version)
    if not isinstance(v, dict):
        # Version (ou paquet entier) dépubliée : « time » la garde, « versions » non.
        if version in t or isinstance(t.get("unpublished"), dict):
            sig["yanked"] = {"reason": "unpublished"}
        return sig, _npm_repo(doc)
    dep = v.get("deprecated")
    if isinstance(dep, str) and dep.strip():
        sig["deprecated"] = {"message": _text(dep, 300) or "deprecated"}
    mine = norm_date(t.get(version))
    if mine:
        older = []
        for k in list(vs)[:20000]:
            d = norm_date(t.get(k)) if k != version else None
            if d and d < mine:
                older.append((d, k))
        older.sort(reverse=True)
        older = older[:PREVIOUS_VERSIONS]
        current, trusted = _npm_publisher(v)
        previous = [p for p in (_npm_publisher(vs.get(k))[0] for _, k in older) if p]
        if current and previous and not trusted and current not in previous:
            sig["publisher_changed"] = {"from": previous[0], "to": current}
        if older and _npm_attested(vs.get(older[0][1])) and not _npm_attested(v):
            sig["provenance_lost"] = {"previous": _text(older[0][1], 128)}
    return sig, _npm_repo(v, doc)


def _pypi_repo(info):
    urls = info.get("project_urls") if isinstance(info, dict) else None
    urls = urls if isinstance(urls, dict) else {}
    ranked = sorted(urls.items(), key=lambda kv: (0 if str(kv[0]).strip().lower() in
                                                  ("source", "source code", "repository", "code", "github") else 1))
    for _, url in ranked[:50]:
        repo = github_repo(url)
        if repo:
            return repo
    return github_repo(info.get("home_page")) if isinstance(info, dict) else None


def signals_of(kind, parts, version, doc):
    """(signaux, dépôt) tirés de la réponse du registre ; (None, None) si la réponse manque.

    Une réponse de forme inattendue ne donne aucun signal, jamais une erreur."""
    if not isinstance(doc, (dict, list)):
        return None, None
    sig, repo = {}, None
    try:
        if kind == "npm" and isinstance(doc, dict):
            sig, repo = _npm_signals(doc, version)
        elif kind == "pypi" and isinstance(doc, dict):
            info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
            urls = [u for u in doc.get("urls") or [] if isinstance(u, dict)] if isinstance(doc.get("urls"), list) else []
            if info.get("yanked") is True or (urls and all(u.get("yanked") is True for u in urls)):
                reason = _text(info.get("yanked_reason"), 300)
                sig["yanked"] = {"reason": reason} if reason else {}
            repo = _pypi_repo(info)
        elif kind == "cargo" and isinstance(doc, dict):
            v = doc.get("version")
            if isinstance(v, dict) and v.get("num") == version:
                if v.get("yanked") is True:
                    reason = _text(v.get("yank_message"), 300)
                    sig["yanked"] = {"reason": reason} if reason else {}
                repo = github_repo(v.get("repository"))
        elif kind == "golang":
            if len(parts) >= 3 and parts[0] == "github.com":
                repo = github_repo("https://github.com/%s/%s" % (parts[1], parts[2]))
        elif kind == "nuget" and isinstance(doc, dict):
            if doc.get("listed") is False:
                sig["yanked"] = {"reason": "unlisted"}
        elif kind == "composer" and isinstance(doc, dict):
            pk = (doc.get("packages") or {}).get("/".join(parts).lower()) if isinstance(doc.get("packages"), dict) else None
            for v in pk if isinstance(pk, list) else []:
                if isinstance(v, dict) and v.get("version") in (version, "v" + version):
                    ab = v.get("abandoned")
                    if ab is True or (isinstance(ab, str) and ab.strip()):
                        sig["deprecated"] = {"message": "abandoned"}
                        if isinstance(ab, str) and _text(ab, 200):
                            sig["deprecated"]["replacement"] = _text(ab, 200)
                    src = v.get("source")
                    repo = github_repo(src.get("url")) if isinstance(src, dict) else None
                    break
    except (TypeError, ValueError, AttributeError, KeyError, RecursionError):
        return {}, None
    return sig, repo


def valid_signals(sig):
    """Signaux bien formés (cache relu, sortie) : clés connues, valeurs objets de textes courts."""
    if not isinstance(sig, dict):
        return None
    out = {}
    for k in SIGNAL_KEYS:
        v = sig.get(k)
        if not isinstance(v, dict):
            continue
        out[k] = {kk: vv for kk, vv in v.items()
                  if isinstance(kk, str) and kk in ("reason", "message", "replacement", "from", "to", "previous", "source")
                  and isinstance(vv, str) and 0 < len(vv) <= 300}
    return out


def pypi_simple_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pypi_status(name, work):
    """Statut PEP 792 du projet (« archived », « quarantined », « deprecated ») ou None."""
    url = "%s/simple/%s/" % (_base("pypi-simple"), _q(pypi_simple_name(name)))
    doc = fetch_json(url, "pypi-simple", work, accept="application/vnd.pypi.simple.v1+json", max_size=MAX_SIMPLE_DOC)
    st = doc.get("project-status") if isinstance(doc, dict) else None
    status = st.get("status") if isinstance(st, dict) else None
    return status if status in PYPI_STATUSES and status != "active" else None


def github_archived(repo, work):
    """True / False selon l'API publique de GitHub, None si le dépôt est inconnu ; Limited si refusé."""
    _, owner, name = repo.split("/")
    doc = fetch_json("%s/repos/%s/%s" % (_base("github"), _q(owner), _q(name)), "github", work,
                     accept="application/vnd.github+json", limited=True)
    a = doc.get("archived") if isinstance(doc, dict) else None
    return a if isinstance(a, bool) else None


# --------------------------------------------------------------------------
# Dernière version stable d'un paquet (1.3.8, paquets obsolètes)
# --------------------------------------------------------------------------

def stable(version):
    """Version publiable comme « dernière » : bien formée et sans marque de préversion."""
    return isinstance(version, str) and bool(VERSION_RE.match(version)) and not PRERELEASE_RE.search(version)


def _numeric(version):
    """Clé de tri (majeure, mineure, correctif) d'une version, ou None."""
    m = re.match(r"v?([0-9]{1,9})(?:\.([0-9]{1,9}))?(?:\.([0-9]{1,9}))?", version)
    return tuple(int(x or 0) for x in m.groups()) if m else None


def latest_url(kind, parts):
    """URL de la dernière version d'un paquet quand la réponse de la version ne la donne pas."""
    b = _base(kind)
    if kind == "pypi":
        return "%s/pypi/%s/json" % (b, _q(parts[0]))
    if kind == "cargo":
        return "%s/api/v1/crates/%s" % (b, _q(parts[0]))
    if kind == "golang":
        mod = "/".join(_q(_go_escape(p)) for p in parts)
        return "%s/%s/@latest" % (b, mod)
    if kind == "maven":
        q = 'g:"%s" AND a:"%s"' % (parts[0], parts[1])
        return "%s/solrsearch/select?q=%s&rows=1&wt=json" % (b, _q(q))
    if kind == "nuget":
        return "%s/v3-flatcontainer/%s/index.json" % (b, _q(parts[0].lower()))
    if kind in LATEST_IN_DOC:
        return lookup_url(kind, parts, "0")
    return None


def _latest(version, published=None):
    if not stable(version):
        return None
    return {"version": version, "published": norm_date(published)}


def latest_of(kind, parts, doc):
    """{"version", "published"} de la dernière version stable tirée d'une réponse, ou None.

    Une réponse de forme inattendue ne donne rien, jamais une erreur."""
    if not isinstance(doc, (dict, list)):
        return None
    try:
        if kind == "npm" and isinstance(doc, dict):
            tags = doc.get("dist-tags") if isinstance(doc.get("dist-tags"), dict) else {}
            v = tags.get("latest")
            t = doc.get("time") if isinstance(doc.get("time"), dict) else {}
            if not stable(v):
                # « latest » pointé sur une préversion : la plus haute version stable publiée.
                vs = doc.get("versions") if isinstance(doc.get("versions"), dict) else {}
                ranked = [(_numeric(k), k) for k in list(vs)[:20000] if stable(k)]
                ranked = [x for x in ranked if x[0] is not None]
                v = max(ranked)[1] if ranked else None
            return _latest(v, t.get(v) if isinstance(v, str) else None)
        if kind == "gem" and isinstance(doc, list):
            best = None
            for v in doc[:20000]:
                if not isinstance(v, dict) or v.get("prerelease") is True or v.get("platform") not in (None, "ruby"):
                    continue
                d = norm_date(v.get("created_at"))
                if stable(v.get("number")) and d and (best is None or d > best[1]):
                    best = (v.get("number"), d)
            return _latest(best[0], best[1]) if best else None
        if kind == "composer" and isinstance(doc, dict):
            pk = (doc.get("packages") or {}).get("/".join(parts).lower()) if isinstance(doc.get("packages"), dict) else None
            best = None
            for v in pk if isinstance(pk, list) else []:
                if not isinstance(v, dict):
                    continue
                ver = v.get("version")
                ver = ver[1:] if isinstance(ver, str) and ver[:1] == "v" and ver[1:2].isdigit() else ver
                d = norm_date(v.get("time"))
                if stable(ver) and d and (best is None or d > best[1]):
                    best = (ver, d)
            return _latest(best[0], best[1]) if best else None
        if kind == "pypi" and isinstance(doc, dict):
            info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
            urls = doc.get("urls") if isinstance(doc.get("urls"), list) else []
            dates = [norm_date(u.get("upload_time_iso_8601")) for u in urls if isinstance(u, dict)]
            dates = [d for d in dates if d]
            return _latest(info.get("version"), min(dates) if dates else None)
        if kind == "cargo" and isinstance(doc, dict):
            crate = doc.get("crate") if isinstance(doc.get("crate"), dict) else {}
            v = crate.get("max_stable_version")
            when = None
            for x in doc.get("versions") or [] if isinstance(doc.get("versions"), list) else []:
                if isinstance(x, dict) and x.get("num") == v:
                    when = x.get("created_at")
                    break
            return _latest(v, when)
        if kind == "golang" and isinstance(doc, dict):
            v = doc.get("Version")
            # Pseudo-version (aucune version étiquetée) : pas de « dernière version ».
            if isinstance(v, str) and re.search(r"-[0-9]{14}-[0-9a-f]{12}\Z", v):
                return None
            return _latest(v, doc.get("Time"))
        if kind == "maven" and isinstance(doc, dict):
            docs = (doc.get("response") or {}).get("docs") if isinstance(doc.get("response"), dict) else None
            if isinstance(docs, list) and docs and isinstance(docs[0], dict):
                return _latest(docs[0].get("latestVersion"), docs[0].get("timestamp"))
            return None
        if kind == "nuget" and isinstance(doc, dict):
            vs = doc.get("versions") if isinstance(doc.get("versions"), list) else []
            for v in reversed(vs[-20000:]):
                if stable(v) and "-" not in v:
                    return _latest(v)
            return None
    except (TypeError, ValueError, AttributeError, KeyError, RecursionError):
        return None
    return None


def valid_latest(v):
    if not isinstance(v, dict) or not stable(v.get("version")):
        return None
    pub = v.get("published")
    return {"version": v["version"], "published": pub if isinstance(pub, str) and DATE_RE.match(pub) else None}


def _latest_key(kind, parts):
    return "latest:%s:%s" % (kind, "/".join(parts).lower())


def latest_get(key, now):
    """(trouvé, valeur) de la dernière version d'un paquet en cache (un jour)."""
    obj = _cache_read(_aux_path(key), "key", key)
    at = obj.get("checked_at") if obj else None
    if not isinstance(at, (int, float)) or isinstance(at, bool) or not 0 <= now - at < LATEST_TTL:
        return False, None
    value = obj.get("latest")
    if value is None:
        return True, None
    value = valid_latest(value)
    return (True, value) if value else (False, None)


def latest_put(key, value, now):
    try:
        common.atomic_write(_aux_path(key), json.dumps({"key": key, "latest": value, "checked_at": int(now)}),
                            mode=0o600, group_scanoria=False)
    except OSError as e:
        common.log("package-dates: cache not written: %s" % e)


def _apply_latest(wanted, from_docs, stats, state, end, now, use_cache, work):
    """{purl: dernière version | None} pour les purl de wanted (déjà analysés), un paquet cherché une fois."""
    out, packages = {}, {}
    for purl, (kind, parts, _) in wanted:
        packages.setdefault(_latest_key(kind, parts), (kind, parts, []))[2].append(purl)
    todo = []
    for key, (kind, parts, purls) in packages.items():
        hit, value = latest_get(key, now) if use_cache else (False, None)
        if not hit and key in from_docs:
            hit, value = True, from_docs[key]
            if use_cache:
                latest_put(key, value, now)
        if hit:
            for p in purls:
                out[p] = value
        else:
            todo.append((key, kind, parts, purls))

    def one(item):
        key, kind, parts, purls = item
        if state["network_errors"] >= OFFLINE_AFTER or time.monotonic() > end:
            return item, None, "skipped"
        try:
            doc = fetch_json(latest_url(kind, parts), kind, work, max_size=MAX_LATEST_DOC)
        except (Network, common.Fail):
            state["network_errors"] += 1
            return item, None, "network"
        except Transient:
            return item, None, "skipped"
        state["network_errors"] = 0
        return item, latest_of(kind, parts, doc), "done"

    if todo:
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for (key, _, _, purls), value, how in pool.map(one, todo):
                if how != "done":
                    continue
                stats["latest_looked_up"] += 1
                if use_cache:
                    latest_put(key, value, now)
                for p in purls:
                    out[p] = value
    return out


class Network(Exception):
    pass


class Transient(Exception):
    """Erreur passagère du registre (429, 5xx) : ni résultat ni cache."""


class Limited(Exception):
    """Refus de débit (403, 429) de l'API GitHub : plus aucune requête dans cette demande."""


def fetch_json(url, kind, work, accept="application/json", max_size=None, limited=False):
    """Réponse JSON d'un registre ; None si absente ou invalide ; Network si le réseau échoue.

    limited : 403 et 429 lèvent Limited (API GitHub, débit épuisé)."""
    max_size = max_size or MAX_DOC.get(kind, DEFAULT_MAX_DOC)
    fd, dest = tempfile.mkstemp(dir=work)
    os.close(fd)
    args = ["--disable", "--proto", "=https", "--tlsv1.2", "--silent", "--connect-timeout", "10",
            "--max-time", str(REQUEST_TIMEOUT), "--max-filesize", str(max_size), "--max-redirs", "0",
            "--user-agent", feeds.user_agent(), "--header", "Accept: " + accept,
            "--output", dest, "--write-out", "%{http_code}", url]
    try:
        r = common.run("curl", args, timeout=REQUEST_TIMEOUT + 30, env=feeds.proxy_env())
        if r.returncode != 0:
            reason = feeds.CURL_REASONS.get(r.returncode, "")
            if reason in NETWORK_REASONS:
                raise Network(reason)
            return None                       # taille dépassée, réponse vide… : rien de retenu
        try:
            code = int(r.text.strip()[-3:])
        except ValueError:
            return None
        if limited and code in (403, 429):
            raise Limited(str(code))
        if code == 429 or code >= 500:
            raise Transient(str(code))
        if code != 200 or os.path.getsize(dest) > max_size:
            return None                       # 3xx (redirection jamais suivie), 404
        with open(dest, "rb") as f:
            data = f.read(max_size + 1)
        try:
            return common.loads_strict(data)
        except common.JsonError:
            return None
    finally:
        try:
            os.unlink(dest)
        except OSError:
            pass


# --------------------------------------------------------------------------
# Cache
# --------------------------------------------------------------------------

def _cache_path(purl):
    return os.path.join(CACHE, hashlib.sha256(purl.encode("utf-8")).hexdigest() + ".json")


def _cache_read(path, key_name, key):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            obj = common.loads_strict(f.read(16384))
    except (OSError, common.JsonError):
        return None
    if not isinstance(obj, dict) or obj.get(key_name) != key:
        return None
    return obj


def cache_get(purl, now):
    """(trouvé, date) : trouvé est False si le cache n'a rien d'utilisable."""
    obj = _cache_read(_cache_path(purl), "purl", purl)
    if obj is None:
        return False, None
    date = obj.get("published_at")
    if isinstance(date, str) and norm_date(date) == date:
        return True, date
    checked = obj.get("checked_at")
    if date is None and isinstance(checked, (int, float)) and 0 <= now - checked < NEGATIVE_TTL:
        return True, None
    return False, None


def cache_get_signals(purl, now):
    """(trouvé, signaux, dépôt) : signaux relus pendant SIGNALS_TTL (un jour si la réponse manquait)."""
    obj = _cache_read(_cache_path(purl), "purl", purl)
    at = obj.get("signals_at") if obj else None
    if not isinstance(at, (int, float)) or isinstance(at, bool) or "signals" not in obj:
        return False, None, None
    sig = obj.get("signals")
    ttl = NEGATIVE_TTL if sig is None else SIGNALS_TTL
    if not 0 <= now - at < ttl:
        return False, None, None
    if sig is not None:
        sig = valid_signals(sig)
        if sig is None:
            return False, None, None
    repo = obj.get("repo")
    repo = repo if isinstance(repo, str) and github_repo("https://" + repo) == repo else None
    return True, sig, repo


def cache_put(purl, date, now, signals=False, repo=None):
    """signals : False = pas cherchés (non écrits), None = réponse absente, dict = signaux."""
    obj = {"purl": purl, "published_at": date, "checked_at": int(now)}
    if signals is not False:
        obj.update({"signals": signals, "repo": repo, "signals_at": int(now)})
    try:
        common.atomic_write(_cache_path(purl), json.dumps(obj), mode=0o600, group_scanoria=False)
    except OSError as e:
        common.log("package-dates: cache not written: %s" % e)


def _aux_path(key):
    return os.path.join(CACHE, "aux-" + hashlib.sha256(key.encode("utf-8")).hexdigest() + ".json")


def aux_get(key, now):
    """(trouvé, valeur) d'une donnée annexe (état d'un dépôt, statut PyPI) : 7 jours, un jour si inconnue."""
    obj = _cache_read(_aux_path(key), "key", key)
    at = obj.get("checked_at") if obj else None
    if not isinstance(at, (int, float)) or isinstance(at, bool):
        return False, None
    value = obj.get("value")
    if value is not None and not (isinstance(value, bool) or value in PYPI_STATUSES):
        return False, None
    ttl = NEGATIVE_TTL if value is None else SIGNALS_TTL
    return (True, value) if 0 <= now - at < ttl else (False, None)


def aux_put(key, value, now):
    try:
        common.atomic_write(_aux_path(key), json.dumps({"key": key, "value": value, "checked_at": int(now)}),
                            mode=0o600, group_scanoria=False)
    except OSError as e:
        common.log("package-dates: cache not written: %s" % e)


def _cache_ready():
    try:
        os.makedirs(CACHE, mode=0o700, exist_ok=True)
        st = os.lstat(CACHE)
        if not os.path.isdir(CACHE) or os.path.islink(CACHE):
            return False
        if not common.TEST_ROOT and st.st_uid != 0:
            return False
        os.chmod(CACHE, 0o700)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------
# Demande
# --------------------------------------------------------------------------

def lookup(purls, deadline_s=BUDGET_S):
    """{purl: date | None} et statistiques ; ne lève jamais pour une erreur de registre."""
    dates, _, stats = lookup_all(purls, deadline_s, False)
    return dates, stats


def _merge_status(sig, status):
    """Statut PyPI (archived, quarantined, deprecated) ajouté aux signaux d'une version."""
    if status is None:
        return sig
    sig = dict(sig or {})
    if status == "archived":
        sig["archived"] = {"source": "pypi"}
    elif status == "quarantined":
        sig["quarantined"] = {}
    elif status == "deprecated":
        sig.setdefault("deprecated", {"message": "deprecated"})
    return sig


def lookup_all(purls, deadline_s=BUDGET_S, want_signals=True, want_latest=()):
    """(dates, signaux, statistiques) ; signaux vide si want_signals est faux.

    want_latest (1.3.8) : purl dont la dernière version stable du paquet est
    aussi cherchée, rendue dans stats["_latest"] (retiré par act_package_dates)."""
    now = time.time()
    end = time.monotonic() + deadline_s
    use_cache = _cache_ready()
    dates, signals, repos, todo = {}, {}, {}, []
    stats = {"cached": 0, "looked_up": 0, "unsupported": 0, "offline": False, "unfinished": 0}
    if want_signals:
        stats.update({"signals": 0, "repos_checked": 0, "repos_limited": False})
    want_latest = set(want_latest or ()) & set(purls)
    if want_latest:
        stats["latest_looked_up"] = 0
    from_docs = {}
    for purl in purls:
        dates[purl] = None
        if want_signals:
            signals[purl] = None
        parsed = parse_purl(purl)
        if parsed is None:
            stats["unsupported"] += 1
            continue
        if use_cache:
            hit, d = cache_get(purl, now)
            shit, sig, repo = cache_get_signals(purl, now) if want_signals else (True, None, None)
            if hit and shit:
                dates[purl] = d
                if want_signals:
                    signals[purl], repos[purl] = sig, repo
                stats["cached"] += 1
                continue
        todo.append((purl, parsed))
    work = tempfile.mkdtemp(prefix="pkgdates-", dir=common.p("/run/scanoria") if os.path.isdir(common.p("/run/scanoria")) else None)
    state = {"network_errors": 0}
    statuses, lock = {}, threading.Lock()

    def status_of(name):
        """Statut PyPI d'un projet, cherché une fois par demande (plusieurs versions possibles)."""
        key = "pypi-status:" + pypi_simple_name(name)
        with lock:
            if key in statuses:
                return statuses[key]
        hit, status = aux_get(key, now) if use_cache else (False, None)
        if not hit:
            status = pypi_status(name, work)
            if use_cache:
                aux_put(key, status, now)
        with lock:
            statuses[key] = status
        return status

    def one(item):
        purl, (kind, parts, version) = item
        if state["network_errors"] >= OFFLINE_AFTER or time.monotonic() > end:
            return purl, None, False, None, "skipped"
        url = lookup_url(kind, parts, version)
        try:
            doc = fetch_json(url, kind, work)
            sig, repo = signals_of(kind, parts, version, doc) if want_signals else (False, None)
            if want_signals and kind == "pypi":
                try:
                    status = status_of(parts[0])
                except Transient:
                    status = None             # index simple momentanément muet : la date reste acquise
                sig = _merge_status(sig, status) if (sig is not None or status) else sig
        except (Network, common.Fail):
            state["network_errors"] += 1
            return purl, None, False, None, "network"
        except Transient:
            state["network_errors"] = 0
            return purl, None, False, None, "skipped"
        state["network_errors"] = 0
        if purl in want_latest and kind in LATEST_IN_DOC and doc is not None:
            with lock:
                from_docs[_latest_key(kind, parts)] = latest_of(kind, parts, doc)
        return purl, extract(kind, parts, version, doc), sig, repo, "done"

    try:
        if todo:
            with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
                for purl, d, sig, repo, how in pool.map(one, todo):
                    if how == "done":
                        dates[purl] = d
                        stats["looked_up"] += 1
                        if want_signals:
                            signals[purl], repos[purl] = sig, repo
                        if use_cache:
                            cache_put(purl, d, now, sig, repo)
                    elif how == "skipped":
                        stats["unfinished"] += 1
        if want_signals:
            _apply_repos(signals, repos, stats, state, end, now, use_cache, work)
        if want_latest:
            wanted = [(p, parse_purl(p)) for p in purls if p in want_latest]
            wanted = [(p, x) for p, x in wanted if x is not None]
            found = _apply_latest(wanted, from_docs, stats, state, end, now, use_cache, work)
            stats["_latest"] = {p: (valid_latest(found[p]) if p in found else None) for p in purls if p in want_latest}
            stats["latest_unfinished"] = sum(1 for p, _ in wanted if p not in found)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    stats["offline"] = state["network_errors"] >= OFFLINE_AFTER
    if want_signals:
        for purl, sig in signals.items():
            if sig is not None:
                sig = valid_signals(sig)
                if repos.get(purl):
                    sig["repo"] = repos[purl]
                signals[purl] = sig
                if any(k in sig for k in SIGNAL_KEYS):
                    stats["signals"] += 1
    return dates, signals, stats


def _apply_repos(signals, repos, stats, state, end, now, use_cache, work):
    """Dépôts GitHub archivés : dans l'ordre des purl demandés (dépendances directes d'abord)."""
    states = {}
    for purl in signals:
        repo = repos.get(purl)
        if not repo or repo in states:
            continue
        key = "github-repo:" + repo
        hit, archived = aux_get(key, now) if use_cache else (False, None)
        if not hit:
            if (stats["repos_limited"] or stats["repos_checked"] >= MAX_REPO_LOOKUPS
                    or state["network_errors"] >= OFFLINE_AFTER or time.monotonic() > end):
                states[repo] = None
                continue
            try:
                archived = github_archived(repo, work)
                state["network_errors"] = 0
            except Limited:
                stats["repos_limited"] = True
                states[repo] = None
                continue
            except (Network, common.Fail):
                state["network_errors"] += 1
                states[repo] = None
                continue
            except Transient:
                states[repo] = None
                continue
            stats["repos_checked"] += 1
            if use_cache:
                aux_put(key, archived, now)
        states[repo] = archived
    for purl, sig in signals.items():
        if sig is not None and states.get(repos.get(purl)) is True:
            sig.setdefault("archived", {"source": "github"})


def act_package_dates(c):
    purls = c.params["purls"][:MAX_PURLS]
    budget = max(10, min(BUDGET_S, int(c.left()) - 30))
    if c.params.get("signals") is True:
        n = c.params.get("latest")
        want = purls[:n] if isinstance(n, int) and not isinstance(n, bool) and n > 0 else []
        dates, signals, stats = lookup_all(purls, budget, True, want)
        out = {"dates": dates, "signals": signals, "stats": stats}
        if want:
            out["latest"] = stats.pop("_latest", {})
        return out
    dates, stats = lookup(purls, budget)
    return {"dates": dates, "stats": stats}
