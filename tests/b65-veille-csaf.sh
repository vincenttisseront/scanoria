#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# b65 — veille vulnérabilités, avis CSAF et VEX des éditeurs, côté helper
# (1.3.4, W6, docs/VEILLE.md), sans root. Mode test (SCANORIA_TEST_ROOT) ; curl
# est le vrai, qui fait confiance à une AC jetable, face à un faux serveur
# HTTPS local qui répond pour plusieurs noms (exemple.test).
# Couvre :
# - csaffeed.py : adresses acceptées (https, nom public, ni IP, ni port, ni
#   identifiants), liste d'agrégateur (fournisseurs et éditeurs relayés),
#   provider-metadata (répertoire, flux ROLIE publics seulement, distributions
#   écartées), changes.csv et flux ROLIE (chemins, dates, même hôte), fenêtre
#   de 365 jours, CPE 2.3 et 2.2, purl (qualificatifs, portée npm), arbre des
#   produits (branches, relations, groupes), document réduit (TLP, CVE, CPE,
#   déclarations « non affecté » et justification, troncature) ;
#   synchronisation incrémentale (documents révisés seuls relus, fournisseur
#   en échec : documents précédents gardés, limite par passage, document
#   illisible : version précédente gardée, options, listage borné) ;
#   réponses hostiles (types inattendus, champs démesurés, caractères de
#   contrôle, noms internes) ;
# - feeds.refresh du feed csaf : export publié (0640), aucune requête qui cite
#   un composant ou une CVE, défauts du manifeste sans options, sélection de
#   l'administrateur, liste illisible refusée et export précédent gardé,
#   redirections contrôlées (jamais vers une adresse IP) ;
# - manifeste modules/csaf (feed, export, licence, options, appliance ≥ 1.3.4).
# Dépendances : bash, python3, curl, openssl, jq, gzip, python3-yaml.

set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PYLIB="$ROOT/src/rootfs/usr/lib/scanoria/py"
TMP=$(mktemp -d)
SRV_PID=""
cleanup() {
	if [[ -n "$SRV_PID" ]]; then kill "$SRV_PID" 2> /dev/null || true; fi
	rm -rf "$TMP"
}
trap cleanup EXIT
for t in python3 curl openssl jq gzip; do command -v "$t" > /dev/null || { echo "outil manquant : $t" >&2; exit 2; }; done

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
ko() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
expect() {
	if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (obtenu « $2 », attendu « $3 »)"; fi
}

T="$TMP/root"
STUBS="$TMP/stubs"
SRV="$TMP/srv"
mkdir -p "$T/var/lib/scanoria" "$T/etc" "$STUBS" "$SRV"
export SCANORIA_TEST_ROOT="$T" SCANORIA_TEST_BIN="$STUBS" PYLIB TMP

# Documents de test partagés.
cat > "$TMP/docs.py" <<'PY'
import datetime

AGG = "https://agg.exemple.test/.well-known/csaf-aggregator/aggregator.json"
PA = "https://a.exemple.test/.well-known/csaf/provider-metadata.json"
PB = "https://b.exemple.test/.well-known/csaf/provider-metadata.json"
DIR_A = "https://a.exemple.test/csaf/white/"
FEED_B = "https://b.exemple.test/csaf/feed-tlp-clear.json"

def day(offset):
    return (datetime.date.today() - datetime.timedelta(days=offset)).isoformat()

def stamp(offset):
    return day(offset) + "T10:00:00.000Z"

def aggregator(providers, publishers=()):
    return {"aggregator": {"category": "lister", "name": "Liste de test", "namespace": "https://agg.exemple.test"},
            "aggregator_version": "2.0", "canonical_url": AGG, "last_updated": stamp(0),
            "csaf_providers": [{"metadata": {"url": u, "last_updated": stamp(1), "publisher": {"name": "x", "namespace": "https://x.exemple.test", "category": "vendor"}, "role": "csaf_trusted_provider"}} for u in providers],
            "csaf_publishers": [{"metadata": {"url": u, "last_updated": stamp(1), "publisher": {"name": "y", "namespace": "https://y.exemple.test", "category": "vendor"}, "role": "csaf_publisher"}, "mirrors": [], "update_interval": "daily"} for u in publishers]}

def provider(name, ns, dirs=(), feeds=()):
    d = [{"directory_url": u} for u in dirs]
    if feeds:
        d.append({"rolie": {"feeds": [{"summary": "f", "tlp_label": tlp, "url": u} for u, tlp in feeds]}})
    return {"canonical_url": "https://%s/.well-known/csaf/provider-metadata.json" % ns.split("//")[1], "distributions": d,
            "last_updated": stamp(1), "list_on_CSAF_aggregators": True, "metadata_version": "2.0",
            "mirror_on_CSAF_aggregators": True, "public_openpgp_keys": [], "publisher": {"category": "vendor", "name": name, "namespace": ns},
            "role": "csaf_trusted_provider"}

def changes(rows):
    return "".join('"%s","%s"\n' % r for r in rows)

def rolie(entries):
    return {"feed": {"id": "f", "title": "flux", "link": [{"rel": "self", "href": FEED_B}], "updated": stamp(0),
                     "entry": [{"id": i, "title": i, "link": [{"rel": "self", "href": href}], "published": ts, "updated": ts,
                                "content": {"type": "application/json", "src": href}, "format": {"schema": "x", "version": "2.0"}}
                               for i, href, ts in entries]}}

TREE = {
    "branches": [{"category": "vendor", "name": "Éditeur A", "branches": [
        {"category": "product_name", "name": "Serveur Web", "branches": [
            {"category": "product_version", "name": "2.4.1", "product": {"product_id": "SW-241", "name": "Serveur Web 2.4.1",
             "product_identification_helper": {"cpe": "cpe:2.3:a:Editeur_A:Serveur_Web:2.4.1:*:*:*:*:*:*:*"}}}]},
        {"category": "product_name", "name": "Ancien", "branches": [
            {"category": "product_version", "name": "1", "product": {"product_id": "OLD-1", "name": "Ancien 1",
             "product_identification_helper": {"cpe": "cpe:/a:editeur_a:ancien:1"}}}]},
        {"category": "product_name", "name": "lib", "branches": [
            {"category": "product_version", "name": "1.2.3", "product": {"product_id": "LIB-123", "name": "lib 1.2.3",
             "product_identification_helper": {"purl": "pkg:npm/%40exemple/lib@1.2.3?arch=noarch#src"}}},
            {"category": "product_version", "name": "2.0.0", "product": {"product_id": "PY-200", "name": "exemple-lib 2.0.0",
             "product_identification_helper": {"purls": ["pkg:pypi/exemple-lib@2.0.0"]}}}]}]}],
    "relationships": [{"category": "default_component_of", "product_reference": "LIB-123", "relates_to_product_reference": "SW-241",
                       "full_product_name": {"product_id": "SW-241:LIB-123", "name": "lib dans Serveur Web"}}],
    "product_groups": [{"group_id": "G-PY", "product_ids": ["PY-200"]}],
}

def vuln(cve, na=(), affected=(), flags=()):
    return {"cve": cve, "product_status": {"known_not_affected": list(na), "known_affected": list(affected)},
            "flags": [dict(f) for f in flags]}

def csaf(tid, rel, title=None, pub="Éditeur A", ns="https://a.exemple.test", tlp="CLEAR", vulns=None, tree=None):
    doc = {"document": {"category": "csaf_vex", "csaf_version": "2.0", "title": title or ("Avis " + tid),
                        "publisher": {"category": "vendor", "name": pub, "namespace": ns},
                        "tracking": {"id": tid, "status": "final", "version": "1", "current_release_date": rel + "T09:00:00Z",
                                     "initial_release_date": rel + "T09:00:00Z", "revision_history": []}},
           "product_tree": TREE if tree is None else tree,
           "vulnerabilities": vulns if vulns is not None else [
               vuln("CVE-2026-1001", na=["LIB-123", "SW-241:LIB-123", "PY-200"], affected=["SW-241"],
                    flags=[{"label": "component_not_present", "product_ids": ["LIB-123"]},
                           {"label": "vulnerable_code_not_present", "group_ids": ["G-PY"]}]),
               vuln("cve-2026-1002", affected=["SW-241"]), {"cve": "pas une CVE"}]}
    if tlp:
        doc["document"]["distribution"] = {"tlp": {"label": tlp}}
    return doc
PY

# --- Fonctions pures et synchronisation (csaffeed) ------------------------------------
cat > "$TMP/pure.py" <<'PY'
import datetime, gzip, json, os, sys, tempfile
sys.path.insert(0, os.environ["PYLIB"])
sys.path.insert(0, os.environ["TMP"])
from scanoria import csaffeed as cf
from docs import AGG, PA, PB, DIR_A, FEED_B, day, stamp, aggregator, provider, changes, rolie, csaf, vuln, TREE

def check(label, got, want):
    print(("ok   %s" if got == want else "FAIL %s (obtenu %r, attendu %r)") % ((label,) if got == want else (label, got, want)))

def raises(label, exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
        print("FAIL %s (aucune erreur)" % label)
    except exc:
        print("ok   %s" % label)

def rows(path):
    with gzip.open(path, "rt") as f:
        return [json.loads(l) for l in f]

check("adresse : https d'un nom public acceptée", cf.safe_url("https://a.exemple.test/csaf/x.json"), True)
check("adresse : http, IP, port, identifiants, localhost refusés",
      [cf.safe_url(u) for u in ("http://a.exemple.test/x", "https://192.0.2.10/x", "https://a.exemple.test:8443/x",
                                "https://u@a.exemple.test/x", "https://csaf.localhost/x", "https://a.exemple.test/x y", None)],
      [False] * 7)

agg = aggregator([PA, "http://c.exemple.test/p.json", PB], [PA, "https://d.exemple.test/.well-known/csaf/provider-metadata.json"])
check("agrégateur : fournisseurs puis éditeurs relayés, adresses sûres, sans doublon", cf.aggregator_providers(agg),
      [PA, PB, "https://d.exemple.test/.well-known/csaf/provider-metadata.json"])
raises("agrégateur : liste sans fournisseur refusée", cf.Invalid, cf.aggregator_providers, aggregator([]))
raises("agrégateur : document qui n'est pas une liste refusé", cf.Invalid, cf.aggregator_providers, {"csaf_providers": {}})

pm = provider("Éditeur A", "https://a.exemple.test", dirs=["https://a.exemple.test/csaf/white", "https://a.exemple.test/csaf/vex/"],
              feeds=[(FEED_B, "WHITE"), ("https://a.exemple.test/csaf/amber.json", "AMBER"), ("https://a.exemple.test/csaf/clear.json", "clear")])
pub, dists = cf.provider_distributions(pm, ["https://a.exemple.test/csaf/vex/"])
check("fournisseur : répertoire (« / » ajouté), flux ROLIE publics, distribution écartée",
      (pub["name"], dists), ("Éditeur A", [("dir", DIR_A), ("rolie", FEED_B), ("rolie", "https://a.exemple.test/csaf/clear.json")]))
raises("fournisseur : métadonnées sans éditeur refusées", cf.Invalid, cf.provider_distributions, {"distributions": []})

text = changes([("2026/ea-2026-001.json", stamp(1)), ("../etc/passwd.json", stamp(1)), ("2026/x.txt", stamp(1)),
                ("2026/ea-2026-002.json", "hier"), ("2026/ea-2026-003.json", stamp(400))]) + "ligne,de,trop\n"
check("changes.csv : chemins AAAA/nom.json et dates valides seulement", cf.directory_entries(text, DIR_A),
      [(DIR_A + "2026/ea-2026-001.json", stamp(1)), (DIR_A + "2026/ea-2026-003.json", stamp(400))])
feed = rolie([("B-1", "https://b.exemple.test/csaf/2026/b-1.json", stamp(2)), ("B-2", "https://autre.exemple.test/b-2.json", stamp(2)),
              ("B-3", "https://b.exemple.test/csaf/2026/b-3.html", stamp(2))])
check("ROLIE : documents JSON du même hôte que le flux", cf.rolie_entries(feed, FEED_B),
      [("https://b.exemple.test/csaf/2026/b-1.json", stamp(2))])
raises("ROLIE : document qui n'est pas un flux refusé", cf.Invalid, cf.rolie_entries, {"entry": []}, FEED_B)
entries = [("u1", stamp(5)), ("u2", stamp(1)), ("u1", stamp(5)), ("u3", stamp(400)), ("u4", stamp(3))]
check("fenêtre : 365 jours, plus récents d'abord, sans doublon, bornée", cf.window(entries, day(365), cap=2),
      [("u2", stamp(1)), ("u4", stamp(3))])

check("CPE : 2.3 et 2.2 → éditeur:produit en minuscules",
      [cf.cpe_pair("cpe:2.3:a:Acme:Web\\.Serveur:1.0:*:*:*:*:*:*:*"), cf.cpe_pair("cpe:/o:acme:noyau:5"), cf.cpe_pair("cpe:2.3:a:*:web:*:*:*:*:*:*:*:*"),
       cf.cpe_pair("cpe:2.3:a:acme"), cf.cpe_pair("pas un cpe")],
      ["acme:web.serveur", "acme:noyau", None, None, None])
check("purl : qualificatifs et sous-chemin retirés, portée npm encodée ou non",
      [cf.purl_parts("pkg:npm/%40exemple/lib@1.2.3?arch=x#src"), cf.purl_parts("pkg:npm/@exemple/lib@1.2.3"),
       cf.purl_parts("pkg:rpm/editeur/openssl@3.0.7-27.el9?arch=x86_64&epoch=1")],
      [{"t": "npm", "ns": "@exemple", "n": "lib", "v": "1.2.3"}, {"t": "npm", "ns": "@exemple", "n": "lib", "v": "1.2.3"},
       {"t": "rpm", "ns": "editeur", "n": "openssl", "v": "3.0.7-27.el9"}])
check("purl : sans version, vide ou hors format → rien",
      [cf.purl_parts("pkg:pypi/exemple"), cf.purl_parts("pkg:pypi/@1.0"), cf.purl_parts("purl:x/y@1"), cf.purl_parts("pkg:pypi/a b@1")], [None] * 4)

h = cf.products_of(TREE)
check("arbre : branches imbriquées et relation qui hérite de son composant",
      (h["SW-241"]["cpe"], h["OLD-1"]["cpe"], h["SW-241:LIB-123"]["purls"][0]["n"], h["PY-200"]["purls"][0]["t"]),
      ("editeur_a:serveur_web", "editeur_a:ancien", "lib", "pypi"))
deep = {"category": "vendor", "name": "x"}
cur = deep
for i in range(cf.MAX_DEPTH + 10):
    cur["branches"] = [{"category": "product_name", "name": str(i)}]
    cur = cur["branches"][0]
cur["product"] = {"product_id": "P-DEEP", "name": "trop profond"}
check("arbre : profondeur bornée", "P-DEEP" in cf.products_of({"branches": [deep]}), False)

r = cf.csaf_record(csaf("EA-2026-001", day(3)), DIR_A + "2026/ea-2026-001.json", stamp(3), PA)
check("document : identifiant, éditeur, date, CVE normalisées, CPE",
      (r["id"], r["pub"], r["ns"], r["rel"], r["cves"], r["cpes"], r["src"]),
      ("EA-2026-001", "Éditeur A", "https://a.exemple.test", day(3), ["CVE-2026-1001", "CVE-2026-1002"],
       ["editeur_a:ancien", "editeur_a:serveur_web"], PA))
check("document : « non affecté » par purl, justification directe ou par groupe, sans doublon",
      r["na"], [{"c": "CVE-2026-1001", "t": "npm", "ns": "@exemple", "n": "lib", "v": "1.2.3", "j": "component_not_present"},
                {"c": "CVE-2026-1001", "t": "pypi", "ns": None, "n": "exemple-lib", "v": "2.0.0", "j": "vulnerable_code_not_present"}])
check("document : sans TLP ou TLP:WHITE gardé", [cf.csaf_record(csaf("EA-2", day(1), tlp=t), "u", "t")["id"] for t in (None, "WHITE")], ["EA-2", "EA-2"])
raises("document : TLP:AMBER écarté", cf.Skip, cf.csaf_record, csaf("EA-3", day(1), tlp="AMBER"), "u", "t")
raises("document : sans CVE ni CPE écarté", cf.Skip, cf.csaf_record, csaf("EA-4", day(1), vulns=[], tree={}), "u", "t")
bad = csaf("EA-5", day(1)); del bad["document"]["tracking"]
raises("document : sans suivi refusé", cf.Invalid, cf.csaf_record, bad, "u", "t")
raises("document : version CSAF inconnue refusée", cf.Invalid, cf.csaf_record, {"document": {"csaf_version": "1.2"}}, "u", "t")
many = csaf("EA-6", day(1), vulns=[vuln("CVE-2026-%04d" % (2000 + i)) for i in range(cf.MAX_CVES + 5)])
r6 = cf.csaf_record(many, "u", "t")
check("document : CVE bornées, troncature signalée", (len(r6["cves"]), r6.get("trunc")), (cf.MAX_CVES, True))
na_tree = {"full_product_names": [{"product_id": "P%d" % i, "name": "p",
           "product_identification_helper": {"purl": "pkg:pypi/p%d@1.0" % i}} for i in range(800)]}
r7 = cf.csaf_record(csaf("EA-7", day(1), tree=na_tree, vulns=[vuln("CVE-2026-3000", na=["P%d" % i for i in range(800)])]), "u", "t")
check("document : déclarations « non affecté » bornées", (len(r7["na"]), r7.get("trunc"), len(cf._dump(r7)) <= cf.MAX_LINE), (cf.MAX_NA, True, True))

# Synchronisation : réseau simulé en mémoire.
def net(docs, down=(), calls=None):
    def put(url, dest):
        if calls is not None:
            calls.append(url)
        if url in down:
            raise cf.Unreachable("connexion refusée")
        if url not in docs:
            return 404
        v = docs[url]
        with open(dest, "w") as f:
            f.write(v if isinstance(v, str) else json.dumps(v))
        return 200
    def fetch(url, dest, limit):
        return put(url, dest)
    def fetch_many(items, limit):
        out = {}
        for url, dest in items:
            try:
                out[dest] = put(url, dest)
            except cf.Unreachable:
                pass
        return out
    return fetch, fetch_many

def site():
    return {
        AGG: aggregator([PA, PB]),
        PA: provider("Éditeur A", "https://a.exemple.test", dirs=[DIR_A]),
        PB: provider("Éditeur B", "https://b.exemple.test", feeds=[(FEED_B, "CLEAR")]),
        DIR_A + "changes.csv": changes([("2026/ea-2026-001.json", stamp(3)), ("2026/ea-2026-002.json", stamp(10)),
                                        ("2026/ea-2026-003.json", stamp(20)), ("2025/ea-2025-099.json", stamp(500))]),
        DIR_A + "2026/ea-2026-001.json": csaf("EA-2026-001", day(3)),
        DIR_A + "2026/ea-2026-002.json": csaf("EA-2026-002", day(10), vulns=[vuln("CVE-2026-1101")]),
        DIR_A + "2026/ea-2026-003.json": csaf("EA-2026-003", day(20), tlp="RED"),
        DIR_A + "2025/ea-2025-099.json": csaf("EA-2025-099", day(500)),
        FEED_B: rolie([("EB-1", "https://b.exemple.test/csaf/2026/eb-1.json", stamp(4))]),
        "https://b.exemple.test/csaf/2026/eb-1.json": csaf("EB-1", day(4), pub="Éditeur B", ns="https://b.exemple.test",
                                                           vulns=[vuln("CVE-2026-1201")], tree={}),
    }

work = tempfile.mkdtemp()
c1, c2, c3, c4, c5 = (os.path.join(work, "c%d" % i) for i in range(1, 6))
for c in (c1, c2, c3, c4, c5):
    os.makedirs(c)
docs, calls = site(), []
d = cf.csaf_sync(AGG, {}, work, os.path.join(c1, cf.EXPORT_FILE), None, *net(docs, calls=calls), lambda: 3000)
got = rows(os.path.join(c1, cf.EXPORT_FILE))
check("synchro : deux fournisseurs, documents de la fenêtre, TLP:RED écarté",
      (d["providers"], d["distributions"], d["listed"], d["fetched"], d["skipped"], d["rows"], d["publishers"], sorted(x["id"] for x in got)),
      (2, 2, 4, 3, 1, 3, 2, ["EA-2026-001", "EA-2026-002", "EB-1"]))
check("synchro : aucun document hors fenêtre demandé", any("2025/" in u for u in calls), False)
check("synchro : export trié par adresse, fournisseur de chaque document noté", [x["src"] for x in got], [PA, PA, PB])

calls.clear()
docs[DIR_A + "changes.csv"] = changes([("2026/ea-2026-001.json", stamp(0)), ("2026/ea-2026-002.json", stamp(10)),
                                       ("2026/ea-2026-003.json", stamp(20))])
docs[DIR_A + "2026/ea-2026-001.json"] = csaf("EA-2026-001", day(0), title="Avis révisé")
d = cf.csaf_sync(AGG, {}, work, os.path.join(c2, cf.EXPORT_FILE), c1, *net(docs, calls=calls), lambda: 3000)
check("synchro suivante : seul le document révisé relu (et le TLP:RED, non gardé)",
      (d["fetched"], d["reused"], d["skipped"], sorted(u.rsplit("/", 1)[1] for u in calls if u.endswith(".json") and "/2026/" in u)),
      (1, 2, 1, ["ea-2026-001.json", "ea-2026-003.json"]))
check("synchro suivante : titre révisé exporté",
      [x["title"] for x in rows(os.path.join(c2, cf.EXPORT_FILE)) if x["id"] == "EA-2026-001"], ["Avis révisé"])

d = cf.csaf_sync(AGG, {}, work, os.path.join(c3, cf.EXPORT_FILE), c2, *net(docs, down={PB}), lambda: 3000)
check("fournisseur injoignable : ses documents précédents gardés",
      (d["providers_failed"], sorted(x["id"] for x in rows(os.path.join(c3, cf.EXPORT_FILE)))),
      (1, ["EA-2026-001", "EA-2026-002", "EB-1"]))
raises("tous les fournisseurs injoignables : refus", cf.Invalid, cf.csaf_sync, AGG, {}, work, os.path.join(c4, "x.gz"), c2,
       *net(docs, down={PA, PB}), lambda: 3000)
raises("agrégateur injoignable : échec réseau", cf.Unreachable, cf.csaf_sync, AGG, {}, work, os.path.join(c4, "x.gz"), c2,
       *net(docs, down={AGG}), lambda: 3000)

docs[DIR_A + "2026/ea-2026-002.json"] = "{pas du json"
cf.MAX_PER_PASS = 1
docs[DIR_A + "changes.csv"] = changes([("2026/ea-2026-001.json", stamp(0)), ("2026/ea-2026-002.json", stamp(1)),
                                       ("2026/ea-2026-004.json", stamp(0))])
docs[DIR_A + "2026/ea-2026-004.json"] = "{pas du json"
d = cf.csaf_sync(AGG, {}, work, os.path.join(c4, cf.EXPORT_FILE), c3, *net(docs), lambda: 3000)
check("limite par passage : le plus récent relu (illisible, compté), l'autre en attente garde sa version",
      (d["fetched"] + d["failed"], d["failed"], d["pending"], sorted(x["id"] for x in rows(os.path.join(c4, cf.EXPORT_FILE)))),
      (1, 1, 1, ["EA-2026-001", "EA-2026-002", "EB-1"]))
cf.MAX_PER_PASS = 3000
d = cf.csaf_sync(AGG, {}, work, os.path.join(c5, cf.EXPORT_FILE), c4, *net(docs), lambda: 3000)
check("document illisible : version précédente gardée",
      (d["failed"], [x["title"] for x in rows(os.path.join(c5, cf.EXPORT_FILE)) if x["id"] == "EA-2026-002"]),
      (2, ["Avis EA-2026-002"]))

calls.clear()
extra = "https://e.exemple.test/.well-known/csaf/provider-metadata.json"
d = cf.csaf_sync(AGG, {"extra_providers": [extra], "skip": [DIR_A]}, work, os.path.join(c5, "o.gz"), c4,
                 *net(docs, calls=calls), lambda: 3000)
check("options : fournisseur ajouté demandé, distribution écartée non lue",
      (extra in calls, any(u.startswith(DIR_A) for u in calls), d["providers"], d["providers_failed"]), (True, False, 3, 1))
raises("options : fournisseur ajouté en http refusé", cf.Invalid, cf.csaf_sync, AGG, {"extra_providers": ["http://e.exemple.test/p.json"]},
       work, os.path.join(c5, "x.gz"), c4, *net(docs), lambda: 3000)
raises("source : adresse IP refusée", cf.Invalid, cf.csaf_sync, "https://192.0.2.1/aggregator.json", {}, work,
       os.path.join(c5, "x.gz"), c4, *net(docs), lambda: 3000)
calls.clear()
d = cf.csaf_sync(AGG, {}, work, os.path.join(c5, "t.gz"), c4, *net(docs, calls=calls), lambda: 30)
check("délai presque écoulé : aucun document relu, tout gardé",
      (d["fetched"], d["pending"] >= 1, sorted(x["id"] for x in rows(os.path.join(c5, "t.gz")))),
      (0, True, ["EA-2026-001", "EA-2026-002", "EB-1"]))

# Réponses hostiles : types inattendus, champs démesurés, caractères de contrôle.
check("adresse : noms internes refusés (.internal, .home.arpa, .lan, .localdomain)",
      [cf.safe_url("https://csaf.%s/x.json" % t) for t in ("internal", "corp.home.arpa", "lan", "localdomain")], [False] * 4)
check("agrégateur et fournisseur : listes de mauvais type ignorées",
      (cf.aggregator_providers(dict(aggregator([PA]), csaf_publishers=3)),
       cf.provider_distributions(dict(provider("Éditeur A", "https://a.exemple.test"), distributions=1))[1],
       cf.provider_distributions(dict(provider("Éditeur A", "https://a.exemple.test"), distributions=[{"rolie": {"feeds": "x"}}]))[1],
       cf.rolie_entries({"feed": {"entry": [{"link": 5}]}}, FEED_B)),
      ([PA], [], [], []))
raises("changes.csv : champ démesuré refusé (csv)", cf.Invalid, cf.directory_entries, '"' + "x" * 200000 + '","t"\n', DIR_A)
r8 = cf.csaf_record(csaf("EA-\x01-8", day(1), title="Titre\x01 pi\x1bégé\ufeff  " + "\U0001F600" * 200), "u", "t")
check("document : caractères de contrôle retirés, titre borné en unités UTF-16 comme la console",
      (r8["id"], r8["title"][:14], cf.utf16_len(r8["title"]) <= 300), ("EA- -8", "Titre pi égé \U0001F600", True))
check("purl : espace de noms au-delà de 300 caractères → rien", cf.purl_parts("pkg:golang/" + "/".join(["a" * 190, "b" * 190]) + "/c@1"), None)
raises("document : espace de noms de l'éditeur avec blanc refusé", cf.Invalid, cf.csaf_record,
       csaf("EA-9", day(1), ns="https://a.exemple.test/x y"), "u", "t")

docs6 = site()
docs6[DIR_A + "changes.csv"] = '"' + "x" * 200000 + '","t"\n'
d = cf.csaf_sync(AGG, {}, work, os.path.join(c5, "h.gz"), c4, *net(docs6), lambda: 3000)
check("synchro : changes.csv illisible → fournisseur en échec, ses documents gardés, l'autre lu",
      (d["providers_failed"], sorted(x["id"] for x in rows(os.path.join(c5, "h.gz")))), (1, ["EA-2026-001", "EA-2026-002", "EB-1"]))
real = cf.provider_distributions
def broken(doc, skip=()):
    if doc.get("publisher", {}).get("name") == "Éditeur B":
        raise TypeError("réponse inattendue")
    return real(doc, skip)
cf.provider_distributions = broken
d = cf.csaf_sync(AGG, {}, work, os.path.join(c5, "k.gz"), c4, *net(site()), lambda: 3000)
cf.provider_distributions = real
check("synchro : erreur inattendue d'un fournisseur → les autres lus", (d["providers_failed"], d["rows"]), (1, 3))

# Fournisseur en échec : ses anciens documents sortent quand même de la fenêtre.
old = os.path.join(work, "c6")
os.makedirs(old)
prev_rows = rows(os.path.join(c4, cf.EXPORT_FILE))
for x in prev_rows:
    if x["id"] == "EB-1":
        x["ts"] = stamp(400)
with gzip.open(os.path.join(old, cf.EXPORT_FILE), "wt") as f:
    f.write("".join(json.dumps(x) + "\n" for x in prev_rows))
d = cf.csaf_sync(AGG, {}, work, os.path.join(c5, "w.gz"), old, *net(docs, down={PB}), lambda: 3000)
check("fournisseur en échec : document hors fenêtre retiré", sorted(x["id"] for x in rows(os.path.join(c5, "w.gz"))),
      ["EA-2026-001", "EA-2026-002"])

# Listage borné à la moitié du temps : le fournisseur suivant attend, ses documents restent.
ticks = iter([3000, 3000, 500] + [500] * 50)
d = cf.csaf_sync(AGG, {}, work, os.path.join(c5, "p.gz"), c4, *net(site()), lambda: next(ticks))
check("listage borné : un fournisseur reporté, tous les documents gardés",
      (d["providers_pending"], d["providers_failed"], sorted(x["id"] for x in rows(os.path.join(c5, "p.gz")))),
      (1, 0, ["EA-2026-001", "EA-2026-002", "EB-1"]))
PY
while IFS= read -r line; do
	case "$line" in
		"ok   "*) ok "${line#ok   }" ;;
		*) ko "${line#FAIL }" ;;
	esac
done < <(python3 "$TMP/pure.py" 2> "$TMP/pure.err" || echo "FAIL script interrompu : $(tail -1 "$TMP/pure.err")")

# --- Faux serveur HTTPS (plusieurs noms) -------------------------------------------
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj "/CN=b65" -addext "subjectAltName=DNS:*.exemple.test" \
	-keyout "$TMP/srv.key" -out "$TMP/srv.pem" 2> /dev/null

# Sert SRV/<hôte>/<chemin>. Chaque requête (hôte, chemin, Accept) est notée.
cat > "$TMP/serve.py" <<-'PY'
	import http.server, os, ssl, sys, urllib.parse
	cert, key, portfile, base, log = sys.argv[1:6]
	class H(http.server.BaseHTTPRequestHandler):
	    def log_message(self, *a):
	        pass
	    def reply(self, code, data=b""):
	        self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers()
	        self.wfile.write(data)
	    def do_GET(self):
	        host = (self.headers.get("Host") or "").split(":")[0]
	        with open(log, "a") as f:
	            f.write(host + self.path + " " + self.headers.get("Accept", "") + "\n")
	        parts = [p for p in urllib.parse.unquote(self.path.partition("?")[0]).split("/") if p]
	        if not host or not parts or any(p in (".", "..") for p in parts + [host]):
	            return self.reply(404)
	        path = os.path.join(base, host, *parts)
	        if os.path.isfile(path + ".redirect"):
	            self.send_response(302); self.send_header("Location", open(path + ".redirect").read().strip())
	            self.send_header("Content-Length", "0"); self.end_headers()
	            return
	        try:
	            data = open(path, "rb").read()
	        except OSError:
	            return self.reply(404)
	        self.reply(200, data)
	srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
	srv.handle_error = lambda *a: None
	ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
	srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
	open(portfile + ".tmp", "w").write(str(srv.server_address[1])); os.rename(portfile + ".tmp", portfile)
	srv.serve_forever()
PY
python3 "$TMP/serve.py" "$TMP/srv.pem" "$TMP/srv.key" "$TMP/port" "$SRV" "$TMP/requests" &
SRV_PID=$!
for _ in $(seq 50); do [[ -s "$TMP/port" ]] && break; sleep 0.1; done
PORT=$(cat "$TMP/port")
CURL=$(command -v curl)
# Tous les noms joignent le faux serveur ; aucun mandataire.
cat > "$STUBS/curl" <<-EOF
	#!/bin/bash
	exec "$CURL" --cacert "$TMP/srv.pem" --noproxy '*' --connect-to "::127.0.0.1:$PORT" "\$@"
EOF
chmod 0755 "$STUBS/curl"

python3 - <<-'PY'
	import json, os, sys
	sys.path.insert(0, os.environ["TMP"])
	from docs import AGG, PA, PB, DIR_A, FEED_B, day, stamp, aggregator, provider, changes, rolie, csaf, vuln
	srv = os.path.join(os.environ["TMP"], "srv")
	def put(url, doc):
	    path = os.path.join(srv, url.split("//", 1)[1])
	    os.makedirs(os.path.dirname(path), exist_ok=True)
	    with open(path, "w") as f:
	        f.write(doc if isinstance(doc, str) else json.dumps(doc))
	put(AGG, aggregator([PA, PB]))
	put(PA, provider("Éditeur A", "https://a.exemple.test", dirs=[DIR_A]))
	put(PB, provider("Éditeur B", "https://b.exemple.test", feeds=[(FEED_B, "CLEAR")]))
	put(DIR_A + "changes.csv", changes([("2026/ea-2026-001.json", stamp(3)), ("2026/ea-2026-002.json", stamp(10))]))
	put(DIR_A + "2026/ea-2026-001.json", csaf("EA-2026-001", day(3)))
	put(DIR_A + "2026/ea-2026-002.json", csaf("EA-2026-002", day(10), vulns=[vuln("CVE-2026-1101")]))
	put(FEED_B, rolie([("EB-1", "https://b.exemple.test/csaf/2026/eb-1.json", stamp(4))]))
	put("https://b.exemple.test/csaf/2026/eb-1.json", csaf("EB-1", day(4), pub="Éditeur B", ns="https://b.exemple.test", vulns=[vuln("CVE-2026-1201")], tree={}))
PY

CSAF=$(jq -cn '{id: "csaf", type: "feed", resources: {disk_mb: 1},
	feed: {format: "csaf-providers", source: {kind: "https", ref: "https://agg.exemple.test/.well-known/csaf-aggregator/aggregator.json"},
	export: {format: "jsonl.gz"}}}')
FEEDS="$T/var/lib/scanoria/feeds"
EXPORT="$T/var/lib/scanoria/feeds-export"

run() {
	R=$(python3 - "$1" "${2:-{\}}" <<-'PY' 2> "$TMP/err" || true
		import json, os, sys
		sys.path.insert(0, os.environ["PYLIB"])
		from scanoria import feeds
		from scanoria.common import Fail
		try:
		    feeds.refresh(json.loads(sys.argv[1]), json.loads(sys.argv[2]), timeout=120)
		    print("OK")
		except Fail as f:
		    print(f.code + " " + f.message)
	PY
	)
}
status() { jq -r "$2" "$FEEDS/.store/$1/status.json"; }
exported() { gzip -dc "$EXPORT/$1.jsonl.gz" | jq -c "$2"; }
sha() { sha256sum "$EXPORT/$1.jsonl.gz" | cut -d' ' -f1; }

: > "$TMP/requests"
run "$CSAF"
expect "csaf : liste, fournisseurs, distributions et documents téléchargés" "$R" OK
expect "csaf : huit requêtes, aucune qui cite un composant ou une CVE" "$(cut -d' ' -f1 "$TMP/requests" | sort | tr '\n' ' ')" \
	"a.exemple.test/.well-known/csaf/provider-metadata.json a.exemple.test/csaf/white/2026/ea-2026-001.json a.exemple.test/csaf/white/2026/ea-2026-002.json a.exemple.test/csaf/white/changes.csv agg.exemple.test/.well-known/csaf-aggregator/aggregator.json b.exemple.test/.well-known/csaf/provider-metadata.json b.exemple.test/csaf/2026/eb-1.json b.exemple.test/csaf/feed-tlp-clear.json "
expect "csaf : aucune CVE ni nom de paquet dans les requêtes" "$(grep -ciE 'cve-|exemple-lib|serveur' "$TMP/requests" || true)" 0
expect "csaf : export publié pour la console, 0640" "$(stat -c %a "$EXPORT/csaf.jsonl.gz" 2> /dev/null)" 640
expect "csaf : documents et éditeurs exportés" "$(status csaf '[.details.rows, .details.publishers, .details.providers, .details.fetched] | map(tostring) | join("/")')" 3/2/2/3
expect "csaf : déclaration « non affecté » exportée" "$(exported csaf 'select(.id == "EA-2026-001") | .na[0] | [.c, .t, .ns, .n, .v, .j] | join(" ")')" \
	'"CVE-2026-1001 npm @exemple lib 1.2.3 component_not_present"'
: > "$TMP/requests"
run "$CSAF"
expect "csaf : rien de révisé → liste, fournisseurs et distributions seulement" "$R/$(wc -l < "$TMP/requests")/$(status csaf '.details.reused')" OK/5/3
# Sans options (export d'un lot) : défauts du manifeste, ici le répertoire de A écarté.
: > "$TMP/requests"
run "$(jq -c '.options = {type: "object", properties: {skip: {type: "array", default: ["https://a.exemple.test/csaf/white/"]}}}' <<< "$CSAF")" null
expect "csaf : sans options, défauts du manifeste (distribution écartée jamais lue)" "$R/$(grep -c 'csaf/white/' "$TMP/requests" || true)" OK/0
expect "csaf : base réduite par la sélection de l’administrateur, acceptée" "$(status csaf '.details.rows')" 1
run "$CSAF"
expect "csaf : sélection d’origine, documents de A relus" "$R/$(status csaf '.details.rows')" OK/3
sum=$(sha csaf)
cp "$SRV/agg.exemple.test/.well-known/csaf-aggregator/aggregator.json" "$TMP/agg.json"
printf '{"erreur": ' > "$SRV/agg.exemple.test/.well-known/csaf-aggregator/aggregator.json"
run "$CSAF"
expect "csaf : liste illisible refusée, export précédent gardé" "${R%% *}/$(sha csaf)" "E_FEED_UNAVAILABLE/$sum"

# Redirections : jamais suivies par curl, chaque cible contrôlée avant d'être demandée.
cp "$TMP/agg.json" "$SRV/agg.exemple.test/.well-known/csaf-aggregator/aggregator.json"
mkdir -p "$SRV/cdn.exemple.test/b"
cp "$SRV/b.exemple.test/.well-known/csaf/provider-metadata.json" "$SRV/cdn.exemple.test/b/provider-metadata.json"
echo "https://cdn.exemple.test/b/provider-metadata.json" > "$SRV/b.exemple.test/.well-known/csaf/provider-metadata.json.redirect"
echo "https://192.0.2.1/csaf/feed.json" > "$SRV/b.exemple.test/csaf/feed-tlp-clear.json.redirect"
: > "$TMP/requests"
run "$CSAF"
expect "csaf : redirection vers un nom sûr suivie, vers une adresse IP refusée (fournisseur en échec)" \
	"$R/$(status csaf '.details.providers_failed')/$(grep -c '^cdn.exemple.test/b/provider-metadata.json' "$TMP/requests")/$(grep -c '^192\.0\.2\.1' "$TMP/requests" || true)" OK/1/1/0
expect "csaf : documents du fournisseur en échec gardés" "$(status csaf '.details.rows')" 3
rm "$SRV/b.exemple.test/csaf/feed-tlp-clear.json.redirect" "$SRV/b.exemple.test/.well-known/csaf/provider-metadata.json.redirect"

# --- Manifeste du dépôt ----------------------------------------------------------------
if python3 -c 'import yaml' 2> /dev/null; then
	M=$(python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "$ROOT/modules/csaf/module.yaml")
	expect "modules/csaf : feed csaf-providers exporté, quotidien" "$(jq -r '[.type, .feed.format, .feed.export.format, .feed.schedule] | join(" ")' <<< "$M")" "feed csaf-providers jsonl.gz daily"
	expect "modules/csaf : source = liste de confiance du BSI" "$(jq -r '.feed.source.kind + " " + .feed.source.ref' <<< "$M")" \
		"https https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json"
	expect "modules/csaf : licence relevée le 2026-12-12, appliance ≥ 1.3.4" "$(jq -r '[.license.spdx, .license.restrictions, .license.verified_at, .requires.appliance] | join(" ")' <<< "$M")" \
		"LicenseRef-CSAF-provider-terms none 2026-12-12 >=1.3.4"
	expect "modules/csaf : options fournisseurs ajoutés et distributions écartées (VEX Red Hat par défaut)" \
		"$(jq -r '[(.options.properties | keys | join(",")), .options.properties.skip.default[0], (.options_i18n | keys | join(","))] | join(" ")' <<< "$M")" \
		"extra_providers,skip https://security.access.redhat.com/data/csaf/v2/vex/ extra_providers,skip"
	defaults=$(jq -c '{extra_providers: .options.properties.extra_providers.default, skip: .options.properties.skip.default}' <<< "$M")
	expect "modules/csaf : défauts des options acceptés par le helper" "$(python3 - "$defaults" <<-'PY'
		import json, os, sys
		sys.path.insert(0, os.environ["PYLIB"])
		from scanoria import csaffeed
		print(len(csaffeed.options_of(json.loads(sys.argv[1]))[1]))
	PY
	)" 1
else
	ko "python3-yaml absent : manifeste non vérifié"
fi

echo "b65 : $PASS réussis, $FAIL échoués"
[[ $FAIL -eq 0 ]]
