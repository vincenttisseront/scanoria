# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Cibles DAST autorisées (CLAUDE.md § 6.5, 0.10 chantier A, contrat 49).

Demande du helper :
  resolve-dast-target {target_id, accept_change?}
  check-dast-dns {target_id}   lecture des enregistrements DNS (1.6.11, T8)

Le helper ne fait confiance à rien dans la demande : il relit lui-même la ligne
dast_targets (psql en tant que postgres, identifiant UUID validé), vérifie sa
forme exacte, puis :
  - analyse l'URL déclarée (http ou https, sans identifiants, nom complet ou
    adresse canonique) ;
  - résout LUI-MÊME le nom (resolvectl) et refuse toute la cible si une seule
    adresse est interdite : bouclage, lien local (métadonnées comprises),
    multidiffusion, réservée, adresse de l'appliance, ou adresse d'un réseau
    d'administration interne de l'appliance (réseaux Podman de récupération,
    DAST, services) ;
  - compare à l'épinglage précédent : une adresse nouvelle n'est jamais
    ajoutée en silence (E_DAST_RESOLUTION_CHANGED, avec les deux listes) ;
    seul accept_change, déposé par la console après la confirmation d'un
    administrateur, remplace l'épinglage ;
  - écrit l'enregistrement root /var/lib/scanoria/dast/targets/<id>.json
    (0600) que le runner relit avant chaque analyse (c'est lui, et non la
    ligne de la console, qui fait foi pour les adresses et le mode actif),
    puis recopie les adresses dans dast_targets.addresses pour l'affichage.
Une cible suspendue, expirée ou retirée perd son enregistrement : plus aucune
analyse ne peut la joindre. Aucun secret de cible (en-tête, cookie) n'est lu
ici : l'authentification n'intéresse que le runner, par la tâche.
"""

import ipaddress
import os
import re

from . import common
from .common import Fail

DAST_DIR = common.VARLIB + "/dast"
TARGETS_DIR = DAST_DIR + "/targets"
MAX_ADDRESSES = 8
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
# Même forme que la contrainte de la migration 022, plus stricte sur l'hôte.
URL_RE = re.compile(r"(https?)://(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?(/[^\s\x00-\x1f\x7f]*)?\Z")
STATES = ("active", "suspended", "expired", "removed")
KINDS = ("permanent", "ephemeral")
MODES = ("passive", "active")
CREATED_VIA = ("manual", "surface", "recette")

# Réseaux internes de l'appliance : jamais une cible (runner/dast-forbidden.conf).
def _internal_networks():
    nets = []
    with open(os.path.join(common.SHARE_DIR, "runner", "dast-forbidden.conf"), encoding="utf-8") as f:
        for line in f:
            text = line.partition("#")[0].strip()
            if text:
                nets.append(ipaddress.ip_network(text))
    if not nets:
        raise ValueError("dast-forbidden.conf lists no network")
    return tuple(nets)


INTERNAL_NETWORKS = _internal_networks()


def _when(s):
    """Horodatage ISO 8601 UTC, ou None s'il est mal formé."""
    try:
        return common.parse_iso(s) if isinstance(s, str) else None
    except ValueError:
        return None


# --------------------------------------------------------------------------
# Ligne dast_targets relue en base (jamais dans la demande)
# --------------------------------------------------------------------------

ROW_SQL = r"""SELECT json_build_object(
  'id', t.id, 'name', t.name, 'url', t.url, 'state', t.state, 'kind', t.kind,
  'expires_at', to_char(t.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
  'mode', t.mode, 'active_confirmed', (t.active_confirmed_by IS NOT NULL AND t.active_confirmed_at IS NOT NULL),
  'project_id', t.project_id, 'llm_app', t.llm_app, 'created_via', t.created_via,
  'addresses', (SELECT coalesce(json_agg(host(a) ORDER BY host(a)), '[]'::json) FROM unnest(t.addresses) AS a))
FROM dast_targets t WHERE t.id = :'target'::uuid;
"""

PIN_SQL = r"""UPDATE dast_targets SET addresses = string_to_array(:'addrs', ',')::inet[]
WHERE id = :'target'::uuid;
"""


def _psql(script, timeout):
    return common.run("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q",
                                  "-v", "ON_ERROR_STOP=1", "-d", "scanoria"],
                      input=script.encode("ascii"), timeout=timeout, stdout_limit=64 << 10)


def load_row(target_id, timeout=60):
    if not UUID_RE.match(target_id):
        raise Fail("E_DAST_TARGET_NOT_FOUND", "invalid target id")
    r = _psql("\\set target '%s'\n%s" % (target_id, ROW_SQL), timeout)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "cannot read the DAST target")
    text = r.text.strip()
    if not text:
        raise Fail("E_DAST_TARGET_NOT_FOUND", "DAST target not found")
    try:
        row = common.loads_strict(text.encode("utf-8"))
    except common.JsonError:
        raise Fail("E_INTERNAL", "DAST target row unreadable")
    return check_row(row, target_id)


def check_row(row, target_id):
    """Forme exacte de la ligne : rien n'est supposé sûr parce que vient de la base."""
    if not isinstance(row, dict) or row.get("id") != target_id:
        raise Fail("E_DAST_TARGET_NOT_FOUND", "DAST target not found")
    if not isinstance(row.get("name"), str) or not NAME_RE.match(row["name"]):
        raise Fail("E_DAST_TARGET_NOT_FOUND", "DAST target has an invalid name")
    if row.get("state") not in STATES or row.get("kind") not in KINDS or row.get("mode") not in MODES \
            or row.get("created_via") not in CREATED_VIA:
        raise Fail("E_DAST_TARGET_STATE", "DAST target has an invalid state")
    if not isinstance(row.get("url"), str):
        raise Fail("E_DAST_URL", "DAST target has no URL")
    exp = row.get("expires_at")
    if (row["kind"] == "ephemeral") != isinstance(exp, str):
        raise Fail("E_DAST_TARGET_STATE", "an ephemeral target needs an expiry, a permanent one has none")
    if exp is not None and _when(exp) is None:
        raise Fail("E_DAST_TARGET_STATE", "DAST target has an invalid expiry")
    if row["mode"] == "active" and row.get("active_confirmed") is not True:
        raise Fail("E_DAST_MODE_NOT_CONFIRMED", "active mode was not confirmed by an administrator")
    pid = row.get("project_id")
    if pid is not None and (not isinstance(pid, str) or not UUID_RE.match(pid)):
        raise Fail("E_DAST_TARGET_NOT_FOUND", "DAST target has an invalid project")
    addrs = row.get("addresses")
    if not isinstance(addrs, list) or len(addrs) > 64 or not all(isinstance(a, str) for a in addrs):
        raise Fail("E_DAST_TARGET_STATE", "DAST target has invalid addresses")
    return row


# --------------------------------------------------------------------------
# URL, résolution et adresses interdites
# --------------------------------------------------------------------------

def parse_url(url):
    """(schéma, hôte, port, adresse littérale ou None) ; lève Fail E_DAST_URL."""
    from . import netutil
    if not isinstance(url, str) or len(url) > 512:
        raise Fail("E_DAST_URL", "invalid target URL")
    m = URL_RE.match(url)
    if not m or "@" in url.split("/", 3)[2]:
        raise Fail("E_DAST_URL", "target URL must be http(s)://host[:port][/path] without credentials")
    scheme, host, port = m.group(1), m.group(2), m.group(3)
    port = int(port) if port else (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise Fail("E_DAST_URL", "invalid target port")
    bracketed = host.startswith("[")
    host = host.strip("[]")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if bracketed and literal is None:
        raise Fail("E_DAST_URL", "invalid IPv6 address")
    if literal is not None:
        if str(literal) != host.lower():
            raise Fail("E_DAST_URL", "IP address must be in canonical form")
        if literal.version == 6:
            raise Fail("E_DAST_URL", "IPv6 targets are not supported (the DAST network is IPv4)")
        return scheme, str(literal), port, literal
    host = host.lower()
    if not netutil.check_fqdn(host):
        raise Fail("E_DAST_URL", "target host must be a fully qualified name or an IPv4 address")
    return scheme, host, port, None


def forbidden(addr, own):
    """Raison du refus d'une adresse de cible, ou None."""
    from . import aiendpoint
    why = aiendpoint.forbidden(addr, own)
    if why:
        return why
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for n in INTERNAL_NETWORKS:
        if addr.version == n.version and addr in n:
            return "administration"
    if addr.version == 4 and addr == ipaddress.ip_address("255.255.255.255"):
        return "reserved"
    return None


def resolve(host, literal, timeout=20):
    """Adresses IPv4 de la cible, triées ; Fail si une seule adresse (v4 ou v6) est interdite."""
    from . import aiendpoint
    from . import dns as dnscheck
    from . import netutil
    if literal is not None:
        found = [literal]
    else:
        found = []
        for rtype in ("A", "AAAA"):
            for s in dnscheck.lookup(host, rtype, timeout):
                a = netutil.parse_address(s)
                if a is not None and a not in found:
                    found.append(a)
    if not found:
        raise Fail("E_DAST_UNRESOLVED", "target name does not resolve")
    if len(found) > MAX_ADDRESSES:
        raise Fail("E_DAST_UNRESOLVED", "target name resolves to too many addresses")
    own = aiendpoint.local_addresses()
    for a in found:
        why = forbidden(a, own)
        if why:
            raise Fail("E_DAST_FORBIDDEN_ADDRESS", "target resolves to a forbidden address (%s)" % why,
                       {"address": str(a), "reason": why})
    v4 = sorted({str(a) for a in found if a.version == 4}, key=lambda s: tuple(int(x) for x in s.split(".")))
    if not v4:
        raise Fail("E_DAST_UNRESOLVED", "target has no IPv4 address (the DAST network is IPv4)")
    return v4


# --------------------------------------------------------------------------
# Enregistrement root lu par le runner
# --------------------------------------------------------------------------

def record_path(target_id):
    if not UUID_RE.match(target_id or ""):
        raise Fail("E_DAST_TARGET_NOT_FOUND", "invalid target id")
    return os.path.join(TARGETS_DIR, target_id + ".json")


def load_record(target_id):
    """Enregistrement de la cible, ou None (absent, illisible ou de forme inattendue : échec fermé)."""
    try:
        rec = common.load_json_file(record_path(target_id), 16 << 10)
    except (OSError, common.JsonError, Fail):
        return None
    if not isinstance(rec, dict) or rec.get("version") != 1 or rec.get("target_id") != target_id:
        return None
    addrs = rec.get("addresses")
    if not isinstance(addrs, list) or not 1 <= len(addrs) <= MAX_ADDRESSES:
        return None
    for a in addrs:
        try:
            if not isinstance(a, str) or ipaddress.ip_address(a).version != 4:
                return None
        except ValueError:
            return None
    if not isinstance(rec.get("url"), str) or not isinstance(rec.get("host"), str) \
            or not isinstance(rec.get("port"), int) or not isinstance(rec.get("active_allowed"), bool):
        return None
    exp = rec.get("expires_at")
    if exp is not None and _when(exp) is None:
        return None
    return rec


def record_usable(rec, now=None):
    """Raison pour laquelle l'enregistrement ne permet pas une analyse, ou None."""
    if rec is None:
        return "target-missing"
    exp = rec.get("expires_at")
    if exp is not None and _when(exp) <= (now or common.now()):
        return "target-expired"
    return None


def remove_record(target_id):
    try:
        os.unlink(record_path(target_id))
        return True
    except FileNotFoundError:
        return False


def _ensure_dirs():
    for d in (DAST_DIR, TARGETS_DIR):
        if os.path.islink(d):
            raise Fail("E_INTERNAL", "%s must not be a symbolic link" % d)
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)


def _expired(row):
    exp = row.get("expires_at")
    return exp is not None and _when(exp) <= common.now()


# --------------------------------------------------------------------------
# Demande resolve-dast-target
# --------------------------------------------------------------------------

def act_resolve_dast_target(c):
    p = c.req["params"]
    tid = p["target_id"]
    if not UUID_RE.match(tid):
        raise Fail("E_INVALID_PARAM", "invalid target id")
    accept = p.get("accept_change") is True
    try:
        return _resolve_target(c, tid, accept)
    except Fail as f:
        # Échec fermé : une ligne refusée, une URL, un nom ou une adresse qui ne passe plus retire
        # l'enregistrement, que le runner ne peut donc plus utiliser. Seul un changement de résolution
        # (anciennes adresses déjà confirmées) ou une panne interne (base illisible) le garde.
        if f.code not in KEEP_RECORD_CODES:
            remove_record(tid)
        raise


KEEP_RECORD_CODES = ("E_DAST_RESOLUTION_CHANGED", "E_INTERNAL")


def _resolve_target(c, tid, accept):
    row = load_row(tid, timeout=min(60, c.left()))
    if row["state"] != "active" or _expired(row):
        removed = remove_record(tid)
        state = "expired" if row["state"] == "active" else row["state"]
        return {"target_id": tid, "state": state, "record": "removed" if removed else "absent"}
    scheme, host, port, literal = parse_url(row["url"])
    addrs = resolve(host, literal, timeout=min(20, c.left()))
    previous = load_record(tid)
    pinned = previous["addresses"] if previous is not None and previous.get("url") == row["url"] else None
    changed = False
    if pinned is not None and not set(addrs) <= set(pinned):
        if not accept:
            raise Fail("E_DAST_RESOLUTION_CHANGED",
                       "target resolution changed: a new confirmation by an administrator is required",
                       {"previous": pinned, "resolved": addrs})
        changed = True
    elif pinned is not None:
        # Moins d'adresses qu'avant : jamais d'élargissement, l'épinglage se resserre.
        changed = addrs != pinned
    rec = {"version": 1, "target_id": tid, "name": row["name"], "url": row["url"], "scheme": scheme,
           "host": host, "port": port, "addresses": addrs,
           "active_allowed": row["mode"] == "active" and row.get("active_confirmed") is True,
           "expires_at": row.get("expires_at"), "project_id": row.get("project_id"),
           "llm_app": row.get("llm_app") is True, "kind": row["kind"], "created_via": row["created_via"],
           "pinned_at": common.iso(common.now()),
           "requested_by": c.req["requested_by"].get("username")}
    _ensure_dirs()
    common.write_json(record_path(tid), rec, mode=0o600, group_scanoria=False)
    r = _psql("\\set target '%s'\n\\set addrs '%s'\n%s" % (tid, ",".join(addrs), PIN_SQL), min(60, c.left()))
    if r.returncode != 0:
        common.log("dast: addresses of %s pinned, but not copied to the console database" % tid)
    return {"target_id": tid, "state": "active", "record": "written", "host": host, "port": port,
            "addresses": addrs, "previous": pinned, "changed": changed,
            "active_allowed": rec["active_allowed"],
            "resolved_at": rec["pinned_at"]}


# --------------------------------------------------------------------------
# Demande check-dast-dns (1.6.11, T8) : lecture seule
# --------------------------------------------------------------------------

DNS_RR_RE = re.compile(r"^\S+\s+IN\s+(CNAME|CAA)\s+(\S[^\r\n]{0,600}?)(?:\s+-- link: .*)?$", re.ASCII | re.MULTILINE)
DNS_NONE_RE = re.compile(rb"not found|does not have any RR", re.IGNORECASE)
CAA_RE = re.compile(r'([0-9]{1,3})\s+(issue|issuewild)\s+"([^"]{0,253})"\Z', re.ASCII)
MAX_CNAME, MAX_CAA = 8, 10


def dns_records(name, rtype, timeout):
    """Valeurs publiées, [] si le nom n'en a pas, None si le DNS n'a pas répondu (jamais pris pour « aucune »)."""
    r = common.run("resolvectl", ["query", "--legend=no", "--synthesize=no", "--cache=no", "-p", "dns", "-t", rtype, name],
                   timeout=timeout, stderr_tail=2000)
    if r.returncode != 0:
        return [] if DNS_NONE_RE.search(r.stderr or b"") else None
    if rtype in ("A", "AAAA"):
        from . import dns as dnscheck
        want = 4 if rtype == "A" else 6
        out = set()
        for m in dnscheck.RR_RE.finditer(r.text):
            try:
                a = ipaddress.ip_address(m.group(2))
            except ValueError:
                continue
            if m.group(1) == rtype and a.version == want:
                out.add(str(a))
        return sorted(out)
    return [m.group(2).strip() for m in DNS_RR_RE.finditer(r.text) if m.group(1) == rtype]


def read_dns(host, left):
    """Faits DNS d'un nom ; une lecture sans réponse vaut None."""
    from . import netutil

    def ask(name, rtype):
        t = min(10, left())
        return dns_records(name, rtype, t) if t >= 1 else None
    chain, name, cname_known = [], host, True
    while len(chain) < MAX_CNAME:
        found = ask(name, "CNAME")
        if found is None:
            cname_known = False
            break
        target = found[0].rstrip(".").lower() if found else ""
        if not target or not netutil.check_fqdn(target) or target in chain or target == host:
            break
        chain.append(target)
        name = target
    v4, v6 = ask(host, "A"), ask(host, "AAAA")
    # CAA : la règle du nom, sinon celle du domaine parent le plus proche (RFC 8659).
    labels, caa = host.split("."), None
    for i in range(max(1, len(labels) - 1)):
        at = ".".join(labels[i:])
        found = ask(at, "CAA")
        if found is None:
            break
        # Le premier ensemble trouvé fait foi, même s'il ne dit rien de l'émission (iodef seul).
        if found:
            rules = [m for m in (CAA_RE.match(v) for v in found) if m]
            caa = {"at": at, "issuers": [{"tag": m.group(2), "value": m.group(3)} for m in rules[:MAX_CAA]]}
            break
    else:
        caa = {"at": None, "issuers": []}
    return {"cname": chain if cname_known else None, "ipv4": v4[:16] if v4 is not None else None,
            "ipv6": v6[:16] if v6 is not None else None, "caa": caa}


def act_check_dast_dns(c):
    tid = c.req["params"]["target_id"]
    row = load_row(tid, timeout=min(60, c.left()))
    if row["state"] != "active" or _expired(row):
        raise Fail("E_DAST_TARGET_STATE", "DAST target is not active")
    _, host, _, literal = parse_url(row["url"])
    out = {"target_id": tid, "host": host, "checked_at": common.iso(common.now())}
    if literal is not None:
        return dict(out, literal=True)
    out.update(read_dns(host, lambda: int(c.left()) - 5), literal=False)
    rec = load_record(tid)
    # Lecture seule : un écart est rapporté, l'épinglage ne change que par resolve-dast-target.
    out["pinned"] = rec["addresses"] if rec is not None and rec["url"] == row["url"] else None
    return out
