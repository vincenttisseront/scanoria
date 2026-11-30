# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Sauvegardes globales de l'appliance (CLAUDE.md § 10, 1.0 chantier C, contrat 57).

Demandes du helper :
  run-backup              {run_id} | {trigger: schedule|pre-update}
  restore-backup          {run_id, mode: verify|restore, confirm?}
  test-backup-destination {destination_id}
et la tâche planifiée « scanoria-helper scheduled backup » (quotidienne,
puis essai de restauration mensuel de chaque destination).

Le helper ne fait confiance à rien dans la demande : il relit lui-même les
lignes backup_runs et backup_destinations (psql en tant que postgres,
identifiants UUID validés) et vérifie leur forme exacte. Les secrets (clé de
sauvegarde « backup-key », mot de passe SMB, secret S3) sont déchiffrés par la
clé de la console, ici seulement, jamais reçus d'une demande ni écrits dans un
journal, un résultat ou une destination.

Contenu d'une archive (docs/SECURITE.md, « Sauvegardes ») :
  console.dump            pg_dump -Fc de la base de la console
  keys/secret.key         clé des secrets de la console (indispensable)
  keys/ai-token.key       clé du jeton IA, si présente
  etc.tar                 /etc/scanoria (AC interne, certificats, clé de
                          l'appliance, configuration)
  modules/<id>/<stamp>/…  sauvegarde de chaque module permanent (backup.create)
  manifest.json           taille et SHA-256 de chaque fichier, inventaire
Le tout est mis en tar, compressé (zstd) et chiffré en flux par crypt.mjs
(AES-256-GCM par blocs, clé dérivée par fichier) AVANT d'être écrit, même sur
le disque local : aucune sauvegarde en clair ne quitte le répertoire de
préparation root (0700), retiré à la fin. Seule une restauration garde, le temps
de l'opération, une copie de sécurité en clair de l'état courant (root 0700,
disque de l'appliance), retirée dès que la restauration ou son retour arrière a
réussi. Une archive porte un compagnon
<nom>.json (format, identifiant, taille, SHA-256 du chiffré, empreinte publique
de la clé), sans aucun secret, qui permet de retrouver les sauvegardes d'une
destination sur une appliance neuve.

Destinations :
  local   /var/lib/scanoria/backups/local/<id>/ (root 0700)
  smb     monté par le helper sous /run/scanoria/backup/<id> (cifs, SMB 3)
  nfs     idem (NFS 4.1 ou 4.2, TCP)
  s3      HTTPS, signature v4, client s3.py lancé comme scanoria-backup
Montages : nosuid,nodev,noexec, toujours vers l'adresse épinglée. L'adresse est
validée (aucun bouclage, lien local, adresse de l'appliance ni réseau interne,
comme set-ai-endpoint et les cibles DAST) et épinglée par
test-backup-destination dans /var/lib/scanoria/backups/destinations/<id>.json,
avec l'empreinte de la configuration : une configuration changée exige un
nouvel essai avant toute sauvegarde. nftables (table inet scanoria_backup) :
le compte scanoria-backup ne sort que vers les serveurs S3 épinglés et leur
port ; SMB (445) et NFS (2049) ne sortent que vers les serveurs épinglés.
"""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import time

from . import backup, common
from .common import Fail

ROOT = common.VARLIB + "/backups"
STAGE = ROOT + "/stage"
LOCAL = ROOT + "/local"
PINS = ROOT + "/destinations"
PRE_RESTORE = ROOT + "/pre-restore"
RETENTION_FILE = ROOT + "/retention.json"
MNT = common.RUN + "/backup"
NFT_FILE = common.ETC + "/nftables/backup.nft"
TABLE = "scanoria_backup"
USER = "scanoria-backup"
CRYPT = os.path.join(common.LIB_DIR, "backup", "crypt.mjs")
SECRET_KEY = common.VARLIB + "/console/secret.key"
AI_TOKEN_KEY = common.VARLIB + "/console/ai-token.key"
CONSOLE_UNITS = ("scanoria-console.service", "scanoria-worker.service", "scanoria-ai.service")
CHECK_DB = "scanoria_restore_check"
KEY_SETTING = "backup.key_credential_id"
RESTORE_TEST_DAYS = 30
STALE_RUN_HOURS = 6

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
ARCHIVE_RE = re.compile(r"scanoria-([0-9]{8}T[0-9]{6}Z)-([0-9a-f]{8})\.scnbk\Z")
SUBPATH_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,7}\Z")
SHARE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9 ._$-]{0,79}\Z")
EXPORT_RE = re.compile(r"/([A-Za-z0-9_][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,7})?\Z")
SMB_USER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SMB_DOMAIN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}\Z")
BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
REGION_RE = re.compile(r"[a-z0-9-]{1,32}\Z")
PREFIX_RE = re.compile(r"([A-Za-z0-9_][A-Za-z0-9._-]{0,63}/){0,8}\Z")
ACCESS_KEY_RE = re.compile(r"[A-Za-z0-9+/=._-]{3,128}\Z")
S3_SECRET_RE = re.compile(r"[\x21-\x7e]{8,256}\Z")
HOST_RE = re.compile(r"(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?\Z")
SECRET_B64_RE = re.compile(r"[A-Za-z0-9+/=]{40,40000}\Z")
MODULE_FILE_RE = re.compile(r"modules/([a-z0-9][a-z0-9-]{0,39})/([0-9]{8}T[0-9]{6}Z(?:-[0-9])?)/([^/]{1,80})\Z")
FINGERPRINT_RE = re.compile(r"[0-9a-f]{32}\Z")

KINDS = ("local", "smb", "nfs", "s3")
TRIGGERS = ("schedule", "manual", "pre-update")
CONFIG_KEYS = {
    "local": (set(), set()),
    "smb": ({"host", "share"}, {"path", "domain", "version"}),
    "nfs": ({"host", "export"}, {"path", "version"}),
    "s3": ({"endpoint", "bucket"}, {"region", "prefix", "ca_pem"}),
}
DEFAULT_PORTS = {"smb": 445, "nfs": 2049, "s3": 443}
SMB_VERSIONS = ("3.1.1", "3.0")
NFS_VERSIONS = ("4.2", "4.1")
FIXED_FILES = ("manifest.json", "console.dump", "keys/secret.key", "keys/ai-token.key", "etc.tar")
MAX_FILE = 512 << 30
MAX_MANIFEST = 1 << 20
MAX_SIDECAR = 4096
MANIFEST_FORMAT = 1


# --------------------------------------------------------------------------
# PostgreSQL (psql en tant que postgres ; valeurs passées par -v, citées par psql)
# --------------------------------------------------------------------------

def psql(sql, variables=None, db="scanoria", timeout=120, limit=1 << 20):
    args = ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1"]
    for k, v in sorted((variables or {}).items()):
        args += ["-v", "%s=%s" % (k, v)]
    args += ["-d", db]
    r = common.run("runuser", args, input=sql.encode("utf-8"), timeout=timeout, stdout_limit=limit)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "PostgreSQL command failed")
    return r.text.strip()


def _json_row(text, what):
    if not text:
        return None
    try:
        return common.loads_strict(text.encode("utf-8"))
    except common.JsonError:
        raise Fail("E_INTERNAL", "%s unreadable" % what)


def _ts(col):
    return "to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')" % col


DEST_SQL = r"""SELECT json_build_object(
  'id', d.id, 'name', d.name, 'kind', d.kind, 'config', d.config, 'enabled', d.enabled,
  'retention_days', d.retention_days, 'retention_count', d.retention_count,
  'credential_id', d.credential_id, 'cred_kind', c.kind, 'cred_username', c.username,
  'secret_b64', translate(encode(c.secret_enc, 'base64'), E'\n', ''))
FROM backup_destinations d LEFT JOIN credentials c ON c.id = d.credential_id
WHERE d.id = :'dest'::uuid;
"""

DESTS_SQL = r"""SELECT coalesce(json_agg(d.id ORDER BY d.created_at), '[]'::json)
FROM backup_destinations d WHERE d.enabled;
"""

KEY_SQL = r"""SELECT json_build_object('id', c.id, 'kind', c.kind,
  'secret_b64', translate(encode(c.secret_enc, 'base64'), E'\n', ''))
FROM appliance_settings s JOIN credentials c ON c.id::text = (s.value #>> '{}')
WHERE s.key = :'key';
"""

RUN_SQL = r"""SELECT json_build_object('id', r.id, 'destination_id', r.destination_id, 'trigger', r.trigger,
  'status', r.status, 'sha256', r.sha256, 'size_bytes', r.size_bytes, 'contents', r.contents,
  'created_at', """ + _ts("r.created_at") + r""")
FROM backup_runs r WHERE r.id = :'run'::uuid;
"""


def load_destination(dest_id):
    if not isinstance(dest_id, str) or not UUID_RE.match(dest_id):
        raise Fail("E_BACKUP_NOT_FOUND", "invalid destination id")
    row = _json_row(psql(DEST_SQL, {"dest": dest_id}), "backup destination")
    if not isinstance(row, dict) or row.get("id") != dest_id:
        raise Fail("E_BACKUP_NOT_FOUND", "backup destination not found")
    return check_destination(row)


def load_run(run_id):
    if not isinstance(run_id, str) or not UUID_RE.match(run_id):
        raise Fail("E_BACKUP_NOT_FOUND", "invalid backup id")
    row = _json_row(psql(RUN_SQL, {"run": run_id}), "backup run")
    if not isinstance(row, dict) or row.get("id") != run_id or row.get("trigger") not in TRIGGERS \
            or row.get("status") not in ("pending", "running", "succeeded", "failed") \
            or not isinstance(row.get("destination_id"), str) or not UUID_RE.match(row["destination_id"]):
        raise Fail("E_BACKUP_NOT_FOUND", "backup not found")
    return row


def load_key():
    """Ligne credentials de la clé de sauvegarde désignée par le réglage (jamais la dernière venue)."""
    row = _json_row(psql(KEY_SQL, {"key": KEY_SETTING}), "backup key")
    if not isinstance(row, dict) or row.get("kind") != "backup-key" or not isinstance(row.get("id"), str) \
            or not UUID_RE.match(row["id"]) or not isinstance(row.get("secret_b64"), str) \
            or not SECRET_B64_RE.match(row["secret_b64"]):
        raise Fail("E_BACKUP_KEY", "no backup key: create a destination in the console first")
    return row


def enabled_destinations():
    ids = _json_row(psql(DESTS_SQL), "backup destinations") or []
    if not isinstance(ids, list) or not all(isinstance(i, str) and UUID_RE.match(i) for i in ids):
        raise Fail("E_INTERNAL", "backup destinations unreadable")
    return ids


def insert_run(dest_id, trigger):
    rid = psql("INSERT INTO backup_runs (destination_id, trigger) VALUES (:'dest'::uuid, :'trigger') RETURNING id;",
               {"dest": dest_id, "trigger": trigger})
    if not UUID_RE.match(rid):
        raise Fail("E_INTERNAL", "backup run not created")
    return rid


def mark_running(run_id):
    out = psql("UPDATE backup_runs SET status = 'running', started_at = now(), error = NULL "
               "WHERE id = :'run'::uuid AND status = 'pending' RETURNING id;", {"run": run_id})
    if out != run_id:
        raise Fail("E_BACKUP_STATE", "backup %s is not pending" % run_id)


def mark_succeeded(run_id, size, sha, contents):
    psql("UPDATE backup_runs SET status = 'succeeded', finished_at = now(), size_bytes = :'size'::bigint, "
         "sha256 = :'sha', contents = :'contents'::jsonb, error = NULL WHERE id = :'run'::uuid;",
         {"run": run_id, "size": str(int(size)), "sha": sha, "contents": json.dumps(contents, sort_keys=True)})


def mark_failed(run_id, err):
    text = ("%s: %s" % (err.code, err.message))[:2000]
    try:
        psql("UPDATE backup_runs SET status = 'failed', finished_at = now(), error = :'err' "
             "WHERE id = :'run'::uuid AND status IN ('pending', 'running');", {"run": run_id, "err": text})
    except Fail:
        common.log("backup %s: failure could not be recorded" % run_id)


def mark_tested(run_id, contents=None):
    if contents is None:
        psql("UPDATE backup_runs SET restore_tested_at = now() WHERE id = :'run'::uuid;", {"run": run_id})
    else:
        psql("UPDATE backup_runs SET restore_tested_at = now(), contents = :'contents'::jsonb WHERE id = :'run'::uuid;",
             {"run": run_id, "contents": json.dumps(contents, sort_keys=True)})


def mark_destination(dest_id, err):
    psql("UPDATE backup_destinations SET last_test_at = now(), last_error = nullif(:'err', '') WHERE id = :'dest'::uuid;",
         {"dest": dest_id, "err": "" if err is None else ("%s: %s" % (err.code, err.message))[:2000]})


def close_stale_runs():
    """Exécutions restées « running » après un arrêt brutal : closes en échec."""
    try:
        psql("UPDATE backup_runs SET status = 'failed', finished_at = now(), error = 'E_BACKUP_FAILED: interrupted' "
             "WHERE status IN ('pending', 'running') AND created_at < now() - make_interval(hours => :'h'::int);",
             {"h": str(STALE_RUN_HOURS)})
    except Fail:
        pass


# --------------------------------------------------------------------------
# Destination : forme exacte, adresse, épinglage
# --------------------------------------------------------------------------

def _host_port(text, default_port, what):
    m = HOST_RE.match(text) if isinstance(text, str) else None
    if not m:
        raise Fail("E_BACKUP_DESTINATION", "invalid %s host" % what)
    from . import netutil
    host, port = m.group(1), int(m.group(2)) if m.group(2) else default_port
    if not 1 <= port <= 65535:
        raise Fail("E_BACKUP_DESTINATION", "invalid %s port" % what)
    bracketed = host.startswith("[")
    host = host.strip("[]")
    literal = netutil.parse_address(host)
    if bracketed and literal is None:
        raise Fail("E_BACKUP_DESTINATION", "invalid IPv6 address")
    if literal is not None:
        if str(literal) != host.lower():
            raise Fail("E_BACKUP_DESTINATION", "IP address must be in canonical form")
        return str(literal), port, literal
    host = host.lower()
    if not netutil.check_fqdn(host):
        raise Fail("E_BACKUP_DESTINATION", "%s host must be a fully qualified name or an IP address" % what)
    return host, port, None


def check_destination(row):
    """Destination normalisée ; rien n'est supposé sûr parce que vient de la base."""
    if not isinstance(row.get("name"), str) or not NAME_RE.match(row["name"]) or row.get("kind") not in KINDS:
        raise Fail("E_BACKUP_DESTINATION", "backup destination has an invalid name or kind")
    kind, cfg = row["kind"], row.get("config")
    if not isinstance(cfg, dict):
        raise Fail("E_BACKUP_DESTINATION", "backup destination has no configuration")
    need, opt = CONFIG_KEYS[kind]
    if not need <= set(cfg) or not set(cfg) <= need | opt or not all(isinstance(v, str) for v in cfg.values()):
        raise Fail("E_BACKUP_DESTINATION", "backup destination configuration has unexpected fields")
    for k in ("retention_days", "retention_count"):
        if not isinstance(row.get(k), int) or isinstance(row.get(k), bool):
            raise Fail("E_BACKUP_DESTINATION", "invalid retention")
    if not 1 <= row["retention_days"] <= 3650 or not 1 <= row["retention_count"] <= 1000:
        raise Fail("E_BACKUP_DESTINATION", "invalid retention")
    d = {"id": row["id"], "name": row["name"], "kind": kind, "enabled": row.get("enabled") is True,
         "retention_days": row["retention_days"], "retention_count": row["retention_count"],
         "config_sha256": hashlib.sha256(json.dumps([kind, cfg, row.get("credential_id")], sort_keys=True)
                                         .encode("utf-8")).hexdigest()}
    path = cfg.get("path", "")
    if path and (not SUBPATH_RE.match(path) or ".." in path.split("/")):
        raise Fail("E_BACKUP_DESTINATION", "invalid destination path")
    d["path"] = path
    if kind == "local":
        return d
    if kind == "smb":
        d["host"], d["port"], d["literal"] = _host_port(cfg["host"], DEFAULT_PORTS["smb"], "SMB")
        if not SHARE_RE.match(cfg["share"]):
            raise Fail("E_BACKUP_DESTINATION", "invalid SMB share")
        d["share"] = cfg["share"]
        dom = cfg.get("domain", "")
        if dom and not SMB_DOMAIN_RE.match(dom):
            raise Fail("E_BACKUP_DESTINATION", "invalid SMB domain")
        d["domain"] = dom
        d["version"] = cfg.get("version", SMB_VERSIONS[0])
        if d["version"] not in SMB_VERSIONS:
            raise Fail("E_BACKUP_DESTINATION", "SMB version must be 3.1.1 or 3.0")
        d["username"], d["secret"] = _credential(row, "smb-password")
        if not SMB_USER_RE.match(d["username"] or ""):
            raise Fail("E_BACKUP_DESTINATION", "invalid SMB user name")
    elif kind == "nfs":
        d["host"], d["port"], d["literal"] = _host_port(cfg["host"], DEFAULT_PORTS["nfs"], "NFS")
        if not EXPORT_RE.match(cfg["export"]) or ".." in cfg["export"].split("/"):
            raise Fail("E_BACKUP_DESTINATION", "invalid NFS export")
        d["export"] = cfg["export"]
        d["version"] = cfg.get("version", NFS_VERSIONS[0])
        if d["version"] not in NFS_VERSIONS:
            raise Fail("E_BACKUP_DESTINATION", "NFS version must be 4.2 or 4.1")
        if row.get("credential_id") is not None:
            raise Fail("E_BACKUP_DESTINATION", "an NFS destination has no credential")
    else:
        ep = cfg["endpoint"]
        if not isinstance(ep, str) or not ep.startswith("https://") or "@" in ep or ep.count("/") != 2:
            raise Fail("E_BACKUP_DESTINATION", "S3 endpoint must be https://host[:port]")
        d["host"], d["port"], d["literal"] = _host_port(ep[8:], DEFAULT_PORTS["s3"], "S3")
        if not BUCKET_RE.match(cfg["bucket"]) or ".." in cfg["bucket"]:
            raise Fail("E_BACKUP_DESTINATION", "invalid S3 bucket")
        d["bucket"] = cfg["bucket"]
        d["region"] = cfg.get("region", "us-east-1")
        if not REGION_RE.match(d["region"]):
            raise Fail("E_BACKUP_DESTINATION", "invalid S3 region")
        prefix = cfg.get("prefix", "")
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        if not PREFIX_RE.match(prefix) or ".." in prefix.split("/"):
            raise Fail("E_BACKUP_DESTINATION", "invalid S3 prefix")
        d["prefix"] = prefix
        ca = cfg.get("ca_pem", "")
        if ca:
            from .helper import pem_ok
            if len(ca) > 12000 or not pem_ok(ca) or "-----BEGIN CERTIFICATE-----" not in ca or "PRIVATE KEY" in ca:
                raise Fail("E_BACKUP_DESTINATION", "S3 CA must be PEM certificates")
        d["ca_pem"] = ca
        d["username"], d["secret"] = _credential(row, "s3-secret")
        if not ACCESS_KEY_RE.match(d["username"] or ""):
            raise Fail("E_BACKUP_DESTINATION", "invalid S3 access key id")
    return d


def _credential(row, kind):
    """(nom d'utilisateur, secret scellé) ; le déchiffrement attend l'usage (unseal)."""
    if not isinstance(row.get("credential_id"), str) or not UUID_RE.match(row["credential_id"]) \
            or row.get("cred_kind") != kind or not isinstance(row.get("secret_b64"), str) \
            or not SECRET_B64_RE.match(row["secret_b64"]):
        raise Fail("E_BACKUP_DESTINATION", "destination credential missing")
    user = row.get("cred_username")
    return (user if isinstance(user, str) else None), {"id": row["credential_id"], "b64": row["secret_b64"]}


def unseal(sealed, timeout=30):
    """Secret d'une destination, déchiffré par la clé de la console (contrat 2)."""
    from . import runners
    r = common.run("node", [runners.UNSEAL, SECRET_KEY, sealed["id"]], input=sealed["b64"].encode("ascii"),
                   timeout=timeout, stdout_limit=4096)
    if r.returncode != 0:
        raise Fail("E_BACKUP_DESTINATION", "destination credential cannot be decrypted")
    try:
        return r.stdout.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise Fail("E_BACKUP_DESTINATION", "destination credential is not text")


def forbidden(addr, own):
    from . import dast
    return dast.forbidden(addr, own)


def resolve(dest):
    """Adresses autorisées du serveur (triées) ; Fail si une seule est interdite."""
    from . import aiendpoint, netutil
    from . import dns as dnscheck
    if dest["literal"] is not None:
        found = [dest["literal"]]
    else:
        found = []
        for rtype in ("A", "AAAA"):
            for s in dnscheck.lookup(dest["host"], rtype, 20):
                a = netutil.parse_address(s)
                if a is not None and a not in found:
                    found.append(a)
    if not found:
        raise Fail("E_BACKUP_UNRESOLVED", "destination name does not resolve")
    if len(found) > 8:
        raise Fail("E_BACKUP_UNRESOLVED", "destination name resolves to too many addresses")
    own = aiendpoint.local_addresses()
    for a in found:
        why = forbidden(a, own)
        if why:
            raise Fail("E_BACKUP_FORBIDDEN_ADDRESS", "destination resolves to a forbidden address (%s)" % why,
                       {"address": str(a), "reason": why})
    return sorted((str(a) for a in found), key=lambda s: (":" in s, s))


def pin_path(dest_id):
    return os.path.join(PINS, dest_id + ".json")


def load_pin(dest):
    """Épinglage de la destination ; Fail si absent ou fait sur une autre configuration."""
    if dest["kind"] == "local":
        return {"addresses": []}
    try:
        pin = common.load_json_file(pin_path(dest["id"]), 64 << 10)
    except (OSError, common.JsonError):
        raise Fail("E_BACKUP_DESTINATION", "destination not tested yet: test it in the console")
    if not isinstance(pin, dict) or pin.get("config_sha256") != dest["config_sha256"] \
            or not isinstance(pin.get("addresses"), list) or not pin["addresses"]:
        raise Fail("E_BACKUP_DESTINATION", "destination changed since its last test: test it again")
    from . import netutil
    for a in pin["addresses"]:
        if not isinstance(a, str) or netutil.parse_address(a) is None or str(netutil.parse_address(a)) != a:
            raise Fail("E_BACKUP_DESTINATION", "destination pin is corrupt")
    return pin


def write_pin(dest, addresses):
    os.makedirs(PINS, mode=0o700, exist_ok=True)
    common.write_json(pin_path(dest["id"]), {
        "version": 1, "id": dest["id"], "kind": dest["kind"], "config_sha256": dest["config_sha256"],
        "host": dest["host"], "port": dest["port"], "addresses": addresses,
        "pinned_at": common.iso(common.now())}, 0o600, group_scanoria=False)


def drop_stale_pins(keep_ids):
    try:
        names = os.listdir(PINS)
    except FileNotFoundError:
        return
    for n in names:
        if n.endswith(".json") and n[:-5] not in keep_ids and UUID_RE.match(n[:-5]):
            os.unlink(os.path.join(PINS, n))


def backup_uid():
    if common.TEST_ROOT:
        v = os.environ.get("SCANORIA_TEST_BACKUP_UID", "")
        return int(v) if v.isdigit() else 64992
    import pwd
    return pwd.getpwnam(USER).pw_uid


def render_nft(pins, uid):
    """Table de sortie : S3 pour scanoria-backup, SMB/NFS (montages du noyau) vers les seuls serveurs épinglés."""
    s3 = {4: [], 6: []}
    mounts = {4: [], 6: []}
    for p in sorted(pins, key=lambda x: x.get("id", "")):
        bucket = s3 if p.get("kind") == "s3" else mounts if p.get("kind") in ("smb", "nfs") else None
        if bucket is None or not isinstance(p.get("port"), int):
            continue
        for a in p.get("addresses") or []:
            el = "%s . %d" % (a, p["port"])
            v = 6 if ":" in a else 4
            if el not in bucket[v]:
                bucket[v].append(el)
    lines = ["# Généré par scanoria-helper (sauvegardes, contrat 57) : ne pas modifier.",
             "table inet %s" % TABLE, "delete table inet %s" % TABLE, "table inet %s {" % TABLE,
             "\tchain output {", "\t\ttype filter hook output priority filter; policy accept;"]
    for v, fam in ((4, "ip"), (6, "ip6")):
        if s3[v]:
            lines.append("\t\tmeta skuid %d %s daddr . tcp dport { %s } accept" % (uid, fam, ", ".join(s3[v])))
    lines.append("\t\tmeta skuid %d counter reject" % uid)
    for v, fam in ((4, "ip"), (6, "ip6")):
        if mounts[v]:
            lines.append("\t\t%s daddr . tcp dport { %s } accept" % (fam, ", ".join(mounts[v])))
    lines += ["\t\ttcp dport { 445, 2049 } counter reject", "\t}", "}", ""]
    return "\n".join(lines)


def all_pins():
    out = []
    try:
        names = sorted(os.listdir(PINS))
    except FileNotFoundError:
        return out
    for n in names:
        if not (n.endswith(".json") and UUID_RE.match(n[:-5])):
            continue
        try:
            p = common.load_json_file(os.path.join(PINS, n), 64 << 10)
        except (OSError, common.JsonError):
            continue
        if isinstance(p, dict):
            out.append(p)
    return out


def apply_nft():
    text = render_nft(all_pins(), backup_uid())
    os.makedirs(os.path.dirname(NFT_FILE), mode=0o700, exist_ok=True)
    tmp = NFT_FILE + ".new"
    common.atomic_write(tmp, text, 0o600, group_scanoria=False)
    try:
        if common.run("nft", ["-c", "-f", tmp], timeout=60).returncode != 0:
            raise Fail("E_INTERNAL", "backup ruleset rejected by nft -c")
        if common.run("nft", ["-f", tmp], timeout=60).returncode != 0:
            raise Fail("E_INTERNAL", "backup ruleset could not be loaded")
        os.rename(tmp, NFT_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# --------------------------------------------------------------------------
# Répertoires sûrs (aucun lien suivi)
# --------------------------------------------------------------------------

def private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise Fail("E_BACKUP_FAILED", "%s is not a trusted directory" % os.path.basename(path))
    os.chmod(path, 0o700)
    return path


def open_subdir(base, sub, create):
    """Descripteur du répertoire base/sub, parcouru composant par composant sans lien."""
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in [x for x in sub.split("/") if x]:
            if part in (".", ".."):
                raise Fail("E_BACKUP_DESTINATION", "invalid destination path")
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                raise Fail("E_BACKUP_DESTINATION", "destination path is missing or not a directory")
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def sha256_fd(fd):
    h = hashlib.sha256()
    size = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            break
        h.update(b)
        size += len(b)
    return h.hexdigest(), size


def sha256_path(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Fail("E_BACKUP_INVALID", "not a regular file")
        return sha256_fd(fd)
    finally:
        os.close(fd)


# --------------------------------------------------------------------------
# Destinations : répertoire (local, montage) ou S3
# --------------------------------------------------------------------------

class DirTarget:
    """Archives dans un répertoire (disque local ou partage monté)."""

    def __init__(self, base, sub, cleanup=None):
        self.base, self.sub, self._cleanup = base, sub, cleanup

    def _dir(self, create=True):
        return open_subdir(self.base, self.sub, create)

    def put(self, name, src):
        dfd = self._dir()
        try:
            part = "." + name + ".part"
            try:
                os.unlink(part, dir_fd=dfd)
            except FileNotFoundError:
                pass
            out = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            try:
                with open(src, "rb") as f:
                    while True:
                        b = f.read(1 << 20)
                        if not b:
                            break
                        os.write(out, b)
                os.fsync(out)
            finally:
                os.close(out)
            os.rename(part, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            # Relu sur la destination : ce qui est écrit est ce qui a été chiffré.
            rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
            try:
                return sha256_fd(rfd)
            finally:
                os.close(rfd)
        finally:
            os.close(dfd)

    def put_bytes(self, name, data):
        dfd = self._dir()
        try:
            part = "." + name + ".part"
            try:
                os.unlink(part, dir_fd=dfd)
            except FileNotFoundError:
                pass
            out = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            try:
                os.write(out, data)
                os.fsync(out)
            finally:
                os.close(out)
            os.rename(part, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        finally:
            os.close(dfd)

    def get(self, name, dest, limit):
        dfd = self._dir(create=False)
        try:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            except FileNotFoundError:
                raise Fail("E_BACKUP_NOT_FOUND", "archive %s is not on the destination" % name)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                    raise Fail("E_BACKUP_INVALID", "archive %s is not a regular file of the expected size" % name)
                os.set_blocking(fd, True)
                out = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    while True:
                        b = os.read(fd, 1 << 20)
                        if not b:
                            break
                        os.write(out, b)
                finally:
                    os.close(out)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)

    def get_bytes(self, name, limit):
        dfd = self._dir(create=False)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise Fail("E_BACKUP_INVALID", "not a regular file")
                os.set_blocking(fd, True)
                data = os.read(fd, limit + 1)
            finally:
                os.close(fd)
        except FileNotFoundError:
            return None
        finally:
            os.close(dfd)
        return data if len(data) <= limit else None

    def list(self):
        dfd = self._dir()
        try:
            out = []
            for n in os.listdir(dfd):
                if ARCHIVE_RE.match(n) or (n.endswith(".json") and ARCHIVE_RE.match(n[:-5])):
                    st = os.stat(n, dir_fd=dfd, follow_symlinks=False)
                    if stat.S_ISREG(st.st_mode):
                        out.append((n, st.st_size))
            return out
        finally:
            os.close(dfd)

    def delete(self, name):
        dfd = self._dir(create=False)
        try:
            os.unlink(name, dir_fd=dfd)
        except FileNotFoundError:
            pass
        finally:
            os.close(dfd)

    def close(self):
        if self._cleanup:
            self._cleanup()
            self._cleanup = None


class S3Target:
    """Archives dans un bucket S3 compatible, par le client s3.py (compte scanoria-backup)."""

    def __init__(self, dest, pin, timeout):
        self.dest, self.timeout = dest, timeout
        self.conf = {"host": dest["host"], "port": dest["port"], "addresses": pin["addresses"],
                     "bucket": dest["bucket"], "region": dest["region"],
                     # Liste bornée aux archives (un bucket partagé peut porter bien d'autres objets).
                     "prefix": dest["prefix"] + "scanoria-",
                     "access_key": dest["username"], "secret_key": None, "timeout": 120}
        if dest.get("ca_pem"):
            self.conf["ca_pem"] = dest["ca_pem"]

    def _secret(self):
        if self.conf["secret_key"] is None:
            sk = unseal(self.dest["secret"])
            if not S3_SECRET_RE.match(sk):
                raise Fail("E_BACKUP_DESTINATION", "S3 secret has an unexpected form")
            self.conf["secret_key"] = sk
        return self.conf

    def _run(self, op, args=(), stdin=None, stdout=None):
        import sys
        conf = self._secret()
        cr, cw = os.pipe()
        rr, rw = os.pipe()
        argv = [sys.executable, "-I", os.path.join(common.LIB_DIR, "py", "run.py"), "backup-s3", op,
                "--config-fd", str(cr), "--result-fd", str(rw)] + list(args)
        kw = {}
        if not common.TEST_ROOT:
            # Jamais root : seul scanoria-backup sort vers le serveur S3 (nftables, meta skuid).
            import pwd
            pw = pwd.getpwnam(USER)
            kw = {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": []}
        env = common.child_env()
        if common.TEST_ROOT and os.environ.get("SCANORIA_TEST_S3_CA"):
            env["SCANORIA_TEST_S3_CA"] = os.environ["SCANORIA_TEST_S3_CA"]
        try:
            proc = subprocess.Popen(argv, stdin=stdin or subprocess.DEVNULL, stdout=stdout or subprocess.DEVNULL,
                                    pass_fds=(cr, rw), env=env, cwd="/", close_fds=True, start_new_session=True, **kw)
        except OSError:
            for fd in (cr, cw, rr, rw):
                os.close(fd)
            raise Fail("E_BACKUP_STORAGE", "S3 client could not start")
        os.close(cr)
        os.close(rw)
        with os.fdopen(cw, "wb") as f:
            f.write(json.dumps(conf).encode("utf-8"))
        # Le délai vaut pour tout le transfert : le résultat est lu avec une échéance,
        # jamais par une lecture bloquante qu'un serveur lent tiendrait ouverte.
        import select
        end = time.monotonic() + self.timeout
        chunks, size = [], 0
        try:
            while size <= 1 << 22:
                left = end - time.monotonic()
                if left <= 0 or not select.select([rr], [], [], left)[0]:
                    common.kill_group(proc)
                    raise Fail("E_TIMEOUT", "S3 transfer timed out")
                b = os.read(rr, 1 << 16)
                if not b:
                    break
                chunks.append(b)
                size += len(b)
        finally:
            os.close(rr)
        raw = b"".join(chunks)
        try:
            proc.wait(timeout=max(5, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            common.kill_group(proc)
            raise Fail("E_TIMEOUT", "S3 transfer timed out")
        try:
            res = common.loads_strict(raw)
        except common.JsonError:
            raise Fail("E_BACKUP_STORAGE", "S3 client failed")
        if not isinstance(res, dict) or res.get("ok") is not True:
            msg = res.get("message") if isinstance(res, dict) and isinstance(res.get("message"), str) else "S3 error"
            kind = res.get("error") if isinstance(res, dict) else None
            raise Fail("E_BACKUP_UNREACHABLE" if kind in ("unreachable", "network", "tls") else "E_BACKUP_STORAGE", msg[:300])
        return res

    def key(self, name):
        return self.dest["prefix"] + name

    def put(self, name, src):
        size = os.path.getsize(src)
        with open(src, "rb") as f:
            self._run("put", [self.key(name), str(size)], stdin=f)
        return sha256_path(src)

    def put_bytes(self, name, data):
        import tempfile
        with tempfile.TemporaryFile(dir=private_dir(STAGE)) as f:
            f.write(data)
            f.flush()
            f.seek(0)
            self._run("put", [self.key(name), str(len(data))], stdin=f)

    def get(self, name, dest, limit):
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            try:
                self._run("get", [self.key(name), str(limit)], stdout=out)
            except Fail as e:
                if "NoSuchKey" in e.message or "404" in e.message:
                    raise Fail("E_BACKUP_NOT_FOUND", "archive %s is not on the destination" % name)
                raise

    def get_bytes(self, name, limit):
        path = os.path.join(private_dir(STAGE), ".sidecar-%d" % os.getpid())
        try:
            try:
                self.get(name, path, limit)
            except Fail:
                return None
            with open(path, "rb") as f:
                return f.read(limit + 1)
        finally:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    def list(self):
        res = self._run("list")
        out = []
        for item in res.get("objects") or []:
            if isinstance(item, list) and len(item) == 2 and isinstance(item[0], str) and isinstance(item[1], int):
                name = item[0][len(self.dest["prefix"]):] if item[0].startswith(self.dest["prefix"]) else None
                if name and "/" not in name and (ARCHIVE_RE.match(name) or (name.endswith(".json") and ARCHIVE_RE.match(name[:-5]))):
                    out.append((name, item[1]))
        return out

    def delete(self, name):
        self._run("delete", [self.key(name)])

    def close(self):
        self.conf["secret_key"] = None


def mount_point(dest_id):
    private_dir(common.RUN)
    base = private_dir(MNT)
    mp = os.path.join(base, dest_id)
    try:
        st = os.lstat(mp)
    except FileNotFoundError:
        os.mkdir(mp, 0o700)
        return mp
    if not stat.S_ISDIR(st.st_mode):
        raise Fail("E_BACKUP_MOUNT", "mount point is not a directory")
    if not common.TEST_ROOT and os.path.ismount(mp):
        common.run("umount", [mp], timeout=120)
    return mp


def mount_args(dest, pin, mp, cred_file=None):
    """Arguments de mount : adresse épinglée, nosuid,nodev,noexec toujours."""
    addr = pin["addresses"][0]
    if dest["kind"] == "smb":
        opts = ["nosuid", "nodev", "noexec", "vers=" + dest["version"], "credentials=" + cred_file,
                "ip=" + addr, "port=%d" % dest["port"], "uid=0", "gid=0", "file_mode=0600", "dir_mode=0700",
                "nobrl", "noperm"]
        return ["-t", "cifs", "//%s/%s" % (dest["host"], dest["share"]), mp, "-o", ",".join(opts)]
    opts = ["nosuid", "nodev", "noexec", "vers=" + dest["version"], "proto=tcp" if ":" not in addr else "proto=tcp6",
            "port=%d" % dest["port"], "sec=sys", "soft", "timeo=150", "retrans=3"]
    server = "[%s]" % addr if ":" in addr else addr
    return ["-t", "nfs4", "%s:%s" % (server, dest["export"]), mp, "-o", ",".join(opts)]


def smb_credentials(dest, path):
    password = unseal(dest["secret"])
    if not password or any(c in password for c in "\r\n\x00") or len(password) > 256:
        raise Fail("E_BACKUP_DESTINATION", "SMB password has an unexpected form")
    lines = ["username=" + dest["username"], "password=" + password]
    if dest["domain"]:
        lines.append("domain=" + dest["domain"])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def open_target(dest, timeout):
    """Destination prête à recevoir ou à rendre des archives (montée si besoin)."""
    if dest["kind"] == "local":
        private_dir(ROOT)
        base = private_dir(LOCAL)
        private_dir(os.path.join(base, dest["id"]))
        return DirTarget(os.path.join(base, dest["id"]), dest["path"])
    pin = load_pin(dest)
    if dest["kind"] == "s3":
        return S3Target(dest, pin, timeout)
    mp = mount_point(dest["id"])
    cred = None
    if dest["kind"] == "smb":
        cred = os.path.join(private_dir(MNT), ".cred-" + dest["id"])
        try:
            os.unlink(cred)
        except FileNotFoundError:
            pass
        smb_credentials(dest, cred)
    try:
        r = common.run("mount", mount_args(dest, pin, mp, cred), timeout=120, stderr_tail=400)
    finally:
        if cred:
            os.unlink(cred)
    if r.returncode != 0:
        raise Fail("E_BACKUP_MOUNT", "%s share could not be mounted (exit %d)" % (dest["kind"].upper(), r.returncode))
    if not common.TEST_ROOT and not os.path.ismount(mp):
        raise Fail("E_BACKUP_MOUNT", "share is not mounted")

    def umount():
        if common.run("umount", [mp], timeout=120).returncode != 0:
            common.run("umount", ["-l", mp], timeout=60)
        try:
            os.rmdir(mp)
        except OSError:
            pass
    try:
        return DirTarget(mp, dest["path"], umount)
    except BaseException:
        umount()
        raise


# --------------------------------------------------------------------------
# Chiffrement (crypt.mjs) et compression (zstd)
# --------------------------------------------------------------------------

class KeyFile:
    """Clé de sauvegarde scellée (chiffrée par la clé de la console) dans un fichier root 0600 éphémère."""

    def __init__(self, key_row):
        self.id = key_row["id"]
        self.b64 = key_row["secret_b64"]
        self.path = None

    def __enter__(self):
        d = private_dir(STAGE)
        self.path = os.path.join(d, ".key-%s-%d" % (self.id[:8], os.getpid()))
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(self.b64)
        return self

    def __exit__(self, *exc):
        try:
            os.unlink(self.path)
        except (FileNotFoundError, TypeError):
            pass

    def argv(self, mode):
        node = common.resolve("node")
        if node is None:
            raise Fail("E_BACKUP_FAILED", "Node.js is missing")
        return [node, CRYPT, mode, SECRET_KEY, self.id, self.path]


def fingerprint(kf):
    try:
        p = subprocess.run(kf.argv("fingerprint"), stdin=subprocess.DEVNULL, capture_output=True,
                           env=common.child_env(), timeout=60, cwd="/", check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Fail("E_BACKUP_KEY", "backup key unusable")
    out = p.stdout.decode("ascii", "replace")
    if p.returncode != 0 or not FINGERPRINT_RE.match(out):
        raise Fail("E_BACKUP_KEY", "backup key cannot be decrypted")
    return out


def _zstd():
    exe = common.resolve("zstd")
    if exe is None:
        raise Fail("E_BACKUP_FAILED", "zstd is missing")
    return exe


def pack(stage_dir, names, kf, out_path, timeout):
    """tar (dans l'ordre de names) → zstd → crypt.mjs encrypt → out_path (0600, O_EXCL)."""
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    out = os.fdopen(fd, "wb")
    z = n = None
    try:
        z = subprocess.Popen([_zstd(), "-q", "-3", "-T0", "-c"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env=common.child_env(), cwd="/", close_fds=True)
        n = subprocess.Popen(kf.argv("encrypt"), stdin=z.stdout, stdout=out, env=common.child_env(), cwd="/",
                             close_fds=True)
        z.stdout.close()
        end = time.monotonic() + timeout
        with tarfile.open(fileobj=z.stdin, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for name in names:
                if time.monotonic() > end:
                    raise Fail("E_TIMEOUT", "backup timed out")
                path = os.path.join(stage_dir, name)
                ti = tarfile.TarInfo(name)
                st = os.lstat(path)
                if stat.S_ISDIR(st.st_mode):
                    ti.type, ti.mode = tarfile.DIRTYPE, 0o700
                    tar.addfile(ti)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    raise Fail("E_BACKUP_FAILED", "unexpected file in the backup")
                ti.size, ti.mode, ti.mtime = st.st_size, 0o600, int(st.st_mtime)
                with open(path, "rb") as f:
                    tar.addfile(ti, f)
        z.stdin.close()
        rz = z.wait(timeout=max(30, end - time.monotonic()))
        rn = n.wait(timeout=max(30, end - time.monotonic()))
        if rz != 0 or rn != 0:
            raise Fail("E_BACKUP_FAILED", "backup could not be compressed and encrypted")
        out.flush()
        os.fsync(out.fileno())
    except BaseException:
        for p in (z, n):
            if p is not None and p.poll() is None:
                p.kill()
        out.close()
        try:
            os.unlink(out_path)
        except FileNotFoundError:
            pass
        raise
    out.close()


def _member_ok(name, is_dir):
    if name.startswith("/") or "\\" in name or any(p in ("", ".", "..") for p in name.split("/")):
        return False
    if is_dir:
        return name in ("keys", "modules") or re.fullmatch(
            r"modules/[a-z0-9][a-z0-9-]{0,39}(/[0-9]{8}T[0-9]{6}Z(-[0-9])?)?", name) is not None
    if name in FIXED_FILES:
        return True
    m = MODULE_FILE_RE.match(name)
    return bool(m and (m.group(3) == backup.MANIFEST or backup.FILE_RE.match(m.group(3))))


def unpack(enc_path, kf, dest_dir, timeout, max_bytes):
    """crypt.mjs decrypt → zstd -d → tar, extrait sans lien ni chemin hors de dest_dir.

    Tout ce qui est extrait est jeté si le déchiffrement échoue à la fin
    (troncature, altération, autre clé) : l'appelant supprime dest_dir."""
    n = z = None
    total = 0
    seen = set()
    end = time.monotonic() + timeout
    with open(enc_path, "rb") as src:
        try:
            n = subprocess.Popen(kf.argv("decrypt"), stdin=src, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 env=common.child_env(), cwd="/", close_fds=True)
            z = subprocess.Popen([_zstd(), "-q", "-d", "-c"], stdin=n.stdout, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, env=common.child_env(), cwd="/", close_fds=True)
            n.stdout.close()
            try:
                with tarfile.open(fileobj=z.stdout, mode="r|") as tar:
                    for ti in tar:
                        if time.monotonic() > end:
                            raise Fail("E_TIMEOUT", "restore timed out")
                        if ti.name in seen or not (ti.isdir() or ti.isreg()) or not _member_ok(ti.name, ti.isdir()):
                            raise Fail("E_BACKUP_INVALID", "unexpected entry in the archive")
                        seen.add(ti.name)
                        path = os.path.join(dest_dir, ti.name)
                        if ti.isdir():
                            os.mkdir(path, 0o700)
                            continue
                        total += ti.size
                        if ti.size > MAX_FILE or total > max_bytes:
                            raise Fail("E_DISK_SPACE", "archive larger than the free space")
                        f = tar.extractfile(ti)
                        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                        with os.fdopen(fd, "wb") as out:
                            shutil.copyfileobj(f, out, 1 << 20)
            except tarfile.TarError:
                raise Fail("E_BACKUP_DECRYPT", "archive content unreadable")
            except FileNotFoundError:
                raise Fail("E_BACKUP_INVALID", "archive entry out of order")
            rz = z.wait(timeout=max(30, end - time.monotonic()))
            rn = n.wait(timeout=max(30, end - time.monotonic()))
        except BaseException:
            for p in (z, n):
                if p is not None and p.poll() is None:
                    p.kill()
            # Un défaut de déchiffrement se lit au code de crypt.mjs, pas à l'erreur tar qu'il provoque.
            if n is not None:
                try:
                    if n.wait(timeout=30) == 3:
                        raise Fail("E_BACKUP_DECRYPT", "archive cannot be decrypted: wrong key or altered data")
                except subprocess.TimeoutExpired:
                    pass
            raise
    if rn != 0:
        raise Fail("E_BACKUP_DECRYPT", "archive cannot be decrypted: wrong key or altered data")
    if rz != 0:
        raise Fail("E_BACKUP_DECRYPT", "archive content unreadable")
    return seen


# --------------------------------------------------------------------------
# Préparation d'une archive
# --------------------------------------------------------------------------

def _copy_file(src, dst, limit=None):
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (limit is not None and st.st_size > limit):
            raise Fail("E_BACKUP_FAILED", "%s is not a regular file" % os.path.basename(src))
        os.set_blocking(fd, True)
        out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            while True:
                b = os.read(fd, 1 << 20)
                if not b:
                    break
                os.write(out, b)
        finally:
            os.close(out)
    finally:
        os.close(fd)


def etc_tar(dest):
    """/etc/scanoria en tar (fichiers réguliers et répertoires seulement, liens ignorés)."""
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out, tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        if not os.path.isdir(common.ETC):
            return
        for top, dirs, files in os.walk(common.ETC, followlinks=False):
            dirs.sort()
            rel_top = os.path.relpath(top, common.ETC)
            for name in sorted(files):
                path = os.path.join(top, name)
                rel = name if rel_top == "." else os.path.join(rel_top, name)
                if rel.startswith("nftables/") and rel.endswith(".new"):
                    continue
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_size > (64 << 20):
                    continue
                ti = tarfile.TarInfo(rel)
                ti.size, ti.mode, ti.uid, ti.gid, ti.mtime = st.st_size, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, int(st.st_mtime)
                with open(path, "rb") as f:
                    tar.addfile(ti, f)


def dump_console(dest, timeout):
    rc = backup.run_to_file("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["pg_dump"], "-Fc", "scanoria"],
                            dest, timeout=timeout)
    if rc != 0:
        raise Fail("E_BACKUP_FAILED", "console database backup failed")


def schema_version(db="scanoria"):
    v = psql("SELECT coalesce(max(version), 0) FROM schema_migrations;", db=db)
    return int(v) if v.isdigit() else 0


def collect(stage_dir, c, timeout):
    """Remplit stage_dir ; retourne (noms dans l'ordre du tar, inventaire sans secret)."""
    from . import modules
    names = []
    console_dump = os.path.join(stage_dir, "console.dump")
    dump_console(console_dump, timeout)
    names.append("console.dump")
    os.mkdir(os.path.join(stage_dir, "keys"), 0o700)
    names.append("keys")
    if not os.path.exists(SECRET_KEY):
        raise Fail("E_BACKUP_FAILED", "console secret key missing")
    _copy_file(SECRET_KEY, os.path.join(stage_dir, "keys", "secret.key"), 4096)
    names.append("keys/secret.key")
    if os.path.exists(AI_TOKEN_KEY):
        _copy_file(AI_TOKEN_KEY, os.path.join(stage_dir, "keys", "ai-token.key"), 4096)
        names.append("keys/ai-token.key")
    etc_tar(os.path.join(stage_dir, "etc.tar"))
    names.append("etc.tar")
    inventory = []
    errors = []
    reg = modules.load_registry()
    os.mkdir(os.path.join(stage_dir, "modules"), 0o700)
    names.append("modules")
    for mid, e in sorted(reg["modules"].items()):
        m = e.get("manifest") or {}
        if m.get("type") != "service":
            continue
        if e.get("status") not in ("healthy", "disabled"):
            errors.append({"id": mid, "error": "module is %s" % e.get("status")})
            continue
        try:
            stamp = modules.take_backup(c, e, "scheduled")
            d, man = backup.verify(mid, stamp)
        except Fail as err:
            errors.append({"id": mid, "error": err.code})
            continue
        base = os.path.join("modules", mid)
        os.mkdir(os.path.join(stage_dir, base), 0o700)
        os.mkdir(os.path.join(stage_dir, base, stamp), 0o700)
        names += [base, os.path.join(base, stamp)]
        for f in man["files"] + [{"name": backup.MANIFEST}]:
            rel = os.path.join(base, stamp, f["name"])
            os.link(os.path.join(d, f["name"]), os.path.join(stage_dir, rel)) if _same_fs(d, stage_dir) \
                else _copy_file(os.path.join(d, f["name"]), os.path.join(stage_dir, rel))
            names.append(rel)
        inventory.append({"id": mid, "version": man["module_version"][:64], "backup": stamp,
                          "database": any(f["name"] == "db.dump" for f in man["files"]),
                          "volumes": [f["name"][7:-4] for f in man["files"] if f["name"].startswith("volume-")],
                          "size_bytes": sum(f["size"] for f in man["files"])})
    if errors:
        # G13 dans l'esprit : une sauvegarde incomplète n'est jamais déclarée réussie.
        raise Fail("E_BACKUP_FAILED", "module backups failed: %s" % ", ".join(
            "%s (%s)" % (x["id"], x["error"]) for x in errors)[:1500], {"modules": errors})
    return names, inventory


def _same_fs(a, b):
    try:
        return os.stat(a).st_dev == os.stat(b).st_dev
    except OSError:
        return False


def write_manifest(stage_dir, names, inventory, fp):
    files = []
    plain = 0
    for n in names:
        p = os.path.join(stage_dir, n)
        if os.path.isdir(p):
            continue
        digest, size = sha256_path(p)
        files.append({"name": n, "sha256": digest, "size": size})
        plain += size
    fqdn = None
    try:
        fqdn = (common.load_json_file(common.ETC + "/appliance.json", 1 << 16) or {}).get("fqdn")
    except (OSError, common.JsonError, AttributeError):
        pass
    man = {"format": MANIFEST_FORMAT, "created_at": common.iso(common.now()),
           "appliance_version": common.installed_version() or "unknown",
           "schema_version": schema_version(), "fqdn": fqdn if isinstance(fqdn, str) else None,
           "key_fingerprint": fp, "modules": inventory, "files": files}
    common.write_json(os.path.join(stage_dir, "manifest.json"), man, 0o600, group_scanoria=False)
    contents = {"format": MANIFEST_FORMAT, "appliance_version": man["appliance_version"],
                "schema_version": man["schema_version"], "fqdn": man["fqdn"], "key_fingerprint": fp,
                "console": {"database_bytes": next((f["size"] for f in files if f["name"] == "console.dump"), 0),
                            "ai_token_key": "keys/ai-token.key" in names},
                "modules": inventory, "files": len(files), "plain_bytes": plain}
    return ["manifest.json"] + names, contents


def new_stage(tag):
    private_dir(ROOT)
    base = private_dir(STAGE)
    d = os.path.join(base, tag)
    shutil.rmtree(d, ignore_errors=True)
    os.mkdir(d, 0o700)
    return d


def clean_stage():
    """Préparations laissées par un arrêt brutal (jamais d'archive en clair qui traîne)."""
    try:
        for n in os.listdir(STAGE):
            p = os.path.join(STAGE, n)
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p, ignore_errors=True)
            else:
                os.unlink(p)
    except FileNotFoundError:
        pass


def free_bytes(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


# --------------------------------------------------------------------------
# Rétention (nombre et jours ; jamais la dernière sauvegarde réussie)
# --------------------------------------------------------------------------

def retention_victims(names, count, days, keep_name, now):
    """Archives à retirer parmi names (archives seulement), la plus récente d'abord."""
    import datetime
    dated = []
    for n in names:
        m = ARCHIVE_RE.match(n)
        if not m:
            continue
        t = datetime.datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        dated.append((t, n))
    dated.sort(key=lambda x: (x[0], x[1]), reverse=True)
    out = []
    for i, (t, n) in enumerate(dated):
        if n == keep_name:
            continue
        if i >= count or now - t > datetime.timedelta(days=days):
            out.append(n)
    return out


def apply_retention(target, dest, keep_name):
    names = [n for n, _ in target.list()]
    victims = retention_victims([n for n in names if not n.endswith(".json")], dest["retention_count"],
                                dest["retention_days"], keep_name, common.now())
    for n in victims:
        target.delete(n)
        if n + ".json" in names:
            target.delete(n + ".json")
    return victims


def module_keep():
    """Nombre de sauvegardes par module gardées sur l'appliance (backup.prune)."""
    try:
        v = common.load_json_file(RETENTION_FILE, 4096)
        n = v.get("module_keep") if isinstance(v, dict) else None
        if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 30:
            return n
    except (OSError, common.JsonError):
        pass
    return backup.KEEP


def write_retention(dests):
    """Rétention des sauvegardes de module : celle de la destination locale, sinon la plus
    longue des destinations actives, bornée à 30 (place disque) ; 3 sans destination."""
    local = [d for d in dests if d["kind"] == "local"]
    pool = local or dests
    keep = min(30, max([d["retention_count"] for d in pool] or [backup.KEEP]))
    private_dir(ROOT)
    common.write_json(RETENTION_FILE, {"module_keep": keep}, 0o600, group_scanoria=False)


# --------------------------------------------------------------------------
# Sauvegarde
# --------------------------------------------------------------------------

def archive_name(run_id, now=None):
    return "scanoria-%s-%s.scnbk" % ((now or common.now()).strftime("%Y%m%dT%H%M%SZ"), run_id[:8])


def sidecar(run_id, created_at, size, sha, fp):
    return (json.dumps({"format": MANIFEST_FORMAT, "run_id": run_id, "created_at": created_at, "size": size,
                        "sha256": sha, "key_fingerprint": fp,
                        "appliance_version": common.installed_version() or "unknown"}, sort_keys=True) + "\n").encode()


def build(c, kf, run_tag, timeout):
    """Archive chiffrée prête à envoyer : (chemin, sha256, taille, inventaire, empreinte de clé)."""
    stage = new_stage(run_tag)
    try:
        fp = fingerprint(kf)
        names, inventory = collect(stage, c, timeout)
        names, contents = write_manifest(stage, names, inventory, fp)
        out = os.path.join(private_dir(STAGE), run_tag + ".scnbk")
        pack(stage, names, kf, out, timeout)
    except OSError as e:
        if getattr(e, "errno", None) == 28:
            raise Fail("E_DISK_SPACE", "not enough disk space to prepare the backup")
        raise
    finally:
        # Préparation en clair retirée dès l'archive chiffrée écrite, réussite ou non.
        shutil.rmtree(stage, ignore_errors=True)
    sha, size = sha256_path(out)
    return out, sha, size, contents, fp


def send(dest, run_id, enc, sha, size, contents, fp, timeout):
    """Archive et compagnon sur la destination, puis rétention."""
    name = archive_name(run_id)
    target = open_target(dest, timeout)
    try:
        wsha, wsize = target.put(name, enc)
        if (wsha, wsize) != (sha, size):
            target.delete(name)
            raise Fail("E_BACKUP_FAILED", "archive written on the destination differs from the encrypted archive")
        target.put_bytes(name + ".json", sidecar(run_id, common.iso(common.now()), size, sha, fp))
        removed = apply_retention(target, dest, name)
    finally:
        target.close()
    out = dict(contents)
    out.update(archive=name, destination=dest["name"], retention_removed=len(removed))
    return out


def as_fail(exc, what):
    """Erreur système (disque plein, partage perdu…) traduite en code de résultat, sans chemin."""
    if getattr(exc, "errno", None) == 28:
        return Fail("E_DISK_SPACE", "not enough space: " + what)
    return Fail("E_BACKUP_FAILED", "%s (%s)" % (what, type(exc).__name__))


def run_backups(c, runs, timeout):
    """Exécute des lignes backup_runs (pending) : une seule archive pour toutes."""
    close_stale_runs()
    key = None
    try:
        key = load_key()
    except Fail as err:
        for rid, _ in runs:
            mark_failed(rid, err)
        raise
    dests = {}
    for rid, dest_id in runs:
        try:
            mark_running(rid)
            dests[rid] = load_destination(dest_id)
            if dests[rid]["kind"] != "local":
                load_pin(dests[rid])
        except Fail as err:
            dests.pop(rid, None)
            mark_failed(rid, err)
    if not dests:
        raise Fail("E_BACKUP_DESTINATION", "no usable backup destination")
    write_retention(list(dests.values()))
    if any(d["kind"] != "local" for d in dests.values()):
        # Table de sortie rechargée depuis les épinglages (elle ne survit pas à un redémarrage
        # sans scanoria-firewall) : jamais d'envoi sans elle.
        apply_nft()
    clean_stage()
    results = []
    tag = sorted(dests)[0]
    with KeyFile(key) as kf:
        try:
            enc, sha, size, contents, fp = build(c, kf, tag, timeout)
        except Fail as err:
            for rid in dests:
                mark_failed(rid, err)
            clean_stage()
            raise
        try:
            failures = []
            for rid, dest in sorted(dests.items()):
                try:
                    out = send(dest, rid, enc, sha, size, contents, fp, timeout)
                    mark_succeeded(rid, size, sha, out)
                    results.append({"run_id": rid, "destination": dest["name"], "status": "succeeded"})
                except Exception as exc:  # noqa: BLE001 — une erreur d'écriture ne laisse jamais une exécution « running »
                    err = exc if isinstance(exc, Fail) else as_fail(exc, "archive could not be written on the destination")
                    mark_failed(rid, err)
                    failures.append(err)
                    results.append({"run_id": rid, "destination": dest["name"], "status": "failed", "code": err.code})
        finally:
            clean_stage()
    output = {"runs": results, "size_bytes": size, "sha256": sha}
    if failures:
        raise Fail(failures[0].code, failures[0].message, output)
    return output


def act_run_backup(c):
    p = c.params
    if "run_id" in p:
        run = load_run(p["run_id"])
        if run["status"] != "pending":
            raise Fail("E_BACKUP_STATE", "backup %s is %s" % (run["id"], run["status"]))
        return run_backups(c, [(run["id"], run["destination_id"])], max(60, c.left() - 60))
    trigger = p.get("trigger")
    if trigger not in ("schedule", "pre-update"):
        raise Fail("E_INVALID_PARAM", "run-backup needs run_id or trigger")
    ids = enabled_destinations()
    if not ids:
        return {"runs": [], "skipped": "no destination"}
    runs = [(insert_run(d, trigger), d) for d in ids]
    return run_backups(c, runs, max(60, c.left() - 60))


# --------------------------------------------------------------------------
# Essai d'une destination
# --------------------------------------------------------------------------

def known_runs():
    text = psql("SELECT coalesce(json_agg(id::text), '[]'::json) FROM backup_runs;")
    ids = _json_row(text, "backup runs") or []
    return set(i for i in ids if isinstance(i, str))


def import_found(dest, target, fp):
    """Archives de la destination absentes de la base (appliance neuve) : enregistrées
    comme réussies, à vérifier avant toute restauration (contents.imported)."""
    found = target.list()
    names = {n: s for n, s in found}
    known = known_runs()
    imported = 0
    for n, size in sorted(names.items()):
        if not ARCHIVE_RE.match(n) or n + ".json" not in names or imported >= 50:
            continue
        raw = target.get_bytes(n + ".json", MAX_SIDECAR)
        try:
            meta = common.loads_strict(raw) if raw else None
        except common.JsonError:
            meta = None
        if not isinstance(meta, dict) or meta.get("format") != MANIFEST_FORMAT:
            continue
        rid, sha, created = meta.get("run_id"), meta.get("sha256"), meta.get("created_at")
        if not (isinstance(rid, str) and UUID_RE.match(rid) and rid[:8] == ARCHIVE_RE.match(n).group(2)
                and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) and meta.get("size") == size
                and isinstance(created, str)) or rid in known:
            continue
        try:
            common.parse_iso(created)
        except ValueError:
            continue
        contents = {"format": MANIFEST_FORMAT, "imported": True, "archive": n, "destination": dest["name"],
                    "key_fingerprint": meta.get("key_fingerprint") if FINGERPRINT_RE.match(str(meta.get("key_fingerprint"))) else None,
                    "same_key": meta.get("key_fingerprint") == fp}
        psql("INSERT INTO backup_runs (id, destination_id, trigger, status, started_at, finished_at, size_bytes, sha256, contents) "
             "VALUES (:'run'::uuid, :'dest'::uuid, 'manual', 'succeeded', :'at'::timestamptz, :'at'::timestamptz, "
             ":'size'::bigint, :'sha', :'contents'::jsonb) ON CONFLICT (id) DO NOTHING;",
             {"run": rid, "dest": dest["id"], "at": created, "size": str(size), "sha": sha,
              "contents": json.dumps(contents, sort_keys=True)})
        imported += 1
    return len([n for n in names if ARCHIVE_RE.match(n)]), imported


def act_test_backup_destination(c):
    dest_id = c.params["destination_id"]
    try:
        dest = load_destination(dest_id)
    except Fail as err:
        if err.code != "E_BACKUP_NOT_FOUND":
            mark_destination(dest_id, err)
        else:
            # Destination supprimée : son épinglage et ses règles sont retirés.
            try:
                os.unlink(pin_path(dest_id)) if UUID_RE.match(dest_id) else None
            except FileNotFoundError:
                pass
            apply_nft()
        raise
    target = None
    try:
        addresses = []
        if dest["kind"] != "local":
            addresses = resolve(dest)
            write_pin(dest, addresses)
            apply_nft()
        target = open_target(dest, max(60, c.left() - 30))
        probe = ".scanoria-probe-%s" % dest_id[:8]
        if isinstance(target, DirTarget):
            target.put_bytes(probe, b"scanoria\n")
            if target.get_bytes(probe, 64) != b"scanoria\n":
                raise Fail("E_BACKUP_FAILED", "destination did not return what was written")
            target.delete(probe)
        fp = None
        try:
            with KeyFile(load_key()) as kf:
                fp = fingerprint(kf)
        except Fail:
            fp = None
        count, imported = import_found(dest, target, fp)
    except Fail as err:
        if dest["kind"] != "local":
            # Essai raté : aucune sortie laissée ouverte vers une adresse non validée.
            try:
                os.unlink(pin_path(dest_id))
            except FileNotFoundError:
                pass
            try:
                apply_nft()
            except Fail as e2:
                common.log("backup firewall not reloaded: %s" % e2.message)
        mark_destination(dest_id, err)
        raise
    finally:
        if target is not None:
            target.close()
    mark_destination(dest_id, None)
    return {"destination_id": dest_id, "kind": dest["kind"], "addresses": addresses, "archives": count,
            "imported": imported}


# --------------------------------------------------------------------------
# Vérification et restauration
# --------------------------------------------------------------------------

def fetch(run, dest, c, stage):
    contents = run.get("contents") if isinstance(run.get("contents"), dict) else {}
    name = contents.get("archive")
    if not isinstance(name, str) or not ARCHIVE_RE.match(name) or not isinstance(run.get("sha256"), str):
        raise Fail("E_BACKUP_INVALID", "backup has no archive")
    size = run.get("size_bytes")
    if not isinstance(size, int) or size <= 0:
        raise Fail("E_BACKUP_INVALID", "backup has no size")
    if free_bytes(STAGE) < size * 3:
        raise Fail("E_DISK_SPACE", "not enough disk space to verify the backup")
    enc = os.path.join(stage, "archive.scnbk")
    target = open_target(dest, max(60, c.left() - 60))
    try:
        target.get(name, enc, size)
        raw = target.get_bytes(name + ".json", MAX_SIDECAR)
    finally:
        target.close()
    sha, got = sha256_path(enc)
    if sha != run["sha256"] or got != size:
        raise Fail("E_BACKUP_INVALID", "archive on the destination does not match its recorded checksum")
    side = None
    try:
        side = common.loads_strict(raw) if raw else None
    except common.JsonError:
        side = None
    return enc, (side.get("key_fingerprint") if isinstance(side, dict) else None)


def check_manifest(d, seen):
    try:
        man = common.load_json_file(os.path.join(d, "manifest.json"), MAX_MANIFEST)
    except (OSError, common.JsonError):
        raise Fail("E_BACKUP_INVALID", "backup manifest unreadable")
    if not isinstance(man, dict) or man.get("format") != MANIFEST_FORMAT or not isinstance(man.get("files"), list):
        raise Fail("E_BACKUP_INVALID", "backup manifest malformed")
    listed = set()
    for f in man["files"]:
        if not (isinstance(f, dict) and isinstance(f.get("name"), str) and _member_ok(f["name"], False)
                and f["name"] != "manifest.json" and isinstance(f.get("sha256"), str)
                and re.fullmatch(r"[0-9a-f]{64}", f["sha256"]) and isinstance(f.get("size"), int)) \
                or f["name"] in listed:
            raise Fail("E_BACKUP_INVALID", "backup manifest malformed")
        listed.add(f["name"])
        digest, size = sha256_path(os.path.join(d, f["name"]))
        if digest != f["sha256"] or size != f["size"]:
            raise Fail("E_BACKUP_INVALID", "checksum mismatch for %s" % f["name"])
    files = {n for n in seen if not os.path.isdir(os.path.join(d, n))} - {"manifest.json"}
    if files != listed:
        raise Fail("E_BACKUP_INVALID", "archive files do not match the manifest")
    for required in ("console.dump", "keys/secret.key", "etc.tar"):
        if required not in listed:
            raise Fail("E_BACKUP_INVALID", "backup lacks %s" % required)
    if os.path.getsize(os.path.join(d, "keys", "secret.key")) != 32:
        raise Fail("E_BACKUP_INVALID", "backup console key has a wrong size")
    return man


def check_database(d, timeout):
    """Base restaurée dans une base jetable : schéma lisible et pas plus récent que l'appliance."""
    psql("DROP DATABASE IF EXISTS %s WITH (FORCE);" % CHECK_DB, db="postgres", timeout=300)
    psql("CREATE DATABASE %s TEMPLATE template0 ENCODING 'UTF8';" % CHECK_DB, db="postgres", timeout=300)
    try:
        rc = backup.run_from_file("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["pg_restore"],
                                              "--no-owner", "--no-privileges", "--exit-on-error", "-d", CHECK_DB],
                                  os.path.join(d, "console.dump"), timeout=timeout)
        if rc != 0:
            raise Fail("E_BACKUP_INVALID", "console database dump cannot be restored")
        got = schema_version(CHECK_DB)
        cur = schema_version()
        if got <= 0:
            raise Fail("E_BACKUP_INVALID", "console database dump has no schema")
        if got > cur:
            raise Fail("E_BACKUP_SCHEMA", "backup comes from a newer appliance (schema %d, this appliance %d)" % (got, cur),
                       {"backup_schema": got, "appliance_schema": cur})
        return got
    finally:
        try:
            psql("DROP DATABASE IF EXISTS %s WITH (FORCE);" % CHECK_DB, db="postgres", timeout=300)
        except Fail:
            common.log("scratch database %s not dropped" % CHECK_DB)


def verify_run(run, c, stage):
    """Restauration d'essai complète dans un espace jetable ; retourne (répertoire, manifeste, schéma)."""
    dest = load_destination(run["destination_id"])
    with KeyFile(load_key()) as kf:
        fp = fingerprint(kf)
        enc, side_fp = fetch(run, dest, c, stage)
        if side_fp is not None and side_fp != fp:
            raise Fail("E_BACKUP_KEY", "backup was made with another backup key",
                       {"archive_key": side_fp if FINGERPRINT_RE.match(str(side_fp)) else None, "current_key": fp})
        d = os.path.join(stage, "content")
        os.mkdir(d, 0o700)
        seen = unpack(enc, kf, d, max(60, c.left() - 120), max(0, free_bytes(stage) - (256 << 20)))
    os.unlink(enc)
    man = check_manifest(d, seen)
    got = check_database(d, max(60, c.left() - 60))
    return d, man, got


def _verified_contents(run, man, got):
    contents = dict(run.get("contents") or {})
    contents.update(verified=True, schema_version=got, appliance_version=man.get("appliance_version"),
                    fqdn=man.get("fqdn") if isinstance(man.get("fqdn"), str) else None,
                    modules=[{k: x.get(k) for k in ("id", "version", "backup", "database", "volumes", "size_bytes")}
                             for x in man.get("modules") or [] if isinstance(x, dict)][:200],
                    files=len(man["files"]))
    return contents


def _snapshot(timeout):
    """Copie de sécurité locale de l'état actuel, pour le retour arrière d'une restauration."""
    private_dir(ROOT)
    base = private_dir(PRE_RESTORE)
    for n in os.listdir(base):
        shutil.rmtree(os.path.join(base, n), ignore_errors=True)
    d = os.path.join(base, common.now().strftime("%Y%m%dT%H%M%SZ"))
    os.mkdir(d, 0o700)
    dump_console(os.path.join(d, "console.dump"), timeout)
    os.mkdir(os.path.join(d, "keys"), 0o700)
    _copy_file(SECRET_KEY, os.path.join(d, "keys", "secret.key"), 4096)
    if os.path.exists(AI_TOKEN_KEY):
        _copy_file(AI_TOKEN_KEY, os.path.join(d, "keys", "ai-token.key"), 4096)
    etc_tar(os.path.join(d, "etc.tar"))
    return d


def _console_owner():
    return common.scanoria_ids()


def put_key(src, dest):
    with open(src, "rb") as f:
        data = f.read(4097)
    if len(data) != 32:
        raise Fail("E_BACKUP_INVALID", "key has a wrong size")
    uid, gid = _console_owner()
    d = os.path.dirname(dest)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = os.path.join(d, ".%s.restore" % os.path.basename(dest))
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
        if not common.TEST_ROOT:
            os.fchown(fd, uid, gid)
    finally:
        os.close(fd)
    os.rename(tmp, dest)


ETC_RESTORED = ("pki/", "keys/")


def restore_etc(tar_path, same_name):
    """AC interne, certificats et clés de l'appliance (pki/, keys/) ; certificats
    seulement si l'appliance porte le même nom (un autre nom garde les siens)."""
    restored = []
    base = os.path.realpath(common.ETC)
    with tarfile.open(tar_path, mode="r:") as tar:
        for ti in tar:
            name = ti.name
            if not ti.isreg() or name.startswith("/") or any(p in ("", ".", "..") for p in name.split("/")):
                continue
            if not name.startswith(ETC_RESTORED) or (name.startswith("pki/") and not same_name) or ti.size > (1 << 20):
                continue
            # Chemin résolu, contenu dans /etc/scanoria et sans aucun lien symbolique
            # en route (tout lien rend le chemin résolu différent du chemin joint).
            joined = os.path.join(base, name)
            dest = os.path.realpath(joined)
            if not dest.startswith(base + os.sep) or dest != joined:
                raise Fail("E_BACKUP_FAILED", "refusing a symbolic link in /etc/scanoria")
            os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
            if os.path.realpath(dest) != dest:
                raise Fail("E_BACKUP_FAILED", "refusing a symbolic link in /etc/scanoria")
            data = tar.extractfile(ti).read(ti.size + 1)
            mode = stat.S_IMODE(ti.mode) & 0o640
            grp = ti.gid not in (0,) and not common.TEST_ROOT
            common.atomic_write(dest, data, mode or 0o600, group_scanoria=grp)
            restored.append(name)
    return restored


def restore_console(d, man, timeout, same_name=None):
    """Base, clés et pki/ (même nom seulement) ; same_name=True pour la copie de sécurité de cette appliance."""
    from . import selfupdate
    selfupdate.restore_db(os.path.join(d, "console.dump"))
    put_key(os.path.join(d, "keys", "secret.key"), SECRET_KEY)
    if os.path.exists(os.path.join(d, "keys", "ai-token.key")):
        put_key(os.path.join(d, "keys", "ai-token.key"), AI_TOKEN_KEY)
    cur_fqdn = None
    try:
        cur_fqdn = (common.load_json_file(common.ETC + "/appliance.json", 1 << 16) or {}).get("fqdn")
    except (OSError, common.JsonError, AttributeError):
        pass
    if same_name is None:
        same_name = isinstance(cur_fqdn, str) and cur_fqdn == man.get("fqdn")
    return restore_etc(os.path.join(d, "etc.tar"), same_name)


RECONCILE_SQL = r"""UPDATE backup_runs SET status = 'succeeded',
       started_at = coalesce(started_at, :'at'::timestamptz), finished_at = coalesce(finished_at, :'at'::timestamptz),
       size_bytes = :'size'::bigint, sha256 = :'sha', contents = :'contents'::jsonb, error = NULL, restore_tested_at = now()
 WHERE id = :'run'::uuid;
DELETE FROM backup_runs WHERE status IN ('pending', 'running') AND id <> :'run'::uuid;
"""


def reconcile_restored(run, contents):
    """Base restaurée : elle date du milieu de la sauvegarde restaurée. Cette exécution y
    est remise « réussie » (et essayée) ; les autres restées en cours, dont l'issue est
    inconnue de cette base, sont retirées : leurs archives seront retrouvées au prochain
    essai de leur destination (import_found), comme celles faites après la sauvegarde."""
    try:
        psql(RECONCILE_SQL, {"run": run["id"], "at": run.get("created_at") or common.iso(common.now()),
                             "size": str(run["size_bytes"]), "sha": run["sha256"],
                             "contents": json.dumps(contents, sort_keys=True)})
    except Fail as err:
        common.log("restored history could not be reconciled: %s" % err.message)


def units(action):
    for u in (CONSOLE_UNITS if action == "stop" else tuple(reversed(CONSOLE_UNITS))):
        r = common.run("systemctl", [action, u], timeout=300)
        if r.returncode != 0 and u == "scanoria-console.service":
            raise Fail("E_INTERNAL", "systemctl %s %s failed" % (action, u))


def restore_modules(c, d, man):
    """Modules installés présents dans la sauvegarde : restaurés par le circuit de restore-module."""
    from . import helper, modules
    out = []
    reg = modules.load_registry()
    for x in man.get("modules") or []:
        mid, stamp = x.get("id"), x.get("backup")
        if not (isinstance(mid, str) and isinstance(stamp, str) and backup.STAMP_RE.match(stamp)):
            continue
        e = reg["modules"].get(mid)
        if e is None or not os.path.isdir(os.path.join(d, "modules", mid, stamp)):
            out.append({"id": mid, "status": "skipped", "reason": "not installed"})
            continue
        if (e.get("manifest") or {}).get("version") != x.get("version"):
            out.append({"id": mid, "status": "skipped", "reason": "other version"})
            continue
        dst = os.path.join(backup.module_root(mid), stamp)
        if not os.path.exists(dst):
            os.makedirs(backup.module_root(mid), mode=0o700, exist_ok=True)
            shutil.copytree(os.path.join(d, "modules", mid, stamp), dst, symlinks=False)
        try:
            sub = helper.Ctx({"id": c.req["id"], "type": "restore-module", "params": {"id": mid, "backup": stamp}},
                             time.monotonic() + max(120, c.left() - 120))
            modules.act_restore_module(sub)
            out.append({"id": mid, "status": "restored", "backup": stamp})
        except Fail as err:
            out.append({"id": mid, "status": "failed", "code": err.code})
    return out


def act_restore_backup(c):
    p = c.params
    run = load_run(p["run_id"])
    if run["status"] != "succeeded":
        raise Fail("E_BACKUP_STATE", "only a succeeded backup can be verified or restored")
    if p["mode"] == "restore" and p.get("confirm") is not True:
        raise Fail("E_INVALID_PARAM", "restore needs the explicit confirmation of the console")
    clean_stage()
    stage = new_stage("restore-" + run["id"][:8])
    try:
        common.set_step("verify")
        d, man, got = verify_run(run, c, stage)
        contents = _verified_contents(run, man, got)
        mark_tested(run["id"], contents)
        out = {"run_id": run["id"], "mode": p["mode"], "verified": True, "schema_version": got,
               "files": len(man["files"]), "modules": [x.get("id") for x in man.get("modules") or []][:200]}
        if p["mode"] == "verify":
            return out
        common.set_step("snapshot")
        # Copie de sécurité en clair (base, clés, pki) : root 0700 sur le disque de
        # l'appliance seulement, retirée dès que la restauration ou son retour arrière
        # a réussi ; gardée seulement si le retour arrière lui-même échoue (reprise à la main).
        try:
            snap = _snapshot(max(60, c.left() - 600))
        except BaseException:
            shutil.rmtree(PRE_RESTORE, ignore_errors=True)
            raise
        keep_snap = False
        try:
            try:
                common.set_step("stop")
                units("stop")
                common.set_step("restore")
                out["etc_restored"] = len(restore_console(d, man, max(60, c.left() - 300)))
                units("start")
                common.set_step("health")
                from . import selfupdate
                selfupdate.health(common.installed_version())
            except BaseException as exc:  # noqa: BLE001 — toute interruption remet l'état précédent
                why = exc.message if isinstance(exc, Fail) else type(exc).__name__
                common.log("restore failed (%s): rolling back" % why)
                try:
                    units("stop")
                    restore_console(snap, {"fqdn": None}, 1800, same_name=True)
                    units("start")
                except Exception as exc2:  # noqa: BLE001
                    keep_snap = True
                    raise Fail("E_ROLLBACK_FAILED", "restore failed and the previous state could not be put back: %s"
                               % (exc2.message if isinstance(exc2, Fail) else type(exc2).__name__))
                raise Fail("E_BACKUP_ROLLED_BACK", "restore failed, previous state put back: %s" % why)
        finally:
            if not keep_snap:
                shutil.rmtree(snap, ignore_errors=True)
        reconcile_restored(run, contents)
        common.set_step("modules")
        out["modules_restored"] = restore_modules(c, d, man)
        failed = [x["id"] for x in out["modules_restored"] if x.get("status") == "failed"]
        if failed:
            # La console est restaurée, mais un module ne l'est pas : jamais signalé comme réussi.
            raise Fail("E_BACKUP_FAILED", "console restored, but module restore failed: %s" % ", ".join(failed)[:500], out)
        return out
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        clean_stage()


# --------------------------------------------------------------------------
# Tâche planifiée (quotidienne) : sauvegarde, puis essai de restauration mensuel
# --------------------------------------------------------------------------

DUE_SQL = r"""SELECT coalesce(json_agg(x.id), '[]'::json) FROM (
  SELECT DISTINCT ON (r.destination_id) r.id, r.destination_id
    FROM backup_runs r JOIN backup_destinations d ON d.id = r.destination_id
   WHERE d.enabled AND r.status = 'succeeded'
     AND NOT EXISTS (SELECT 1 FROM backup_runs t WHERE t.destination_id = r.destination_id
                      AND t.restore_tested_at > now() - make_interval(days => :'days'::int))
   ORDER BY r.destination_id, r.finished_at DESC) x;
"""


def due_restore_tests():
    ids = _json_row(psql(DUE_SQL, {"days": str(RESTORE_TEST_DAYS)}), "backup runs") or []
    return [i for i in ids if isinstance(i, str) and UUID_RE.match(i)]


def scheduled(exec_fn):
    """exec_fn(type, params) → code de sortie (helper.cmd_exec, origine timer)."""
    try:
        dests = enabled_destinations()
    except Fail as e:
        common.log("backup schedule: %s" % e.message)
        return 1
    if not dests:
        return 0
    rc = exec_fn("run-backup", {"trigger": "schedule"})
    for rid in due_restore_tests():
        rc = exec_fn("restore-backup", {"run_id": rid, "mode": "verify"}) or rc
    return rc


def pre_update(timeout):
    """Sauvegarde « pre-update » de scanoria-selfupdate (même voie) ; jamais bloquante."""
    from . import helper
    try:
        if not enabled_destinations():
            return None
        ctx = helper.Ctx({"id": "pre-update", "type": "run-backup", "params": {"trigger": "pre-update"}},
                         time.monotonic() + timeout)
        return act_run_backup(ctx)
    except Fail as e:
        common.log("pre-update backup failed: %s" % e.message)
        return None
    except Exception as e:  # noqa: BLE001 — la mise à jour garde sa propre copie de la base
        common.log("pre-update backup failed: %r" % e)
        return None

