# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Runners CI auto-hébergés (CLAUDE.md § 8, modules « runner », contrat 48).

Demandes du helper :
  register-runner   {module_id, registration_id}
  unregister-runner {module_id, registration_id}

Le helper ne fait confiance à rien dans la demande : il relit lui-même la ligne
runner_registrations (psql en tant que postgres, identifiant UUID validé),
vérifie qu'elle désigne bien ce module installé, actif et de la bonne forge,
puis déchiffre lui-même le jeton (credentials, AES-256-GCM, clé secret.key de
la console, données associées = identifiant de la ligne) par unseal.mjs. Le
jeton n'apparaît jamais dans une demande, un résultat ni un journal. Le jeton
d'un runner GitHub reste sur l'hôte (etc/token, jamais monté dans le
conteneur) : seul un jeton d'enregistrement éphémère entre dans le conteneur,
retiré de l'environnement avant le premier job. Limite connue : Forgejo Runner
ne lit le jeton d'enregistrement que par son option --token ; il figure donc
dans l'argv du conteneur jetable d'enregistrement, le temps de cette commande,
avant tout job (docs/MODULES.md § 10).

Isolation d'un enregistrement (§ 8) :
  - un utilisateur système dédié par enregistrement (scnr-<12 hex>), sans
    groupe scanoria, avec ses propres plages subuid/subgid : Podman sans
    privilège, sans le socket Podman de l'hôte ; le groupe commun
    scanoria-runners permet seulement de traverser les répertoires racines
    (0710), rien n'y est lisible par les autres comptes ;
  - le runner et ses jobs sont des conteneurs de cet utilisateur (Quadlet
    sans privilège dans /etc/containers/systemd/users/<uid>/) ; chaque job
    Forgejo tourne dans un conteneur jetable qui ne reçoit pas le socket
    (docker_host « - ») ; un runner GitHub est éphémère : un job par
    conteneur, recréé ensuite ;
  - nftables (table inet scanoria_runners, meta skuid) : sortie limitée aux
    adresses épinglées de la forge (et des registres déclarés), tout le reste
    refusé pour cet UID, PostgreSQL, la console et les autres modules compris ;
    la table est chargée au démarrage par scanoria-firewall, et le
    gestionnaire systemd de l'utilisateur ne démarre pas sans elle (échec
    fermé) ;
  - limites de mémoire, de CPU et de PID, capacités retirées, aucun nouveau
    privilège ; nettoyage des conteneurs et volumes après chaque job.
"""

import base64
import binascii
import json
import os
import re
import shutil
import stat
import struct
import time

from . import common
from .common import Fail

REG_ROOT = common.VARLIB + "/runners"
CONF = common.ETC + "/runners.json"
STATE = common.RUN + "/runners.json"
NFT_FILE = common.ETC + "/nftables/runners.nft"
TABLE = "scanoria_runners"
UNSEAL = os.path.join(common.LIB_DIR, "runners", "unseal.mjs")
GITHUB_ENTRYPOINT = os.path.join(common.LIB_DIR, "runners", "github-entrypoint.sh")
GITHUB_JOB_HOOK = os.path.join(common.LIB_DIR, "runners", "github-job-started.sh")
GITHUB_PRESTART = os.path.join(common.LIB_DIR, "runners", "github-prestart.sh")
SECRET_KEY = common.VARLIB + "/console/secret.key"
USER_UNITS = common.p("/etc/containers/systemd/users")
SYSTEM_UNITS = common.p("/etc/systemd/system")
SUBUID = common.p("/etc/subuid")
SUBGID = common.p("/etc/subgid")
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
UNIT = "scanoria-ci-runner"
# Groupe commun des utilisateurs de runner : seul autorisé à traverser leurs
# répertoires racines (aucun droit pour les autres comptes de l'appliance).
RUNNERS_GROUP = "scanoria-runners"

# Facturation GitHub vérifiée (modules/github-runner/README.md) : la console et
# le helper exigent l'acceptation de cette version de la note.
BILLING_VERSION = "2026-11-29"
BILLING_KEY = "runners.github_billing_ack"

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
MODULE_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,40}\Z")
SCOPE_RE = re.compile(r"[A-Za-z0-9._-]{1,100}(/[A-Za-z0-9._-]{1,100})?\Z")
LABEL_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}\Z")
TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]{20,255}\Z")
URL_RE = re.compile(r"https://([a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\])(?::([0-9]{1,5}))?(/[A-Za-z0-9._~/-]{0,200})?\Z", re.ASCII)
SECRET_B64_RE = re.compile(r"[A-Za-z0-9+/=\s]{40,40000}\Z")
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9.:/_-]{0,250}@sha256:[0-9a-f]{64}\Z")
FORGES = ("forgejo", "github")
STATUSES = ("pending", "registered", "refused", "removed", "error")
# Noms joints par un runner GitHub Actions (documentation « Communication
# requirements » de GitHub) ; épinglés à l'enregistrement.
GITHUB_HOSTS = ("github.com", "api.github.com", "codeload.github.com",
                "pipelines.actions.githubusercontent.com", "broker.actions.githubusercontent.com",
                "results-receiver.actions.githubusercontent.com", "objects.githubusercontent.com",
                "pkg.actions.githubusercontent.com", "github-releases.githubusercontent.com")
MAX_ADDRESSES = 64
SUBID_START = 1_000_000_000
SUBID_COUNT = 65536
JOB_MEMORY_MB = 4096
JOB_CPUS = 2
JOB_PIDS = 2048
RUNNER_MEMORY_MB = 1024


# --------------------------------------------------------------------------
# Configuration épinglée (root, 0600) et état publié
# --------------------------------------------------------------------------

def load_conf():
    try:
        conf = common.load_json_file(CONF, 1 << 20)
    except FileNotFoundError:
        return {"version": 1, "registrations": {}}
    except (OSError, common.JsonError):
        raise Fail("E_INTERNAL", "runner configuration unreadable")
    if not isinstance(conf, dict) or not isinstance(conf.get("registrations"), dict):
        raise Fail("E_INTERNAL", "runner configuration malformed")
    return conf


def save_conf(conf):
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    common.write_json(CONF, conf, 0o600, group_scanoria=False)
    publish(conf)


def publish(conf=None):
    """État lu par la console : aucun jeton, aucun chemin de secret."""
    conf = conf if conf is not None else load_conf()
    regs = {}
    for rid, r in sorted(conf["registrations"].items()):
        regs[rid] = {"module_id": r["module_id"], "forge": r["forge"], "user": r["user"],
                     "addresses": r["addresses"], "active": unit_active(r),
                     "registered_at": r.get("registered_at")}
    common.write_json(STATE, {"version": 1, "updated_at": common.iso(common.now()), "registrations": regs})


# --------------------------------------------------------------------------
# Ligne runner_registrations relue en base (jamais dans la demande)
# --------------------------------------------------------------------------

ROW_SQL = r"""SELECT json_build_object(
  'id', r.id, 'module_id', r.module_id, 'scope', r.scope, 'labels', r.labels,
  'status', r.status, 'credential_id', r.credential_id,
  'forge_kind', f.kind, 'base_url', f.base_url,
  'cred_kind', c.kind, 'secret_b64', translate(encode(c.secret_enc, 'base64'), E'\n', ''),
  'billing', (SELECT value FROM appliance_settings WHERE key = :'billing'))
FROM runner_registrations r JOIN forges f ON f.id = r.forge_id
LEFT JOIN credentials c ON c.id = r.credential_id
WHERE r.id = :'reg'::uuid;
"""


def load_row(reg_id, timeout=60):
    if not UUID_RE.match(reg_id):
        raise Fail("E_RUNNER_NOT_FOUND", "invalid registration id")
    script = "\\set reg '%s'\n\\set billing '%s'\n%s" % (reg_id, BILLING_KEY, ROW_SQL)
    r = common.run("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q",
                               "-v", "ON_ERROR_STOP=1", "-d", "scanoria"],
                   input=script.encode("ascii"), timeout=timeout, stdout_limit=256 << 10)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "cannot read the registration")
    text = r.text.strip()
    if not text:
        raise Fail("E_RUNNER_NOT_FOUND", "registration not found")
    try:
        row = common.loads_strict(text.encode("utf-8"))
    except common.JsonError:
        raise Fail("E_INTERNAL", "registration row unreadable")
    return check_row(row, reg_id)


def check_row(row, reg_id):
    """Forme exacte de la ligne : rien n'est supposé sûr parce que vient de la base."""
    if not isinstance(row, dict) or row.get("id") != reg_id:
        raise Fail("E_RUNNER_NOT_FOUND", "registration not found")
    if not isinstance(row.get("module_id"), str) or not MODULE_RE.match(row["module_id"]):
        raise Fail("E_RUNNER_NOT_FOUND", "registration has an invalid module")
    if row.get("status") not in STATUSES:
        raise Fail("E_RUNNER_STATE", "registration has an invalid status")
    if row.get("forge_kind") not in FORGES:
        raise Fail("E_RUNNER_FORGE", "this forge cannot host a runner")
    if not isinstance(row.get("scope"), str) or not SCOPE_RE.match(row["scope"]):
        raise Fail("E_RUNNER_FORGE", "invalid runner scope")
    labels = row.get("labels")
    if not isinstance(labels, list) or len(labels) > 20 or not all(isinstance(x, str) and LABEL_RE.match(x) for x in labels):
        raise Fail("E_RUNNER_FORGE", "invalid runner labels")
    if len(set(labels)) != len(labels):
        raise Fail("E_RUNNER_FORGE", "duplicate runner labels")
    if not isinstance(row.get("base_url"), str):
        raise Fail("E_RUNNER_FORGE", "invalid forge address")
    return row


def billing_accepted(row):
    v = row.get("billing")
    return isinstance(v, dict) and v.get("version") == BILLING_VERSION and v.get("accepted") is True


def unseal(row, timeout=30):
    """Jeton déchiffré par la clé de la console (contrat 2), jamais reçu de la demande."""
    cid = row.get("credential_id")
    if not isinstance(cid, str) or not UUID_RE.match(cid) or row.get("cred_kind") != "runner-token":
        raise Fail("E_RUNNER_TOKEN", "registration has no runner token")
    blob = row.get("secret_b64")
    if not isinstance(blob, str) or not SECRET_B64_RE.match(blob):
        raise Fail("E_RUNNER_TOKEN", "runner token unreadable")
    r = common.run("node", [UNSEAL, SECRET_KEY, cid], input=blob.encode("ascii"), timeout=timeout,
                   stdout_limit=4096)
    if r.returncode != 0:
        raise Fail("E_RUNNER_TOKEN", "runner token cannot be decrypted")
    token = r.stdout.decode("utf-8", "replace")
    if not TOKEN_RE.match(token):
        raise Fail("E_RUNNER_TOKEN", "runner token has an unexpected form")
    return token


# --------------------------------------------------------------------------
# Forge : adresse, noms joints, résolution épinglée
# --------------------------------------------------------------------------

def parse_forge(base_url):
    """(hôte, port, chemin) ; https seulement, sans identifiants ni requête."""
    m = URL_RE.match(base_url)
    if not m:
        raise Fail("E_RUNNER_FORGE", "forge address must be https://host[:port][/path]")
    host, port, path = m.group(1), m.group(2), (m.group(3) or "").rstrip("/")
    port = int(port) if port else 443
    if not 1 <= port <= 65535 or ".." in path:
        raise Fail("E_RUNNER_FORGE", "invalid forge address")
    return host.strip("[]"), port, path


def forge_hosts(kind, host):
    if kind == "github" and host == "github.com":
        return list(GITHUB_HOSTS)
    return [host]


def pin_addresses(hosts, timeout):
    """{hôte: [adresses]} ; une seule adresse interdite (bouclage, lien local,
    réservée, de l'appliance…) refuse tout, comme pour le connecteur IA."""
    from . import aiendpoint, netutil
    out = {}
    total = 0
    for h in hosts:
        literal = netutil.parse_address(h)
        if literal is None and not netutil.check_fqdn(h):
            raise Fail("E_RUNNER_FORGE", "invalid forge host")
        try:
            addrs = aiendpoint.resolve(h, literal, timeout=timeout)
        except Fail as f:
            reason = (f.output or {}).get("reason")
            raise Fail("E_RUNNER_FORGE", "forge host %s: %s" % (h, f.message),
                       {"host": h, "reason": reason} if reason else {"host": h})
        out[h] = addrs
        total += len(addrs)
    if total > MAX_ADDRESSES:
        raise Fail("E_RUNNER_FORGE", "forge resolves to too many addresses")
    return out


# --------------------------------------------------------------------------
# Utilisateur dédié, Podman sans privilège
# --------------------------------------------------------------------------

def user_name(reg_id):
    return "scnr-" + reg_id.replace("-", "")[:12]


def reg_dir(reg_id):
    return os.path.join(REG_ROOT, reg_id)


def user_uid(name):
    """UID de l'utilisateur, ou None. En mode test : passwd de la racine de test."""
    if common.TEST_ROOT:
        try:
            with open(common.p("/etc/passwd"), encoding="utf-8") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            return None
        for line in lines:
            parts = line.split(":")
            if len(parts) >= 4 and parts[0] == name and parts[2].isdigit():
                return int(parts[2])
        return None
    r = common.run("getent", ["passwd", name], timeout=30)
    if r.returncode != 0:
        return None
    parts = r.text.strip().split(":")
    if len(parts) < 4 or parts[0] != name or not parts[2].isdigit():
        raise Fail("E_INTERNAL", "unexpected passwd entry for %s" % name)
    return int(parts[2])


def next_subids():
    """Première plage libre de 65536 identifiants au-delà de SUBID_START."""
    end = SUBID_START
    for path in (SUBUID, SUBGID):
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                        end = max(end, int(parts[1]) + int(parts[2]))
        except FileNotFoundError:
            pass
    return end, end + SUBID_COUNT - 1


def ensure_dir(path, mode, uid=0, gid=0):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        os.mkdir(path, mode)
        st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise Fail("E_INTERNAL", "%s is not a directory" % path)
    os.chmod(path, mode)
    if not common.TEST_ROOT:
        os.chown(path, uid, gid)


def runners_gid(timeout=60):
    """GID du groupe commun des runners, créé au premier enregistrement."""
    if common.TEST_ROOT:
        # Commande exercée aussi en mode test (liste des binaires autorisés).
        if common.run("groupadd", ["--system", "--force", RUNNERS_GROUP], timeout=timeout).returncode != 0:
            raise Fail("E_INTERNAL", "cannot create the runners group")
        return 0
    import grp
    try:
        return grp.getgrnam(RUNNERS_GROUP).gr_gid
    except KeyError:
        if common.run("groupadd", ["--system", RUNNERS_GROUP], timeout=timeout).returncode != 0:
            raise Fail("E_INTERNAL", "cannot create the runners group")
        return grp.getgrnam(RUNNERS_GROUP).gr_gid


def shared_dir(path, timeout=60):
    """Répertoire root traversable par les seuls utilisateurs de runner (0710)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    ensure_dir(path, 0o710, 0, runners_gid(timeout))


_ACL_XATTR = "system.posix_acl_access"
_ACL_USER_OBJ, _ACL_USER, _ACL_GROUP_OBJ, _ACL_GROUP, _ACL_MASK, _ACL_OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def grant_traverse(path, uid, allow=True):
    """Droit de traverser path (x seul) pour un UID, par ACL POSIX.

    Podman sans privilège retire les groupes supplémentaires dans le conteneur
    (crun) : l'appartenance à scanoria-runners ne suffit pas pour atteindre le
    stockage et les montages de l'utilisateur. Chaque UID de runner reçoit donc
    une entrée ACL « --x » sur la racine, retirée avec l'enregistrement ; les
    autres comptes n'ont toujours aucun droit."""
    if common.TEST_ROOT:
        return
    try:
        raw = os.getxattr(path, _ACL_XATTR)
    except OSError:
        raw = b""
    mode = os.stat(path).st_mode
    users = {}
    if len(raw) >= 4 and struct.unpack_from("<I", raw, 0)[0] == 2:
        for off in range(4, len(raw) - 7, 8):
            tag, perm, ident = struct.unpack_from("<HHI", raw, off)
            if tag == _ACL_USER:
                users[ident] = perm
    if allow:
        users[uid] = 1
    else:
        users.pop(uid, None)
    if not users:
        try:
            os.removexattr(path, _ACL_XATTR)
        except OSError:
            pass
        return
    group = (mode >> 3) & 7
    out = [struct.pack("<I", 2), struct.pack("<HHI", _ACL_USER_OBJ, (mode >> 6) & 7, 0xFFFFFFFF)]
    out += [struct.pack("<HHI", _ACL_USER, perm, ident) for ident, perm in sorted(users.items())]
    out += [struct.pack("<HHI", _ACL_GROUP_OBJ, group, 0xFFFFFFFF),
            struct.pack("<HHI", _ACL_MASK, group | 1, 0xFFFFFFFF),
            struct.pack("<HHI", _ACL_OTHER, mode & 7, 0xFFFFFFFF)]
    try:
        os.setxattr(path, _ACL_XATTR, b"".join(out))
    except OSError as e:
        raise Fail("E_INTERNAL", "cannot grant the runner user access to its directory (%s)" % e.strerror)


def ensure_user(reg_id, timeout, firewall=None):
    """Utilisateur système, groupe propre, sous-identifiants, session persistante.
    firewall(uid) pose la règle de sortie avant le démarrage de la session : le
    gestionnaire de l'utilisateur refuse de démarrer sans la table (échec fermé)."""
    name = user_name(reg_id)
    base = reg_dir(reg_id)
    shared_dir(REG_ROOT, timeout)
    ensure_dir(base, 0o700)
    home = os.path.join(base, "home")
    uid = user_uid(name)
    if uid is None:
        if common.run("useradd", ["--system", "--user-group", "--groups", RUNNERS_GROUP,
                                  "--home-dir", home, "--create-home",
                                  "--shell", "/usr/sbin/nologin", "--comment", "Scanoria CI runner", name],
                      timeout=60).returncode != 0:
            raise Fail("E_INTERNAL", "cannot create the runner user")
        lo, hi = next_subids()
        if common.run("usermod", ["--add-subuids", "%d-%d" % (lo, hi), "--add-subgids", "%d-%d" % (lo, hi), name],
                      timeout=60).returncode != 0:
            raise Fail("E_INTERNAL", "cannot allocate subordinate ids")
        uid = user_uid(name)
        if uid is None:
            raise Fail("E_INTERNAL", "runner user not found after creation")
    gid = uid if not common.TEST_ROOT else 0
    if not common.TEST_ROOT:
        import pwd
        gid = pwd.getpwnam(name).pw_gid
    grant_traverse(REG_ROOT, uid)
    ensure_dir(base, 0o750, 0, gid)
    ensure_dir(home, 0o700, uid, gid)
    # Fichiers écrits par root et lus par l'utilisateur : répertoire root non modifiable par lui.
    ensure_dir(os.path.join(base, "etc"), 0o750, 0, gid)
    ensure_dir(os.path.join(home, "data"), 0o700, uid, gid)
    if firewall is not None:
        firewall(uid)
    write_dropin(uid)
    systemctl(["daemon-reload"], timeout)
    if common.run("loginctl", ["enable-linger", name], timeout=60).returncode != 0:
        raise Fail("E_INTERNAL", "cannot enable the runner user session")
    wait_runtime(uid, timeout)
    user_systemctl(name, ["enable", "--now", "podman.socket"], timeout)
    return name, uid, gid


def wait_runtime(uid, timeout):
    if common.TEST_ROOT:
        return
    path = "/run/user/%d" % uid
    end = time.monotonic() + min(60, max(5, timeout))
    while not os.path.isdir(path):
        if time.monotonic() > end:
            raise Fail("E_INTERNAL", "runner user session did not start")
        time.sleep(0.5)


def write_dropin(uid):
    """Échec fermé : le gestionnaire de l'utilisateur ne démarre pas sans la table nftables."""
    d = os.path.join(SYSTEM_UNITS, "user@%d.service.d" % uid)
    os.makedirs(d, exist_ok=True)
    text = ("# Généré par scanoria-helper (register-runner) : ne pas modifier.\n"
            "[Unit]\nAfter=scanoria-firewall.service\n\n"
            "[Service]\nExecStartPre=+/usr/sbin/nft list table inet %s\n" % TABLE)
    common.atomic_write(os.path.join(d, "scanoria-runner.conf"), text, 0o644, group_scanoria=False)


def systemctl(args, timeout=120, check=True):
    rc = common.run("systemctl", list(args), timeout=min(timeout, 300)).returncode
    if check and rc != 0:
        raise Fail("E_INTERNAL", "systemctl %s failed" % args[0])
    return rc


def user_systemctl(name, args, timeout=120, check=True):
    rc = common.run("systemctl", ["--user", "-M", name + "@"] + list(args), timeout=min(timeout, 300)).returncode
    if check and rc != 0:
        raise Fail("E_RUNNER_REGISTER", "runner unit command failed (%s)" % args[0])
    return rc


def as_user(name, uid, cmd, args, timeout, input=None):
    """Commande lancée sous l'utilisateur du runner (Podman sans privilège)."""
    argv = ["-u", name, "--", "/usr/bin/env", "XDG_RUNTIME_DIR=/run/user/%d" % uid, "HOME=%s" % home_of(name),
            common.SYSTEM_CMDS[cmd]] + list(args)
    return common.run("runuser", argv, timeout=timeout, input=input, cwd="/")


_HOMES = {}


def home_of(name):
    return _HOMES.get(name, "/nonexistent")


def local_image(mid, version, kind="runner"):
    return "localhost/scanoria-%s/%s:%s" % (kind, mid, re.sub(r"[^A-Za-z0-9_.-]", "_", version)[:100])


def transfer_image(name, uid, gid, image, local, etc_dir, timeout):
    """Image de root (épinglée, vérifiée au téléchargement) copiée dans le
    magasin de l'utilisateur, puis nommée localement : rien n'est tiré d'un
    registre pendant un job. L'identifiant (empreinte de la configuration) est
    comparé des deux côtés."""
    r = common.run("podman", ["image", "inspect", "--format", "{{.Id}}", image], timeout=60)
    want = r.text.strip()
    if r.returncode != 0 or (not common.TEST_ROOT and not re.fullmatch(r"[0-9a-f]{64}", want)):
        raise Fail("E_RUNNER_REGISTER", "runner image is not available")
    tar = os.path.join(etc_dir, "image.tar")
    try:
        # Par identifiant : une référence @sha256 ne survit pas à la réécriture
        # du manifeste par save (load refuserait l'archive).
        src = want if re.fullmatch(r"[0-9a-f]{64}", want or "") else image
        if common.run("podman", ["save", "--format", "oci-archive", "-o", tar, src], timeout=timeout).returncode != 0:
            raise Fail("E_RUNNER_REGISTER", "cannot export the runner image")
        if not common.TEST_ROOT:
            os.chown(tar, 0, gid)
            os.chmod(tar, 0o640)
        if as_user(name, uid, "podman", ["load", "--quiet", "-i", tar], timeout).returncode != 0:
            raise Fail("E_RUNNER_REGISTER", "cannot load the runner image")
        if as_user(name, uid, "podman", ["tag", want or "test", local], 60).returncode != 0:
            raise Fail("E_RUNNER_REGISTER", "runner image differs after transfer")
    finally:
        if os.path.lexists(tar):
            os.unlink(tar)


# --------------------------------------------------------------------------
# Fichiers du runner
# --------------------------------------------------------------------------

def write_private(path, text, uid, gid, mode=0o600):
    """Fichier écrit par root dans un répertoire root (l'utilisateur ne peut ni le
    remplacer ni y poser un lien), puis donné à l'utilisateur en lecture."""
    common.atomic_write(path, text, mode, group_scanoria=False)
    if not common.TEST_ROOT:
        os.chown(path, uid, gid)


def yq(s):
    """Chaîne YAML entre guillemets (valeurs déjà validées par expression régulière)."""
    return json.dumps(s)


def host_entries(pins):
    """Entrées /etc/hosts des conteneurs ; une forge donnée par son adresse n'en a pas besoin."""
    from . import netutil
    return ["%s:%s" % (h, a) for h, addrs in sorted(pins.items()) if netutil.parse_address(h) is None for a in addrs]


def forgejo_config(r, job_image):
    labels = list(r["labels"]) or ["scanoria"]
    lab = ["%s:docker://%s" % (x, job_image) for x in labels]
    opts = ["--add-host=%s" % e for e in host_entries(r["pins"])]
    opts += ["--memory=%dm" % JOB_MEMORY_MB, "--cpus=%d" % JOB_CPUS, "--pids-limit=%d" % JOB_PIDS,
             "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs=/tmp:rw,size=1g"]
    lines = [
        "# Généré par scanoria-helper (register-runner) : ne pas modifier.",
        "log:", "  level: info",
        "runner:",
        "  file: /data/.runner",
        "  capacity: 1",
        "  timeout: 3h",
        "  fetch_timeout: 5s",
        "  fetch_interval: 5s",
        "  labels: [%s]" % ", ".join(yq(x) for x in lab),
        "cache:", "  enabled: false",
        "container:",
        "  network: \"\"",
        "  enable_ipv6: false",
        "  privileged: false",
        "  options: %s" % yq(" ".join(opts)),
        "  valid_volumes: []",
        # « - » : un hôte Podman est trouvé, mais n'est jamais monté dans les jobs.
        "  docker_host: \"-\"",
        "  force_pull: false",
        "  force_rebuild: false",
        "",
    ]
    return "\n".join(lines), labels


def unit_text(r, image, uid):
    """Quadlet sans privilège du runner (lu par le gestionnaire de l'utilisateur)."""
    base = reg_dir(r["id"])
    lines = [
        "# Généré par scanoria-helper (register-runner) : ne pas modifier.",
        "[Unit]",
        "Description=Scanoria CI runner %s (%s)" % (r["module_id"], r["id"]),
        "",
        "[Container]",
        "Image=%s" % image,
        # Podman 4.9 (appliance) : Pull=, AddHost= et Entrypoint= ne sont pas
        # des clés Quadlet connues ; options passées par PodmanArgs.
        "PodmanArgs=--pull=never",
        "ContainerName=scanoria-ci-%s" % r["id"][:8],
        "User=0:0",
        "DropCapability=ALL",
        "NoNewPrivileges=true",
        "Volume=%s:%s:ro" % (CA_BUNDLE, CA_BUNDLE),
    ]
    if r["forge"] == "forgejo":
        lines.append("Volume=%s:/scanoria:ro" % os.path.join(base, "etc"))
    else:
        # Scripts seulement : le jeton du runner (etc/token) n'est jamais monté.
        lines.append("Volume=%s:/scanoria:ro" % os.path.join(base, "etc", "github"))
    for e in host_entries(r["pins"]):
        lines.append("PodmanArgs=--add-host=%s" % e)
    if r["forge"] == "forgejo":
        lines += ["Volume=%t/podman/podman.sock:/var/run/docker.sock",
                  "Volume=%s:/data" % os.path.join(base, "home", "data"),
                  "Environment=DOCKER_HOST=unix:///var/run/docker.sock",
                  # Point d'entrée explicite : celui de l'image n'est pas supposé.
                  "PodmanArgs=--entrypoint=/bin/sh",
                  'Exec=-c "exec forgejo-runner daemon --config /scanoria/config.yml"']
    else:
        lines += ["Environment=RUNNER_ALLOW_RUNASROOT=1",
                  "Environment=SCANORIA_API=%s" % r["api"],
                  "Environment=SCANORIA_WEB=%s" % r["web"],
                  "Environment=SCANORIA_SCOPE=%s" % r["scope"],
                  "Environment=SCANORIA_LABELS=%s" % ",".join(r["labels"] or ["scanoria"]),
                  "Environment=SCANORIA_NAME=scanoria-%s" % r["id"][:8],
                  "EnvironmentFile=%s" % os.path.join(run_dir(r["id"]), "registration.env"),
                  "PodmanArgs=--entrypoint=/bin/bash",
                  "Exec=/scanoria/entrypoint.sh"]
    lines += [
        "PodmanArgs=--memory=%dm --pids-limit=1024 --cpus=2" % (RUNNER_MEMORY_MB if r["forge"] == "forgejo" else JOB_MEMORY_MB),
        "",
        "[Service]",
        # Environnement de l'utilisateur du runner, jamais hérité de la session
        # (pam_env, /etc/environment) : Podman refuse un XDG_RUNTIME_DIR étranger.
        "Environment=HOME=%h XDG_RUNTIME_DIR=%t",
        "UnsetEnvironment=XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME",
        # GitHub : runner éphémère, un conteneur neuf par job.
        "Restart=always",
        "RestartSec=15",
        "TimeoutStartSec=300",
    ]
    if r["forge"] == "github":
        env = os.path.join(run_dir(r["id"]), "registration.env")
        lines += [
            # Visibilité et jeton d'enregistrement sur l'hôte, hors du conteneur.
            "Environment=SCANORIA_API=%s" % r["api"],
            "Environment=SCANORIA_SCOPE=%s" % r["scope"],
            "Environment=SCANORIA_TOKEN_FILE=%s" % os.path.join(base, "etc", "token"),
            "Environment=SCANORIA_RUN_DIR=%s" % run_dir(r["id"]),
            "Environment=\"SCANORIA_RESOLVE=%s\"" % " ".join(resolve_entries(r)),
            "ExecStartPre=/bin/bash %s" % GITHUB_PRESTART,
            "ExecStartPost=/bin/rm -f %s" % env,
            "ExecStopPost=/bin/rm -f %s" % env,
            # Dépôt devenu public : arrêt, sans relance en boucle.
            "RestartPreventExitStatus=3",
        ]
    lines += [
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


def run_dir(reg_id):
    return os.path.join(reg_dir(reg_id), "home", "run")


def resolve_entries(r):
    """Options --resolve de curl (github-prestart.sh) : noms vers adresses épinglées."""
    from . import netutil
    out = []
    for h, addrs in sorted(r["pins"].items()):
        if netutil.parse_address(h) is not None:
            continue
        port = r["port"] if h == r["host"] else 443
        out.append("%s:%d:%s" % (h, port, ",".join("[%s]" % a if ":" in a else a for a in addrs)))
    return out


def install_github_scripts(etc_dir, gid):
    """Scripts du conteneur (lecture seule), dans un répertoire sans le jeton :
    root:<groupe de l'utilisateur>, lisibles et exécutables par lui seul."""
    d = os.path.join(etc_dir, "github")
    ensure_dir(d, 0o750, 0, gid)
    for src, dst in ((GITHUB_ENTRYPOINT, "entrypoint.sh"), (GITHUB_JOB_HOOK, "job-started.sh")):
        with open(src, encoding="utf-8") as f:
            text = f.read()
        path = os.path.join(d, dst)
        common.atomic_write(path, text, 0o750, group_scanoria=False)
        if not common.TEST_ROOT:
            os.chown(path, 0, gid)


def unit_dir(uid):
    return os.path.join(USER_UNITS, str(uid))


def write_unit(r, image, uid):
    """Unité lue par le générateur Quadlet de l'utilisateur, non modifiable par lui."""
    gid = group_of(r)
    # 0750 : le générateur Quadlet de l'utilisateur parcourt aussi ce répertoire.
    os.makedirs(os.path.dirname(USER_UNITS), exist_ok=True)
    ensure_dir(USER_UNITS, 0o750, 0, runners_gid())
    d = unit_dir(uid)
    ensure_dir(d, 0o750, 0, gid)
    path = os.path.join(d, UNIT + ".container")
    common.atomic_write(path, unit_text(r, image, uid), 0o640, group_scanoria=False)
    if not common.TEST_ROOT:
        os.chown(path, 0, gid)


def unit_active(r):
    if common.TEST_ROOT:
        return os.path.exists(os.path.join(unit_dir(r["uid"]), UNIT + ".container"))
    return common.run("systemctl", ["--user", "-M", r["user"] + "@", "is-active", "--quiet", UNIT + ".service"],
                      timeout=30).returncode == 0


# --------------------------------------------------------------------------
# Pare-feu : sortie de chaque utilisateur de runner limitée à sa forge
# --------------------------------------------------------------------------

def render_nft(conf):
    lines = ["# Généré par scanoria-helper (register-runner) : ne pas modifier.",
             "table inet %s" % TABLE, "delete table inet %s" % TABLE, "table inet %s {" % TABLE,
             "\tchain output {", "\t\ttype filter hook output priority filter; policy accept;"]
    for rid, r in sorted(conf["registrations"].items()):
        uid = int(r["uid"])
        addrs = sorted({a for v in r["pins"].values() for a in v})
        ports = sorted({int(r["port"]), 443}) if r["forge"] == "github" else [int(r["port"])]
        dport = ("{ %s }" % ", ".join(str(p) for p in ports)) if len(ports) > 1 else str(ports[0])
        v4 = [a for a in addrs if ":" not in a]
        v6 = [a for a in addrs if ":" in a]
        if v4:
            lines.append("\t\tmeta skuid %d ip daddr { %s } tcp dport %s accept" % (uid, ", ".join(v4), dport))
        if v6:
            lines.append("\t\tmeta skuid %d ip6 daddr { %s } tcp dport %s accept" % (uid, ", ".join(v6), dport))
        lines.append("\t\tmeta skuid %d counter reject" % uid)
    lines += ["\t}", "}", ""]
    return "\n".join(lines)


def apply_nft(conf):
    text = render_nft(conf)
    os.makedirs(os.path.dirname(NFT_FILE), mode=0o700, exist_ok=True)
    tmp = NFT_FILE + ".new"
    common.atomic_write(tmp, text, 0o600, group_scanoria=False)
    try:
        if common.run("nft", ["-c", "-f", tmp], timeout=60).returncode != 0:
            raise Fail("E_INTERNAL", "runner ruleset rejected by nft -c")
        if common.run("nft", ["-f", tmp], timeout=60).returncode != 0:
            raise Fail("E_INTERNAL", "runner ruleset could not be loaded")
        os.rename(tmp, NFT_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# --------------------------------------------------------------------------
# Modules installés
# --------------------------------------------------------------------------

def installed_runner(module_id, kind=None):
    from . import modules
    e = modules.load_registry()["modules"].get(module_id)
    if e is None or e["manifest"].get("type") != "runner":
        raise Fail("E_RUNNER_MODULE", "%s is not an installed runner module" % module_id)
    if not e.get("enabled") or e.get("status") != "healthy":
        raise Fail("E_RUNNER_MODULE", "%s is disabled or not healthy" % module_id)
    m = e["manifest"]
    spec = m.get("runner") or {}
    if spec.get("forge") not in FORGES:
        raise Fail("E_RUNNER_MODULE", "%s declares no forge" % module_id)
    if kind is not None and spec["forge"] != kind:
        raise Fail("E_RUNNER_MODULE", "%s does not run on a %s forge" % (module_id, kind))
    if not isinstance(m.get("image"), str) or not IMAGE_RE.match(m["image"]):
        raise Fail("E_RUNNER_MODULE", "%s has no pinned image" % module_id)
    job = spec.get("job_image")
    if spec["forge"] == "forgejo" and (not isinstance(job, str) or not IMAGE_RE.match(job)):
        raise Fail("E_RUNNER_MODULE", "%s has no pinned job image" % module_id)
    return m


# --------------------------------------------------------------------------
# Demandes
# --------------------------------------------------------------------------

def _params(c):
    p = c.req["params"]
    mid, rid = p["module_id"], p["registration_id"]
    if not MODULE_RE.match(mid) or not UUID_RE.match(rid):
        raise Fail("E_INVALID_PARAM", "invalid module or registration id")
    return mid, rid


def act_register_runner(c):
    mid, rid = _params(c)
    row = load_row(rid, timeout=min(60, c.left()))
    if row["module_id"] != mid:
        raise Fail("E_RUNNER_NOT_FOUND", "registration does not belong to this module")
    if row["status"] not in ("pending", "error", "registered"):
        raise Fail("E_RUNNER_STATE", "registration is %s" % row["status"])
    m = installed_runner(mid, row["forge_kind"])
    kind = row["forge_kind"]
    if kind == "github" and not billing_accepted(row):
        raise Fail("E_RUNNER_BILLING", "GitHub billing note not accepted by an administrator")
    host, port, path = parse_forge(row["base_url"])
    token = unseal(row, timeout=min(30, c.left()))
    pins = pin_addresses(forge_hosts(kind, host), timeout=min(20, c.left()))
    conf = load_conf()
    previous = conf["registrations"].get(rid)
    if previous is not None:
        stop_registration(previous, c.left())
    name = user_name(rid)
    _HOMES[name] = os.path.join(reg_dir(rid), "home")
    if kind == "github":
        authority = row["base_url"][len("https://"):].split("/")[0]
        api = "https://api.github.com" if host == "github.com" else "https://%s%s/api/v3" % (authority, path)
    else:
        api = row["base_url"].rstrip("/")
    entry = {"id": rid, "module_id": mid, "forge": kind, "user": name, "uid": None, "scope": row["scope"],
             "labels": row["labels"], "host": host, "port": port, "pins": pins, "api": api,
             "web": row["base_url"].rstrip("/"),
             "addresses": sorted({a for v in pins.values() for a in v}),
             "version": m["version"], "image": m["image"], "registered_at": None}
    conf["registrations"][rid] = entry
    try:
        common.set_step("runner-user")

        def firewall(new_uid):
            entry["uid"] = new_uid
            common.set_step("runner-firewall")
            apply_nft(conf)

        _, uid, gid = ensure_user(rid, c.left(), firewall)
        common.set_step("runner-image")
        etc_dir = os.path.join(reg_dir(rid), "etc")
        image = local_image(mid, m["version"])
        transfer_image(name, uid, gid, m["image"], image, etc_dir, c.left())
        common.set_step("runner-register")
        if kind == "forgejo":
            register_forgejo(entry, m, image, token, name, uid, gid, etc_dir, c.left())
        else:
            write_private(os.path.join(etc_dir, "token"), token, uid, gid)
            install_github_scripts(etc_dir, gid)
            ensure_dir(run_dir(rid), 0o700, uid, gid)
        common.set_step("runner-start")
        write_unit(entry, image, uid)
        user_systemctl(name, ["daemon-reload"], c.left())
        try:
            user_systemctl(name, ["restart", UNIT + ".service"], c.left())
        except Fail:
            quadlet_diagnostic(name, uid)
            raise
        wait_active(entry, c.left())
    except Exception:  # noqa: BLE001 — retrait complet quoi qu'il arrive, puis l'erreur remonte
        try:
            cleanup(entry, conf, max(60, c.left()))
        except Exception as e:  # noqa: BLE001
            common.log("runner cleanup after a failed registration: %r" % e)
        # L'entrée retirée (utilisateur supprimé) ne doit pas revenir du disque.
        save_conf(conf)
        raise
    entry["registered_at"] = common.iso(common.now())
    save_conf(conf)
    return {"registration_id": rid, "module_id": mid, "user": name, "addresses": entry["addresses"],
            "labels": entry["labels"]}


def register_forgejo(entry, m, image, token, name, uid, gid, etc_dir, timeout):
    """Enregistrement auprès de Forgejo dans un conteneur jetable de l'utilisateur ;
    le jeton d'enregistrement est lu dans un fichier 0600 puis supprimé, il ne
    reste que le fichier .runner (identité du runner) dans ses données."""
    job_local, labels = forgejo_jobs(entry, m, name, uid, gid, etc_dir, timeout)
    tok = os.path.join(etc_dir, "registration-token")
    write_private(tok, token, uid, gid)
    data = os.path.join(reg_dir(entry["id"]), "home", "data")
    runner_file = os.path.join(data, ".runner")
    args = ["run", "--rm", "--pull=never", "--user=0:0", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--memory=256m", "--pids-limit=256",
            "-v", "%s:%s:ro" % (CA_BUNDLE, CA_BUNDLE), "-v", "%s:/scanoria:ro" % etc_dir, "-v", "%s:/data" % data]
    for e in host_entries(entry["pins"]):
        args.append("--add-host=%s" % e)
    script = ('exec forgejo-runner register --no-interactive --config /scanoria/config.yml '
              '--instance "$1" --name "$2" --labels "$3" --token "$(cat /scanoria/registration-token)"')
    args += ["--entrypoint", "/bin/sh", image, "-c", script, "register", entry["web"],
             "scanoria-%s" % entry["id"][:8],
             ",".join("%s:docker://%s" % (x, job_local) for x in labels)]
    try:
        r = as_user(name, uid, "podman", args, timeout)
    finally:
        if os.path.lexists(tok):
            os.unlink(tok)
    if r.returncode != 0 or (not common.TEST_ROOT and not os.path.isfile(runner_file)):
        raise Fail("E_RUNNER_REGISTER", "the forge refused the runner registration")


def forgejo_jobs(entry, m, name, uid, gid, etc_dir, timeout, force=True):
    """Image des jobs transférée (si elle a changé) et config.yml réécrit."""
    from . import modules
    job = m["runner"]["job_image"]
    job_local = local_image(m["id"], job.split("@sha256:")[1][:12], "job")
    if force or entry.get("job_image") != job:
        modules.pull({"id": m["id"], "image": job}, timeout)
        transfer_image(name, uid, gid, job, job_local, etc_dir, timeout)
        entry["job_image"] = job
    cfg, labels = forgejo_config(entry, job_local)
    write_private(os.path.join(etc_dir, "config.yml"), cfg, uid, gid, 0o640)
    return job_local, labels


def quadlet_diagnostic(name, uid):
    """Unité non générée : sortie du générateur Quadlet de l'utilisateur au journal."""
    if common.TEST_ROOT:
        return
    r = as_user(name, uid, "quadlet", ["-user", "-dryrun"], 60)
    common.log("quadlet -user -dryrun (%s): rc=%s %s" % (name, r.returncode, (r.text or "")[-2000:].replace("\n", " | ")))
    # État et dernières lignes du journal de l'unité (sans le jeton : jamais
    # dans l'argv ni dans l'environnement du conteneur du démon).
    st = common.run("systemctl", ["--user", "-M", name + "@", "status", "--no-pager", "-n", "40", UNIT + ".service"], timeout=60)
    common.log("unit status (%s): %s" % (name, (st.text or "")[-3000:].replace("\n", " | ")))


def wait_active(entry, timeout):
    end = time.monotonic() + min(120, max(5, timeout))
    while not unit_active(entry):
        if time.monotonic() > end:
            raise Fail("E_RUNNER_REGISTER", "runner unit is not active")
        time.sleep(1)


def stop_registration(r, timeout):
    user_systemctl(r["user"], ["stop", UNIT + ".service"], timeout, check=False)


def cleanup(r, conf, timeout):
    """Retrait complet : unité, utilisateur et ses données, règle de sortie."""
    stop_registration(r, timeout)
    uid = r.get("uid")
    if isinstance(uid, int):
        d = unit_dir(uid)
        if os.path.isdir(d) and not os.path.islink(d):
            shutil.rmtree(d, ignore_errors=True)
        dropin = os.path.join(SYSTEM_UNITS, "user@%d.service.d" % uid)
        if os.path.isdir(dropin) and not os.path.islink(dropin):
            shutil.rmtree(dropin, ignore_errors=True)
    common.run("loginctl", ["disable-linger", r["user"]], timeout=60)
    common.run("loginctl", ["terminate-user", r["user"]], timeout=60)
    # terminate-user est asynchrone : userdel attend la fin des processus.
    for _ in range(30):
        if common.run("userdel", ["--remove", r["user"]], timeout=120).returncode == 0 or user_uid(r["user"]) is None:
            break
        time.sleep(1)
    base = reg_dir(r["id"])
    if os.path.isdir(base) and not os.path.islink(base):
        shutil.rmtree(base, ignore_errors=True)
    if isinstance(uid, int):
        grant_traverse(REG_ROOT, uid, allow=False)
    conf["registrations"].pop(r["id"], None)
    apply_nft(conf)
    systemctl(["daemon-reload"], timeout, check=False)


def act_unregister_runner(c):
    mid, rid = _params(c)
    conf = load_conf()
    r = conf["registrations"].get(rid)
    if r is None:
        # Idempotent : déjà retiré (ou jamais enregistré). Rien à fermer.
        return {"registration_id": rid, "module_id": mid, "removed": False}
    if r["module_id"] != mid:
        raise Fail("E_RUNNER_NOT_FOUND", "registration does not belong to this module")
    cleanup(r, conf, c.left())
    save_conf(conf)
    return {"registration_id": rid, "module_id": mid, "removed": True}


# --------------------------------------------------------------------------
# Crochets du moteur de modules (modules.py)
# --------------------------------------------------------------------------

def of_module(mid):
    try:
        conf = load_conf()
    except Fail:
        return []
    return [r for r in conf["registrations"].values() if r.get("module_id") == mid]


def start_module(mid, timeout):
    """Module activé ou mis à jour : ses enregistrements redémarrent."""
    for r in of_module(mid):
        user_systemctl(r["user"], ["restart", UNIT + ".service"], timeout, check=False)


def stop_module(mid, timeout=120):
    for r in of_module(mid):
        stop_registration(r, timeout)


def reload_module(m, timeout):
    """Unités réécrites ; nouvelle version : image transférée (enregistrements gardés)."""
    conf = load_conf()
    changed = False
    for r in [x for x in conf["registrations"].values() if x.get("module_id") == m["id"]]:
        image = local_image(m["id"], m["version"])
        etc_dir = os.path.join(reg_dir(r["id"]), "etc")
        if r.get("version") != m["version"] or r.get("image") != m["image"]:
            _HOMES[r["user"]] = os.path.join(reg_dir(r["id"]), "home")
            transfer_image(r["user"], r["uid"], group_of(r), m["image"], image, etc_dir, timeout)
            r["version"], r["image"] = m["version"], m["image"]
            changed = True
        if r["forge"] == "forgejo":
            # Nouvelle image des jobs (empreinte du manifeste) : transférée, config réécrite.
            before = r.get("job_image")
            _HOMES[r["user"]] = os.path.join(reg_dir(r["id"]), "home")
            forgejo_jobs(r, m, r["user"], r["uid"], group_of(r), etc_dir, timeout, force=False)
            changed = changed or before != r.get("job_image")
        if r["forge"] == "github":
            install_github_scripts(etc_dir, group_of(r))
            ensure_dir(run_dir(r["id"]), 0o700, r["uid"], group_of(r))
        write_unit(r, image, r["uid"])
        user_systemctl(r["user"], ["daemon-reload"], timeout, check=False)
    if changed:
        save_conf(conf)


def group_of(r):
    if common.TEST_ROOT:
        return r["uid"]
    import pwd
    return pwd.getpwnam(r["user"]).pw_gid


def remove_module(mid, timeout=300):
    """Désinstallation : tous les enregistrements du module sont retirés."""
    conf = load_conf()
    for r in [x for x in conf["registrations"].values() if x.get("module_id") == mid]:
        cleanup(r, conf, timeout)
    save_conf(conf)
