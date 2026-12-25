# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Moteur des modules (CLAUDE.md § 4.3) : demandes install-modules,
uninstall-module, set-module-state et update-module, exécutées en root.

Rien n'est pris dans la demande sans contrôle : seuls l'identifiant, la version
et les options en viennent ; tout le reste (image, commandes, ressources,
licence, dépendances) vient de l'index du catalogue vérifié, et chaque valeur
est revalidée avant usage. Toutes les vérifications (dépendances et conflits,
G1 ; ressources ; licences ; options, G3) sont faites avant le premier
changement. Ensuite, au moindre échec (image, santé, banc d'essai F12,
routage), tout ce que l'opération a posé est retiré : retour arrière complet.

Modules permanents (0.4, contrat 10) : base PostgreSQL et secrets
(pgadmin.py, services.py), réglages noyau par module, sauvegarde et
restauration (backup.py), mise à jour toujours précédée d'une sauvegarde, et
mise en service propre au module (provision.py, facultatif) après la santé.

Registre interne : /var/lib/scanoria/modules/installed.json (root, 0600), qui
garde le manifeste de chaque module installé. État publié pour la console :
/var/lib/scanoria/modules/state.json (root:scanoria 0640), conforme à
modules-state.schema.json, avec la progression des opérations.
"""

import os
import re
import shutil
import time
import uuid

from . import backup, catalogverify, common, feeds, maintenance, pgadmin, quadlet, runners, schema, services, testbed, variants, vigilance
from .common import Fail

MODULES_DIR = common.VARLIB + "/modules"
REGISTRY = MODULES_DIR + "/installed.json"
STATE = MODULES_DIR + "/state.json"
MAX_OPERATIONS = 20
# Journal d'une opération (visibilité des installations) : nombre d'entrées
# gardées, et seules les dernières opérations le conservent dans state.json.
MAX_OP_LOG = 250
OPS_WITH_LOG = 3
HOST_PORTS = range(18000, 19000)
# Mémoire laissée au système, à PostgreSQL et à la console (plancher D6 : 4 Go).
RESERVED_RAM_MB = 3072
RESERVED_DISK_MB = 2048
HEALTH_TIMEOUT = 600
if common.TEST_ROOT and os.environ.get("SCANORIA_TEST_HEALTH_TIMEOUT", "").isdigit():
    HEALTH_TIMEOUT = int(os.environ["SCANORIA_TEST_HEALTH_TIMEOUT"])
SCANNER_HEALTH_TIMEOUT = 120
# Temps restant minimal pour commencer un module dans une installation groupée : un
# service attend sa santé (HEALTH_TIMEOUT) puis son banc d'essai ; un scanner, son
# banc d'essai. En dessous, le module est reporté plutôt que lancé avec un délai
# trop court, ce qui annulerait tous les modules déjà installés.
BUDGET_SERVICE_S = HEALTH_TIMEOUT + 300
BUDGET_OTHER_S = 300
OPTION_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,40}\Z")
HEALTH_PATH_RE = re.compile(r"/[A-Za-z0-9._~/?=&%-]{0,200}\Z")
APPLIANCE_REQ_RE = re.compile(r"(>=|<=|==|=|>|<)?\s*((?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3})\.(?:0|[1-9][0-9]{0,3}))\Z")


# --------------------------------------------------------------------------
# Versions
# --------------------------------------------------------------------------

def vkey(v):
    """Clé de tri naturelle d'une version amont (1.10.0 > 1.9.3)."""
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in re.split(r"[.+_-]", v)]


def appliance_ok(spec):
    """Contrainte requires.appliance (« >=0.2.0 », plusieurs séparées par des virgules)."""
    if spec in (None, ""):
        return True
    cur = common.installed_version()
    if cur is None:
        raise Fail("E_PRECONDITION", "installed appliance version unknown")
    cv = common.parse_version(cur)
    if not isinstance(spec, str) or len(spec) > 100:
        raise Fail("E_DEPENDENCY", "invalid appliance requirement")
    for part in re.split(r"[,\s]+(?=[<>=])|,", spec.strip()):
        m = APPLIANCE_REQ_RE.match(part.strip())
        if not m:
            raise Fail("E_DEPENDENCY", "invalid appliance requirement")
        op, want = m.group(1) or "==", common.parse_version(m.group(2))
        ok = {">=": cv >= want, "<=": cv <= want, ">": cv > want, "<": cv < want,
              "=": cv == want, "==": cv == want}[op]
        if not ok:
            return False
    return True


# --------------------------------------------------------------------------
# Registre et état publié
# --------------------------------------------------------------------------

def load_registry():
    try:
        reg = common.load_json_file(REGISTRY, 16 << 20)
    except FileNotFoundError:
        reg = {}
    except (OSError, common.JsonError):
        raise Fail("E_INTERNAL", "module registry unreadable")
    if not isinstance(reg, dict):
        raise Fail("E_INTERNAL", "module registry malformed")
    reg.setdefault("modules", {})
    reg.setdefault("operations", [])
    return reg


def save_registry(reg):
    common.shared_dir(MODULES_DIR)
    common.write_json(REGISTRY, reg, 0o600, group_scanoria=False)
    publish(reg)


def image_digest(image):
    """« sha256:<hex> » d'une image épinglée, sinon None (feed déclaratif)."""
    if isinstance(image, str):
        d = image.rsplit("@", 1)[-1]
        if len(d) == 71 and d.startswith("sha256:") and all(ch in "0123456789abcdef" for ch in d[7:]):
            return d
    return None


def footprint(m):
    """Ce qu'une mise à jour peut changer de l'installation : licence, ressources,
    réglages noyau, base PostgreSQL, dépendances et nom d'accès. Rien de secret."""
    lic = m.get("license") or {}
    res = m.get("resources") or {}
    needs = m.get("needs") or {}
    req = m.get("requires") or {}
    return {
        "license": lic.get("spdx") if isinstance(lic.get("spdx"), str) else None,
        "restrictions": lic.get("restrictions") if isinstance(lic.get("restrictions"), str) else None,
        "resources": {k: res[k] for k in ("min_ram_mb", "min_cpu", "disk_mb")
                      if isinstance(res.get(k), (int, float)) and not isinstance(res.get(k), bool)},
        "sysctl": {str(k): str(v) for k, v in sorted((needs.get("sysctl") or {}).items())},
        "postgres": bool(needs.get("postgres")),
        "requires": sorted(set(x for x in (req.get("modules") or []) if isinstance(x, str))),
        "feeds": sorted(set(x for x in list(req.get("feeds") or []) + list(needs.get("feeds") or [])
                            if isinstance(x, str))),
        "hostname": m.get("hostname") if isinstance(m.get("hostname"), str) else None,
    }


def public_entry(mid, e):
    m = e["manifest"]
    out = {"id": mid, "version": m["version"], "type": m["type"], "status": e["status"],
           "enabled": e["enabled"], "installed_at": e["installed_at"], "options": e["options"],
           "testbed": e.get("testbed"), "route": e.get("route"), "last_error": e.get("last_error")}
    if isinstance(m.get("origin"), str):
        out["origin"] = m["origin"]   # 0.10 (F15) : « private:<nom> »
    # 1.1 (mises à jour des modules) : empreinte de l'image en service et ce que
    # l'installation a posé, comparés par la console à la version disponible.
    out["image_digest"] = image_digest(m.get("image"))
    out["footprint"] = footprint(m)
    if m["type"] in ("service", "runner"):
        out["backups"] = backup.list_backups(mid)
    if m["type"] == "service":
        # Fonctions optionnelles (variantes) : active ou non, et pourquoi.
        try:
            feats = variants.features(m, e["options"])
        except Fail:
            feats = {}
        if feats:
            out["features"] = feats
    return out


def publish(reg):
    st = {"version": 1, "updated_at": common.iso(common.now()),
          "modules": [public_entry(k, reg["modules"][k]) for k in sorted(reg["modules"])],
          "operations": reg["operations"][-MAX_OPERATIONS:],
          "feeds": [feeds.public_status(k, reg["modules"][k]["manifest"]) for k in sorted(reg["modules"])
                    if feeds.is_declarative(reg["modules"][k]["manifest"])]}
    # 1.1 : politique de mise à jour automatique et dernier passage.
    from . import autoupdate
    st["policy"] = autoupdate.public(reg)
    v = schema.load("schemas", "modules-state")
    errs = v.errors(st)
    if errs:
        common.log("modules state does not match its schema: %s" % errs[:3])
        raise Fail("E_INTERNAL", "invalid modules state")
    common.shared_dir(MODULES_DIR)
    common.write_json(STATE, st, 0o640)


class Op:
    """Opération suivie dans state.json (indicateur d'attente de la console).

    Une installation groupée suit aussi chaque module (items : en attente, en
    cours, installé, échec, mis de côté, annulé par le retour arrière, non
    tenté), la date de début de l'étape courante (durée affichée) et un journal
    structuré (log : étapes, fins de module, erreurs avec leur code), traduit
    par la console. Rien n'y est secret : identifiants, étapes, codes et
    messages d'erreur du helper seulement."""

    def __init__(self, reg, kind, module, request_id, modules=()):
        self.reg = reg
        at = common.iso(common.now())
        self.rec = {"id": str(uuid.uuid4()), "request_id": request_id, "kind": kind, "module": module,
                    "step": "resolve", "progress": 0, "started_at": at,
                    "finished_at": None, "result": None, "message": None,
                    "step_started_at": at,
                    "items": [{"id": mid, "state": "pending", "step": None, "started_at": None,
                               "finished_at": None, "code": None, "message": None} for mid in modules],
                    "log": [{"at": at, "module": None, "event": "resolve", "code": None, "message": None}]}
        reg["operations"].append(self.rec)
        del reg["operations"][:-MAX_OPERATIONS]
        for old in reg["operations"][:-OPS_WITH_LOG]:
            old.pop("log", None)
        save_registry(reg)

    def item(self, mid):
        return next((i for i in self.rec.get("items", []) if i["id"] == mid), None)

    def log(self, event, module=None, code=None, message=None):
        self.rec.setdefault("log", []).append({
            "at": common.iso(common.now()), "module": module, "event": event, "code": code,
            "message": str(message)[:300] if message else None})
        del self.rec["log"][:-MAX_OP_LOG]

    def step(self, step, progress, module=None):
        self.rec.update(step=step, progress=max(0, min(99, int(progress))),
                        step_started_at=common.iso(common.now()))
        if module:
            self.rec["module"] = module
            it = self.item(module)
            if it is not None and it["state"] in ("pending", "running"):
                if it["state"] == "pending":
                    it.update(state="running", started_at=self.rec["step_started_at"])
                it["step"] = step
        self.log(step, module)
        save_registry(self.reg)
        common.set_step(step)

    def item_end(self, mid, state, code=None, message=None):
        """Fin d'un module de l'opération : ok, failed, set_aside, rolled_back, cancelled."""
        it = self.item(mid)
        if it is None:
            return
        it.update(state=state, finished_at=common.iso(common.now()), code=code,
                  message=str(message)[:300] if message else None)
        self.log(state, mid, code, message)
        save_registry(self.reg)

    def finish(self, ok, message, code=None):
        self.rec.update(finished_at=common.iso(common.now()), result="ok" if ok else "failed",
                        progress=100 if ok else self.rec["progress"], step="done" if ok else self.rec["step"],
                        message=str(message)[:500])
        self.log("done" if ok else "failed", None, code, message)
        save_registry(self.reg)


def close_interrupted():
    """Après un arrêt brutal du helper : toute opération restée ouverte est close
    en échec (E_INTERRUPTED), ses modules en cours en échec et ceux en attente non
    tentés. Sans cela la console l'afficherait « en cours » indéfiniment."""
    reg = load_registry()
    changed = False
    at = common.iso(common.now())
    for rec in reg["operations"]:
        if rec.get("finished_at"):
            continue
        changed = True
        for it in rec.get("items") or []:
            if it["state"] == "running":
                it.update(state="failed", finished_at=at, code="E_INTERRUPTED", message="interrupted")
            elif it["state"] == "pending":
                it.update(state="cancelled", finished_at=at)
        rec.update(finished_at=at, result="failed", message="interrupted")
        if "log" in rec:
            rec["log"].append({"at": at, "module": None, "event": "failed", "code": "E_INTERRUPTED",
                               "message": "interrupted"})
            del rec["log"][:-MAX_OP_LOG]
    if changed:
        save_registry(reg)


# --------------------------------------------------------------------------
# Index du catalogue
# --------------------------------------------------------------------------

# Index plus ancien que ce délai : actualisé avant une installation. Le minuteur
# n'actualise qu'une fois par jour ; une appliance mise à jour juste après la
# publication d'un catalogue installait sinon avec les manifestes de la veille
# (0.4.0 : OSV-Scanner limité à 512 Mo au lieu de 1536, tué au banc d'essai).
CATALOG_FRESH_S = 3600


def fresh_catalog():
    """Actualise l'index s'il a été vérifié il y a plus de CATALOG_FRESH_S.

    Au mieux : sans réseau ou en cas d'échec, l'index en place sert tel quel."""
    s = catalogverify.source_info()
    try:
        age = (common.now() - common.parse_iso(s["checked_at"])).total_seconds() if s else None
    except (KeyError, TypeError, ValueError):
        age = None
    if s is not None and age is not None and 0 <= age < CATALOG_FRESH_S:
        return False
    try:
        catalogverify.refresh()
        return True
    except (Fail, OSError) as e:
        common.log("catalog refresh before install skipped: %s" % getattr(e, "message", e))
        return False


def catalog():
    idx = catalogverify.installed_index()
    if idx is None:
        # Principe 8 : premier usage sans index local, on le récupère d'office.
        catalogverify.refresh()
        idx = catalogverify.installed_index()
    if idx is None or not isinstance(idx.get("modules"), list):
        raise Fail("E_PRECONDITION", "catalog index not available")
    for m in idx["modules"]:
        catalogverify.check_module(m)
    # 0.10 (F15) : modules des catalogues privés, même cycle de vie, jamais à la
    # place d'un identifiant officiel.
    official = {m["id"] for m in idx["modules"]}
    return idx["modules"] + catalogverify.private_modules(official)


def lookup(mods, mid, version=None):
    cands = [m for m in mods if m["id"] == mid and (version is None or m["version"] == version)]
    if not cands:
        raise Fail("E_NOT_FOUND", "module %s%s not in the catalog" % (mid, " " + version if version else ""))
    return max(cands, key=lambda m: vkey(m["version"]))


def requires_of(m):
    r = m.get("requires") or {}
    out = []
    for key in ("modules", "feeds"):
        for d in r.get(key) or []:
            if not isinstance(d, str) or not catalogverify.MODULE_ID_RE.match(d):
                raise Fail("E_DEPENDENCY", "%s: invalid dependency" % m["id"])
            out.append(d)
    return out


def conflicts_of(m):
    return [c for c in (m.get("conflicts") or []) if isinstance(c, str)]


def dependents(reg, mid, only_enabled=False):
    return sorted(k for k, e in reg["modules"].items()
                  if k != mid and mid in requires_of(e["manifest"]) and (e["enabled"] or not only_enabled))


# --------------------------------------------------------------------------
# Contrôles préalables
# --------------------------------------------------------------------------

def resolve_options(m, given):
    sch = m.get("options")
    if sch is None:
        sch = {"type": "object", "properties": {}}
    if not isinstance(sch, dict) or sch.get("type") != "object" or not isinstance(sch.get("properties", {}), dict):
        raise Fail("E_PRECONDITION", "%s: invalid options schema" % m["id"])
    props = sch.get("properties", {})
    opts = {}
    for k, p in props.items():
        if not OPTION_NAME_RE.match(k):
            raise Fail("E_PRECONDITION", "%s: invalid option name" % m["id"])
        if not isinstance(p, dict) or "default" not in p:
            raise Fail("E_PRECONDITION", "%s: option %s has no default" % (m["id"], k))
        opts[k] = p["default"]
    for k, v in (given or {}).items():
        if k not in props:
            raise Fail("E_INVALID_PARAM", "%s: unknown option %s" % (m["id"], k))
        opts[k] = v
    try:
        errs = schema.Validator(sch).errors(opts)
    except schema.SchemaError:
        raise Fail("E_PRECONDITION", "%s: unsupported options schema" % m["id"])
    if errs:
        raise Fail("E_INVALID_PARAM", "%s: invalid options: %s" % (m["id"], "; ".join(errs[:3])))
    return opts


def _meminfo_mb():
    try:
        with open(common.p("/proc/meminfo"), encoding="ascii") as f:
            for ln in f:
                if ln.startswith("MemTotal:"):
                    return int(ln.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    raise Fail("E_RESOURCES", "cannot read the memory size")


def _cpus():
    try:
        with open(common.p("/proc/cpuinfo"), encoding="ascii", errors="replace") as f:
            n = sum(1 for ln in f if ln.startswith("processor"))
        if n:
            return n
    except OSError:
        pass
    return os.cpu_count() or 1


def _free_disk_mb():
    path = common.p("/var/lib/containers")
    if not os.path.isdir(path):
        path = common.VARLIB
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize // (1 << 20)


def _res(m, key):
    v = (m.get("resources") or {}).get(key, 0)
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 else 0


def check_resources(installed, planned, freed=()):
    """installed, planned : manifestes ; freed : manifestes remplacés (mise à jour).

    La mémoire compte tous les modules permanents déjà installés (CLAUDE.md
    § 11) ; un refus qui concerne un module « service » porte le code
    E_SERVICE_RESOURCES et dit quelle ressource manque, de combien."""
    freed_ids = {(m["id"], m["version"]) for m in freed}
    keep = [m for m in installed if (m["id"], m["version"]) not in freed_ids]
    allm = keep + list(planned)
    svc = [m["id"] for m in planned if m["type"] == "service"]

    def refuse(code, message, out):
        if svc:
            code = "E_SERVICE_RESOURCES"
            out = dict(out, modules=svc)
        raise Fail(code, message, out)

    perm = sum(_res(m, "min_ram_mb") for m in allm if m["type"] in ("service", "runner"))
    trans = max([_res(m, "min_ram_mb") for m in allm if m["type"] in ("scanner", "feed")] or [0])
    need, have = RESERVED_RAM_MB + perm + trans, _meminfo_mb()
    if need > have:
        refuse("E_RESOURCES", "not enough memory: %d MB needed, %d MB available" % (need, have),
               {"resource": "ram", "needed_mb": int(need), "available_mb": have,
                "installed_mb": int(sum(_res(m, "min_ram_mb") for m in keep if m["type"] in ("service", "runner")))})
    cpu = max([_res(m, "min_cpu") for m in planned] or [0])
    if cpu > _cpus():
        refuse("E_RESOURCES", "not enough CPUs: %s needed, %d available" % (cpu, _cpus()),
               {"resource": "cpu", "needed": cpu, "available": _cpus()})
    disk = sum(_res(m, "disk_mb") for m in planned)
    free = _free_disk_mb()
    if disk + RESERVED_DISK_MB > free:
        refuse("E_DISK_SPACE", "not enough disk space: %d MB needed, %d MB free" % (disk + RESERVED_DISK_MB, free),
               {"resource": "disk", "needed_mb": int(disk + RESERVED_DISK_MB), "available_mb": free})
    for m in planned:
        services.requirements(m)


def check_license(m, accepted):
    r = m["license"]["restrictions"]
    return r == "none" or m["id"] in accepted


# --------------------------------------------------------------------------
# Actions système
# --------------------------------------------------------------------------

def systemctl(*args, timeout=300, check=True):
    r = common.run("systemctl", list(args), timeout=timeout)
    if check and r.returncode != 0:
        raise Fail("E_INTERNAL", "systemctl %s failed" % args[0])
    return r.returncode


def podman(*args, timeout=900):
    return common.run("podman", list(args), timeout=timeout, stdout_limit=1 << 20).returncode


def pull(m, timeout):
    """Images du module, épinglées par empreinte : la sienne, puis celles de ses
    conteneurs annexes (0.10, service.sidecars)."""
    _pull_one(m, timeout)
    for img in catalogverify.module_images(m)[1:]:
        _pull_one(dict(m, image=img), timeout)


def _pull_one(m, timeout):
    """Image épinglée par empreinte : registre, sinon image déjà chargée
    (lot hors ligne importé), sinon miroir déclaré (F17). Jamais une étiquette ;
    l'image obtenue est contrôlée par son empreinte (verify_pulled)."""
    if not re.search(r"@sha256:[0-9a-f]{64}$", m.get("image") or ""):
        raise Fail("E_DIGEST", "image of %s is not pinned by digest" % m.get("id"))
    if podman("pull", "--quiet", m["image"], timeout=timeout) == 0:
        verify_pulled(m)
        return
    if podman("image", "exists", m["image"], timeout=60) == 0:
        common.log("%s: registry unreachable, using the image loaded from an offline bundle" % m["id"])
        return
    from . import mirror
    try:
        if mirror.fetch_image(m, timeout) and podman("image", "exists", m["image"], timeout=60) == 0:
            return
    except Fail as f:
        raise Fail("E_NETWORK", "cannot pull the image of %s, and the mirror failed (%s)" % (m["id"], f.message))
    raise Fail("E_NETWORK", "cannot pull the image of %s (import an offline bundle that contains it)" % m["id"])


def verify_pulled(m):
    """1.1 : l'image tirée doit exister localement sous sa référence épinglée
    (repo@sha256:…), c'est-à-dire avec exactement l'empreinte du catalogue signé."""
    if podman("image", "exists", m["image"], timeout=60) != 0:
        raise Fail("E_DIGEST", "image of %s does not match its pinned digest" % m.get("id"))


def remove_images(reg, m):
    """Images d'un module retiré ou remplacé (0.10 : conteneurs annexes compris)."""
    for img in catalogverify.module_images(m or {}):
        remove_image(reg, img)


def remove_image(reg, image):
    if not image:
        return
    if any(image in catalogverify.module_images(e["manifest"]) for e in reg["modules"].values()):
        return
    # 0.6 (G6, F13) : image d'une version figée par un projet ou d'un essai en cours.
    if vigilance.image_retained(image):
        return
    podman("rmi", "--ignore", image, timeout=300)


def apply_sysctl(reg, extra=()):
    """Réglages noyau de tous les modules installés (et de extra, mise à jour en cours)."""
    ids = {m["id"] for m in extra}
    mans = [e["manifest"] for k, e in reg["modules"].items() if k not in ids] + list(extra)
    services.apply_sysctl(mans)


def is_permanent(m):
    return m["type"] in ("service", "runner")


def uses_db(m):
    return bool((m.get("needs") or {}).get("postgres"))


def remove_data(m):
    """Désinstallation sans conservation : base, volumes, secrets et sauvegardes."""
    mid = m["id"]
    if uses_db(m):
        pgadmin.drop_database(mid)
    vols = [quadlet.volume_name(mid, name) for name, _ in quadlet.volumes(m)]
    if vols and is_permanent(m):
        # Conteneurs du module (principal et annexes) retirés d'abord : un volume
        # partagé par les annexes ne reste jamais accroché à un conteneur arrêté.
        names = [quadlet.PREFIX + mid] + [quadlet.sidecar_base(mid, s["name"])
                                         for s in (m.get("service") or {}).get("sidecars") or []
                                         if isinstance(s, dict) and isinstance(s.get("name"), str)]
        podman("rm", "--force", "--ignore", *names, timeout=300)
    for vol in vols:
        for _ in range(3):
            if podman("volume", "rm", "--force", vol, timeout=300) == 0 or podman("volume", "exists", vol, timeout=60) != 0:
                break
            time.sleep(2)
    shutil.rmtree(os.path.join(quadlet.MODULE_ETC, mid), ignore_errors=True)
    if is_permanent(m):
        services.remove_module_dir(mid)
        shutil.rmtree(backup.module_root(mid), ignore_errors=True)
    if m["type"] == "feed":
        feeds.remove(mid)


def env_values(m, entry, options):
    """Valeurs des gabarits de service.env : jamais de secret (contrat 10)."""
    vals = {"host_port": entry.get("host_port") or 0, "hostname": m.get("hostname") or ""}
    from . import routing
    # Nom complet de l'application (<libellé>.<nom de l'appliance>), vide sans nom ni libellé.
    fqdn = routing.appliance_fqdn()
    vals["public_host"] = "%s.%s" % (vals["hostname"], fqdn) if fqdn and vals["hostname"] else ""
    if uses_db(m):
        gw = services.gateway(entry["subnet"])
        name = pgadmin.db_name(m["id"])
        vals.update(db_host=gw, db_port=5432, db_name=name, db_user=name,
                    db_url_jdbc="jdbc:postgresql://%s:5432/%s" % (gw, name))
    for k, v in options.items():
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            vals["opt." + k] = v
        elif isinstance(v, bool):
            vals["opt." + k] = "true" if v else "false"
    return vals


def wait_http(port, path, timeout, unit=None):
    if not isinstance(path, str) or not HEALTH_PATH_RE.match(path):
        raise Fail("E_INVALID_PARAM", "invalid health path")
    end = time.monotonic() + timeout
    while True:
        r = common.run("curl", ["--proto", "=http", "--silent", "--max-time", "5", "--output", "/dev/null",
                                "--write-out", "%{http_code}", "http://127.0.0.1:%d%s" % (port, path)], timeout=30)
        code = r.text.strip()
        if r.returncode == 0 and (code == "" and common.TEST_ROOT or re.fullmatch(r"[23][0-9]{2}", code)):
            return
        if time.monotonic() > end:
            raise Fail("E_HEALTH_ROLLED_BACK", "service did not become healthy")
        # Unité arrêtée entre-temps (conteneur planté) : inutile d'attendre le délai complet.
        if unit and systemctl("is-active", "--quiet", unit, check=False) != 0:
            raise Fail("E_HEALTH_ROLLED_BACK", "service stopped before becoming healthy")
        time.sleep(0.2 if common.TEST_ROOT else 3)


def scanner_health(m, timeout):
    cmd = (m.get("health") or {}).get("command")
    if cmd:
        # Même environnement que l'analyse (scan.env) : sans lui, « semgrep --version »
        # tentait sa vérification de version en ligne, sans réseau, et durait 2 minutes.
        env = dict((m.get("scan") or {}).get("env") or {})
        rc = testbed.run_confined(m, cmd, timeout=min(timeout, SCANNER_HEALTH_TIMEOUT), env=env)
        if rc != 0:
            raise Fail("E_HEALTH_ROLLED_BACK", "health command of %s failed (exit %d)" % (m["id"], rc))


def alloc_port(reg):
    import socket
    used = {e.get("host_port") for e in reg["modules"].values()}
    for p in HOST_PORTS:
        if p in used:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as so:
            try:
                so.bind(("127.0.0.1", p))
            except OSError:
                continue  # port déjà pris par un autre processus
        return p
    raise Fail("E_RESOURCES", "no free internal port")


def route(reg):
    """Régénère l'aiguillage par nom (chantier routage) ; journalise son absence."""
    svcs = [{"id": k, "hostname": e["manifest"].get("hostname"), "port": e.get("host_port"),
             "enabled": bool(e["enabled"] and e["status"] == "healthy")}
            for k, e in sorted(reg["modules"].items()) if e["manifest"]["type"] == "service"]
    try:
        from . import routing
    except ImportError:
        common.log("routing module not available: name-based routing not applied")
        return
    if not svcs and routing.appliance_fqdn() is None:
        # Aucun service et pas encore de nom (premier démarrage) : rien à aiguiller.
        return
    res = routing.apply(None, svcs) or []
    from . import dtmirror
    try:
        dtmirror.apply_egress(reg)
    except Fail as f:
        common.log("egress rules of the permanent modules not applied: %s" % f.message)
    by_id = {r["id"]: r for r in res if isinstance(r, dict) and isinstance(r.get("id"), str)}
    for k, e in reg["modules"].items():
        if e["manifest"]["type"] == "service":
            r = by_id.get(k)
            e["route"] = {"hostname": r.get("hostname"), "url": r.get("url")} if r else None


ERROR_LINE_RE = re.compile(r"(?i)\b(error|fatal|exception|caused by|denied|cannot|unable|failed)\b")
SECRET_RE = re.compile(r"(?i)((?:pass(?:word|wd)?|secret|token|key)[\"']?\s*[=:]\s*)\S+")


def service_failure_hint(mid, limit=700):
    """Dernières lignes du conteneur (ou, à défaut, de l'unité) d'un service qui n'est pas
    devenu sain : une ligne, caractères imprimables, valeurs ressemblant à un secret masquées."""
    try:
        r = common.run("podman", ["logs", "--tail", "40", quadlet.PREFIX + mid], timeout=30,
                       stdout_limit=64 << 10, stderr_tail=16 << 10)
        raw = (r.stdout or b"") + b"\n" + (r.stderr or b"")
        if r.returncode != 0 or not raw.strip():
            j = common.run("journalctl", ["-u", quadlet.unit_name(mid), "-n", "20", "--no-pager", "-o", "cat"],
                           timeout=30, stdout_limit=64 << 10)
            raw = j.stdout or b""
        # Les lignes d'erreur d'abord (la cause est souvent loin de la fin, derrière une trace de pile).
        lines = [l.strip() for l in raw.decode("utf-8", "replace").splitlines()]
        key = [l for l in lines if ERROR_LINE_RE.search(l)][:6]
        text = SECRET_RE.sub(r"\1***", testbed.stderr_hint(("\n".join(key) if key else raw).encode()
                                                          if key else raw, 4000))
        return text[:limit] if key else text[-limit:]
    except Exception as e:  # noqa: BLE001 — un diagnostic raté ne masque pas l'erreur d'origine
        common.log("service diagnostic of %s failed: %r" % (mid, e))
        return ""


def start_service(m, entry, timeout):
    """Unités écrites, systemd rechargé, service démarré et sain."""
    mid = m["id"]
    if m["type"] == "runner":
        # 0.9 (D) : unités sans privilège, une par enregistrement (runners.py).
        runners.start_module(mid, timeout)
        return
    systemctl("daemon-reload")
    # Démarrages rapprochés (sauvegarde, restauration, version qui s'arrête aussitôt) : sans remise à
    # zéro, systemd peut refuser le démarrage suivant (StartLimitBurst), retour arrière compris.
    systemctl("reset-failed", quadlet.unit_name(mid), check=False)
    try:
        systemctl("start", quadlet.unit_name(mid), timeout=min(timeout, 900))
        if systemctl("is-active", "--quiet", quadlet.unit_name(mid), check=False) != 0:
            raise Fail("E_HEALTH_ROLLED_BACK", "unit of %s is not active" % mid)
        if m["type"] == "service":
            svc = m.get("service") or {}
            wait_http(entry["host_port"], svc.get("health_path") or "/", min(timeout, HEALTH_TIMEOUT),
                      unit=quadlet.unit_name(mid))
    except Fail as f:
        # Le retour arrière efface le conteneur : sa dernière sortie est jointe à l'erreur
        # tant qu'elle existe, pour dire pourquoi le service n'est pas devenu sain.
        hint = service_failure_hint(mid) if f.code == "E_HEALTH_ROLLED_BACK" else ""
        if hint:
            raise Fail(f.code, "%s: %s" % (f.message, hint), f.output) from None
        raise


def provision(m, entry, phase, timeout):
    """Mise en service propre au module (provision.py, chantier SonarQube), après
    la santé et avant le banc d'essai. Sans fichier provision.py : rien."""
    try:
        from . import provision as prov
    except ImportError:
        return
    prov.run(m, {"host_port": entry.get("host_port"), "secrets_dir": services.secrets_dir(m["id"]),
                 "network": quadlet.PREFIX + m["id"], "timeout": max(1, int(timeout)), "phase": phase})


def forget_provisioned(m):
    """Retire ce que la mise en service a rangé hors du module (jeton DefectDojo de la console)."""
    try:
        from . import provision as prov
    except ImportError:
        return
    forget = getattr(prov, "forget", None)
    if forget:
        forget(m)


def dtmirror_unregister(m):
    from . import dtmirror
    dtmirror.unregister_truststore(m)


def write_units(m, entry, options):
    """Secrets Podman, fichier d'environnement et unités Quadlet du module."""
    mid = m["id"]
    if m["type"] == "runner":
        runners.reload_module(m, 1800)
        return
    secs = services.secrets_of(m)
    if secs:
        services.register_podman_secrets(m)
    has_env = False
    tpl = (m.get("service") or {}).get("env")
    if tpl:
        quadlet.write_env(mid, quadlet.render_env(tpl, env_values(m, entry, options)))
        has_env = True
    if m["type"] == "service":
        # Fichiers d'une variante inactive (plugin sans son agent Java) retirés avant le démarrage.
        variants.remove_leaves(m)
    _, ulimits = services.requirements(m)
    sub = services.subnet(entry["subnet"]) if isinstance(entry.get("subnet"), int) else None
    from . import dtmirror
    extra = dtmirror.unit_extras(m, entry)
    # 1.0 (B, contrat 56) : connexion unique active (EnvironmentFile, émetteur épinglé).
    from . import sso
    quadlet.write(mid, quadlet.render(m, entry["host_port"], entry["enabled"], has_env, subnet=sub,
                                      secrets=[(services.podman_secret(mid, n), n, env) for n, env in secs],
                                      ulimits=ulimits, trust=extra.get("trust"),
                                      hosts=list(extra.get("hosts", ())) + sso.unit_hosts(mid),
                                      env_files=sso.env_files(mid)))


def stop_service(mid):
    systemctl("stop", quadlet.unit_name(mid), check=False)
    runners.stop_module(mid)


def is_running(mid):
    return systemctl("is-active", "--quiet", quadlet.unit_name(mid), check=False) == 0


def check_permanent(m):
    """Déclarations d'un module permanent revalidées avant le premier changement :
    secrets, volumes, sauvegarde, limites, gabarits d'environnement (aucun secret)."""
    services.secrets_of(m)
    quadlet.volumes(m)
    variants.declared(m)
    backup.backup_volumes(m)
    services.requirements(m)
    tpl = (m.get("service") or {}).get("env")
    if tpl:
        quadlet.render_env(tpl, env_values(m, {"host_port": HOST_PORTS[0], "subnet": 0}, resolve_options(m, {})))


def prepare_permanent(reg, m, entry):
    """Réseau, secrets, base et accès PostgreSQL d'un module permanent."""
    mid = m["id"]
    if m["type"] == "runner":
        # Ni réseau de module ni base : chaque enregistrement a son utilisateur (runners.py).
        return
    entry["subnet"] = services.alloc_subnet(reg, mid)
    services.ensure_secrets(m)
    if uses_db(m):
        pgadmin.apply_access(reg)
        entry["created_db"] = pgadmin.ensure_database(m)


# --------------------------------------------------------------------------
# install-modules
# --------------------------------------------------------------------------

def plan_install(reg, mods, wanted, accepted):
    plan, given = {}, {}
    order = []
    skipped = []

    def add(mid, version, chain):
        if mid in chain:
            raise Fail("E_DEPENDENCY", "dependency cycle: %s" % " -> ".join(chain + [mid]))
        if mid in reg["modules"]:
            if version is not None and reg["modules"][mid]["manifest"]["version"] != version:
                raise Fail("E_PRECONDITION", "%s is already installed in another version: use update-module" % mid)
            if mid not in skipped:
                skipped.append(mid)
            return
        if mid in plan:
            if version is not None and plan[mid]["version"] != version:
                raise Fail("E_DEPENDENCY", "two versions of %s requested" % mid)
            return
        m = lookup(mods, mid, version)
        for d in requires_of(m):
            add(d, None, chain + [mid])
        plan[mid] = m
        order.append(mid)

    for w in wanted:
        given[w["id"]] = w["options"]
        add(w["id"], w["version"], [])
    planned = [plan[k] for k in order]
    installed = [e["manifest"] for e in reg["modules"].values()]
    ids = set(reg["modules"]) | set(plan)
    for m in planned:
        for c in conflicts_of(m):
            if c in ids:
                raise Fail("E_CONFLICT", "%s conflicts with %s" % (m["id"], c), {"module": m["id"], "conflicts_with": c})
        if not appliance_ok((m.get("requires") or {}).get("appliance")):
            raise Fail("E_DEPENDENCY", "%s requires appliance %s" % (m["id"], m["requires"]["appliance"]))
        for d in requires_of(m):
            de = reg["modules"].get(d)
            if de is not None and not de["enabled"]:
                raise Fail("E_DEPENDENCY", "%s requires %s, which is disabled" % (m["id"], d))
        if is_permanent(m):
            # Déclarations du manifeste revalidées avant le premier changement.
            check_permanent(m)
    for m in installed:
        for c in conflicts_of(m):
            if c in plan:
                raise Fail("E_CONFLICT", "%s conflicts with installed %s" % (c, m["id"]),
                           {"module": c, "conflicts_with": m["id"]})
    missing = [m for m in planned if not check_license(m, accepted)]
    if missing:
        raise Fail("E_LICENSE", "license acceptance required: %s" % ", ".join(m["id"] for m in missing),
                   {"licenses": [{"id": m["id"], "spdx": m["license"].get("spdx"),
                                  "restrictions": m["license"]["restrictions"],
                                  "url": m["license"].get("url")} for m in missing]})
    options = {m["id"]: resolve_options(m, given.get(m["id"], {})) for m in planned}
    check_resources(installed, planned)
    return planned, options, skipped


def install_one(c, reg, op, m, options, frac):
    """Installe un module ; laisse dans reg une entrée « installing » tant qu'il n'est pas sain."""
    mid = m["id"]
    # Manifeste effectif : image de la variante retenue par les options (plugin de branches…).
    m = variants.effective(m, options)
    entry = {"manifest": m, "status": "installing", "enabled": True, "installed_at": common.iso(common.now()),
             "options": options, "testbed": None, "route": None, "last_error": None,
             "accepted": m["license"]["restrictions"], "host_port": None, "created_db": False,
             "created_dir": is_permanent(m) and not os.path.exists(services.module_dir(mid))}
    reg["modules"][mid] = entry
    if feeds.is_declarative(m):
        # Feed déclaratif : sa base est téléchargée par le helper avant le banc
        # d'essai des scanners qui en dépendent (E_FEED_UNAVAILABLE sinon).
        op.step("download", frac(0.1), mid)
        save_registry(reg)
        try:
            feeds.refresh(m, options, timeout=c.left())
        except Fail as f:
            # Hors ligne : la base importée d'un lot signé (ou du miroir) suffit ;
            # son âge reste affiché et contrôlé par le quality gate (G16).
            if f.code != "E_FEED_UNAVAILABLE" or not feeds.has_data(mid):
                raise
            common.log("%s: download failed, keeping the imported database (%s)" % (mid, f.message))
        entry.update(status="healthy", testbed=testbed.run(m))
        save_registry(reg)
        return
    op.step("pull", frac(0.05), mid)
    pull(m, c.left())
    if is_permanent(m):
        op.step("database" if uses_db(m) else "secrets", frac(0.3), mid)
        prepare_permanent(reg, m, entry)
        op.step("sysctl", frac(0.35), mid)
        apply_sysctl(reg)
        entry["host_port"] = alloc_port(reg) if m["type"] == "service" else None
        op.step("units", frac(0.4), mid)
        write_units(m, entry, options)
        op.step("health", frac(0.5), mid)
        start_service(m, entry, c.left())
        op.step("provision", frac(0.6), mid)
        provision(m, entry, "install", c.left())
    else:
        op.step("health", frac(0.4), mid)
        scanner_health(m, c.left())
        ensure_feeds(reg, op, m, c, frac)
    entry["status"] = "testing"
    op.step("testbed", frac(0.7), mid)
    entry["testbed"] = testbed.run(m, timeout=c.left())
    entry["status"] = "healthy"
    save_registry(reg)


def ensure_feeds(reg, op, m, c, frac):
    """Base vide d'un feed déjà installé (appliance antérieure à la 0.3.4) : téléchargée
    avant le banc d'essai du scanner, qui sinon échouerait (code 127)."""
    for fid in (m.get("requires") or {}).get("feeds") or []:
        fe = reg["modules"].get(fid)
        if fe is not None and feeds.is_declarative(fe["manifest"]) and not feeds.has_data(fid):
            op.step("download", frac(0.5), fid)
            feeds.refresh(fe["manifest"], fe.get("options"), timeout=c.left())
    feeds.require_ready(m)


def undo_install(reg, mid):
    """Retour arrière d'une installation (même partielle) de cette opération."""
    e = reg["modules"].get(mid)
    if e is None:
        return
    m = e["manifest"]
    if m["type"] == "runner":
        runners.remove_module(mid)
    if is_permanent(m):
        stop_service(mid)
        quadlet.remove(mid)
        systemctl("daemon-reload", check=False)
        services.unregister_podman_secrets(m)
        dtmirror_unregister(m)
    if e.get("created_db"):
        pgadmin.drop_database(mid)
    if e.get("created_db") or e.get("created_dir"):
        shutil.rmtree(os.path.join(quadlet.MODULE_ETC, mid), ignore_errors=True)
    elif os.path.exists(os.path.join(quadlet.MODULE_ETC, mid, "env")):
        os.unlink(os.path.join(quadlet.MODULE_ETC, mid, "env"))
    if e.get("created_dir"):
        services.remove_module_dir(mid)
    if m["type"] == "feed":
        feeds.remove(mid)
    del reg["modules"][mid]
    if uses_db(m) and isinstance(e.get("subnet"), int):
        pgadmin.apply_access(reg)
    remove_images(reg, m)
    apply_sysctl(reg)


def act_install_modules(c):
    reg = load_registry()
    wanted = c.params["modules"]
    if len({w["id"] for w in wanted}) != len(wanted):
        raise Fail("E_INVALID_PARAM", "duplicate module id")
    accepted = set(c.params["accept_licenses"])
    fresh_catalog()
    mods = catalog()
    planned, options, skipped = plan_install(reg, mods, wanted, accepted)
    if not planned:
        return {"installed": [], "skipped": skipped}
    planned = ai_modules_last(planned)
    op = Op(reg, "install", planned[0]["id"], c.req["id"], [m["id"] for m in planned])
    done, set_aside = [], []
    try:
        deferred, blocked = [], set()
        for i, m in enumerate(planned):
            n = len(planned)
            blocker = next((d for d in requires_of(m) if d in blocked), None)
            if blocker:
                # Un module dont il dépend n'a pas pu être installé : celui-ci attend aussi.
                blocked.add(m["id"])
                msg = "not installed: it needs %s, which could not be installed" % blocker
                set_aside.append({"id": m["id"], "code": "E_DEPENDENCY", "message": msg})
                op.item_end(m["id"], "cancelled", "E_DEPENDENCY", msg)
                continue
            if deferred or c.left() < (BUDGET_SERVICE_S if m["type"] in ("service", "runner") else BUDGET_OTHER_S):
                # Délai de la demande presque épuisé : ce module et les suivants sont reportés,
                # les modules déjà installés restent (une nouvelle demande les installera).
                deferred.append(m["id"])
                msg = "the time allowed for this request ran out before the module could start: install it again"
                set_aside.append({"id": m["id"], "code": "E_BUDGET", "message": msg})
                op.item_end(m["id"], "cancelled", "E_BUDGET", msg)
                continue
            done.append(m["id"])
            try:
                install_one(c, reg, op, m, options[m["id"]], lambda f, i=i: 100.0 * (i + f) / n)
            except Fail as f:
                if not (ai_module_set_aside(reg, planned, m, f) or module_set_aside(reg, planned, m, f)):
                    op.item_end(m["id"], "failed", f.code, f.message)
                    raise
                done.remove(m["id"])
                blocked.add(m["id"])
                set_aside.append({"id": m["id"], "code": f.code, "message": f.message[:500]})
                op.item_end(m["id"], "set_aside", f.code, f.message)
                continue
            op.item_end(m["id"], "ok")
        if any(m["type"] == "service" for m in planned):
            op.step("route", 95)
            route(reg)
    except Exception as e:
        err = e if isinstance(e, Fail) else Fail("E_INTERNAL", "internal error")
        if not isinstance(e, Fail):
            common.log("install-modules: %r" % e)
        for it in op.rec["items"]:
            if it["state"] == "running":
                op.item_end(it["id"], "failed", err.code, err.message)
        op.step("rollback", op.rec["progress"])
        rb_ok = rollback_installs(reg, done)
        op.rec["rollback"] = "complete" if rb_ok else "incomplete"
        for it in op.rec["items"]:
            if it["state"] == "ok":
                # Un module que le retour arrière n'a pas pu retirer reste en échec, signalé.
                if it["id"] in reg["modules"]:
                    op.item_end(it["id"], "failed", "E_ROLLBACK_FAILED", "rollback failed")
                else:
                    op.item_end(it["id"], "rolled_back")
            elif it["state"] == "pending":
                op.item_end(it["id"], "cancelled")
        op.finish(False, err.message, err.code if rb_ok else "E_ROLLBACK_FAILED")
        if not rb_ok:
            raise Fail("E_ROLLBACK_FAILED", "%s; rollback incomplete" % err.message)
        raise err
    op.finish(True, "installed: %s%s" % (", ".join(done), "; not installed: %s" % ", ".join(
        x["id"] for x in set_aside) if set_aside else ""))
    return {"installed": [{"id": m["id"], "version": m["version"]} for m in planned if m["id"] in done],
            "skipped": skipped, "not_installed": set_aside, "operation": op.rec["id"]}


def ai_modules_last(planned):
    """Les modules d'analyse par IA, dont le banc d'essai dépend de la vitesse du serveur
    Ollama, passent en dernier dans une installation groupée : un banc d'essai long ne
    retarde pas les autres modules. Seuls ceux qu'aucun autre module de la demande ne
    requiert sont déplacés ; l'ordre relatif est conservé."""
    from . import airelay
    required = {r for o in planned for r in requires_of(o)}
    late = [m for m in planned if airelay.uses_relay(m) and m["id"] not in required]
    if not late:
        return planned
    return [m for m in planned if m not in late] + late


AI_SET_ASIDE_CODES = ("E_RELAY_UNAVAILABLE", "E_RELAY_TOKEN", "E_TESTBED")


def ai_module_set_aside(reg, planned, m, err):
    """Module d'analyse par IA dont le banc d'essai échoue pendant une installation
    groupée : il est retiré seul, les autres modules restent installés. Son résultat
    dépend du modèle du serveur Ollama, pas de l'appliance, et un module d'IA sous
    son seuil se désactive seul (I23) sans rien changer d'autre (CLAUDE.md § 3.5).
    Faux si l'échec doit annuler toute la demande : autre type de module, module
    demandé seul, module requis par un autre de la demande, ou retrait impossible."""
    from . import airelay
    mid = m["id"]
    if not airelay.uses_relay(m) or err.code not in AI_SET_ASIDE_CODES or len(planned) < 2:
        return False
    if any(mid in requires_of(o) for o in planned if o["id"] != mid):
        return False
    common.log("install-modules: %s set aside (%s: %s)" % (mid, err.code, err.message))
    return rollback_installs(reg, [mid])


NO_SET_ASIDE_CODES = ("E_ROLLBACK_FAILED", "E_INTERNAL")


def module_set_aside(reg, planned, m, err):
    """Un module dont l'installation échoue dans une demande groupée est retiré seul :
    les modules déjà installés, sans lien avec lui, restent (installer 20 modules ne doit
    pas être défait par le 21e). Ceux qui en dépendent sont reportés (« blocked » de
    l'appelant). Faux, donc échec de toute la demande : module demandé seul, erreur interne,
    ou retrait impossible (état incertain)."""
    if len(planned) < 2 or err.code in NO_SET_ASIDE_CODES:
        return False
    common.log("install-modules: %s set aside (%s: %s)" % (m["id"], err.code, err.message))
    return rollback_installs(reg, [m["id"]])


def rollback_installs(reg, done):
    ok = True
    for mid in reversed(done):
        try:
            undo_install(reg, mid)
        except Exception as e:  # noqa: BLE001 — le retour arrière continue malgré tout
            common.log("rollback of %s failed: %r" % (mid, e))
            ok = False
            if mid in reg["modules"]:
                reg["modules"][mid].update(status="failed", enabled=False, last_error="rollback failed")
    try:
        if any(reg["modules"].get(k) is None for k in done):
            route(reg)
    except Exception as e:  # noqa: BLE001
        common.log("routing after rollback failed: %r" % e)
        ok = False
    save_registry(reg)
    return ok


# --------------------------------------------------------------------------
# uninstall-module
# --------------------------------------------------------------------------

def as_fail(exc, what):
    """Toute exception devient un Fail (journalisée si imprévue) : l'opération est toujours close."""
    if isinstance(exc, Fail):
        return exc
    common.log("%s: %r" % (what, exc))
    return Fail("E_INTERNAL", "internal error")


def get_entry(reg, mid):
    e = reg["modules"].get(mid)
    if e is None:
        raise Fail("E_NOT_FOUND", "module %s is not installed" % mid)
    return e


def act_uninstall_module(c):
    reg = load_registry()
    mid, keep = c.params["id"], c.params["keep_data"]
    e = get_entry(reg, mid)
    deps = dependents(reg, mid)
    if deps:
        raise Fail("E_DEPENDENCY", "%s is required by %s" % (mid, ", ".join(deps)), {"required_by": deps})
    m = e["manifest"]
    op = Op(reg, "uninstall", mid, c.req["id"])
    try:
        e["status"] = "removing"
        if m["type"] == "runner":
            op.step("runners", 10)
            runners.remove_module(mid)
        if is_permanent(m):
            op.step("units", 20)
            stop_service(mid)
            quadlet.remove(mid)
            systemctl("daemon-reload")
            services.unregister_podman_secrets(m)
            dtmirror_unregister(m)
        from . import sso
        sso.forget(mid)  # 1.0 (B) : connexion unique retirée, données gardées ou non
        if mid == "dependency-track":
            from . import dtadmin
            dtadmin.forget()  # 1.1 : état de pilotage retiré
        if not keep:
            op.step("data", 50)
            remove_data(m)
            forget_provisioned(m)
        elif os.path.exists(os.path.join(quadlet.MODULE_ETC, mid, "env")):
            os.unlink(os.path.join(quadlet.MODULE_ETC, mid, "env"))
        del reg["modules"][mid]
        from . import autoupdate
        autoupdate.forget(mid)  # un module réinstallé ne reste pas gelé à son insu
        if uses_db(m):
            pgadmin.apply_access(reg)
        op.step("image", 70)
        remove_images(reg, m)
        apply_sysctl(reg)
        if m["type"] == "service":
            op.step("route", 90)
            route(reg)
    except Exception as exc:  # noqa: BLE001 — l'opération est close dans tous les cas
        err = as_fail(exc, "uninstall-module")
        if mid in reg["modules"]:
            reg["modules"][mid].update(status="failed", enabled=False, last_error=err.message)
        op.finish(False, err.message, err.code)
        raise err
    op.finish(True, "removed")
    return {"id": mid, "version": m["version"], "data_kept": keep}


# --------------------------------------------------------------------------
# set-module-state
# --------------------------------------------------------------------------

def act_set_module_state(c):
    reg = load_registry()
    mid, enabled = c.params["id"], c.params["enabled"]
    e = get_entry(reg, mid)
    if e["status"] not in ("healthy", "disabled"):
        raise Fail("E_PRECONDITION", "module %s is %s" % (mid, e["status"]))
    if e["enabled"] == enabled:
        return {"id": mid, "enabled": enabled, "changed": False}
    m = e["manifest"]
    if not enabled:
        deps = dependents(reg, mid, only_enabled=True)
        if deps:
            raise Fail("E_DEPENDENCY", "%s is required by enabled modules: %s" % (mid, ", ".join(deps)),
                       {"required_by": deps})
    else:
        off = [d for d in requires_of(m) if d in reg["modules"] and not reg["modules"][d]["enabled"]]
        if off:
            raise Fail("E_DEPENDENCY", "%s requires disabled modules: %s" % (mid, ", ".join(off)), {"requires": off})
    op = Op(reg, "enable" if enabled else "disable", mid, c.req["id"])
    snap = quadlet.snapshot(mid)
    try:
        e["enabled"] = enabled
        if is_permanent(m):
            op.step("units", 30)
            write_units(m, e, e["options"])
            if enabled:
                op.step("health", 50)
                start_service(m, e, c.left())
                op.step("provision", 70)
                provision(m, e, "enable", c.left())
            else:
                stop_service(mid)
                systemctl("daemon-reload")
        e["status"] = "healthy" if enabled else "disabled"
        e["last_error"] = None
        if m["type"] == "service":
            op.step("route", 90)
            route(reg)
    except Exception as exc:  # noqa: BLE001
        err = as_fail(exc, "set-module-state")
        e["enabled"] = not enabled
        e["status"] = "healthy" if not enabled else "disabled"
        e["last_error"] = err.message
        if is_permanent(m):
            if enabled:
                stop_service(mid)
            quadlet.restore(mid, snap)
            systemctl("daemon-reload", check=False)
        op.finish(False, err.message, err.code)
        raise err
    op.finish(True, "enabled" if enabled else "disabled")
    return {"id": mid, "enabled": enabled, "changed": True}


# --------------------------------------------------------------------------
# backup-module, restore-module
# --------------------------------------------------------------------------

def _stop_for_backup(mid):
    """Arrête le module s'il tourne ; True si c'était le cas."""
    if not is_running(mid):
        return False
    stop_service(mid)
    return True


def take_backup(c, e, reason):
    m = e["manifest"]
    mid = m["id"]
    if not is_permanent(m):
        raise Fail("E_PRECONDITION", "only permanent modules have backups")
    if m["type"] == "runner":
        raise Fail("E_PRECONDITION", "runner modules have no data to back up: registrations are kept on the appliance")
    return backup.create(m, e, reason, lambda: _stop_for_backup(mid),
                         lambda: start_service(m, e, max(60, c.left())), timeout=max(60, c.left()))


def act_backup_module(c):
    reg = load_registry()
    mid = c.params["id"]
    e = get_entry(reg, mid)
    if e["status"] not in ("healthy", "disabled"):
        raise Fail("E_PRECONDITION", "module %s is %s" % (mid, e["status"]))
    if not is_permanent(e["manifest"]):
        raise Fail("E_PRECONDITION", "only permanent modules have backups")
    op = Op(reg, "backup", mid, c.req["id"])
    try:
        op.step("backup", 20)
        stamp = take_backup(c, e, "manual")
    except Exception as exc:  # noqa: BLE001
        err = as_fail(exc, "backup-module")
        if err.code == "E_INTERNAL":
            err = Fail("E_BACKUP_FAILED", "backup of %s failed" % mid)
        op.finish(False, err.message, err.code)
        raise err
    op.finish(True, "backup %s" % stamp)
    return {"id": mid, "backup": stamp}


def act_restore_module(c):
    reg = load_registry()
    mid, stamp = c.params["id"], c.params["backup"]
    e = get_entry(reg, mid)
    m = e["manifest"]
    if e["status"] not in ("healthy", "disabled", "failed"):
        raise Fail("E_PRECONDITION", "module %s is %s" % (mid, e["status"]))
    if not is_permanent(m):
        raise Fail("E_PRECONDITION", "only permanent modules have backups")
    d, man = backup.verify(mid, stamp)
    if man["module_version"] != m["version"]:
        raise Fail("E_BACKUP_INVALID", "backup %s was made with %s %s, %s is installed"
                   % (stamp, mid, man["module_version"], m["version"]),
                   {"backup_version": man["module_version"], "installed_version": m["version"]})
    op = Op(reg, "restore", mid, c.req["id"])
    try:
        op.step("suspend", 10)
        stop_service(mid)
        op.step("restore", 30)
        backup.restore_data(m, d, man, timeout=max(60, c.left()))
        if e["enabled"]:
            op.step("health", 70)
            start_service(m, e, c.left())
        e.update(status="healthy" if e["enabled"] else "disabled", last_error=None)
        if m["type"] == "service":
            op.step("route", 90)
            route(reg)
    except Exception as exc:  # noqa: BLE001
        err = as_fail(exc, "restore-module")
        e.update(status="failed", last_error=("restore of %s failed: %s" % (stamp, err.message))[:2000])
        op.finish(False, err.message, err.code)
        raise err
    op.finish(True, "restored %s" % stamp)
    return {"id": mid, "backup": stamp, "version": m["version"]}


# --------------------------------------------------------------------------
# update-module
# --------------------------------------------------------------------------

def refresh_dependents(reg, mid, log):
    """Scanners installés qui dépendent du service : manifeste du catalogue repris
    à version et image égales (ex. sonar-scanner et scan.refs_feature, ajouté
    après son installation), pour que la fonction devenue active serve."""
    try:
        mods = catalog()
    except Fail:
        return
    for k, other in reg["modules"].items():
        om = other.get("manifest") or {}
        if k == mid or om.get("type") != "scanner" or mid not in requires_of(om):
            continue
        try:
            cand = lookup(mods, k, om.get("version"))
            catalogverify.check_module(cand)
        except Fail:
            continue
        if cand.get("image") == om.get("image") and cand != om:
            other["manifest"] = cand
            log.append("refreshed %s %s" % (k, cand["version"]))


def act_update_module(c):
    reg = load_registry()
    mid, version = c.params["id"], c.params["version"]
    e = get_entry(reg, mid)
    if e["status"] not in ("healthy", "disabled"):
        raise Fail("E_PRECONDITION", "module %s is %s" % (mid, e["status"]))
    from . import autoupdate
    if autoupdate.is_frozen(mid):
        raise Fail("E_PRECONDITION", "module %s is frozen at %s: unfreeze it first" % (mid, e["manifest"]["version"]))
    old = e["manifest"]
    new = lookup(catalog(), mid, version)
    props = (new.get("options") or {}).get("properties") or {}
    options = resolve_options(new, {k: v for k, v in e["options"].items() if k in props})
    new = variants.effective(new, options)
    # Même version : seule une variante devenue compatible (plugin publié après
    # SonarQube) s'applique, comme une mise à jour, sauvegarde comprise. Jamais
    # l'inverse ni un simple changement d'empreinte à version égale.
    same_variant_change = new["version"] == old["version"] and new.get("image") != old.get("image") \
        and not old.get("active_variant") and bool(new.get("active_variant"))
    if vkey(new["version"]) <= vkey(old["version"]) and not same_variant_change:
        raise Fail("E_VERSION", "%s %s is not newer than the installed %s" % (mid, version, old["version"]))
    if new["type"] != old["type"]:
        raise Fail("E_PRECONDITION", "module type changed: reinstall the module")
    r = new["license"]["restrictions"]
    if r != "none" and r != e.get("accepted"):
        raise Fail("E_LICENSE", "the license restrictions of %s changed: reinstall to accept them" % mid,
                   {"licenses": [{"id": mid, "spdx": new["license"].get("spdx"), "restrictions": r,
                                  "url": new["license"].get("url")}]})
    for d in requires_of(new):
        if d not in reg["modules"]:
            raise Fail("E_DEPENDENCY", "%s %s requires %s: install it first" % (mid, version, d), {"requires": [d]})
    for c2 in conflicts_of(new):
        if c2 in reg["modules"]:
            raise Fail("E_CONFLICT", "%s %s conflicts with %s" % (mid, version, c2), {"conflicts_with": c2})
    for k, other in reg["modules"].items():
        if k != mid and mid in conflicts_of(other["manifest"]):
            raise Fail("E_CONFLICT", "%s conflicts with installed %s" % (mid, k), {"conflicts_with": k})
    if not appliance_ok((new.get("requires") or {}).get("appliance")):
        raise Fail("E_DEPENDENCY", "%s %s requires appliance %s" % (mid, version, new["requires"]["appliance"]))
    if uses_db(new) != uses_db(old):
        raise Fail("E_PRECONDITION", "database requirement changed: reinstall the module")
    check_resources([x["manifest"] for x in reg["modules"].values()], [new], freed=[old])
    is_svc = is_permanent(old)
    if is_svc:
        check_permanent(new)

    op = Op(reg, "update", mid, c.req["id"])
    # 1.1 : aucune analyse interrompue. Le runner ne lance plus de tâche qui utilise
    # le module ; la mise à jour attend brièvement la fin de celles en cours (le
    # verrou du helper est tenu : jamais longtemps), sinon elle est différée.
    maintenance.begin(mid, c.req["id"])
    try:
        try:
            op.step("wait-scans", 5)
            waited = maintenance.wait_idle(mid, reg, _runner_work_dir(), c.left)
            # Index officiel revérifié (signature épinglée, empreintes) juste avant le tirage.
            if not isinstance(new.get("origin"), str):
                catalogverify.verify_installed()
        except Fail as f:
            e["last_error"] = ("update to %s not applied: %s" % (version, f.message))[:2000]
            op.finish(False, f.message, f.code)
            raise
        out = _apply_update(c, reg, e, old, new, options, version, is_svc, same_variant_change, op)
        out["waited_s"] = int(waited)
        return out
    finally:
        maintenance.end(mid)


def _runner_work_dir():
    from . import runner
    return runner.WORK


def _apply_update(c, reg, e, old, new, options, version, is_svc, same_variant_change, op):
    mid = old["id"]
    snap = quadlet.snapshot(mid) if is_svc else {}
    stamp = None
    log = []
    declarative = new["type"] == "feed" and not new.get("image")
    if not declarative:
        # 1.1 : tirage et contrôle d'empreinte avant tout changement ; un échec ici
        # ne touche ni au service ni à ses données (aucun retour arrière à faire).
        op.step("pull", 10)
        try:
            pull(new, c.left())
        except Exception as exc:  # noqa: BLE001
            err = as_fail(exc, "update-module")
            try:
                remove_images(reg, new)
            except Exception as rm:  # noqa: BLE001
                common.log("update of %s: new images not removed: %r" % (mid, rm))
            e["last_error"] = ("update to %s failed: %s" % (version, err.message))[:2000]
            op.finish(False, err.message, err.code)
            save_registry(reg)
            raise Fail(err.code, "update of %s to %s not applied, nothing changed: %s" % (mid, version, err.message),
                       err.output)
        log.append("pulled %s" % new.get("image"))
    try:
        # Un runner n'a pas de données de module : ses enregistrements (utilisateur,
        # identité .runner) restent en place pendant la mise à jour (runners.py).
        if is_svc and new["type"] != "runner":
            # Sauvegarde toujours faite avant tout changement (contrat 10), juste avant l'arrêt.
            op.step("backup", 25)
            stamp = take_backup(c, e, "update")
            log.append("backup %s" % stamp)
        if declarative:
            op.step("download", 30)
            feeds.refresh(new, options, timeout=c.left())
        elif is_svc:
            op.step("units", 40)
            stop_service(mid)
            # Plugin d'une variante qui ne s'applique plus (nouvelle version sans
            # plugin compatible) : retiré avant que l'image d'origine démarre.
            variants.remove_leaves(new, previous=old)
            services.ensure_secrets(new)
            apply_sysctl(reg, [new])
            write_units(new, e, options)
            op.step("health", 55)
            start_service(new, e, c.left())
            log.append("started %s" % version)
            op.step("provision", 65)
            provision(new, e, "update", c.left())
            if not e["enabled"]:
                stop_service(mid)
        else:
            op.step("health", 50)
            scanner_health(new, c.left())
        op.step("testbed", 75)
        tb = testbed.run(new, timeout=c.left())
    except Exception as exc:  # noqa: BLE001
        err = as_fail(exc, "update-module")
        op.step("rollback", op.rec["progress"])
        log.append("failed: %s" % err.message[:300])
        try:
            if is_svc:
                stop_service(mid)
                if stamp:
                    d, man = backup.verify(mid, stamp)
                    backup.restore_data(old, d, man, timeout=max(60, c.left()))
                    log.append("restored backup %s" % stamp)
                quadlet.restore(mid, snap)
                systemctl("daemon-reload")
                apply_sysctl(reg)
                if e["enabled"]:
                    start_service(old, e, max(60, c.left()))
                log.append("previous version %s running" % old["version"])
            remove_images(reg, new)
        except Exception as rb:  # noqa: BLE001
            common.log("update rollback of %s failed: %r" % (mid, rb))
            e.update(status="failed", enabled=False,
                     last_error=("update failed and rollback failed: " + err.message)[:2000])
            op.finish(False, err.message, err.code)
            raise Fail("E_ROLLBACK_FAILED", "update failed (%s) and rollback failed" % err.message,
                       {"backup": stamp, "log": log})
        e["last_error"] = ("update to %s failed: %s" % (version, err.message))[:2000]
        op.finish(False, err.message, err.code)
        save_registry(reg)
        # Le code d'origine est gardé ; une erreur interne devient « retour arrière fait ».
        code = "E_HEALTH_ROLLED_BACK" if err.code == "E_INTERNAL" else err.code
        raise Fail(code, "update of %s to %s failed, previous version kept: %s" % (mid, version, err.message),
                   dict(err.output, backup=stamp, log=log))
    e.update(manifest=new, options=options, testbed=tb, last_error=None)
    if same_variant_change:
        refresh_dependents(reg, mid, log)
    # 0.6 (G6) : une version figée par un projet garde son image et son manifeste.
    # La mise à jour est déjà faite : un incident ici est journalisé sans la défaire,
    # et l'ancienne image est gardée (le ménage nocturne la libère).
    try:
        if not vigilance.keep_pinned(old):
            remove_images(reg, old)
        # Essai adopté (F13) : la candidate est désormais la version installée.
        trial = vigilance.retained_for(mid, new["version"])
        if trial and trial["kind"] == "trial":
            vigilance.release(reg, mid, new["version"], remove_image=False)
            vigilance.publish_state()
    except (OSError, Fail) as exc:
        common.log("update of %s: retained images not updated: %s" % (mid, exc))
    apply_sysctl(reg)
    if old["type"] == "service":
        op.step("route", 90)
        route(reg)
    op.finish(True, "updated to %s" % version)
    return {"id": mid, "previous": old["version"], "version": new["version"], "backup": stamp, "log": log}


# --------------------------------------------------------------------------
# refresh-catalog
# --------------------------------------------------------------------------

# Champs d'un scanner relus à chaque analyse ou à l'affichage, sans effet sur
# ce que l'installation a posé ou vérifié (unités, sysctl, bases requises,
# ressources, banc d'essai passé, licence acceptée) : un index signé plus
# récent peut les compléter pour la même version et la même image.
_SCANNER_SYNC_KEYS = ("scan", "categories", "outputs", "options", "options_i18n", "name", "description")


def sync_manifests(reg, mods):
    """1.1.5 : manifeste d'un scanner installé rafraîchi depuis l'index signé.

    Un manifeste est figé à l'installation ; quand le catalogue corrige le
    manifeste d'une version sans changer son image (entrée SBOM ajoutée pour la
    re-corrélation, F3), l'appliance gardait l'ancien et le runner écartait le
    module (E_INPUT_UNSUPPORTED). Seuls les scanners officiels dont la version
    et l'image (empreinte) sont identiques sont rafraîchis, et seulement sur les
    champs relus à chaque analyse. Renvoie les identifiants rafraîchis."""
    done = []
    for mid, e in sorted(reg["modules"].items()):
        old = e.get("manifest")
        if not isinstance(old, dict) or old.get("type") != "scanner" or isinstance(old.get("origin"), str):
            continue
        new = next((m for m in mods if m.get("id") == mid and m.get("version") == old.get("version")
                    and not isinstance(m.get("origin"), str)), None)
        if new is None or new.get("type") != "scanner" or new.get("image") != old.get("image"):
            continue
        if e.get("status") != "healthy":
            continue
        # Principe 1 : une licence changée passe par une nouvelle installation, acceptée.
        if new.get("license") != old.get("license") or new.get("needs") != old.get("needs") \
                or new.get("requires") != old.get("requires"):
            common.log("catalog: manifest of %s not refreshed: licence or requirements changed" % mid)
            continue
        merged = dict(old)
        for k in _SCANNER_SYNC_KEYS:
            if k in new:
                merged[k] = new[k]
            else:
                merged.pop(k, None)
        if merged == old:
            continue
        try:
            catalogverify.check_module(merged)
            resolve_options(merged, e.get("options") or {})   # réglages enregistrés toujours valides
        except Fail as f:
            common.log("catalog: manifest of %s not refreshed: %s" % (mid, f.message))
            continue
        e["manifest"] = merged
        done.append(mid)
    return done

def act_refresh_catalog(c):
    out = catalogverify.refresh()
    try:
        reg = load_registry()
        # État des modules publié dès la première actualisation : la console sait
        # alors qu'aucun module n'est installé, au lieu d'attendre une installation.
        publish(reg)
        try:
            mods = catalog()
        except Fail:
            mods = catalogverify.installed_index().get("modules") or []
        synced = sync_manifests(reg, mods)
        if synced:
            try:
                save_registry(reg)
                common.log("catalog: manifests refreshed for %s (same version and image)" % ", ".join(synced))
            except OSError as err:
                common.log("catalog: refreshed manifests not saved: %r" % err)
                synced = []
        out["manifests_refreshed"] = synced
        ups = []
        for mid, e in sorted(reg["modules"].items()):
            cands = [m["version"] for m in mods if m.get("id") == mid
                     and isinstance(m.get("version"), str) and vkey(m["version"]) > vkey(e["manifest"]["version"])]
            if cands:
                ups.append({"id": mid, "installed": e["manifest"]["version"], "available": max(cands, key=vkey)})
        out["updates"] = ups
    except Fail:
        out["updates"] = []
    return out


# --------------------------------------------------------------------------
# refresh-feeds (timer quotidien et bouton « mettre à jour maintenant »)
# --------------------------------------------------------------------------

def refresh_feeds_delta(c, reg, installed, ids):
    """W1 (1.3.0, timer horaire) : mises à jour incrémentales des bases qui s'y
    prêtent (osv-db). Jamais d'échec : une panne laisse la base active, que la
    mise à jour quotidienne complète rattrape."""
    results = []
    for fid in installed:
        if ids and fid not in ids:
            continue
        e = reg["modules"][fid]
        out = feeds.refresh_delta(e["manifest"], e.get("options"), timeout=c.left())
        if out is not None:
            results.append(out)
    if results:
        publish(reg)
    return {"feeds": results}


def act_refresh_feeds(c):
    """Télécharge les bases des feeds installés (tous, ou ceux de params.ids).

    Une base qui échoue garde la précédente ; l'échec est signalé (E_FEED_UNAVAILABLE)
    après avoir tenté toutes les autres."""
    reg = load_registry()
    ids = c.params.get("ids")
    installed = sorted(k for k, e in reg["modules"].items() if feeds.is_declarative(e["manifest"]))
    if c.params.get("delta"):
        return refresh_feeds_delta(c, reg, installed, ids)
    if ids:
        unknown = [i for i in ids if i not in installed]
        if unknown:
            raise Fail("E_NOT_FOUND", "not an installed feed: %s" % ", ".join(unknown))
        todo = [i for i in installed if i in ids]
    else:
        todo = installed
    results, failed = [], []
    for fid in todo:
        e = reg["modules"][fid]
        try:
            results.append(feeds.refresh(e["manifest"], e.get("options"), timeout=c.left()))
        except Fail as f:
            common.log("refresh-feeds: %s" % f.message)
            failed.append(f)
            results.append(feeds.public_status(fid))
    publish(reg)
    from . import dtmirror
    dtmirror.sync_all()
    if failed:
        raise Fail(failed[0].code if len(failed) == 1 else "E_FEED_UNAVAILABLE",
                   "; ".join(f.message for f in failed)[:2000], {"feeds": results})
    return {"feeds": results}
