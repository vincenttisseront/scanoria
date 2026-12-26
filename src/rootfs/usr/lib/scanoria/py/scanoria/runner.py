# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""scanoria-runner : exécute les tâches d'analyse en root (ARCHITECTURE § 12).

  scanoria-runner           service (scanoria-runner.service)
  scanoria-runner --once    traite les tâches présentes puis s'arrête (tests)

Principe 4 : rien n'est pris dans la tâche sans contrôle. Le fichier déposé par
scanoria-worker dans jobs/incoming/ doit être un fichier régulier du compte
scanoria, 0600, à lien unique, de taille bornée, en JSON strict conforme à
scan-job.schema.json ; il est déplacé dans jobs/work/, lu, puis supprimé
aussitôt (il peut porter un jeton). Chaque module doit être installé, sain,
actif et à la version demandée dans le registre des modules ; image, commande,
délai, limites, sorties et bases viennent de son manifeste vérifié, et les
options de la tâche sont revalidées contre le schéma du manifeste.

La source est récupérée une fois (fetch.py), puis chaque module tourne dans un
conteneur jetable confiné (§ 6.4), sources en lecture seule sur /src. Durée,
pic mémoire et temps CPU sont mesurés (F14, G20) ; le journal est borné à 1 Mo
et masqué. Les sorties déclarées sont validées (SARIF 2.1.0, CycloneDX ; G2)
puis publiées dans results/<id>/ avec result.json (scan-result.schema.json),
écrit en dernier. Erreurs classées (G12) : infra, tool, input. L'espace de
travail est supprimé dans tous les cas ; les résultats sont purgés après 24 h.
"""

import json
import os
import re
import shutil
import stat
import sys
import threading
import time
import traceback
import urllib.parse

import contextlib

from . import airelay, applicability, catalogverify, codeowners, common, feeds, fetch, forgenet, gitmirror, modules, resultcache, \
    sbom, schedule, schema, sourcecontext, svcnet, testbed, vigilance, workspace
from . import activity, aidast, browser, dastnet, dastsession, depscope, imagesrc, maintenance, resolvenet, treeindex
from . import patch as patch_mod
from .common import Fail
from . import rulesets as rulesets_mod


def _test_path(var, default):
    """SCANORIA_SCANS_DIR et SCANORIA_RUNNER_STATE : surchargeables en mode test seulement."""
    v = os.environ.get(var, "") if common.TEST_ROOT else ""
    return v if v and os.path.isabs(v) else default


SCANS = _test_path("SCANORIA_SCANS_DIR", common.VARLIB + "/scans")
JOBS = SCANS + "/jobs"
TMP = os.path.join(JOBS, "tmp")
INCOMING = JOBS + "/incoming"
WORK = JOBS + "/work"
RESULTS = SCANS + "/results"
WORKSPACES = SCANS + "/workspaces"
STATE = _test_path("SCANORIA_RUNNER_STATE", common.RUN + "/runner.json")
# Projets existants, publiés par le worker dans jobs/tmp (seul répertoire de la
# file où il écrit hors des tâches) : purge des miroirs V2 et des caches V10.
LIVE_PROJECTS = TMP + "/live-projects.json"
# Caches persistants par module et par projet (scan.cache, V10).
SCAN_CACHE = common.VARLIB + "/scan-cache"

MAX_JOB = 256 << 10
RESULT_TTL = 24 * 3600
POLL_S = 1.0
STATE_REFRESH_S = 30
PURGE_EVERY_S = 300
MAX_SLOTS = 8
DEFAULT_SCANNER_RAM = 512
NIL_UUID = "00000000-0000-4000-8000-000000000000"
JOB_NAME_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.json\Z")
OOM_RC = 137


# --------------------------------------------------------------------------
# Arborescence
# --------------------------------------------------------------------------

LAYOUT = (
    # chemin, mode, propriétaire scanoria (sinon root), groupe scanoria
    (SCANS, 0o750, False, True),
    (JOBS, 0o750, False, True),
    (TMP, 0o700, True, True),
    (INCOMING, 0o700, True, True),
    # 0.7 (A, contrat 34) : jeux de règles du plan, déposés par le worker.
    (JOBS + "/rulesets", 0o700, True, True),
    (WORK, 0o700, False, False),
    (RESULTS, 0o750, False, True),
    (WORKSPACES, 0o700, False, False),
)


def ensure_layout():
    """Crée ou rétablit l'arborescence (§ 12.2) ; refuse tout lien symbolique."""
    uid, gid = (0, 0) if common.TEST_ROOT else common.scanoria_ids()
    for path, mode, own, grp in LAYOUT:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
            os.mkdir(path, mode)
            st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode):
            raise Fail("E_INTERNAL", "%s is not a directory" % path)
        os.chmod(path, mode)
        if not common.TEST_ROOT:
            os.chown(path, uid if own else 0, gid if grp else 0)
    os.makedirs(os.path.dirname(STATE), mode=0o750, exist_ok=True)


def _owner_ok(st):
    return st.st_uid == common.scanoria_ids()[0]


# --------------------------------------------------------------------------
# Capacité (/run/scanoria/runner.json)
# --------------------------------------------------------------------------

def capacity(reg):
    """Places simultanées : mémoire hors services, divisée par la limite du plus gros scanner."""
    try:
        total = modules._meminfo_mb()
    except Fail:
        total = 0
    perm, biggest = 0, 0
    for e in reg["modules"].values():
        m = e.get("manifest") or {}
        if not e.get("enabled"):
            continue
        if m.get("type") in ("service", "runner"):
            perm += modules._res(m, "min_ram_mb")
        elif m.get("type") == "scanner":
            biggest = max(biggest, modules._res(m, "min_ram_mb"))
    # Le clone (fetch.FETCH_MEMORY_MB) occupe aussi une place le temps de la récupération.
    biggest = max(int(biggest) or DEFAULT_SCANNER_RAM, fetch.FETCH_MEMORY_MB)
    slots = int((total - modules.RESERVED_RAM_MB - perm) // biggest)
    return max(1, min(slots, MAX_SLOTS, modules._cpus()))


def publish_capacity(slots, busy):
    common.write_json(STATE, {"slots": slots, "busy": busy, "updated_at": common.iso(common.now())}, 0o640)


# --------------------------------------------------------------------------
# Résultats
# --------------------------------------------------------------------------

def _err(code, cls, message):
    return {"code": code, "class": cls, "message": str(message)[:2000]}


def _internal_error(what, exc):
    """Erreur E_RUNNER_INTERNAL lisible dans la console : type de l'exception et
    endroit du runner où elle est née (fichier:ligne, fonction), jamais son texte,
    qui peut contenir une adresse ou une valeur de la tâche. La pile complète va
    dans le journal du runner (journalctl -u scanoria-runner)."""
    frames = traceback.extract_tb(exc.__traceback__) if exc is not None else []
    for line in traceback.format_list(frames):
        common.log("runner:   " + line.rstrip().replace("\n", " | "))
    where = ""
    for fr in reversed(frames):
        if "/scanoria/" in fr.filename.replace(os.sep, "/"):
            where = " at %s:%d in %s()" % (os.path.basename(fr.filename), fr.lineno, fr.name)
            break
    return _err("E_RUNNER_INTERNAL", "infra", "%s (%s%s; see journalctl -u scanoria-runner)"
                % (what, type(exc).__name__, where))


def result_dir(job_id):
    d = os.path.join(RESULTS, job_id)
    try:
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode):
            os.unlink(d)
            raise FileNotFoundError
    except FileNotFoundError:
        os.mkdir(d, 0o750)
    if not common.TEST_ROOT:
        os.chown(d, 0, common.scanoria_ids()[1])
    return d


def write_result_file(path, data):
    common.atomic_write(path, data, 0o640)


def publish(result):
    """Écrit results/<id>/result.json en dernier, après validation contre son schéma."""
    errs = schema.load("schemas", "scan-result").errors(result)
    if errs:
        common.log("runner: result does not match its schema: %s" % "; ".join(errs[:5]))
        result = dict(result, status="error", error=_err("E_RUNNER_INTERNAL", "infra",
                                                        "runner produced an invalid result"))
        result["modules"] = [dict(m, outputs={}, log=None) for m in result["modules"]]
        if schema.load("schemas", "scan-result").errors(result):
            result["modules"] = []
    d = result_dir(result["id"])
    common.write_json(os.path.join(d, "result.json"), result, 0o640)


def error_result(job_id, scan_id, error, started=None, source_kind="git", modules_=()):
    t = common.iso(common.now())
    return {"schema": 1, "id": job_id, "scan_id": scan_id if common.UUID4_RE.match(scan_id or "") else NIL_UUID,
            "status": "error", "error": error, "started_at": started or t, "finished_at": t,
            "source": {"kind": source_kind, "commit": None, "history": "none", "files": 0, "bytes": 0,
                       "skipped": []},
            "modules": list(modules_)}


def purge_results(now=None):
    """Retire les résultats de plus de 24 h (et les écritures inachevées du worker)."""
    now = now or time.time()
    for base, ttl in ((RESULTS, RESULT_TTL), (TMP, RESULT_TTL)):
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for n in names:
            p = os.path.join(base, n)
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            if now - st.st_mtime < ttl:
                continue
            if stat.S_ISDIR(st.st_mode):
                shutil.rmtree(p, ignore_errors=True)
            else:
                try:
                    os.unlink(p)
                except OSError:
                    pass


# --------------------------------------------------------------------------
# Prise en charge d'une tâche
# --------------------------------------------------------------------------

class Rejected(Exception):
    def __init__(self, job_id, scan_id, message):
        super().__init__(message)
        self.job_id, self.scan_id, self.message = job_id, scan_id, message


def pending():
    """Tâches prêtes, les plus anciennes d'abord."""
    out = []
    try:
        names = os.listdir(INCOMING)
    except OSError:
        return out
    for n in names:
        p = os.path.join(INCOMING, n)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        out.append((st.st_mtime, n))
    return [n for _, n in sorted(out)]


def _discard(path):
    try:
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode):
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.unlink(path)
    except OSError:
        pass


def claim(name):
    """Déplace incoming/<name> dans work/, le lit, le supprime, le valide ; retourne la tâche.

    Lève Rejected (tâche à refuser avec un résultat d'erreur) ou ValueError (nom
    invalide : supprimé sans résultat)."""
    src = os.path.join(INCOMING, name)
    m = JOB_NAME_RE.match(name)
    if not m:
        _discard(src)
        raise ValueError("invalid job file name")
    job_id = m.group(1)
    if os.path.lexists(marker_path(job_id)) or os.path.lexists(os.path.join(result_dir(job_id), "result.json")):
        # Tâche déjà en cours ou déjà terminée : le doublon est écarté sans toucher à l'original.
        _discard(src)
        raise ValueError("duplicate of job %s, already running or done" % job_id)
    dst = os.path.join(WORK, name)
    try:
        os.rename(src, dst)
    except OSError:
        raise ValueError("job vanished")
    try:
        try:
            fd = os.open(dst, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
        except OSError:
            raise Rejected(job_id, None, "job is not a regular file")
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise Rejected(job_id, None, "job is not a regular file")
            if not _owner_ok(st):
                raise Rejected(job_id, None, "job is not owned by scanoria")
            if stat.S_IMODE(st.st_mode) != 0o600:
                raise Rejected(job_id, None, "job mode must be 0600")
            if st.st_nlink != 1:
                raise Rejected(job_id, None, "job has several links")
            if st.st_size > MAX_JOB:
                raise Rejected(job_id, None, "job too large")
            os.set_blocking(f.fileno(), True)
            data = f.read(MAX_JOB + 1)
    finally:
        _discard(dst)
    if len(data) > MAX_JOB:
        raise Rejected(job_id, None, "job too large")
    try:
        job = common.loads_strict(data)
    except common.JsonError as e:
        raise Rejected(job_id, None, "job is not valid JSON (%s)" % e)
    scan_id = job.get("scan_id") if isinstance(job, dict) and isinstance(job.get("scan_id"), str) else None
    errs = schema.load("schemas", "scan-job").errors(job)
    if errs:
        raise Rejected(job_id, scan_id, "job does not match its schema: %s" % "; ".join(errs[:3]))
    if job["id"] != job_id:
        raise Rejected(job_id, scan_id, "job id differs from its file name")
    return job


def marker_path(job_id):
    return os.path.join(WORK, job_id + ".running")


def write_marker(job, mods=()):
    """Marqueur de la tâche en cours ; « modules » : ceux qu'elle utilise, publiés
    une fois les maintenances qui la touchent terminées (maintenance.py)."""
    common.write_json(marker_path(job["id"]), {"id": job["id"], "scan_id": job["scan_id"],
                                               "source_kind": job["source"]["kind"],
                                               "started_at": common.iso(common.now()),
                                               "modules": list(mods)},
                      0o600, group_scanoria=False)


def hold_for_maintenance(job):
    """1.1 : une tâche qui utilise un module en cours de mise à jour attend la fin
    de celle-ci avant de lire le registre (jamais d'analyse sur un module arrêté
    ou à moitié remplacé)."""
    try:
        reg = modules.load_registry()
    except Fail:
        return 0
    ids = [it["id"] for it in job.get("modules") or [] if isinstance(it, dict) and isinstance(it.get("id"), str)]

    def log(busy):
        common.log("runner: job %s waits for the update of %s" % (job["id"], ", ".join(busy)))
    return maintenance.hold(ids, reg, lambda mods: write_marker(job, mods), log=log)


def recover():
    """Au démarrage : toute tâche restée dans work/ est publiée en erreur infra."""
    try:
        names = os.listdir(WORK)
    except OSError:
        names = []
    for n in names:
        p = os.path.join(WORK, n)
        job_id, scan_id, kind = None, None, "git"
        mm = JOB_NAME_RE.match(n) or re.fullmatch(r"([0-9a-f-]{36})\.running", n)
        if mm and common.UUID4_RE.match(mm.group(1)):
            job_id = mm.group(1)
            try:
                with open(p, "rb") as f:
                    if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                        obj = common.loads_strict(f.read(MAX_JOB))
                        scan_id = obj.get("scan_id") if isinstance(obj, dict) else None
                        src = obj.get("source_kind") or (obj.get("source") or {}).get("kind")
                        kind = src if src in ("git", "archive", "sbom", "image") else "git"
            except (OSError, common.JsonError, AttributeError):
                pass
        _discard(p)
        if job_id:
            publish(error_result(job_id, scan_id, _err("E_RUNNER_RESTARTED", "infra",
                                                       "the runner restarted while the job was running"),
                                 source_kind=kind))
            common.log("runner: job %s interrupted by a restart" % job_id)
    # Travail en mémoire (V9) : tmpfs démontés avant tout retrait.
    workspace.unmount_all(WORKSPACES)
    for n in os.listdir(WORKSPACES) if os.path.isdir(WORKSPACES) else []:
        shutil.rmtree(os.path.join(WORKSPACES, n), ignore_errors=True)
    feeds.release_all()
    shutil.rmtree(fetch.CRED_DIR, ignore_errors=True)
    svcnet.remove_orphan_secrets()
    # 0.7 (contrat 31) : jetons et secrets du relais IA laissés par un arrêt brutal.
    airelay.remove_orphan_secrets()
    airelay.purge_tokens(everything=True)
    fetch.reset_network()
    # 0.10 (A, contrat 50) : réseaux et autorisations DAST laissés par un arrêt brutal.
    dastnet.reset()


# --------------------------------------------------------------------------
# Plan vérifié
# --------------------------------------------------------------------------

def wants_history(m, options):
    """Le module lit l'historique Git (scan.history: full), sauf option history à false."""
    scan = m.get("scan") or {}
    return scan.get("history") == "full" and options.get("history") is not False


def _module_entry(mid, version, status, error=None, m=None):
    image = (m or {}).get("image") or ""
    digest = image.split("@", 1)[1] if "@sha256:" in image else None
    return {"id": mid, "version": version, "status": status, "error": error, "image_digest": digest,
            "feeds": [], "started_at": None, "finished_at": None, "exit_code": None,
            "outputs": {}, "log": None}


def plan(reg, job):
    """[(entrée de résultat, spécification exécutable ou None)] dans l'ordre de la tâche."""
    kind = job["source"]["kind"]
    want_input = {"git": "repo", "archive": "archive", "sbom": "sbom", "image": "image"}[kind]
    out = []
    for item in job["modules"]:
        mid, ver = item["id"], item["version"]
        e = reg["modules"].get(mid)
        m = e.get("manifest") if isinstance(e, dict) else None
        # 0.6 (B, contrats 24 et 25) : version figée par le projet ou candidate d'un essai.
        alt = vigilance.alternate(e, item, vigilance.is_trial(job)) if isinstance(m, dict) and e.get("status") == "healthy" \
            and e.get("enabled") is True else None
        if alt is False:
            out.append((_module_entry(mid, ver, "missing", _err(
                "E_IMAGE_MISSING", "infra", "version %s of module %s is not kept on this appliance" % (ver, mid))),
                None))
            continue
        if alt is not None:
            m = alt
        if not isinstance(m, dict) or e.get("status") != "healthy" or e.get("enabled") is not True \
                or m.get("version") != ver:
            out.append((_module_entry(mid, ver, "missing", _err(
                "E_MODULE_MISSING", "input", "module %s %s is not installed, healthy and enabled" % (mid, ver))),
                None))
            continue
        try:
            catalogverify.check_module(m)
            # 0.9 (C) : Renovate est un module système lancé seulement par une tâche de remédiation.
            if m.get("type") != "scanner" or ("system" in (m.get("categories") or []) and not forgenet.uses_forge(m)):
                raise Fail("E_INVALID_PARAM", "module %s is not a scanner" % mid)
            scan = m["scan"]
            hist_cmd = scan.get("history_command")
            if hist_cmd is not None:
                catalogverify._check_command(hist_cmd, mid)
            if scan.get("sbom_command") is not None:
                catalogverify._check_command(scan["sbom_command"], mid)
            # 0.10 (B, H10) : une source image ne lance que image_command.
            if scan.get("image_command") is not None:
                catalogverify._check_command(scan["image_command"], mid)
        except Fail as f:
            out.append((_module_entry(mid, ver, "missing", _err("E_MODULE_INVALID", "input", f.message), m), None))
            continue
        # 0.5 (contrat 16) : une source SBOM ne lance que sbom_command ; sans lui, le module est ignoré.
        if want_input not in (scan.get("inputs") or []) or (kind == "sbom" and not scan.get("sbom_command")) \
                or (kind == "image" and not scan.get("image_command")):
            out.append((_module_entry(mid, ver, "skipped", _err(
                "E_INPUT_UNSUPPORTED", "input", "module %s does not read a %s source" % (mid, want_input)), m),
                None))
            continue
        # 0.9 (C, H8) : un module « forge » (Renovate) ne tourne que pour une tâche de remédiation,
        # et une tâche de remédiation ne lance que lui.
        if forgenet.uses_forge(m) != isinstance(job.get("remediation"), dict):
            out.append((_module_entry(mid, ver, "skipped", _err(
                "E_NETWORK_UNSUPPORTED", "input", "module %s and this task do not match (forge network only for "
                "a remediation task)" % mid), m), None))
            continue
        if dastnet.uses_target(m) and not isinstance(job.get("dast"), dict):
            # 0.10 (A, contrat 50) : un module DAST ne tourne que vers une cible autorisée de l'analyse.
            out.append((_module_entry(mid, ver, "skipped", _err(
                "E_DAST_NO_TARGET", "input", "module %s needs an authorized DAST target" % mid), m), None))
            continue
        if airelay.uses_relay(m):
            # 0.7 (contrat 31) : module d'analyse par IA ; le relais est vérifié juste avant le conteneur.
            try:
                airelay.python_of(m)
            except airelay.Unavailable as u:
                out.append((_module_entry(mid, ver, "missing", _err(u.code, "input", u.message), m), None))
                continue
        # Contrat 12 (0.4) : branche par défaut seulement, puis service joignable.
        # Branches et PR (option « branches » du service) : sinon branche par défaut seulement.
        feats = svcnet.service_features(reg, m)
        reason = svcnet.refs_skip(m, job["source"], feats)
        if reason:
            out.append((_module_entry(mid, ver, "skipped", _err("E_REF_NOT_DEFAULT", "input", reason), m), None))
            continue
        try:
            svc, mounts = None, svcnet.tool_mount(m)
            if svcnet.service_of(m):
                key = svcnet.project_key(job.get("project_id"))
                if key is None:
                    out.append((_module_entry(mid, ver, "skipped", _err(
                        "E_PROJECT_UNKNOWN", "input", "the project of this scan is unknown to the runner"), m), None))
                    continue
                svc = dict(svcnet.resolve(reg, m), key=key, branch=svcnet.branch_of(m, job["source"], feats))
        except svcnet.Unavailable as u:
            if scan.get("service_optional") is True:
                # Complément facultatif (Dependency-Track, 0.5) : service absent, inactif ou
                # sans jeton → « skipped » avec sa raison, sans effet sur le verdict (1.1.24).
                out.append((_module_entry(mid, ver, "skipped", _err(u.code, "input", u.message), m), None))
                continue
            # Service absent, inactif ou sans jeton : module « missing », verdict non concluant (G13).
            out.append((_module_entry(mid, ver, "missing", _err(u.code, "input", u.message), m), None))
            continue
        try:
            given = dict(e.get("options") or {})
            given.update(item.get("options") or {})
            options = modules.resolve_options(m, given)
        except Fail as f:
            out.append((_module_entry(mid, ver, "error", _err("E_OPTIONS_INVALID", "input", f.message), m), None))
            continue
        history = kind == "git" and wants_history(m, options)
        try:
            base_cmd = scan["sbom_command"] if kind == "sbom" else scan["image_command"] if kind == "image" \
                else (hist_cmd if history and hist_cmd else scan["command"])
            command = testbed.render_command(base_cmd, options)
        except Fail as f:
            out.append((_module_entry(mid, ver, "error", _err("E_OPTIONS_INVALID", "input", f.message), m), None))
            continue
        try:
            sbom_cmd = sbom.command_of(m, options)
        except Fail as f:
            out.append((_module_entry(mid, ver, "error", _err("E_OPTIONS_INVALID", "input", f.message), m), None))
            continue
        # 0.7 (A, contrat 34) : jeux de règles G4 retenus par le plan.
        skip, rsets = plan_rulesets(item, m, mid, ver)
        if skip is not None:
            out.append((skip, None))
            continue
        # 1.1.29 : résolution transitive en ligne (scan.resolution), source lue dans /src
        # seulement, sauf si l'option « online_resolution » du module la coupe.
        res = resolvenet.spec_of(m)
        resolution_cmd = None
        if res and kind in ("git", "archive") and not history and options.get("online_resolution") is not False:
            try:
                resolution_cmd = testbed.render_command(res["command"], options)
            except Fail as f:
                out.append((_module_entry(mid, ver, "error", _err("E_OPTIONS_INVALID", "input", f.message), m), None))
                continue
        spec = {"manifest": m, "options": options, "command": command, "history": history,
                "service": svc, "mounts": mounts, "sbom_command": sbom_cmd, "rulesets": rsets,
                "resolution_command": resolution_cmd}
        out.append((_module_entry(mid, ver, "ok", None, m), spec))
    return out


def plan_rulesets(item, m, mid, ver):
    """(entrée de résultat si le module ne tourne pas, jeux de règles chargés)."""
    spec = rulesets_mod.spec_of(m)
    try:
        rsets = rulesets_mod.load(item, m, SCANS)
    except Fail as f:
        return _module_entry(mid, ver, "error", _err(f.code, "input", f.message), m), None
    if spec and spec.get("required") and not rsets:
        return _module_entry(mid, ver, "skipped", _err(rulesets_mod.E_NONE, "input",
                             "module %s needs a %s ruleset attached to the profile" % (mid, spec["engine"])), m), None
    # 1.1.25 : sans jeu rattaché, le jeu de base de l'appliance (gitleaks).
    return None, rulesets_mod.with_builtin(m, rsets)


def ruleset_mount(ws, m, spec):
    """/rules du module (toujours monté pour un module qui déclare scan.rulesets, vide sans jeu)."""
    if rulesets_mod.spec_of(m) is None:
        return [], {}
    dest = os.path.join(ws, "rules", m["id"])
    os.makedirs(os.path.dirname(dest), mode=0o755, exist_ok=True)
    # La configuration propre du dépôt (.gitleaks.toml) prime sur le jeu de base.
    spec["rulesets"] = rulesets_mod.drop_builtin_for_repo(m, spec.get("rulesets") or [], os.path.join(ws, "src"))
    rulesets_mod.stage(spec.get("rulesets") or [], dest)
    return [(dest, "/rules", "ro")], rulesets_mod.env_of(m, spec.get("rulesets") or [])


def feeds_info(reg, m, leases=None):
    """Bases du module ; avec leases (V7), la version épinglée au début de l'analyse."""
    res = []
    for fid in (m.get("requires") or {}).get("feeds") or []:
        if not isinstance(fid, str) or not catalogverify.MODULE_ID_RE.match(fid):
            continue
        fe = reg["modules"].get(fid)
        ver = (fe.get("manifest") or {}).get("version") if isinstance(fe, dict) else None
        # Date du dernier téléchargement réussi de la base (feeds.py, 0.3.4), ou
        # celle de la version épinglée pour l'analyse (V7).
        revision = None
        if leases is not None and isinstance(leases.get(fid), dict):
            updated = leases[fid].get("updated_at")
            # G11 : répertoire exact de la base montée pour cette analyse (V7).
            rev = leases[fid].get("version")
            revision = rev if isinstance(rev, str) and feeds.VERSION_DIR_RE.match(rev) else None
        else:
            updated = feeds.public_status(fid).get("updated_at")
        entry = {"id": fid, "version": ver if isinstance(ver, str) else None, "updated_at": updated}
        if revision:
            entry["revision"] = revision
        res.append(entry)
    return res


# --------------------------------------------------------------------------
# Exécution d'un module
# --------------------------------------------------------------------------

class Sampler(threading.Thread):
    """Relève le pic mémoire et le temps CPU du cgroup du conteneur pendant qu'il tourne."""

    def __init__(self, name):
        super().__init__(daemon=True)
        self.name, self.stop_ev = name, threading.Event()
        self.peak, self.cpu_us, self.path = 0, 0, None
        # 1.1.13 : processus du conteneur tués par le noyau faute de mémoire (memory.events),
        # même quand le processus principal survit et rend un autre code.
        self.oom_kills = 0

    def _find(self):
        r = common.run("podman", ["inspect", "--format", "{{.State.CgroupPath}}", self.name], timeout=30)
        rel = r.text.strip()
        if r.returncode != 0 or not rel.startswith("/") or ".." in rel:
            return None
        base = common.p("/sys/fs/cgroup") + rel
        for cand in (base + "/container", base):
            if os.path.isfile(cand + "/cpu.stat"):
                return cand
        return None

    def sample(self):
        if self.path is None:
            return
        for f in ("memory.peak", "memory.current"):
            v = common.read_text(os.path.join(self.path, f), 64)
            if v and v.isdigit():
                self.peak = max(self.peak, int(v))
        txt = common.read_text(os.path.join(self.path, "cpu.stat"), 4096) or ""
        mm = re.search(r"^usage_usec (\d+)$", txt, re.M)
        if mm:
            self.cpu_us = max(self.cpu_us, int(mm.group(1)))
        ev = common.read_text(os.path.join(self.path, "memory.events"), 4096) or ""
        mm = re.search(r"^oom_kill (\d+)$", ev, re.M)
        if mm:
            self.oom_kills = max(self.oom_kills, int(mm.group(1)))

    def run(self):
        delay = 0.2
        while not self.stop_ev.is_set():
            if self.path is None:
                self.path = self._find()
            self.sample()
            self.stop_ev.wait(delay)
            delay = min(1.0, delay * 1.5)


# Dernière ligne d'explication écrite par l'enveloppe Scanoria d'un module
# (« sast_run: … », « sonar-scan: … »…), reprise dans l'erreur affichée par la console.
REASON_RE = re.compile(r"^([a-z][a-z0-9_-]{1,30}): (.{3,400})$")
REASON_TAIL = 64 << 10


def tool_reason(log_path):
    """Raison donnée par l'enveloppe du module à la fin de son journal, ou None.
    Le journal est déjà masqué (secrets de l'analyse) ; caractères de contrôle retirés."""
    try:
        with open(log_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - REASON_TAIL))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    for line in reversed(lines[-40:]):
        line = re.sub(r"[\x00-\x1f\x7f]", "", line).strip()
        m = REASON_RE.match(line)
        if m and m.group(1) in REASON_SOURCES:
            return m.group(2)
    return None


REASON_SOURCES = {"sast_run", "sonar-scan", "dtrack-upload", "pr-agent"}

# Podman rend 126 ou 127 quand le conteneur ne démarre pas (commande introuvable ou
# non exécutable) ; un outil peut aussi sortir en 127 de lui-même (OSV-Scanner :
# erreur générale, 1.1.28). Seul le message du moteur de conteneurs les distingue,
# ou celui des enveloppes Scanoria qui rendent 127 quand leur outil ne démarre pas
# (renovate_scan, pont du relais IA) : panne d'image, donc d'infrastructure.
PODMAN_START_RE = re.compile(r"^Error: (crun|runc|conmon|OCI runtime)\b|OCI runtime (error|attempted to invoke)|"
                             r"^renovate_scan: .{1,200} could not start|^ai-relay bridge: cannot start the tool")
ERROR_LINE_RE = re.compile(r"\b(error|fatal|failed|panic|cannot|unable|denied|invalid)\b|no such file", re.IGNORECASE)


# 1.1.29 : échec de la résolution transitive en ligne (OSV-Scanner : « failed resolution for … »).
RESOLUTION_FAILED_RE = re.compile(r"failed resolution for ")
RESOLUTION_FAILED_RC = 127


def resolution_needed(m, paths):
    """Vrai si un fichier de /src correspond à scan.resolution.paths (tous les fichiers sans motif)
    et qu'aucun fichier de verrouillage (scan.resolution.lockfiles) n'est dans son répertoire :
    rien n'est envoyé quand un verrou couvre déjà le manifeste."""
    spec = resolvenet.spec_of(m) or {}
    pats = spec.get("paths") or []
    try:
        res = [applicability.glob_re(p) for p in pats]
        locks = [applicability.glob_re(p) for p in spec.get("lockfiles") or []]
    except (re.error, ValueError):
        return False
    paths = list(paths or [])
    locked = {os.path.dirname(p) for p in paths if any(r.match(os.path.basename(p)) for r in locks)}
    for p in paths:
        if (not res or any(r.match(p) for r in res)) and os.path.dirname(p) not in locked:
            return True
    return False


def resolution_failed(log_path):
    return any(RESOLUTION_FAILED_RE.search(ln) for ln in _log_lines(log_path))


def only_resolution_errors(log_path):
    """Toutes les lignes d'erreur du journal entier (borné) viennent de la résolution en ligne."""
    errs = [ln for ln in _log_lines(log_path) if ERROR_LINE_RE.search(ln)]
    return bool(errs) and all(RESOLUTION_FAILED_RE.search(ln) for ln in errs)


def _log_lines(log_path):
    try:
        with open(log_path, "rb") as f:
            text = f.read(fetch.MAX_LOG).decode("utf-8", "replace")
    except OSError:
        return []
    return [re.sub(r"[\x00-\x1f\x7f]", "", ln).strip() for ln in text.splitlines()]


def _log_tail(log_path, count=40):
    try:
        with open(log_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - REASON_TAIL))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    return [re.sub(r"[\x00-\x1f\x7f]", "", ln).strip() for ln in lines[-count:]]


def podman_start_failure(log_path):
    """Vrai si la fin du journal porte l'erreur de démarrage du moteur de conteneurs."""
    return any(PODMAN_START_RE.search(ln) for ln in _log_tail(log_path))


def tool_error_line(log_path):
    """Dernière ligne d'erreur écrite par l'outil lui-même (journal déjà masqué), ou None.
    Repli quand le module n'a pas d'enveloppe Scanoria pour expliquer son code de sortie."""
    for line in reversed(_log_tail(log_path)):
        if ERROR_LINE_RE.search(line):
            return line[:300]
    return None


def _out_name(kind, declared, used):
    """Nom de la copie (nom de base de la sortie, préfixé par son type s'il est déjà pris)."""
    name = os.path.basename(declared)
    if name in used:
        name = "%s-%s" % (kind, name)
    used.add(name)
    return name


def _copy_output(out_dir, declared, kind, version, dest):
    """Lit une sortie sans suivre de lien, la valide (G2) et la copie ; lève Fail si invalide."""
    rel = testbed._out_rel(declared)
    try:
        fd = testbed._open_under(out_dir, rel)
    except OSError:
        raise Fail("E_TESTBED", "declared output %s missing" % declared)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Fail("E_TESTBED", "declared output %s is not a regular file" % declared)
        os.set_blocking(f.fileno(), True)
        data = f.read(testbed.MAX_OUTPUT + 1)
    if len(data) > testbed.MAX_OUTPUT:
        raise Fail("E_TESTBED", "output %s too large" % declared)
    n = _check_output(data, declared, kind, version)
    write_result_file(dest, data)
    return n


HISTORICAL_PROP = "scanoria/historical"


def _tree_has(src, uri):
    """Le chemin relatif uri existe-t-il dans l'arbre analysé (src) ? Aucun lien suivi :
    un composant qui est un lien, ou un chemin illisible, compte comme présent (dans le
    doute, un résultat n'est jamais déclaré « historique »)."""
    if not isinstance(uri, str) or not uri:
        return True
    rel = urllib.parse.unquote(uri.split("?", 1)[0].split("#", 1)[0])
    for prefix in ("file://", "/src/"):
        if rel.startswith(prefix):
            rel = rel[len(prefix):]
    rel = rel.lstrip("/")
    while rel.startswith("./"):
        rel = rel[2:]
    parts = [p for p in rel.split("/") if p]
    if not parts or ".." in parts or "\0" in rel:
        return True
    cur = src
    for part in parts:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    return True


def annotate_history(path, src):
    """1.1.11 : dans la sortie SARIF d'un module qui lit l'historique Git (gitleaks),
    marque « scanoria/historical » les résultats dont le fichier n'existe plus dans
    l'arbre analysé. Le rapport les présente comme vus dans l'historique, avec leur
    commit, au lieu d'un emplacement du code actuel. Rend le nombre de résultats marqués."""
    if not os.path.isdir(src):
        return 0
    try:
        with open(path, "rb") as f:
            doc = common.loads_strict(f.read(testbed.MAX_OUTPUT + 1))
    except (OSError, common.JsonError):
        return 0
    marked = 0
    for run in doc.get("runs") or [] if isinstance(doc, dict) else []:
        for res in (run.get("results") or []) if isinstance(run, dict) else []:
            if not isinstance(res, dict):
                continue
            locs = res.get("locations")
            loc = locs[0] if isinstance(locs, list) and locs and isinstance(locs[0], dict) else {}
            phys = loc.get("physicalLocation") if isinstance(loc.get("physicalLocation"), dict) else {}
            art = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), dict) else {}
            if _tree_has(src, art.get("uri")):
                continue
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            props[HISTORICAL_PROP] = True
            res["properties"] = props
            marked += 1
    if marked:
        write_result_file(path, common.dumps(doc).encode("utf-8"))
    return marked


def annotate_context(path, src, mid, sanitizers=False):
    """1.4.19 : contexte de chaque résultat relu dans les sources (sourcecontext), avant
    l'attestation (V4). Rend le nombre de résultats notés ; une erreur ne change rien."""
    if mid not in sourcecontext.ANNOTATED_TOOLS or not os.path.isdir(src):
        return 0
    try:
        with open(path, "rb") as f:
            doc = common.loads_strict(f.read(testbed.MAX_OUTPUT + 1))
        marked = sourcecontext.annotate(doc, src, mid, sanitizers)
        data = common.dumps(doc).encode("utf-8") if marked else b""
    except (OSError, common.JsonError, TypeError, ValueError, AttributeError, RecursionError) as e:
        common.log("runner: source context of %s not read: %s" % (mid, str(e)[:200]))
        return 0
    if not marked or len(data) > testbed.MAX_OUTPUT:
        return 0
    write_result_file(path, data)
    return marked


def mark_sbom_direct(path, src):
    """1.4.7 : dépendances directes npm marquées dans le SBOM produit (sbom.mark_direct),
    avant l'attestation (V4) et le partage (V3). Rend le nombre de composants marqués."""
    try:
        with open(path, "rb") as f:
            doc = common.loads_strict(f.read(testbed.MAX_OUTPUT + 1))
    except (OSError, common.JsonError):
        return 0
    if not isinstance(doc, dict):
        return 0
    try:
        marked = sbom.mark_direct(doc, src)
    except (TypeError, ValueError, AttributeError, RecursionError) as e:
        common.log("runner: SBOM direct dependencies not marked: %s" % str(e)[:200])
        return 0
    if marked:
        write_result_file(path, common.dumps(doc).encode("utf-8"))
    return marked


def _check_output(data, declared, kind, version):
    """Contrat de sortie (G2) : JSON strict, SARIF 2.1.0 ou CycloneDX ; lève Fail sinon.
    Rend le nombre de résultats SARIF (0 pour un SBOM), affiché en direct (1.0.8)."""
    try:
        doc = common.loads_strict(data)
    except common.JsonError:
        raise Fail("E_TESTBED", "output %s is not valid JSON" % declared)
    if kind == "sarif":
        return len(testbed.sarif_results(doc, version or "2.1.0"))
    if kind == "cyclonedx":
        testbed.cyclonedx_components(doc, version or "1.5")
        return 0
    raise Fail("E_TESTBED", "unsupported output kind %s" % kind)


# --------------------------------------------------------------------------
# Caches persistants (scan.cache, V10)
# --------------------------------------------------------------------------
# Un module qui déclare scan.cache reçoit /cache, un répertoire propre au
# module et au projet (jamais partagé entre projets), qui survit à l'analyse.
# Le conteneur reste jetable : après chaque passage, le runner (root) ne garde
# du cache que ce que la politique déclarée autorise et dont il a vérifié
# l'empreinte ; tout le reste est retiré, et un cache douteux (lien, fichier
# spécial, taille excessive) est vidé entièrement.
#   sonar-plugins : SONAR_USER_HOME de sonar-scanner, dont seules les extensions
#   cache/<empreinte>/<nom>.jar sont gardées, l'empreinte (MD5 ou SHA-256 du
#   fichier, qui sert de clé au scanner) étant recalculée ici.

CACHE_POLICIES = ("sonar-plugins",)
MAX_CACHE_BYTES = 2 << 30
CACHE_JAR_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.jar\Z")
CACHE_KEY_RE = re.compile(r"[0-9a-f]{32}([0-9a-f]{32})?\Z")


def scan_cache_dir(m, job):
    """Répertoire de cache du module pour le projet de l'analyse, ou None."""
    policy = (m.get("scan") or {}).get("cache")
    pid = job.get("project_id")
    if policy not in CACHE_POLICIES or not isinstance(pid, str) or not common.UUID4_RE.match(pid) \
            or job.get("trigger") == "trial" or job.get("verify") or job.get("remediation"):
        # Essai, code corrigé (I4) ou Renovate (H8) : jamais de cache persistant.
        return None
    base = os.path.join(SCAN_CACHE, m["id"])
    os.makedirs(base, mode=0o700, exist_ok=True)
    d = os.path.join(base, pid)
    if os.path.lexists(d) and (os.path.islink(d) or not os.path.isdir(d)):
        _discard(d)
    if not os.path.isdir(d):
        os.mkdir(d, 0o700)
    testbed._give_to_container(d)
    return d


def _file_digest(path, algo):
    import hashlib
    h = hashlib.new(algo)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _wipe(d):
    for n in os.listdir(d):
        _discard(os.path.join(d, n))


def verify_cache(m, d):
    """Ne garde du cache que les fichiers vérifiés de la politique du module."""
    try:
        total = 0
        for root, dirs, names in os.walk(d, followlinks=False):
            for n in dirs + names:
                st = os.lstat(os.path.join(root, n))
                if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    raise ValueError("unexpected file type")
                total += st.st_size
        if total > MAX_CACHE_BYTES:
            raise ValueError("cache too large")
        kept = 0
        for n in os.listdir(d):
            if n != "cache":
                _discard(os.path.join(d, n))
        cdir = os.path.join(d, "cache")
        for key in os.listdir(cdir) if os.path.isdir(cdir) else []:
            kd = os.path.join(cdir, key)
            if not CACHE_KEY_RE.match(key) or not os.path.isdir(kd):
                _discard(kd)
                continue
            algo = "md5" if len(key) == 32 else "sha256"
            for n in os.listdir(kd):
                fp = os.path.join(kd, n)
                if CACHE_JAR_RE.match(n) and os.path.isfile(fp) and _file_digest(fp, algo) == key:
                    kept += 1
                else:
                    _discard(fp)
            if not os.listdir(kd):
                os.rmdir(kd)
        testbed._give_to_container(d)
        return kept
    except (OSError, ValueError) as e:
        common.log("runner: cache of %s emptied (%s)" % (m.get("id"), e))
        _wipe(d)
        return 0


def drop_project_caches(project_id):
    """Retire les caches d'un projet supprimé (tous modules)."""
    for mod in os.listdir(SCAN_CACHE) if os.path.isdir(SCAN_CACHE) else []:
        _discard(os.path.join(SCAN_CACHE, mod, project_id))


def feed_mounts(m, leases):
    """/feeds/<id> en lecture seule : la version épinglée de l'analyse (V7), sinon le lien actif."""
    if leases is None:
        return testbed.feed_mounts(m)
    out = []
    for fid in (m.get("requires") or {}).get("feeds") or []:
        if not isinstance(fid, str) or not catalogverify.MODULE_ID_RE.match(fid):
            raise Fail("E_DEPENDENCY", "invalid feed id")
        out.append((leases[fid]["path"], "/feeds/" + fid, "ro"))
    return out


def relay_lease(m, job, timeout, ws):
    """Bail du relais IA d'un module (contrat 31) : jeton lié à l'analyse, au projet et au module.

    0.10 (D) : module DAST par IA, le nom épinglé de la cible va dans le fichier hosts du relais."""
    airelay.purge_tokens()
    return airelay.Lease(m, project_id=job.get("project_id"), scan_id=job.get("scan_id"),
                         timeout_s=timeout + 60, workdir=ws,
                         extra_hosts=aidast.target_hosts(job) if aidast.uses(m) and not browser.uses(m) else ())


def run_module(job, entry, spec, ws, rdir, reg, secrets, ctx=None):
    """Lance un module confiné sur ws/src ; complète entry (statut, sorties, journal, mesures).

    ctx (0.6) : leases, bases épinglées de l'analyse (V7) ; mirror, miroir Git du
    projet monté en lecture seule sur /mirror pour l'historique (V2)."""
    ctx = ctx or {}
    leases = ctx.get("leases")
    journal = ctx.get("journal") or activity.Null()
    m, mid = spec["manifest"], spec["manifest"]["id"]
    scan = m["scan"]
    journal.emit("module.prepare", mod=mid, version=entry.get("version"), image=fetch._short_image(m.get("image")))
    entry["feeds"] = feeds_info(reg, m, leases)
    entry["started_at"] = common.iso(common.now())
    t0 = time.monotonic()
    out = os.path.join(ws, "out", mid)
    os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
    os.mkdir(out, 0o700)
    testbed._give_to_container(out)
    log_tmp = os.path.join(ws, "logs", mid + ".log")
    os.makedirs(os.path.dirname(log_tmp), mode=0o700, exist_ok=True)
    mdir = os.path.join(rdir, mid)
    os.mkdir(mdir, 0o750)
    if not common.TEST_ROOT:
        os.chown(mdir, 0, common.scanoria_ids()[1])

    ai_relay = airelay.uses_relay(m)
    optional_service = (m.get("scan") or {}).get("service_optional") is True and bool(svcnet.service_of(m))
    if ai_relay:
        # 0.7 (contrat 32) : la console marque ses résultats « IA » d'après le
        # manifeste réellement lancé, sans relire l'index du catalogue.
        entry["ai_relay"] = True

    def finish(status, error=None, rc=None):
        if optional_service and status in ("error", "timeout", "oom"):
            # 1.1.24 : service facultatif tombé ou muet pendant l'analyse (Dependency-Track) :
            # module « skipped » avec la raison, jamais un verdict non concluant ; les autres
            # outils de la même catégorie (Grype, Trivy, OSV-Scanner) gardent la couverture.
            # Classe « tool » : jamais « infra », qui relancerait toute l'analyse (G12).
            status = "skipped"
            error = dict(error or {}, **{"class": "tool"}, message=("optional service module, outside the verdict: %s"
                                               % (error or {}).get("message", "failed"))[:2000])
        if ai_relay and status in ("error", "timeout", "oom"):
            # § 3.5 : l'indisponibilité de l'IA (502, disjoncteur, file pleine,
            # opt-out posé en cours d'analyse) ne rend jamais un verdict non
            # concluant ; l'erreur reste lisible dans l'entrée du module.
            status = "skipped"
            error = dict(error or {}, message=("AI module, outside the verdict: %s"
                                               % (error or {}).get("message", "failed"))[:2000])
        entry.update(status=status, error=error, exit_code=rc, finished_at=common.iso(common.now()))
        entry.setdefault("stats", {})["duration_ms"] = int((time.monotonic() - t0) * 1000)
        err = error or {}
        found = ((ctx.get("live") or {}).get(mid) or {}).get("results") if isinstance(ctx.get("live"), dict) else None
        journal.emit("module.end", level={"ok": "info", "skipped": "warn", "not-applicable": "info"}.get(status, "error"),
                     mod=mid, status=status, exit_code=rc, duration_ms=entry["stats"]["duration_ms"],
                     code=err.get("code"), message=err.get("message"), results=found)
        if os.path.isfile(log_tmp):
            with open(log_tmp, "rb") as f:
                write_result_file(os.path.join(mdir, "module.log"), f.read(fetch.MAX_LOG + 4096))
            entry["log"] = "%s/module.log" % mid

    if common.run("podman", ["image", "exists", m["image"]], timeout=60).returncode != 0:
        return finish("error", _err("E_IMAGE_MISSING", "infra", "image of module %s is missing" % mid))
    try:
        if leases is None:
            feeds.require_ready(m)
        else:
            for fid in (m.get("requires") or {}).get("feeds") or []:
                if not isinstance(leases.get(fid), dict):
                    raise Fail("E_FEED_UNAVAILABLE", "database %s is empty: %s cannot run without it; "
                               "update the database from the Catalog" % (fid, mid))
    except Fail as f:
        # Base vide : message clair plutôt que le code 127 du scanner.
        return finish("error", _err("E_FEED_MISSING", "infra", f.message))
    timeout = scan.get("timeout_s") if isinstance(scan.get("timeout_s"), int) else testbed.DEFAULT_TIMEOUT
    timeout = max(10, min(timeout, 86400))
    # Contrat 14 (0.5) : SBOM produit plus tôt dans l'analyse, lu par Grype et dtrack-upload.
    sbom_dir = sbom.available(ws) if sbom.consumes(m) else None
    if sbom_dir is None and sbom.required(m):
        return finish("skipped", _err(sbom.E_SBOM_MISSING, "input", "module %s needs the SBOM of the analysis, "
                                      "which no module produced" % mid))
    use_sbom = sbom_dir is not None and sbom.prefers(m) and spec.get("sbom_command") is not None
    # Grype sur le SBOM : il remplace le dépôt sur /src, comme en re-corrélation (contrat 16).
    mounts = [(sbom_dir if use_sbom else os.path.join(ws, "src"), "/src", "ro"), (out, "/out", "rw")]
    if not use_sbom and (ctx or {}).get("masks") and not workspace.sees_full_tree(m):
        mounts += workspace.mask_mounts(ws, ctx["masks"])
    if sbom_dir is not None and not use_sbom:
        mounts.append((sbom_dir, sbom.MOUNT, "ro"))
    if spec["history"] and os.path.isdir(os.path.join(ws, "git")):
        mounts.append((os.path.join(ws, "git"), "/git", "ro"))
        if ctx.get("mirror"):
            # Objets de l'historique : ceux du miroir (alternates de /git, V2), en lecture seule.
            mounts.append((ctx["mirror"], "/mirror", "ro"))
    mounts += spec.get("mounts") or []
    try:
        rmounts, renv = ruleset_mount(ws, m, spec)
    except (OSError, Fail) as e:
        return finish("error", _err(rulesets_mod.E_INVALID, "input", "rulesets of module %s cannot be staged (%s)"
                                    % (mid, getattr(e, "message", type(e).__name__))))
    mounts += rmounts
    if spec.get("rulesets"):
        entry["rulesets"] = rulesets_mod.digest_of(spec["rulesets"])
    # G18 (0.7, contrat 33) : un module incrémental lit la liste des fichiers modifiés de la PR.
    changed = changed_files_mount(job, m, ws)
    if changed:
        mounts.append((changed, CHANGED_FILES_MOUNT, "ro"))
    # 0.7 (K2, K4) : diff de la PR, calculé à la récupération (fetch.FETCH_SCRIPT).
    diff_mode = prdiff_mode(m)
    diff = os.path.join(ws, "pr", "pr.diff") if diff_mode else None
    diff_mounted = bool(diff) and os.path.isfile(diff) and not os.path.islink(diff)
    if diff_mounted:
        mounts.append((diff, PR_DIFF_MOUNT, "ro"))
    elif diff_mode == "required":
        return finish("skipped", _err("E_PR_DIFF_UNAVAILABLE", "input", pr_diff_reason(job, (ctx or {}).get("pr_diff"))))
    cache = scan_cache_dir(m, job)
    if cache:
        mounts.append((cache, "/cache", "rw"))
    relay = ai_relay
    # 1.1.29 : dépendances transitives résolues en ligne (deps.dev) : le résultat
    # dépend du service au moment de l'analyse, il n'est jamais repris (V4).
    resolve = bool(spec.get("resolution_command")) and not use_sbom
    if relay or dastnet.uses_target(m) or resolve:
        # 0.7 (contrat 31) : une sortie d'IA dépend du modèle du moment ; jamais reprise (V4).
        # 0.10 (A) : un DAST dépend de l'application qui tourne, pas du commit : jamais repris.
        entry.pop("cache_key", None)
    elif reuse_cached(job, entry, spec, ws, mdir, sbom_dir, use_sbom):
        journal.emit("module.reused", mod=mid)
        finish("ok")
        _drop_stats(entry)
        return None
    name = "scanoria-scan-%s-%s" % (job["id"][:8], os.urandom(4).hex())
    try:
        args = [a for a in testbed.confined_args(m, mounts + feed_mounts(m, leases), name=name) if a != "--rm"]
    except Fail as f:
        return finish("error", _err("E_MODULE_INVALID", "input", f.message))
    svc = spec.get("service")
    stack = contextlib.ExitStack()
    forge_env = None
    if forgenet.uses_forge(m):
        # 0.9 (C, H8) : forge et registres déclarés seulement, triplets nftables de git-fetch.
        try:
            fl = stack.enter_context(forgenet.Lease(job, ws))
        except forgenet.ForgeNetError as f:
            stack.close()
            return finish("error", _err(f.code, f.cls, f.message))
        except (Fail, OSError) as f:
            stack.close()
            return finish("error", _err("E_FETCH_NETWORK", "infra", getattr(f, "message", str(f))))
        args = fl.args(args)
        forge_env = fl.secret_env()
        secrets = list(secrets or []) + fl.secrets()
    if resolve:
        try:
            rl = stack.enter_context(resolvenet.Lease(m))
        except (resolvenet.Unavailable, Fail, OSError) as u:
            # Appliance hors ligne, hôte ou proxy introuvable : commande hors ligne, notée (G15).
            resolve = False
            entry["resolution"] = "offline"
            journal.emit("module.resolution_offline", level="warn", mod=mid,
                         message=getattr(u, "message", type(u).__name__)[:300])
        else:
            args = rl.args(args)
            entry["resolution"] = "online"
    dast_ai = aidast.uses(m)
    lease = None
    comp = None
    if dast_ai:
        # 0.10 (D) : module DAST par IA. Cible refusée par le manifeste (application LLM,
        # cible éphémère de recette, mode) : « skipped », rien n'est envoyé ni à la cible
        # ni au relais. Puis le relais d'abord : un projet « aucun envoi à l'IA » ou un
        # connecteur absent laisse le module « skipped » avant tout contact avec la cible.
        why = aidast.refusal(job, m)
        if why:
            stack.close()
            return finish("skipped", _err(aidast.E_REFUSED, "input", why))
        try:
            lease = stack.enter_context(relay_lease(m, job, timeout, ws))
        except airelay.Unavailable as u:
            stack.close()
            return finish("skipped", _err(u.code, "input", u.message))
        except (Fail, OSError) as f:
            stack.close()
            return finish("error", _err(airelay.E_RELAY_SETUP, "infra", getattr(f, "message", str(f))))
    if dastnet.uses_target(m):
        # 0.10 (A, contrat 50) : réseau propre au module, vers la seule cible épinglée par le helper.
        try:
            dl = stack.enter_context(dastnet.Lease(job, ws, m))
        except dastnet.DastNetError as f:
            stack.close()
            return finish("error", _err(f.code, f.cls, f.message))
        except (Fail, OSError) as f:
            stack.close()
            return finish("error", _err("E_DAST_NETWORK", "infra", getattr(f, "message", str(f))))
        session = second = None
        if dastsession.wanted(job, m):
            # 1.6.7 (T3) : connexion du compte de test rejouée et vérifiée avant l'outil, puis navigateur retiré.
            try:
                session = dastsession.open_session(job, dl, ws)
                if mid == dastsession.ROLES_MODULE and session["state"] == "verified" and dastsession.login_of(job, "login2"):
                    # 1.6.15 (T6) : second compte de test, dans un navigateur neuf.
                    second = dastsession.open_session(job, dl, ws, "login2")
            except (Fail, OSError) as f:
                stack.close()
                code = getattr(f, "code", browser.E_BROWSER)
                # Module absent : à installer, une relance n'y changerait rien.
                return finish("error", _err(code, "input" if code == "E_DAST_LOGIN_BROWSER" else "infra", getattr(f, "message", str(f))))
            except BaseException:
                stack.close()
                raise
            journal.emit("module.session", mod=mid, state=session["state"], reason=session.get("reason"))
            if second:
                journal.emit("module.session", mod=mid, state=second["state"], reason=second.get("reason"))
        elif dast_ai and dastsession.login_of(job):
            journal.emit("module.session", mod=mid, state="not-used", reason=None)   # outil qui parle à une API
        try:
            if browser.uses(m):
                # 1.1 (contrat 60) : la cible (réseau, nom épinglé, authentification) va au seul
                # navigateur compagnon ; l'agent garde --network=none et le relais, plus la socket.
                try:
                    comp = stack.enter_context(browser.Companion(
                        m, ws, dl.args(["--network=none"], add_hosts=True) + (
                            ["--env", "SCANORIA_DAST_LOGIN"] if dastsession.login_of(job) else []),
                        secret_env=dict(dl.secret_env(), **dastsession.companion_env(job)),
                        budget_s=timeout + 60, keep_dir=mdir))
                except (Fail, OSError) as f:
                    stack.close()
                    return finish("error", _err(browser.E_BROWSER, "infra", getattr(f, "message", str(f))))
                args = args + comp.module_args()
                for k, v in sorted(dict(dl.env_plain(), **aidast.target_env(job)).items()):
                    args += ["--env", "%s=%s" % (k, v)]
                journal.emit("module.browser", mod=mid)
            else:
                # 0.10 (D) : avec le relais, le nom de la cible est dans le fichier hosts du relais.
                args = dl.args(args, add_hosts=not dast_ai)
                if dast_ai:
                    plain = dl.env_plain()   # déjà passé par dl.args
                    for k, v in sorted(aidast.target_env(job).items()):
                        if k not in plain:
                            args += ["--env", "%s=%s" % (k, v)]
                forge_env = dict(forge_env or {}, **dl.secret_env())
                if session:
                    given = dastsession.tool_env(job, session, dl.secret_env())
                    if mid == dastsession.ROLES_MODULE:
                        given.update(dastsession.roles_env(job, session, second, dl.secret_env()))
                        secrets = list(secrets or []) + (dastsession.session_secrets(second) if second else [])
                    for k in sorted(given):
                        if k not in forge_env:
                            args += ["--env", k]   # valeur héritée de l'environnement de podman
                    forge_env.update(given)
                    secrets = list(secrets or []) + dastsession.session_secrets(session)
            secrets = list(secrets or []) + dl.secrets() + dastsession.secrets(job)
            entry["dast"] = dl.summary()
        except BaseException:
            stack.close()   # compagnon, pare-feu et réseau de la cible jamais laissés derrière
            raise
    if relay and lease is None:
        try:
            lease = stack.enter_context(relay_lease(m, job, timeout, ws))
        except airelay.Unavailable as u:
            stack.close()
            # Sans connecteur, projet « aucun envoi à l'IA », disjoncteur ouvert :
            # module « skipped », jamais une erreur au sens de G13 (§ 3.5).
            return finish("skipped", _err(u.code, "input", u.message))
        except (Fail, OSError) as f:
            stack.close()
            return finish("error", _err(airelay.E_RELAY_SETUP, "infra", getattr(f, "message", str(f))))
    if relay:
        args = args + lease.args()
        secrets = list(secrets or []) + [lease.token]
        journal.add_secrets([lease.token])
        journal.emit("module.relay", mod=mid)
    if svc:
        try:
            att = stack.enter_context(svcnet.Attachment(svc, svc["key"], budget_s=max(60, timeout - 60)))
            args = svcnet.network_args(args, att.args())
        except (svcnet.Unavailable, Fail) as f:
            stack.close()
            return finish("error", _err(f.code, "infra", f.message))
        secrets = list(secrets or []) + [svc["token"]]
        if sbom.consumes(m):
            # Version du projet dans le service (Dependency-Track) : la référence analysée.
            args += ["--env", "SCANORIA_REF=" + sbom.ref_label(job["source"])]
    try:
        args += ["--timeout", str(timeout)]
        for k in sorted(scan.get("env") or {}):
            args += ["--env", "%s=%s" % (k, scan["env"][k])]
        for k in sorted(renv):
            args += ["--env", "%s=%s" % (k, renv[k])]
        if cache:
            args += ["--env", "SCANORIA_CACHE_DIR=/cache"]
        if changed:
            args += ["--env", "SCANORIA_CHANGED_FILES=" + CHANGED_FILES_MOUNT]
        if diff_mounted:
            args += ["--env", "SCANORIA_PR_DIFF=" + PR_DIFF_MOUNT]
        cmd = spec["command"]
        if use_sbom:
            cmd = spec["sbom_command"]
        elif resolve:
            cmd = spec["resolution_command"]
        if relay:
            try:
                cmd = lease.wrap(cmd)
            except (airelay.Unavailable, OSError) as u:
                stack.close()
                return finish("error", _err("E_MODULE_INVALID", "input", getattr(u, "message", str(u))))
        args += ["--entrypoint", json.dumps([cmd[0]]), m["image"]] + list(cmd[1:])
        sampler = Sampler(name)
        mem_mb, cpus = schedule.need(m)
        net = "relay" if relay else ("dast" if dastnet.uses_target(m) else ("forge" if forge_env is not None and forgenet.uses_forge(m)
                                                                        else ("service" if svc else ("resolver" if resolve
                                                                                                     else "none"))))
        journal.add_secrets(secrets)
        # Commande du manifeste seulement : jamais l'argv de podman (variables d'environnement).
        journal.emit("module.run", mod=mid, image=fetch._short_image(m["image"]), command=" ".join(str(c) for c in cmd)[:400],
                     input="sbom" if use_sbom else "src", timeout_s=timeout, memory_mb=mem_mb, cpus=cpus, network=net)
        sampler.start()
    except BaseException:
        stack.close()   # secret Podman du jeton jamais laissé derrière
        raise
    try:
        out_secrets = list(secrets or [])
        rc, _, timed_out = fetch.run_logged(args, log_tmp, timeout + 30, forge_env, secrets,
                                            live_path=os.path.join(mdir, LIVE_LOG),
                                            on_output=lambda lines: journal.output(
                                                mid, [fetch.redact(ln, out_secrets) for ln in lines]))
        sampler.sample()
    finally:
        # Conteneur du module retiré d'abord ; la pile (relais, compagnon, pare-feu) est
        # fermée ensuite quoi qu'il arrive, même si podman dépasse son délai.
        try:
            sampler.stop_ev.set()
            sampler.join(5)
            r = common.run("podman", ["inspect", "--format", "{{.State.OOMKilled}}", name], timeout=60)
            oom = r.returncode == 0 and r.text.strip() == "true"
            common.run("podman", ["rm", "--force", "--ignore", "--time", "0", name], timeout=120)
        finally:
            stack.close()
            if comp is not None and comp.final:
                entry["browser"] = comp.final
        if cache:
            verify_cache(m, cache)
    stats = entry.setdefault("stats", {})
    if sampler.peak:
        stats["peak_memory_mb"] = int(sampler.peak // (1 << 20))
    if sampler.cpu_us:
        stats["cpu_ms"] = int(sampler.cpu_us // 1000)
    if timed_out:
        return finish("timeout", _err("E_MODULE_TIMEOUT", "infra", "module %s exceeded %d s" % (mid, timeout)))
    if resolve and resolution_failed(log_tmp):
        # 1.1.29 : service de résolution injoignable ou en erreur. Les dépendances déclarées
        # sont tout de même vérifiées ; OSV-Scanner sort alors en 127 s'il n'a trouvé
        # aucune vulnérabilité. Seule erreur du journal : la résolution → résultat gardé, noté (G15).
        entry["resolution"] = "failed"
        journal.emit("module.resolution_failed", level="warn", mod=mid)
        if rc == RESOLUTION_FAILED_RC and only_resolution_errors(log_tmp):
            rc = 0
    if rc == 125 or (rc in (126, 127) and podman_start_failure(log_tmp)):
        return finish("error", _err("E_PODMAN", "infra", "container of module %s could not start (exit %d)"
                                    % (mid, rc)), rc)
    if rc == 3 and rulesets_mod.spec_of(m) is not None and any(not x.get("builtin") for x in spec.get("rulesets") or []):
        # Contrat 34 : jeu de règles refusé par le moteur, jamais un résultat vide silencieux.
        return finish("error", _err(rulesets_mod.E_INVALID, "input", "module %s rejected its rulesets (exit 3)" % mid), rc)
    if oom or rc == OOM_RC or (sampler.oom_kills and rc not in (scan.get("exit_codes_ok") or testbed.SCANNER_OK_RC)):
        detail = tool_reason(log_tmp)
        return finish("oom", _err("E_MODULE_OOM", "infra", "module %s ran out of memory (limit %d MB)%s"
                                  % (mid, mem_mb, (": " + detail) if detail else "")), rc)
    if rc not in (scan.get("exit_codes_ok") or testbed.SCANNER_OK_RC):
        detail = tool_reason(log_tmp) or tool_error_line(log_tmp)
        return finish("error", _err("E_TOOL_EXIT", "tool", "module %s exited with code %d%s"
                                    % (mid, rc, (": " + detail) if detail else "")), rc)
    outputs, used, found = {}, set(), 0
    try:
        decl = m.get("outputs")
        if not isinstance(decl, dict) or not decl:
            raise Fail("E_TESTBED", "module declares no output")
        for kind, d in sorted(decl.items()):
            if not isinstance(d, dict):
                raise Fail("E_TESTBED", "malformed output declaration")
            fname = _out_name(kind, d.get("path") or "", used)
            found += _copy_output(out, d.get("path"), kind, d.get("version"), os.path.join(mdir, fname)) or 0
            outputs[kind] = "%s/%s" % (mid, fname)
            if kind == "sarif" and spec.get("history") and not use_sbom:
                annotate_history(os.path.join(mdir, fname), os.path.join(ws, "src"))
            elif kind == "sarif" and not use_sbom:
                annotate_context(os.path.join(mdir, fname), os.path.join(ws, "src"), mid,
                                 any(r["slug"] == rulesets_mod.SANITIZERS for r in spec.get("rulesets") or []))
    except Fail as f:
        return finish("invalid-output", _err("E_INVALID_OUTPUT", "tool", f.message), rc)
    if "cyclonedx" in outputs and not sbom.consumes(m) and not use_sbom:
        mark_sbom_direct(os.path.join(mdir, os.path.basename(outputs["cyclonedx"])), os.path.join(ws, "src"))
    entry["outputs"] = outputs
    if isinstance(ctx.get("live"), dict) and "sarif" in outputs:
        ctx["live"].setdefault(mid, {})["results"] = found
    if entry.get("cache_key"):
        # V4 : attestation root des sorties validées ; seule base de confiance d'une reprise.
        try:
            resultcache.attest(entry["cache_key"], mid, {k: os.path.join(rdir, v) for k, v in outputs.items()})
        except OSError:
            entry.pop("cache_key", None)     # sans attestation, la console ne range rien
    if "cyclonedx" in outputs and not sbom.consumes(m):
        # Premier SBOM de l'analyse : offert aux modules suivants qui lisent l'entrée « sbom ».
        sbom.offer(ws, os.path.join(rdir, outputs["cyclonedx"]))
    return finish("ok", None, rc)


# --------------------------------------------------------------------------
# 0.6 : entrée lue (V3), résultats réutilisés (V4), outils selon le contenu (V6)
# --------------------------------------------------------------------------

def reuse_cached(job, entry, spec, ws, mdir, sbom_dir, use_sbom):
    """Note l'entrée lue (V3) ; calcule la clé du module (V4) et reprend sa sortie
    du cache si elle y est, revalidée. True si le module n'a pas à tourner."""
    m, mid = spec["manifest"], spec["manifest"]["id"]
    kind = job["source"]["kind"]
    entry["input"] = "sbom" if use_sbom or kind == "sbom" else "src"
    if sbom.prefers(m) and kind != "sbom" and not use_sbom:
        entry["sbom_fallback"] = True     # SBOM absent ou invalide : le dépôt est lu (couverture, G15)
    if kind == "sbom":
        sbom_file = os.path.join(ws, "src", sbom.FILE)
    else:
        sbom_file = os.path.join(sbom_dir, sbom.FILE) if use_sbom else None
    try:
        key = resultcache.key_for(job, m, spec, entry["feeds"], spec.get("tree"), sbom_file,
                                  sbom_dir is not None and not use_sbom)
    except OSError:
        key = None
    if not key:
        return False
    outputs = resultcache.reuse(key, m, mdir, mid, _check_output, write_result_file)
    if outputs is None:
        entry["cache_key"] = key
        return False
    entry["outputs"], entry["reused_from"] = outputs, key
    if "cyclonedx" in outputs and not sbom.consumes(m):
        sbom.offer(ws, os.path.join(os.path.dirname(mdir), outputs["cyclonedx"]))
    return True


def _drop_stats(entry):
    """Module réutilisé : aucune mesure (F14 et V5 ne comptent que les exécutions réelles)."""
    entry.pop("stats", None)


def inspect_source(job, ws, source, runnable):
    """Empreinte et détection de /src (V4, V6) ; marque « not-applicable » les modules sans fichier concerné.

    Retourne les modules qui restent à lancer."""
    if job["source"]["kind"] == "image":
        return runnable       # 0.10 (B) : image identifiée par son empreinte (V4), sans détection (V6)
    src = os.path.join(ws, "src")
    try:
        tree, detection, paths = applicability.inspect(src)
    except OSError as e:
        common.log("runner: cannot inspect the source of job %s: %r" % (job["id"], e))
        return runnable
    if tree:
        source["tree"] = tree
    source["detection"] = detection
    if job["source"]["kind"] == "sbom":
        for _, spec in runnable:
            spec["tree"] = tree
        return runnable
    kept = []
    for ent, spec in runnable:
        reason = applicability.applies(spec["manifest"], detection, paths)
        if reason:
            ent.update(status="not-applicable", error=None)   # raison unique : no-matching-files
            continue
        spec["tree"] = tree
        if spec.get("history"):
            spec["commit"] = source.get("commit")     # V4 : clé d'un module qui lit l'historique
        if spec.get("resolution_command") and not resolution_needed(spec["manifest"], paths):
            spec["resolution_command"] = None         # 1.1.29 : rien à résoudre, aucun réseau
        kept.append((ent, spec))
    return kept


# --------------------------------------------------------------------------
# 0.7 (chantier D) : analyse incrémentale des PR (G18) et avancement (V8)
# --------------------------------------------------------------------------

CHANGED_FILES_MOUNT = "/changed-files.txt"
MAX_CHANGED_FILES = 3000
CHANGED_PATH_RE = re.compile(r"[^\x00-\x1f\x7f]{1,1024}\Z")


PR_DIFF_MOUNT = "/pr.diff"
PR_DIFF_REASONS = {
    "too-large": "the pull request diff exceeds %d MiB: module not run" % (fetch.PR_DIFF_MAX_BYTES >> 20),
    "base-missing": "the base commit of the pull request could not be fetched: module not run",
    "no-merge-base": "no common ancestor found between the pull request and its base: module not run",
    "failed": "the pull request diff could not be computed: module not run",
}


def prdiff_mode(m):
    """scan.pr_diff (0.7, K2/K4) : required (PR seulement), optional, ou None."""
    mode = ((m or {}).get("scan") or {}).get("pr_diff")
    return mode if mode in ("required", "optional") else None


def pr_base(job):
    """Commit de base d'une PR (contrat 33), revalidé ; None hors PR."""
    base = job.get("pr_base")
    return base if isinstance(base, str) and fetch.SHA_RE.match(base) else None


def pr_diff_reason(job, state):
    if not pr_base(job):
        return "not a pull request analysis: module not run"
    return PR_DIFF_REASONS.get(state or "base-missing", PR_DIFF_REASONS["base-missing"])


def is_incremental(m):
    return (m.get("scan") or {}).get("incremental") is True


def changed_files(job):
    """Fichiers modifiés de la PR (contrat 33), revalidés ; None : analyse complète."""
    files = job.get("changed_files")
    if not isinstance(files, list) or len(files) > MAX_CHANGED_FILES:
        return None
    out = []
    for f in files:
        if not isinstance(f, str) or not CHANGED_PATH_RE.match(f) or f.startswith("/") \
                or any(seg in ("", ".", "..") for seg in f.split("/")):
            return None
        out.append(f)
    return out


def changed_files_mount(job, m, ws):
    """Liste des fichiers modifiés (un par ligne) pour un module incrémental, ou None."""
    files = changed_files(job) if is_incremental(m) else None
    if files is None:
        return None
    path = os.path.join(ws, "changed-files.txt")
    if not os.path.exists(path):
        common.atomic_write(path, ("\n".join(files) + ("\n" if files else "")).encode("utf-8"), 0o644)
    return path


PROGRESS_LOCK = threading.Lock()
LIVE_LOG = "live.log"
PROGRESS_EVERY_S = 2


def _progress_entry(e, live):
    """Entrée de progress.json : état, horaires, durée, erreur (code et classe) et
    nombre de résultats SARIF ; jamais le message d'erreur ni le journal."""
    info = live.get(e["id"]) or {}
    status = e.get("status")
    # 1.1.8 : un module prévu part avec l'état « ok » du plan ; tant qu'il n'a pas
    # fini (finished_at), il est en attente ou en cours, jamais « Réussi ».
    if status in (None, "pending", "running") or (status == "ok" and not e.get("finished_at")):
        status = "running" if info.get("started_at") else "pending"
    done = status not in ("pending", "running")
    out = {"id": e["id"], "status": status, "outputs": (e.get("outputs") or {}) if done else {},
           "started_at": e.get("started_at") or info.get("started_at"), "finished_at": e.get("finished_at")}
    if done:
        dur = (e.get("stats") or {}).get("duration_ms")
        if isinstance(dur, int):
            out["duration_ms"] = dur
        err = e.get("error")
        if isinstance(err, dict) and isinstance(err.get("code"), str):
            out["error"] = {"code": err["code"][:64], "class": str(err.get("class") or "")[:16]}
        if isinstance(info.get("results"), int):
            out["results"] = info["results"]
        if e.get("reused_from"):
            out["reused"] = True
    return out


def write_progress(rdir, entries, live=None, phase="modules"):
    """V8 (contrat 35) : results/<id>/progress.json, modules finis et leurs sorties validées,
    réécrit de façon atomique après chaque module ; la console y lit un blocage certain
    avant la fin de l'analyse. result.json reste la seule source du verdict complet.

    1.0.8 : aussi les modules en cours et en attente, avec horaires, durée, code
    d'erreur et nombre de résultats, et la phase de l'analyse (source, modules) :
    la console en tire la vue d'exécution en direct. Seuls les modules terminés
    portent des sorties : V8 n'en lit pas d'autres."""
    live = live or {}
    with PROGRESS_LOCK:
        try:
            mods = [_progress_entry(e, live) for e in entries]
            write_result_file(os.path.join(rdir, "progress.json"),
                              json.dumps({"schema": 1, "phase": phase, "updated_at": common.iso(common.now()),
                                          "modules": mods}, sort_keys=True).encode("utf-8"))
        except Exception as e:  # noqa: BLE001 — l'avancement ne fait jamais échouer l'analyse
            common.log("runner: progress not written: %r" % e)


def run_modules(job, runnable, ws, rdir, reg, secrets, ctx=None):
    """Modules de la tâche, graphe et budget respectés (V3, V5) ; ctx : bases louées,
    miroir et masques de l'analyse (0.6, chantier C)."""
    ctx = dict(ctx or {})
    # 1.0.8 : tous les modules du plan, y compris ceux déjà écartés (V6, absents).
    entries = ctx.get("entries") or [e for e, _ in runnable]
    live = ctx.setdefault("live", {})
    stop = threading.Event()

    def beat():
        # 1.0.8 : horaires des modules en cours rafraîchis pour la vue en direct.
        while not stop.wait(PROGRESS_EVERY_S):
            write_progress(rdir, entries, live)

    def one(ent, spec):
        try:
            live.setdefault(ent["id"], {})["started_at"] = common.iso(common.now())
            write_progress(rdir, entries, live)
            run_module(job, ent, spec, ws, rdir, reg, secrets, ctx)
        except Exception as e:  # noqa: BLE001 — une erreur d'un module n'arrête pas les autres
            common.log("runner: module %s failed: %r" % (ent["id"], e))
            ent.update(status="error", error=_internal_error("internal runner error", e))
            journal.emit("module.end", level="error", mod=ent["id"], status="error", code="E_RUNNER_INTERNAL",
                         message=ent["error"].get("message"))
        write_progress(rdir, entries, live)
    def not_started(ent, e):
        common.log("runner: module %s not started: %r" % (ent["id"], e))
        ent.update(status="error", error=_internal_error("module could not be started", e))
        journal.emit("module.end", level="error", mod=ent["id"], status="error", code="E_RUNNER_INTERNAL",
                     message="module could not be started")
    journal = ctx.get("journal") or activity.Null()

    def waiting(mid, why, detail):
        if why == "dependencies":
            journal.emit("module.wait_dependencies", mod=mid, after=list(detail or []))
        else:
            journal.emit("module.wait_resources", mod=mid, **(detail or {}))
    write_progress(rdir, entries, live)
    heart = threading.Thread(target=beat, name="progress-%s" % job["id"][:8], daemon=True)
    heart.start()
    try:
        schedule.run_all(job["id"], runnable, schedule.dependencies(job, runnable), one, on_start_error=not_started,
                         on_wait=waiting)
    finally:
        stop.set()
        heart.join(5)
    write_progress(rdir, entries, live)


# --------------------------------------------------------------------------
# Tâche complète
# --------------------------------------------------------------------------

def _fetch_source(job, ws, reg, runnable, history, secrets, source, journal=None):
    """Récupère la source Git par le miroir du projet (V2), en mémoire si possible
    (V9), puis applique les exclusions communes ; retourne (session, commit).

    La session reste ouverte (verrou du miroir tenu) : l'appelant la ferme."""
    pid = job.get("project_id")
    session = gitmirror.Session(pid, job["source"]["url"], ws)
    if journal is not None:
        # Verrou du miroir du projet : une autre analyse du même dépôt peut le tenir.
        journal.emit("source.mirror_lock", shared=bool(pid))
    session.__enter__()
    if journal is not None:
        journal.emit("source.mirror_ready", state=session.state)
    try:
        biggest = max([testbed.memory_mb(sp["manifest"]) for _, sp in runnable] or [0])
        size_mb = workspace.tmpfs_size_mb(workspace.mem_available_mb(), biggest, fetch.FETCH_MEMORY_MB,
                                          gitmirror.last_tree_bytes(session.project_id))
        src = os.path.join(ws, "src")
        tmpfs = size_mb > 0 and workspace.mount_tmpfs(src, size_mb)
        if journal is not None:
            journal.emit("source.workdir", workdir="tmpfs" if tmpfs else "disk", size_mb=size_mb if tmpfs else None)
        info = {}
        log = os.path.join(ws, "logs", "fetch.log")
        base = pr_base(job) if any(prdiff_mode(sp["manifest"]) for _, sp in runnable) else None
        try:
            commit = fetch.fetch_git(job, ws, reg["modules"], history, log, secrets, mirror=session, info=info,
                                     extra_memory_mb=size_mb if tmpfs else 0, pr_base=base, journal=journal)
        except fetch.NoSpace:
            # Arbre plus gros que prévu : repris sur disque, sans nouvelle récupération.
            common.log("runner: source of job %s does not fit in memory, extracted on disk" % job["id"])
            workspace.unmount(src)
            shutil.rmtree(src, ignore_errors=True)
            tmpfs = False
            if journal is not None:
                journal.emit("source.disk_fallback", level="warn")
            commit = fetch.fetch_git(job, ws, reg["modules"], history, log, secrets, mirror=session, info=info,
                                     pr_base=base, journal=journal)
        source["workdir"] = "tmpfs" if tmpfs else "disk"
        source["mirror"] = info.get("mirror") or "ephemeral"
        if base:
            source["pr_diff"] = info.get("pr_diff") or "base-missing"
        if session.project_id:
            gitmirror.note_tree(session.project_id, 0, fetch.tree_usage(src))
        masks, source["excluded"] = workspace.common_exclusions(src)
        source["masks"] = masks
        return session, commit
    except BaseException:
        session.__exit__(None, None, None)
        raise


def apply_patch(job, ws):
    """Diff d'une analyse « verify » appliqué à ws/src ; None, ou l'erreur (classe input)."""
    p = job.get("patch")
    if not isinstance(p, dict) or job["source"]["kind"] != "git" or len(job["modules"]) != 1 or job.get("cache") is not False:
        return _err(patch_mod.E_PATCH, "input", "a verification task carries one patch, one module and no cache")
    try:
        changed = patch_mod.apply(os.path.join(ws, "src"), p.get("diff"), p.get("target_path"))
    except patch_mod.PatchError as e:
        return _err(e.code, "input", e.message)
    except OSError as e:
        return _err(patch_mod.E_PATCH_APPLY, "input", "the patch cannot be written (%s)" % type(e).__name__)
    common.log("runner: job %s: verification patch applied to %d file(s)" % (job["id"], len(changed)))
    return None


def execute(job):
    started = common.iso(common.now())
    src = job["source"]
    secrets = fetch.secret_values(src.get("credential"))
    try:
        reg = modules.load_registry()
    except Fail as f:
        return error_result(job["id"], job["scan_id"], _err("E_RUNNER_INTERNAL", "infra", f.message), started,
                            src["kind"])
    planned = plan(reg, job)
    entries = [e for e, _ in planned]
    runnable = [(e, s) for e, s in planned if s is not None]
    history = "full" if src["kind"] == "git" and (src.get("history") == "full" or any(
        s["history"] for _, s in runnable)) else ("shallow" if src["kind"] == "git" else "none")
    source = {"kind": src["kind"], "commit": None, "history": history, "files": 0, "bytes": 0, "skipped": []}
    result = {"schema": 1, "id": job["id"], "scan_id": job["scan_id"], "status": "ok", "error": None,
              "started_at": started, "finished_at": started, "source": source, "modules": entries}
    if not runnable:
        result["finished_at"] = common.iso(common.now())
        return result
    if fetch.disk_free(SCANS) < fetch.MIN_FREE_BYTES:
        return error_result(job["id"], job["scan_id"], _err("E_DISK_FULL", "infra",
                                                            "not enough free space left on the appliance"),
                            started, src["kind"])
    ws = os.path.join(WORKSPACES, job["id"])
    rdir = result_dir(job["id"])
    os.mkdir(ws, 0o700)          # échoue si l'espace existe déjà : il n'est alors jamais supprimé ici
    # 1.0.8 : la console affiche « récupération de la source » avant le premier module.
    write_progress(rdir, entries, phase="source")
    # 1.1.8 : journal d'activité en direct (activity.py), masqué avec les secrets de la source.
    journal = activity.Journal(rdir, secrets)
    t_job = time.monotonic()
    journal.emit("job.start", source=src["kind"], planned=len(entries), runnable=len(runnable),
                 attempt=job.get("attempt") if isinstance(job.get("attempt"), int) else None)
    for ent in entries:
        if not any(ent is e for e, _ in runnable):
            err = ent.get("error") or {}
            journal.emit("module.excluded", level="warn" if ent.get("status") in ("missing", "error") else "info",
                         mod=ent["id"], status=ent.get("status"), code=err.get("code"), message=err.get("message"))
    outcome = ["error"]
    leases = {}
    session = None
    try:
        os.mkdir(os.path.join(ws, "logs"), 0o700)
        # V7 : une version de chaque base pour toute l'analyse, épinglée maintenant.
        for fid in sorted({f for _, sp in runnable for f in (sp["manifest"].get("requires") or {}).get("feeds") or []
                           if isinstance(f, str) and catalogverify.MODULE_ID_RE.match(f)}):
            try:
                leases[fid] = feeds.lease(fid, job["id"])
                journal.emit("feed.leased", feed=fid)
            except Fail as f:
                common.log("runner: %s" % f.message)
                leases[fid] = None
                journal.emit("feed.unavailable", level="warn", feed=fid, message=f.message)
        try:
            t_src = time.monotonic()
            journal.emit("source.start", kind=src["kind"], ref=src.get("ref") if src["kind"] == "git" else None,
                         history=history)
            if src["kind"] == "git":
                with schedule.BUDGET.hold(job["id"], fetch.FETCH_MEMORY_MB, 1, on_wait=lambda used, total: journal.emit(
                        "source.wait_resources", memory_mb=fetch.FETCH_MEMORY_MB, used_mb=used, total_mb=total)):
                    session, source["commit"] = _fetch_source(job, ws, reg, runnable, history, secrets, source, journal)
                files, size, skipped = fetch.bound_tree(os.path.join(ws, "src"))
                # 1.1.13 : historique complet rendu indépendant du miroir (liens en dur) :
                # le verrou est rendu dès la source prête, et une autre analyse du même
                # dépôt n'attend plus la fin de tous les modules de celle-ci.
                if session.project_id and (history != "full" or gitmirror.detach(session.path, os.path.join(ws, "git"))):
                    session.__exit__(None, None, None)    # le miroir n'est plus lu : verrou rendu
                    session = None
                    journal.emit("source.mirror_released")
            elif src["kind"] == "sbom":
                files, size, skipped = write_sbom(src["components"], ws)
            elif src["kind"] == "image":
                files, size, skipped = imagesrc.stage(src, ws)
            else:
                files, size, skipped = fetch.extract_upload(src["upload_id"], ws)
                source["masks"], source["excluded"] = workspace.common_exclusions(os.path.join(ws, "src"))
        except (fetch.SourceError, gitmirror.MirrorError) as e:
            if isinstance(e, gitmirror.MirrorError):
                e = fetch.SourceError(e.code, "infra", e.message)
            err = e.as_error()
            journal.emit("source.error", level="error", code=err.get("code"), message=err.get("message"),
                         error_class=err.get("class"), duration_ms=int((time.monotonic() - t_src) * 1000))
            source.pop("masks", None)
            for ent, _ in runnable:
                ent.update(status="skipped", error=None)
            write_progress(rdir, entries)
            result.update(status="error", error=e.as_error())
            _copy_fetch_log(ws, rdir)
            return result
        source.update(files=files, bytes=size, skipped=skipped)
        journal.emit("source.done", commit=source.get("commit"), files=files, bytes=size, skipped=len(skipped or []),
                     mirror=source.get("mirror"), workdir=source.get("workdir"),
                     duration_ms=int((time.monotonic() - t_src) * 1000))
        # 0.9 (C, contrat 46) : correctif IA appliqué sur la copie de travail, bornes revalidées ici.
        if job.get("verify") is True:
            failure = apply_patch(job, ws)
            if failure is not None:
                journal.emit("source.patch_error", level="error", code=failure.get("code"), message=failure.get("message"))
                source.pop("masks", None)
                for ent, _ in runnable:
                    ent.update(status="skipped", error=None)
                write_progress(rdir, entries)
                result.update(status="error", error=failure)
                return result
        # F6 (0.7, B) : CODEOWNERS copié tel quel pour la console, sans rien exécuter.
        if src["kind"] not in ("sbom", "image"):
            codeowners.capture(os.path.join(ws, "src"), rdir)
            # P1 (1.2) : liste des fichiers de l'arbre pour le chemin critique (chemins seulement).
            treeindex.capture(os.path.join(ws, "src"), rdir)
            # 1.6.4 (Q4) : dépendances de développement et fichiers copiés dans les images.
            depscope.capture(os.path.join(ws, "src"), rdir)
        # V9 : exclusions masquées pour les modules hors secrets et SAST seulement ;
        # jamais écrites dans le résultat (seul leur décompte l'est). Les masques sont
        # créés avant les modules, qui tournent en parallèle (V5).
        masks = source.pop("masks", None) or []
        workspace.mask_mounts(ws, masks)
        ctx = {"leases": leases, "mirror": session.path if session is not None and history == "full" else None,
               "masks": masks, "pr_diff": source.get("pr_diff"), "entries": entries, "journal": journal}
        before = [e["id"] for e, _ in runnable]
        runnable = inspect_source(job, ws, source, runnable)
        kept = {e["id"] for e, _ in runnable}
        det = source.get("detection") or {}
        journal.emit("source.detected", keys=["%s:%d" % (k, n) for k, n in sorted(det.items(), key=lambda kv: (-kv[1], kv[0]))[:16]],
                     runnable=len(runnable), not_applicable=[i for i in before if i not in kept])
        schedule.configure_from(reg)
        journal.emit("modules.start", count=len(runnable))
        run_modules(job, runnable, ws, rdir, reg, secrets, ctx)
        outcome[0] = "ok"
    except BaseException as e:
        journal.emit("job.exception", level="error", error_type=type(e).__name__)
        raise
    finally:
        if session is not None:
            session.__exit__(None, None, None)
        for fid in leases:
            feeds.release(fid, job["id"])
        if source.get("workdir") == "tmpfs":
            workspace.unmount(os.path.join(ws, "src"))
        workspace.unmount_all(ws)
        shutil.rmtree(ws, ignore_errors=True)
        journal.emit("job.end", status=result.get("status") if outcome[0] == "ok" else "error",
                     duration_ms=int((time.monotonic() - t_job) * 1000))
        journal.close()
    result["finished_at"] = common.iso(common.now())
    return result


# --------------------------------------------------------------------------
# Source SBOM (re-corrélation, 0.5, contrat 16)
# --------------------------------------------------------------------------

SBOM_PURL_RE = re.compile(r"pkg:([a-z][a-z0-9.+-]{0,31})/([\x21-\x7e]{1,1000})\Z")


def _purl_component(purl):
    """Composant CycloneDX minimal tiré d'un purl, ou None. Seul le purl est
    gardé tel quel ; nom, groupe et version en sont déduits ici."""
    m = SBOM_PURL_RE.match(purl) if isinstance(purl, str) and len(purl) <= 1024 else None
    if not m:
        return None
    rest = m.group(2).split("#", 1)[0].split("?", 1)[0]
    path, _, version = rest.rpartition("@") if "@" in rest else (rest, "", "")
    segs = [s for s in path.split("/") if s]
    if not segs:
        return None
    try:
        segs = [urllib.parse.unquote(s, errors="strict") for s in segs]
        version = urllib.parse.unquote(version, errors="strict")
    except UnicodeDecodeError:
        return None
    if any(not s.isprintable() or len(s) > 255 for s in segs) or not version.isprintable() or len(version) > 128:
        return None
    comp = {"type": "library", "bom-ref": purl, "name": segs[-1], "purl": purl}
    if len(segs) > 1:
        comp["group"] = "/".join(segs[:-1])
    if version:
        comp["version"] = version
    return comp


def write_sbom(purls, ws):
    """Écrit ws/src/sbom.cdx.json (CycloneDX 1.5) à partir des purl de la tâche."""
    comps, seen = [], set()
    for p in purls:
        c = _purl_component(p)
        if c and p not in seen:
            seen.add(p)
            comps.append(c)
    if not comps:
        raise fetch.SourceError("E_SOURCE_EMPTY", "input", "no usable package URL in the SBOM")
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"tools": {"components": [{"type": "application", "name": "scanoria-runner"}]}},
           "components": comps}
    src = os.path.join(ws, "src")
    os.mkdir(src, 0o755)
    path = os.path.join(src, "sbom.cdx.json")
    data = json.dumps(doc, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    # Comme une archive (fetch) : l'arbre appartient à l'utilisateur du
    # conteneur ; le masque du runner (077) rendrait sinon le fichier illisible.
    testbed._give_to_container(src)
    return 1, len(data), []


def _copy_fetch_log(ws, rdir):
    p = os.path.join(ws, "logs", "fetch.log")
    if os.path.isfile(p):
        with open(p, "rb") as f:
            write_result_file(os.path.join(rdir, "fetch.log"), f.read(fetch.MAX_LOG + 4096))


def handle(job):
    """Exécute une tâche et publie son résultat ; ne lève jamais."""
    try:
        try:
            try:
                hold_for_maintenance(job)
            except Fail as f:
                # Mise à jour de module trop longue : erreur d'infrastructure, relancée (G12).
                common.log("runner: job %s not started: %s" % (job["id"], f.message))
                result = error_result(job["id"], job["scan_id"], _err(f.code, "infra", f.message),
                                      source_kind=job["source"]["kind"])
            else:
                result = execute(job)
        except Exception as e:  # noqa: BLE001
            common.log("runner: job %s failed: %r" % (job["id"], e))
            result = error_result(job["id"], job["scan_id"], _internal_error("internal runner error", e),
                                  source_kind=job["source"]["kind"])
        try:
            publish(result)
        except Exception as e:  # noqa: BLE001 — le worker constatera l'absence de résultat à son délai
            common.log("runner: cannot publish the result of job %s: %r" % (job["id"], e))
    finally:
        try:
            os.unlink(marker_path(job["id"]))
        except OSError:
            pass


# --------------------------------------------------------------------------
# Boucle principale
# --------------------------------------------------------------------------

class Runner:
    def __init__(self):
        self.lock = threading.Lock()
        self.busy = 0
        self.slots = 1
        self.published = None
        self.last_publish = 0.0
        self.last_purge = 0.0

    def refresh_capacity(self, force=False):
        try:
            self.slots = capacity(modules.load_registry())
        except Fail:
            self.slots = 1
        now = time.monotonic()
        cur = (self.slots, self.busy)
        if force or cur != self.published or now - self.last_publish >= STATE_REFRESH_S:
            try:
                publish_capacity(*cur)
                self.published, self.last_publish = cur, now
            except OSError as e:
                common.log("runner: cannot publish capacity: %s" % e)

    def _done(self, job, t):
        def run():
            try:
                handle(job)
            finally:
                with self.lock:
                    self.busy -= 1
                self.refresh_capacity(force=True)
        th = threading.Thread(target=run, name="job-" + job["id"][:8], daemon=False)
        t.append(th)
        th.start()

    def tick(self, threads):
        """Prend autant de tâches que de places libres ; retourne le nombre prises."""
        taken = 0
        for name in pending():
            with self.lock:
                if self.busy >= self.slots:
                    break
            try:
                job = claim(name)
            except ValueError as e:
                common.log("runner: %s discarded: %s" % (name, e))
                continue
            except Rejected as r:
                common.log("runner: job %s rejected: %s" % (r.job_id, r.message))
                publish(error_result(r.job_id, r.scan_id, _err("E_JOB_INVALID", "input", r.message)))
                continue
            write_marker(job)
            with self.lock:
                self.busy += 1
            taken += 1
            self.refresh_capacity(force=True)
            self._done(job, threads)
        return taken

    def housekeeping(self):
        now = time.monotonic()
        if now - self.last_purge >= PURGE_EVERY_S:
            self.last_purge = now
            purge_results()
            purge_projects()
            resultcache.prune_attest()
        self.refresh_capacity()


def purge_projects():
    """Miroirs Git (V2) et caches (V10) des projets supprimés, d'après la liste du worker."""
    try:
        gitmirror.purge_orphans(gitmirror.live_projects(LIVE_PROJECTS), extra=(drop_project_caches,))
    except Exception as e:  # noqa: BLE001 — nettoyage : ne bloque jamais la boucle
        common.log("runner: cannot purge the mirrors of deleted projects: %r" % (e,))


def main(argv):
    if argv not in ([], ["--once"]):
        sys.stderr.write("usage: scanoria-runner [--once]\n")
        return 2
    if not common.TEST_ROOT and os.geteuid() != 0:
        sys.stderr.write("scanoria-runner: root required\n")
        return 2
    os.umask(0o027)
    ensure_layout()
    recover()
    r = Runner()
    r.refresh_capacity(force=True)
    purge_results()
    threads = []
    if argv == ["--once"]:
        while True:
            taken = r.tick(threads)
            for t in threads:
                t.join()
            threads.clear()
            if not taken and not pending():
                break
        r.refresh_capacity(force=True)
        return 0
    common.log("runner: started with %d slot(s)" % r.slots)
    while True:
        try:
            r.tick(threads)
            threads[:] = [t for t in threads if t.is_alive()]
            r.housekeeping()
        except Exception as e:  # noqa: BLE001 — la boucle ne s'arrête jamais sur une tâche
            common.log("runner: loop error: %r" % (e,))
        time.sleep(POLL_S)
