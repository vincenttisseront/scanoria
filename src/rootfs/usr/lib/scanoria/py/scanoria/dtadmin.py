# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Pilotage de Dependency-Track depuis la console (demande manage-dtrack, 1.1).

La console ne joint jamais Dependency-Track : elle dépose manage-dtrack et lit
l'état publié ici (/var/lib/scanoria/dtrack/status.json, 0640 groupe scanoria).

  sync     remet l'équipe d'analyse à ses droits (lecture des vulnérabilités et
           des violations comprise) et sa clé en état, puis publie l'état :
           version, mesures du portefeuille, projets créés par Scanoria et leurs
           versions avec leurs mesures, autres projets (comptés seulement),
           politiques. Déposée régulièrement par la console, sans réglage.
  cleanup  supprime dans Dependency-Track les projets « scanoria-<clé> » dont le
           projet Scanoria n'existe plus (le helper relit lui-même la liste des
           projets dans la base de la console, jamais dans la demande), et ne
           garde que les keep_versions versions les plus récentes de chaque
           projet. Un projet créé à la main dans Dependency-Track n'est jamais
           touché. Puis sync.

Aucune valeur secrète dans l'état publié ni dans le résultat.
"""

import os
import re
import time

from . import common
from .common import Fail

STATUS_FILE = common.VARLIB + "/dtrack/status.json"
MODULE_ID = "dependency-track"
KEY_RE = re.compile(r"scanoria-([0-9a-f]{12})\Z")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
PAGE = 500
MAX_PROJECTS = 5000
MAX_PUBLISHED_KEYS = 500
MAX_PUBLISHED_VERSIONS = 20
MAX_POLICIES = 100
MAX_DELETIONS = 500
DEFAULT_KEEP = 20
METRIC_KEYS = ("critical", "high", "medium", "low", "unassigned", "vulnerabilities", "components",
               "vulnerableComponents", "suppressed", "findingsTotal", "findingsAudited",
               "policyViolationsTotal", "policyViolationsFail", "policyViolationsWarn", "policyViolationsInfo",
               "policyViolationsSecurityTotal", "policyViolationsLicenseTotal", "policyViolationsOperationalTotal")
PORTFOLIO_KEYS = METRIC_KEYS + ("projects", "vulnerableProjects")
LIVE_SQL = "SELECT coalesce(json_agg(id::text), '[]'::json) FROM projects;\n"


def _dtrack():
    from . import dtrack
    return dtrack


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _text(v, n=200):
    return v[:n] if isinstance(v, str) else None


def _metrics(m, keys=METRIC_KEYS):
    m = m if isinstance(m, dict) else {}
    out = {k: _int(m.get(k)) for k in keys}
    score = m.get("inheritedRiskScore")
    out["inheritedRiskScore"] = round(float(score), 2) if isinstance(score, (int, float)) and not isinstance(score, bool) else 0
    return out


def _iso_ms(v):
    """Horodatage en millisecondes (forme de Dependency-Track) → ISO 8601, ou None."""
    if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
        return None
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v / 1000))
    except (OverflowError, OSError, ValueError):
        return None


def list_projects(http, auth):
    """Tous les projets (bornés), actifs ou non : [{uuid, name, version, active, last, metrics}]."""
    out = []
    page = 1
    while len(out) < MAX_PROJECTS:
        code, rows, _ = http.call("GET", "api/v1/project", params={"pageSize": str(PAGE), "pageNumber": str(page),
                                                                  "excludeInactive": "false"}, **auth)
        if code != 200 or not isinstance(rows, list):
            raise Fail(_dtrack().E_API, "Dependency-Track API project (list) failed (HTTP %d)" % code)
        for p in rows:
            if not isinstance(p, dict) or not isinstance(p.get("uuid"), str) or not UUID_RE.match(p["uuid"]):
                continue
            out.append({"uuid": p["uuid"], "name": _text(p.get("name")) or "", "version": _text(p.get("version")) or "",
                        "active": p.get("active") is not False, "last": _int(p.get("lastBomImport")),
                        "metrics": _metrics(p.get("metrics"))})
        if len(rows) < PAGE:
            break
        page += 1
    return out[:MAX_PROJECTS]


def list_policies(http, auth):
    code, rows, _ = http.call("GET", "api/v1/policy", **auth)
    if code != 200 or not isinstance(rows, list):
        return None  # droit absent (clé d'analyse) : non affiché, sans erreur
    out = []
    for p in rows[:MAX_POLICIES]:
        if not isinstance(p, dict):
            continue
        conds = p.get("policyConditions") if isinstance(p.get("policyConditions"), list) else []
        subjects = sorted({c.get("subject") for c in conds if isinstance(c, dict) and isinstance(c.get("subject"), str)})
        out.append({"name": _text(p.get("name")) or "?", "operator": _text(p.get("operator"), 10),
                    "violation_state": _text(p.get("violationState"), 10), "conditions": len(conds),
                    "subjects": subjects[:10],
                    "projects": len(p.get("projects")) if isinstance(p.get("projects"), list) else 0,
                    "global": not p.get("projects") and not p.get("tags")})
    return out


def collect(http, auth):
    """État publié : portefeuille, projets de Scanoria (par clé), autres projets, politiques."""
    code, pm, _ = http.call("GET", "api/v1/metrics/portfolio/current", **auth)
    portfolio = _metrics(pm, PORTFOLIO_KEYS) if code == 200 and isinstance(pm, dict) else None
    projects = list_projects(http, auth)
    keys, others = {}, 0
    for p in projects:
        m = KEY_RE.match(p["name"])
        if not m:
            others += 1
            continue
        keys.setdefault(p["name"], []).append(p)
    published = []
    for key in sorted(keys)[:MAX_PUBLISHED_KEYS]:
        vers = sorted(keys[key], key=lambda p: (-p["last"], p["version"]))
        published.append({
            "key": key, "versions_total": len(vers),
            "versions": [{"uuid": v["uuid"], "version": v["version"], "active": v["active"],
                          "last_bom_import": _iso_ms(v["last"]), "metrics": v["metrics"]}
                         for v in vers[:MAX_PUBLISHED_VERSIONS]],
        })
    return {"portfolio": portfolio, "projects": published, "scanoria_projects": len(keys),
            "other_projects": others, "policies": list_policies(http, auth)}


def live_keys(timeout=60):
    """Clés « scanoria-<12 hex> » des projets qui existent dans la console (lu en base par le helper)."""
    r = common.run("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q",
                               "-v", "ON_ERROR_STOP=1", "-d", "scanoria"],
                   input=LIVE_SQL.encode("ascii"), timeout=timeout, stdout_limit=8 << 20)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "cannot read the console's projects")
    try:
        ids = common.loads_strict(r.text.strip().encode("utf-8"))
    except common.JsonError:
        raise Fail("E_INTERNAL", "console projects unreadable")
    if not isinstance(ids, list):
        raise Fail("E_INTERNAL", "console projects unreadable")
    return {"scanoria-" + i.replace("-", "")[:12] for i in ids if isinstance(i, str) and UUID_RE.match(i)}


def plan_cleanup(projects, live, keep):
    """(orphelins, anciennes versions) à supprimer ; jamais un projet hors « scanoria-<clé> »."""
    orphans, old, groups = [], [], {}
    for p in projects:
        if not KEY_RE.match(p["name"]):
            continue
        if p["name"] not in live:
            orphans.append(p)
        else:
            groups.setdefault(p["name"], []).append(p)
    for vers in groups.values():
        vers.sort(key=lambda p: (-p["last"], p["version"]))
        old.extend(vers[keep:])
    return orphans, old


def delete_project(http, jwt, uuid):
    code, _, _ = http.call("DELETE", "api/v1/project/" + uuid, jwt=jwt)
    return code in (200, 204, 404)


def cleanup(http, jwt, live, keep):
    projects = list_projects(http, {"jwt": jwt})
    orphans, old = plan_cleanup(projects, live, keep)
    done = {"orphans": 0, "versions": 0, "failed": 0, "left": 0}
    budget = MAX_DELETIONS
    for kind, items in (("orphans", orphans), ("versions", old)):
        for p in items:
            if budget <= 0:
                done["left"] += 1
                continue
            budget -= 1
            if delete_project(http, jwt, p["uuid"]):
                done[kind] += 1
            else:
                done["failed"] += 1
    return done


def load_status():
    try:
        v = common.load_json_file(STATUS_FILE, 4 << 20)
    except (OSError, common.JsonError):
        return {}
    return v if isinstance(v, dict) else {}


def publish(st):
    common.shared_dir(os.path.dirname(STATUS_FILE))
    common.write_json(STATUS_FILE, st, 0o640)


def team_permissions(http, jwt):
    """Droits actuels de l'équipe d'analyse (affichés), après remise en état."""
    d = _dtrack()
    code, teams, _ = http.call("GET", "api/v1/team", jwt=jwt)
    team = next((t for t in teams if isinstance(t, dict) and t.get("name") == d.TEAM_NAME), None) \
        if code == 200 and isinstance(teams, list) else None
    if not team:
        return []
    return sorted(x.get("name") for x in team.get("permissions") or []
                  if isinstance(x, dict) and isinstance(x.get("name"), str))


def run(port, sdir, action, keep=DEFAULT_KEEP, live=None, deadline=None):
    """Exécute l'action et publie l'état ; renvoie le résumé (sans secret)."""
    d = _dtrack()
    p = d._provision()
    http = d.Http(port)
    prev = load_status()
    now = common.iso(common.now())
    st = {"version": 1, "at": now, "reachable": False, "last_cleanup": prev.get("last_cleanup"),
          "keep_versions": keep}
    try:
        st["dt_version"] = d.wait_up(http, deadline or time.monotonic() + 60)
    except Fail as f:
        st.update(error={"code": f.code, "message": f.message[:300]})
        publish(st)
        raise
    st["reachable"] = True
    jwt = None
    try:
        jwt = d.admin_session(http, sdir)
    except Fail as f:
        if f.code != d.E_ADMIN:
            raise
    st["admin_known"] = jwt is not None
    key = p.read_secret(os.path.join(sdir, d.SCAN_TOKEN_FILE), p.TOKEN_RE)
    result = {"action": action, "admin_known": jwt is not None}
    if jwt:
        renewed = d.scan_key(http, jwt, d.scan_team(http, jwt), sdir)
        key = p.read_secret(os.path.join(sdir, d.SCAN_TOKEN_FILE), p.TOKEN_RE)
        st["scan_key"] = {"valid": True, "renewed": renewed, "permissions": team_permissions(http, jwt)}
        result["key_renewed"] = renewed
    else:
        st["scan_key"] = {"valid": bool(key and d.key_valid(http, key)), "renewed": False, "permissions": None}
    if action == "cleanup":
        if not jwt:
            st.update(error={"code": d.E_ADMIN, "message": "admin password unknown: reset it to clean up"})
            publish(st)
            raise Fail(d.E_ADMIN, "the Dependency-Track admin password is unknown to the appliance: reset it")
        done = cleanup(http, jwt, live if live is not None else live_keys(), keep)
        st["last_cleanup"] = dict(done, at=now, keep_versions=keep)
        result["cleanup"] = done
    auth = {"jwt": jwt} if jwt else {"key": key}
    if not jwt and not st["scan_key"]["valid"]:
        st.update(error={"code": d.E_ADMIN, "message": "no usable credential: reset the admin password"})
        publish(st)
        return dict(result, published=True)
    st.update(collect(http, auth))
    publish(st)
    result.update(projects=st["scanoria_projects"], other_projects=st["other_projects"])
    return result


def act_manage_dtrack(c):
    from . import modules
    action = c.params["action"]
    if action not in ("sync", "cleanup"):
        raise Fail("E_INVALID_PARAM", "unknown action")
    keep = c.params.get("keep_versions", DEFAULT_KEEP)
    if not isinstance(keep, int) or isinstance(keep, bool) or not 1 <= keep <= 200:
        raise Fail("E_INVALID_PARAM", "keep_versions must be between 1 and 200")
    reg = modules.load_registry()
    e = reg["modules"].get(MODULE_ID)
    if not isinstance(e, dict) or e.get("status") != "healthy" or not e.get("enabled"):
        raise Fail("E_PRECONDITION", "Dependency-Track is not installed, healthy and enabled")
    p = _dtrack()._provision()
    deadline = time.monotonic() + max(30, min(c.left() - 30, 120))
    return run(e.get("host_port"), p.secrets_dir(MODULE_ID), action, keep, deadline=deadline)


def forget():
    """Désinstallation du module : état publié retiré."""
    try:
        os.unlink(STATUS_FILE)
    except FileNotFoundError:
        pass
