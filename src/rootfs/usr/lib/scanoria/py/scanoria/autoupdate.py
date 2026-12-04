# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Mise à jour automatique des modules dans une fenêtre de maintenance (§ 4.3).

Politique /etc/scanoria/module-update.json, écrite par la demande
set-module-update-policy ; sans fichier, les défauts sûrs s'appliquent
(principe 8) :

- auto : « scanners » (défaut) met à jour d'office les modules scanner et feed,
  sans état à perdre et vérifiés par leur banc d'essai ; « all » y ajoute les
  services et runners (sauvegarde et retour arrière automatique) ; « off » ne
  fait rien ;
- window : fenêtre de maintenance des modules ; null = chaque nuit 03:00, 2 h ;
- frozen : modules gelés à leur version, jamais mis à jour (ni d'office, ni à
  la demande) tant qu'un administrateur ne les dégèle pas.

Une mise à jour automatique passe par la demande update-module ordinaire
(signature et empreintes revérifiées, analyses en cours attendues, banc
d'essai, retour arrière). Ce qui demande une personne n'est jamais appliqué
d'office et reste « différé » avec sa raison : licence ou restrictions
changées, changement annoncé comme cassant ou à risque élevé, nouveau réglage
système (sysctl, base PostgreSQL), dépendance absente. Une version dont la mise
à jour automatique a échoué n'est pas retentée d'office ; un module occupé par
une analyse (E_MODULE_BUSY) l'est au passage suivant.
"""

import datetime

from . import common
from . import modules
from .common import Fail

POLICY_FILE = common.ETC + "/module-update.json"
LAST_FILE = modules.MODULES_DIR + "/auto-update.json"
MODES = ("off", "scanners", "all")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DEFAULT_WINDOW = {"days": list(DAYS), "start": "03:00", "duration_minutes": 120}
MAX_FROZEN = 200
MAX_LISTED = 100
AUTO_TYPES = {"scanners": ("scanner", "feed"), "all": ("scanner", "feed", "service", "runner")}
# Index plus vieux que ce délai : actualisé avant de chercher des mises à jour.
CATALOG_MAX_AGE_S = 6 * 3600


def _read(path, default):
    try:
        return common.load_json_file(path, 1 << 20)
    except (OSError, common.JsonError):
        return default


def _window_ok(w):
    if not isinstance(w, dict) or set(w) != {"days", "start", "duration_minutes"}:
        return False
    days, start, dur = w["days"], w["start"], w["duration_minutes"]
    if not isinstance(days, list) or not days or len(set(days)) != len(days) or any(d not in DAYS for d in days):
        return False
    if not isinstance(start, str) or len(start) != 5 or start[2] != ":":
        return False
    try:
        hh, mm = int(start[:2]), int(start[3:])
    except ValueError:
        return False
    return 0 <= hh <= 23 and 0 <= mm <= 59 and isinstance(dur, int) and not isinstance(dur, bool) \
        and 30 <= dur <= 480


def load_policy():
    """Politique en vigueur ; tout champ absent ou invalide prend son défaut."""
    raw = _read(POLICY_FILE, {})
    raw = raw if isinstance(raw, dict) else {}
    auto = raw.get("auto") if raw.get("auto") in MODES else "scanners"
    window = raw.get("window") if _window_ok(raw.get("window")) else None
    frozen = raw.get("frozen") if isinstance(raw.get("frozen"), list) else []
    frozen = sorted({f for f in frozen if isinstance(f, str) and modules.catalogverify.MODULE_ID_RE.match(f)})
    return {"auto": auto, "window": window, "frozen": frozen[:MAX_FROZEN]}


def is_frozen(mid):
    return mid in load_policy()["frozen"]


def effective_window(pol):
    return pol["window"] or DEFAULT_WINDOW


def in_window(win, now_local):
    hh, mm = (int(x) for x in win["start"].split(":"))
    dur = datetime.timedelta(minutes=int(win["duration_minutes"]))
    for back in (0, 1):
        d = (now_local - datetime.timedelta(days=back)).date()
        if DAYS[d.weekday()] not in win["days"]:
            continue
        start = datetime.datetime(d.year, d.month, d.day, hh, mm, tzinfo=now_local.tzinfo)
        if start <= now_local < start + dur:
            return True
    return False


def load_last():
    last = _read(LAST_FILE, {})
    if not isinstance(last, dict):
        last = {}
    attempts = last.get("attempts") if isinstance(last.get("attempts"), dict) else {}
    return {"at": last.get("at") if isinstance(last.get("at"), str) else None,
            "updated": _items(last.get("updated")), "failed": _items(last.get("failed")),
            "deferred": _items(last.get("deferred")),
            "attempts": {k: v for k, v in attempts.items()
                         if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("version"), str)}}


def _items(v):
    if not isinstance(v, list):
        return []
    out = []
    for i in v[:MAX_LISTED]:
        if isinstance(i, dict) and isinstance(i.get("id"), str) and isinstance(i.get("version"), str):
            out.append({"id": i["id"], "version": i["version"],
                        "reason": i.get("reason") if isinstance(i.get("reason"), str) else None})
    return out


def public():
    """Partie publiée dans modules/state.json (lue par la console)."""
    pol = load_policy()
    last = load_last()
    return {"auto": pol["auto"], "window": effective_window(pol), "window_default": pol["window"] is None,
            "frozen": pol["frozen"],
            "last_run": None if last["at"] is None else {
                "at": last["at"], "updated": last["updated"], "failed": last["failed"],
                "deferred": last["deferred"]}}


def _sysctl_keys(m):
    return set(((m.get("needs") or {}).get("sysctl") or {}).keys())


def deferral(entry, new, pol, attempts):
    """Raison pour laquelle la mise à jour vers new attend une personne, ou None."""
    old = entry["manifest"]
    mid = old["id"]
    if mid in pol["frozen"]:
        return "frozen"
    if old["type"] not in AUTO_TYPES.get(pol["auto"], ()):
        return "manual"
    if entry["status"] != "healthy" or not entry.get("enabled", True):
        return "status"
    prev = attempts.get(mid)
    if prev and prev.get("version") == new["version"] and prev.get("code") not in ("OK", "E_MODULE_BUSY"):
        return "failed"
    nl, ol = new.get("license") or {}, old.get("license") or {}
    if nl.get("spdx") != ol.get("spdx") or nl.get("restrictions") != ol.get("restrictions"):
        return "license"
    notes = (new.get("upgrade") or {}).get("notes") or {}
    if notes.get("breaking") is True or notes.get("risk") == "high":
        return "breaking"
    if new.get("type") != old["type"] or modules.uses_db(new) != modules.uses_db(old) \
            or not _sysctl_keys(new) <= _sysctl_keys(old):
        return "system"
    return None


def candidates(reg, mods, pol, attempts):
    """(à appliquer [(id, version)], différés [{id, version, reason}])."""
    todo, deferred = [], []
    for mid in sorted(reg["modules"]):
        e = reg["modules"][mid]
        try:
            new = modules.lookup(mods, mid)
        except Fail:
            continue  # retiré du catalogue : rien à proposer
        old = e["manifest"]
        if modules.vkey(new["version"]) <= modules.vkey(old["version"]):
            continue
        reason = deferral(e, new, pol, attempts)
        if reason is None and any(d not in reg["modules"] for d in modules.requires_of(new)):
            reason = "dependencies"
        if reason is None:
            todo.append((mid, new["version"]))
        else:
            deferred.append({"id": mid, "version": new["version"], "reason": reason})
    return todo, deferred


def _catalog_stale():
    s = modules.catalogverify.source_info()
    try:
        age = (common.now() - common.parse_iso(s["checked_at"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        return True
    return not 0 <= age < CATALOG_MAX_AGE_S


def scheduled(run, publish, now_local=None):
    """Tâche du timer scanoria-module-update (toutes les 15 min).

    run(type, params) exécute une demande du helper (verrou pris et relâché par
    demande) et rend son résultat ; publish() republie l'état des modules sous
    le verrou."""
    pol = load_policy()
    if pol["auto"] == "off":
        return 0
    now_local = now_local or datetime.datetime.now().astimezone()
    if not in_window(effective_window(pol), now_local):
        return 0
    if _catalog_stale():
        run("refresh-catalog", {})  # au mieux : hors ligne, l'index en place sert
    try:
        reg = modules.load_registry()
        mods = modules.catalog()
    except Fail as e:
        common.log("module auto-update skipped: %s" % e.message)
        return 0
    last = load_last()
    attempts = last["attempts"]
    todo, deferred = candidates(reg, mods, pol, attempts)
    updated, failed = [], []
    for mid, version in todo:
        res = run("update-module", {"id": mid, "version": version})
        code = res.get("code")
        attempts[mid] = {"version": version, "code": code, "at": common.iso(common.now())}
        if code == "OK":
            updated.append({"id": mid, "version": version, "reason": None})
        elif code == "E_MODULE_BUSY":
            deferred.append({"id": mid, "version": version, "reason": "busy"})
        else:
            failed.append({"id": mid, "version": version, "reason": code})
    installed = set(modules.load_registry()["modules"])
    common.write_json(LAST_FILE, {
        "at": common.iso(common.now()), "updated": updated[:MAX_LISTED], "failed": failed[:MAX_LISTED],
        "deferred": deferred[:MAX_LISTED],
        "attempts": {k: v for k, v in attempts.items() if k in installed}}, 0o640)
    publish()
    return 1 if failed else 0


def act_set_policy(c):
    """Demande set-module-update-policy (paramètres déjà validés par leur schéma)."""
    p = c.params
    if p["window"] is not None and not _window_ok(p["window"]):
        raise Fail("E_INVALID_PARAM", "invalid maintenance window")
    reg = modules.load_registry()
    unknown = [f for f in p["frozen"] if f not in reg["modules"]]
    if unknown:
        raise Fail("E_NOT_FOUND", "module %s is not installed" % unknown[0])
    pol = {"auto": p["auto"], "window": p["window"], "frozen": sorted(set(p["frozen"]))}
    common.write_json(POLICY_FILE, pol)
    modules.publish(reg)
    return pol
