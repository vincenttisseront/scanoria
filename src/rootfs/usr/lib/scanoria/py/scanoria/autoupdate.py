# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Mise à jour automatique des modules dans une fenêtre de maintenance (§ 4.3).

Politique /etc/scanoria/module-update.json, écrite par la demande
set-module-update-policy ; sans fichier, les défauts sûrs s'appliquent
(principe 8) :

- auto : « all » (défaut, choix de Vincent le 2026-12-05) met à jour d'office
  tous les modules, services et runners compris (sauvegarde et retour arrière
  automatiques) ; « scanners » se limite aux modules scanner et feed ; « off »
  ne fait rien ;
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
import os
import re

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
START_RE = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]\Z")
# Codes d'une mise à jour qui n'a pas pu commencer (verrou, analyse en cours,
# précondition, dépendance, ressources…) : reprise au passage suivant, jamais
# notée comme un échec de la version. E_VERSION : déjà faite (à la main).
RETRY_CODES = ("E_MODULE_BUSY", "E_PRECONDITION", "E_DEPENDENCY", "E_RESOURCES", "E_CONFLICT",
               "E_LICENSE", "E_NOT_FOUND", "E_VERSION")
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
    if not isinstance(start, str) or not START_RE.match(start):
        return False
    return isinstance(dur, int) and not isinstance(dur, bool) and 30 <= dur <= 480


def _valid_policy(raw):
    if not isinstance(raw, dict) or set(raw) != {"auto", "window", "frozen"} or raw["auto"] not in MODES:
        return False
    if raw["window"] is not None and not _window_ok(raw["window"]):
        return False
    fr = raw["frozen"]
    return isinstance(fr, list) and len(fr) <= MAX_FROZEN and len(set(fr)) == len(fr) \
        and all(isinstance(x, str) and modules.catalogverify.MODULE_ID_RE.match(x) for x in fr)


def load_policy():
    """Politique en vigueur. Sans fichier : défauts sûrs (principe 8).

    Fichier présent mais illisible ou invalide (édité à la main) : échec fermé,
    aucune mise à jour automatique et aucune mise à jour à la main (un gel ne
    disparaît jamais sur une erreur de saisie) ; error est publié."""
    if not os.path.lexists(POLICY_FILE):
        return {"auto": "all", "window": None, "frozen": [], "error": False}
    raw = _read(POLICY_FILE, None)
    if not _valid_policy(raw):
        return {"auto": "off", "window": None, "frozen": [], "error": True}
    return {"auto": raw["auto"], "window": raw["window"], "frozen": sorted(raw["frozen"]), "error": False}


def is_frozen(mid):
    pol = load_policy()
    if pol["error"]:
        raise Fail("E_PRECONDITION", "module update policy %s is invalid: save it again from the console" % POLICY_FILE)
    return mid in pol["frozen"]


def forget(mid):
    """Retire un module désinstallé de la liste des modules gelés."""
    pol = load_policy()
    if not pol["error"] and mid in pol["frozen"] and os.path.exists(POLICY_FILE):
        common.write_json(POLICY_FILE, {"auto": pol["auto"], "window": pol["window"],
                                        "frozen": [f for f in pol["frozen"] if f != mid]})


def effective_window(pol):
    return pol["window"] or DEFAULT_WINDOW


def window_end(win, now_local):
    """Fin de la fenêtre ouverte à now_local (heure locale, changement d'heure
    compris), ou None hors fenêtre."""
    hh, mm = (int(x) for x in win["start"].split(":"))
    dur = datetime.timedelta(minutes=int(win["duration_minutes"]))
    for back in (0, 1):
        d = (now_local - datetime.timedelta(days=back)).date()
        if DAYS[d.weekday()] not in win["days"]:
            continue
        # Heure locale de la machine, avec le décalage de ce jour-là (changement d'heure).
        start = datetime.datetime(d.year, d.month, d.day, hh, mm).astimezone()
        if start <= now_local < start + dur:
            return start + dur
    return None


def in_window(win, now_local):
    return window_end(win, now_local) is not None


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
        if isinstance(i, dict) and isinstance(i.get("id"), str) and modules.catalogverify.MODULE_ID_RE.match(i["id"]) \
                and isinstance(i.get("version"), str) and len(i["version"]) <= 64:
            r = i.get("reason")
            out.append({"id": i["id"], "version": i["version"], "reason": r[:64] if isinstance(r, str) else None})
    return out


def public(reg=None):
    """Partie publiée dans modules/state.json (lue par la console)."""
    pol = load_policy()
    last = load_last()
    frozen = pol["frozen"] if reg is None else [f for f in pol["frozen"] if f in reg["modules"]]
    return {"auto": pol["auto"], "window": effective_window(pol), "window_default": pol["window"] is None,
            "frozen": frozen, "error": pol["error"],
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
    if prev and prev.get("version") == new["version"] and prev.get("code") not in ("OK",) + RETRY_CODES:
        return "failed"
    nl, ol = new.get("license") or {}, old.get("license") or {}
    if nl.get("spdx") != ol.get("spdx") or nl.get("restrictions") != ol.get("restrictions"):
        return "license"
    notes = (new.get("upgrade") or {}).get("notes") or {}
    if notes.get("breaking") is True or notes.get("risk") == "high":
        return "breaking"
    if lost_feature(entry, new):
        return "feature"
    if new.get("type") != old["type"] or modules.uses_db(new) != modules.uses_db(old) \
            or not _sysctl_keys(new) <= _sysctl_keys(old):
        return "system"
    return None


def _effective(entry, new):
    props = (new.get("options") or {}).get("properties") or {}
    opts = modules.resolve_options(new, {k: v for k, v in (entry.get("options") or {}).items() if k in props})
    return modules.variants.effective(new, opts)


def lost_feature(entry, new):
    """Variante active (plugin de branches…) que la version cible n'a plus :
    la mise à jour la retirerait, donc elle attend une personne."""
    act = (entry["manifest"].get("active_variant") or {}).get("feature")
    if not act or entry["manifest"].get("type") != "service":
        return False
    try:
        return (_effective(entry, new).get("active_variant") or {}).get("feature") != act
    except Fail:
        return True


def variant_pending(entry, new):
    """Même version, variante devenue compatible (ex. plugin de branches publié
    après SonarQube) pour une fonction voulue : appliquée comme une mise à jour
    (sauvegarde, retour arrière), même règle que act_update_module. Une fois
    appliquée, le manifeste installé porte active_variant : plus proposée."""
    old = entry["manifest"]
    if old.get("type") != "service" or new.get("version") != old.get("version") or old.get("active_variant"):
        return False
    try:
        eff = _effective(entry, new)
    except Fail:
        return False
    return bool(eff.get("active_variant")) and eff.get("image") != old.get("image")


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
        if modules.vkey(new["version"]) <= modules.vkey(old["version"]) and not variant_pending(e, new):
            continue
        reason = deferral(e, new, pol, attempts)
        if reason is None and (any(d not in reg["modules"] for d in modules.requires_of(new))
                               or not modules.appliance_ok((new.get("requires") or {}).get("appliance"))):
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


def _open_window(now_local=None):
    """(politique, fin de fenêtre) si les mises à jour automatiques peuvent tourner maintenant."""
    pol = load_policy()
    if pol["auto"] == "off":
        return pol, None
    return pol, window_end(effective_window(pol), now_local or datetime.datetime.now().astimezone())


def scheduled(run, publish, now_local=None):
    """Tâche du timer scanoria-module-update (toutes les 15 min).

    run(type, params) exécute une demande du helper (verrou pris et relâché par
    demande) et rend son résultat ; publish() republie l'état des modules sous
    le verrou. Politique et fenêtre relues avant chaque module : un arrêt ou
    une fin de fenêtre en cours de passage n'en lance plus de nouveau."""
    pol, end = _open_window(now_local)
    if end is None:
        return 0

    def safe_run(t, p):
        try:
            return run(t, p)
        except Fail as e:  # verrou du helper tenu trop longtemps : passage suivant
            return {"code": "E_MODULE_BUSY" if e.code == "E_PRECONDITION" else e.code}

    if _catalog_stale():
        safe_run("refresh-catalog", {})  # au mieux : hors ligne, l'index en place sert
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
    try:
        for i, (mid, version) in enumerate(todo):
            pol, end = _open_window(now_local)
            if end is None:
                deferred.extend({"id": m, "version": v, "reason": "window"} for m, v in todo[i:])
                break
            entry = modules.load_registry()["modules"].get(mid)
            if entry is None:
                continue  # désinstallé pendant le passage
            reason = deferral(entry, modules.lookup(mods, mid, version), pol, attempts)
            if reason is not None:
                deferred.append({"id": mid, "version": version, "reason": reason})
                continue
            res = safe_run("update-module", {"id": mid, "version": version})
            code = res.get("code")
            attempts[mid] = {"version": version, "code": code, "at": common.iso(common.now())}
            if code == "OK":
                updated.append({"id": mid, "version": version, "reason": None})
            elif code in RETRY_CODES:
                if code != "E_VERSION":
                    deferred.append({"id": mid, "version": version, "reason": "busy"})
            else:
                failed.append({"id": mid, "version": version, "reason": code})
    finally:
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
    if len(set(p["frozen"])) != len(p["frozen"]) or len(p["frozen"]) > MAX_FROZEN:
        raise Fail("E_INVALID_PARAM", "invalid frozen list")
    pol = {"auto": p["auto"], "window": p["window"], "frozen": sorted(p["frozen"])}
    common.write_json(POLICY_FILE, pol)
    modules.publish(reg)
    return pol
