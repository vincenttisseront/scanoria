# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Session d'un compte de test pour ZAP et Nuclei (1.6.7, T3).

Avant l'outil, un navigateur confiné (contrat 60 : même image, même réseau
« target » que le module) rejoue la connexion du compte de test déclaré sur
la cible (scan-tools/browser/login.cjs), vérifie le repère visible seulement
connecté, puis rend la session à la seule appliance, par le répertoire de son
journal. Il est retiré avant que l'outil ne démarre.

L'outil reçoit l'en-tête de session et la sonde qui dit si elle est encore
ouverte, jamais l'identifiant ni le mot de passe. Une connexion impossible ne
fait pas tourner l'outil sans session : la garde (guard.py) le dit, et le
test est non concluant.

Un module d'agent navigateur se connecte lui-même par son compagnon, et un
module « target+ai-relay » n'est pas concerné : il parle à une API.
"""

import json
import os
import re
import stat
import time

from . import aidast, browser, common, dastnet, modules
from .common import Fail

IMAGE_MODULE = "browser-agent"
# 1.6.9 (T4) : contrôles faits exprès sans être connecté.
ANONYMOUS_MODULES = ("online-check", "sslyze", "web-scripts")
SESSION_NAME = "session.json"
MAX_SESSION = 64 << 10
BUDGET_S = 180
READY_S = 150
HEADER_RE = re.compile(r"[ -~]{1,4000}")
REASON_RE = re.compile(r"[a-z][a-z-]{0,39}")
PATH_RE = re.compile(r"/(?!/)[!-~]{0,499}")
# Relire une page de déconnexion fermerait la session du compte.
LOGOUT_RE = re.compile(r"(?i)(?<![a-z0-9])(?:log-?_?out|sign-?_?out|logoff|d(?:e|%C3%A9)connexion|disconnect)(?![a-z0-9])")
LOGIN_KEYS = ("username", "password", "path", "marker")


def login_of(job):
    d = job.get("dast")
    v = d.get("login") if isinstance(d, dict) else None
    return {k: v[k] for k in LOGIN_KEYS} if isinstance(v, dict) and all(isinstance(v.get(k), str) and v[k] for k in LOGIN_KEYS) else None


def secrets(job):
    v = login_of(job)
    return [v[k] for k in ("password", "username") if len(v[k]) >= 4] if v else []


def companion_env(job):
    """Secret du compagnon d'un agent navigateur : il se connecte lui-même au démarrage."""
    v = login_of(job)
    return {"SCANORIA_DAST_LOGIN": json.dumps(v)} if v else {}


def wanted(job, m):
    return login_of(job) is not None and m.get("id") not in ANONYMOUS_MODULES and dastnet.uses_target(m) and not aidast.uses(m) and not browser.uses(m)


class _Login(browser.Companion):
    """Navigateur qui se connecte puis s'arrête : aucune socket à attendre, un seul fichier à lire."""

    session = None

    def _wait_ready(self):
        path = os.path.join(self.logdir, SESSION_NAME)
        deadline = time.monotonic() + READY_S
        while time.monotonic() < deadline:
            self.session = _read(path)
            if self.session is not None:
                return
            failed = self._failure()
            if failed:
                raise Fail(browser.E_BROWSER, "browser could not start: %s" % failed)
            r = common.run("podman", ["inspect", "--format", "{{.State.Running}}", self.name], timeout=60)
            if r.returncode != 0 or r.stdout.decode("utf-8", "replace").strip() != "true":
                self.session = _read(path)   # écrit juste avant l'arrêt
                if self.session is not None:
                    return
                raise Fail(browser.E_BROWSER, "browser container stopped before the sign-in ended")
            time.sleep(browser.POLL_S)
        self.session = {"state": "failed", "reason": "timeout"}


def _read(path):
    """Session rendue par le navigateur, revalidée champ par champ ; None tant qu'elle n'est pas écrite."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return {"state": "failed", "reason": "page-error"}
        raw = f.read(MAX_SESSION + 1)
    return parse(raw)


def parse(raw):
    failed = {"state": "failed", "reason": "page-error"}
    if len(raw) > MAX_SESSION:
        return failed
    try:
        v = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return failed
    if not isinstance(v, dict):
        return failed
    if v.get("state") != "verified":
        why = v.get("reason")
        return dict(failed, reason=why) if isinstance(why, str) and REASON_RE.fullmatch(why) else failed
    h = v.get("header")
    if not isinstance(h, dict) or h.get("name") not in ("Cookie", "Authorization") \
            or not isinstance(h.get("value"), str) or not HEADER_RE.fullmatch(h["value"]):
        return failed
    out = {"state": "verified", "header": (h["name"], h["value"]), "probe": None}
    p = v.get("probe")
    if isinstance(p, dict) and isinstance(p.get("path"), str) and PATH_RE.fullmatch(p["path"]) \
            and not LOGOUT_RE.search(p["path"]) \
            and p.get("kind") in ("marker", "status"):
        out["probe"] = {"path": p["path"], "kind": p["kind"]}
    return out


def image_manifest():
    """Manifeste du module qui apporte Chromium ; Fail s'il n'est pas installé et sain."""
    e = modules.load_registry()["modules"].get(IMAGE_MODULE)
    m = e.get("manifest") if isinstance(e, dict) and e.get("status") == "healthy" and e.get("enabled") is True else None
    if not isinstance(m, dict):
        raise Fail("E_DAST_LOGIN_BROWSER",
                   "signing in to the target needs the module %s: install it from the catalog" % IMAGE_MODULE)
    return m


def open_session(job, lease, ws):
    """Connexion rejouée avec le réseau de la cible déjà ouvert par lease (dastnet.Lease)."""
    env = dict(lease.secret_env(), **companion_env(job))
    net = lease.args(["--network=none"]) + ["--env", "SCANORIA_DAST_LOGIN"]
    with _Login(image_manifest(), ws, net, env={"SCANORIA_BROWSER_LOGIN_ONLY": "1"}, secret_env=env, budget_s=BUDGET_S) as c:
        return c.session


def tool_env(job, session, base):
    """Variables de l'outil, passées par nom : jamais lisibles dans la liste des processus. base : celles déjà
    passées (authentification de la cible)."""
    env = {"SCANORIA_DAST_SESSION": json.dumps(
        {"state": session["state"], "reason": session.get("reason"), "probe": session.get("probe"),
         "marker": login_of(job)["marker"]})}
    if session["state"] == "verified":
        name, value = session["header"]
        given = base.get("SCANORIA_DAST_AUTH_HEADER") or ""
        if given.split(":", 1)[0].strip().lower() == name.lower():
            # Même en-tête que l'authentification de la cible : cookies réunis ; un jeton obtenu
            # par la connexion remplace celui de la cible, un seul « Authorization » étant possible.
            if name == "Cookie":
                value = "%s; %s" % (given.split(":", 1)[1].strip(), value)
            env["SCANORIA_DAST_AUTH_HEADER"] = "%s: %s" % (name, value)
        else:
            env["SCANORIA_DAST_SESSION_HEADER"] = "%s: %s" % (name, value)
    return env


def session_secrets(session):
    if session["state"] != "verified":
        return []
    value = session["header"][1]
    parts = [p.split("=", 1)[-1] for p in re.split(r";\s*", value)]
    return [v for v in [value] + parts if len(v) >= 8]
