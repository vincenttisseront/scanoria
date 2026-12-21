# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Navigateur confiné des agents DAST par IA (1.1, contrat 60).

Réseau « browser+ai-relay » : le conteneur du module (l'agent) n'a que le
relais IA, comme un module « ai-relay » ; un **conteneur compagnon** jetable,
lancé ici depuis la même image, fait tourner Chromium sans tête derrière le
courtier de l'appliance (scan-tools/browser/broker.cjs) et n'a que la cible
autorisée de l'analyse (réseau « target » du contrat 50 : réseau Podman
propre, triplets nftables, --dns=none, nom épinglé par --add-host). Les deux
ne se parlent que par une socket Unix, sur un répertoire propre à l'analyse
monté dans les deux : aucun conteneur ne voit à la fois la cible et le modèle.

Le compagnon est confiné comme tout scanner (§ 6.4 : --read-only,
--cap-drop=ALL, no-new-privileges, utilisateur 65534, limites mémoire, CPU,
PIDs et délai). L'en-tête d'authentification de la cible ne va qu'à lui
(secret hérité de l'environnement de podman) : l'agent, donc le modèle, ne le
voit jamais. Le courtier refuse en plus, dans le navigateur, toute requête
hors de l'origine de la cible, redirections comprises.

Les contraintes de cible du bloc scan.dast (aidast.py) s'appliquent comme
pour « target+ai-relay » : genre, origine, mode, application LLM.
"""

import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time

from . import common, svcnet, testbed
from .common import Fail

NETWORK = "browser+ai-relay"
TOOL = "browser"
DIR_MOUNT = "/run/scanoria-browser"
LOG_MOUNT = "/run/scanoria-browser-log"   # compagnon seulement : l'agent ne peut pas réécrire le journal
TOOL_MOUNT = "/scanoria-browser"
SOCKET_NAME = "broker.sock"
LOG_NAME = "broker.log"
ENTRY = TOOL_MOUNT + "/broker.cjs"
# Chromium : environ 1 Go pendant une exploration ; borne fixe, indépendante
# du manifeste de l'agent (resources.min_ram_mb reste celle de l'agent).
MEMORY_MB = 1536
TMP_SIZE = "1g"
READY_TIMEOUT_S = 60
POLL_S = 0.5
E_BROWSER = "E_BROWSER_START"
NOBODY = testbed.NOBODY
# 1.1.43 : journal des actions par étape et captures d'écran, relevés dans le répertoire du journal (écrit par
# le courtier seul) et gardés avec le résultat du module : chemins seulement, jamais de contenu de page.
SHOTS_NAME = "shots"
SHOT_RE = re.compile(r"[0-9]{4}\.jpg")
SHOT_MAX_BYTES = 1 << 20
MAX_KEPT_SHOTS = 500
MAX_STEPS = 500
ORIGINS = ("explore", "probe", "model")
ACTION_RE = re.compile(r"[a-z]{1,16}")
TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,15}Z")
# 1.1.44 : détail d'une étape (élément visé, valeur envoyée, adresse demandée, statut, boîte de dialogue,
# nature de la sonde, raison du modèle, erreur), déjà masqué par le courtier ; bornes revérifiées ici.
KINDS = ("explore", "headers", "xss", "xss-stored", "sql", "sql-baseline", "redirect", "model")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
DETAIL_MAX = {"target": 160, "value": 300, "url": 300, "dialog": 120, "note": 200, "error": 160}
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# Adresse demandée : chemin de la cible, autre origine (refusée) ou schéma seul (« file:… »).
URL_PREFIXES = ("/", "http://", "https://")
SCHEME_ONLY_RE = re.compile(r"[a-z][a-z0-9+.-]{0,20}:…")
# 1.1.45 : vue en direct. Pendant le passage, le journal par étape et les nouvelles captures sont publiés
# toutes les LIVE_EVERY_S secondes dans keep_dir/browser/live.json (lu par la console), avec les mêmes
# contrôles que le relevé final ; le fichier est retiré à la fermeture.
LIVE_NAME = "live.json"
LIVE_EVERY_S = 2.0


def clip16(v, n):
    """Coupe à n unités UTF-16 (la longueur que comptent zod et le schéma côté console), jamais au milieu
    d'une paire de substitution."""
    out, used = [], 0
    for ch in v:
        w = 2 if ord(ch) > 0xFFFF else 1
        if used + w > n:
            break
        out.append(ch)
        used += w
    return "".join(out)


def uses(m):
    return ((m or {}).get("scan") or {}).get("network") == NETWORK


def tool_dir():
    d = os.path.join(svcnet.TOOLS, TOOL)
    if not os.path.isdir(d) or os.path.islink(d):
        raise Fail("E_MODULE_INVALID", "appliance tool %s is missing: update the appliance" % TOOL)
    return d



def _step(e, kept):
    """Une étape de broker.log, champ par champ : valeur connue ou bornée, sinon omise."""
    st = {"action": e["action"] if isinstance(e.get("action"), str) and ACTION_RE.fullmatch(e["action"]) else "?",
          "ok": e.get("ok") is True}
    if isinstance(e.get("t"), str) and TIME_RE.fullmatch(e["t"]):
        st["t"] = e["t"]
    if isinstance(e.get("path"), str) and e["path"].startswith("/"):
        st["path"] = e["path"][:200]
    if e.get("origin") in ORIGINS:
        st["origin"] = e["origin"]
    if isinstance(e.get("shot"), str) and e["shot"] in kept:
        st["shot"] = e["shot"]
    for k, n in DETAIL_MAX.items():
        v = e.get(k)
        if isinstance(v, str) and v and not CONTROL_RE.search(v):
            st[k] = clip16(v, n)
    if "url" in st and not (st["url"].startswith(URL_PREFIXES) or SCHEME_ONLY_RE.fullmatch(st["url"])):
        del st["url"]
    if e.get("kind") in KINDS:
        st["kind"] = e["kind"]
    if e.get("method") in METHODS:
        st["method"] = e["method"]
    if isinstance(e.get("status"), int) and not isinstance(e["status"], bool) and 100 <= e["status"] <= 599:
        st["status"] = e["status"]
    return st


class Companion:
    """Conteneur du navigateur et répertoire de la socket ; à fermer après le conteneur du module.

    network : arguments qui remplacent --network=none (bail dastnet de la cible ou du banc), avec
    les « --env NOM » des secrets ; env : variables en clair ; secret_env : valeurs de ces secrets,
    passées à podman par son environnement, jamais dans l'argv (authentification de la cible)."""

    def __init__(self, manifest, work, network, env=None, secret_env=None, budget_s=3600, keep_dir=None):
        self.m = manifest
        self.work = work
        self.network = list(network)
        self.env = dict(env or {})
        self.secret_env = dict(secret_env or {})
        self.budget_s = max(60, int(budget_s))
        self.dir = None
        self.logdir = None
        self.name = None
        self.started = False
        self.final = None
        self._kept = []
        self._rejected = set()
        self._lock = threading.Lock()   # relevé des captures et publication : un seul à la fois
        self._live_stop = threading.Event()
        self._live = None
        self._live_last = None
        # Répertoire du résultat du module : les captures y sont copiées sous browser/ à la fermeture.
        self.keep_dir = keep_dir

    def __enter__(self):
        try:
            self._start()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _start(self):
        tool = tool_dir()
        self.dir = tempfile.mkdtemp(prefix="browser-", dir=self.work)
        self.logdir = tempfile.mkdtemp(prefix="browser-log-", dir=self.work)
        for d in (self.dir, self.logdir):
            os.chmod(d, 0o700)
            if os.geteuid() == 0:
                os.chown(d, NOBODY, NOBODY)
        self.name = "scanoria-browser-%s" % os.urandom(6).hex()
        m = dict(self.m, resources=dict((self.m.get("resources") or {}), min_ram_mb=MEMORY_MB))
        args = testbed.confined_args(m, [(self.dir, DIR_MOUNT, "rw"), (self.logdir, LOG_MOUNT, "rw"),
                                         (tool, TOOL_MOUNT, "ro")], name=self.name)
        args = [a for a in args if a != "--rm"]
        args.insert(1, "--detach")
        args = svcnet.network_args(args, self.network)
        args = ["/tmp:rw,nosuid,nodev,size=%s,mode=1777" % TMP_SIZE if a.startswith("/tmp:rw,") else a  # nosec B108  # /tmp du conteneur (tmpfs), pas de l'hôte
                for a in args]
        args += ["--timeout", str(self.budget_s), "--env", "SCANORIA_BROWSER_DIR=" + DIR_MOUNT,
                 "--env", "SCANORIA_BROWSER_LOG_DIR=" + LOG_MOUNT]
        for k in sorted(self.env):
            args += ["--env", "%s=%s" % (k, self.env[k])]
        args += ["--entrypoint", '["node"]', self.m["image"], ENTRY]
        # Conteneur nommé : retiré à la fermeture même si « podman run » échoue ou dépasse son délai.
        self.started = True
        r = common.run("podman", args, env=self.secret_env, timeout=180)
        if r.returncode != 0:
            raise Fail(E_BROWSER, "browser container could not start (exit %d)" % r.returncode)
        self._wait_ready()
        if self.keep_dir:
            self._live = threading.Thread(target=self._live_loop, name="browser-live", daemon=True)
            self._live.start()

    def _live_loop(self):
        failed = False
        while not self._live_stop.wait(LIVE_EVERY_S):
            try:
                with self._lock:
                    if not self._live_stop.is_set():
                        self._publish_live()
            except Exception as e:  # noqa: BLE001 - la vue en direct ne gêne jamais le passage
                if not failed:   # une seule ligne par passage : le relevé final reste la référence
                    sys.stderr.write("scanoria-runner: browser live view not published: %s\n" % type(e).__name__)
                    failed = True

    def _publish_live(self):
        import json
        kept = self._keep_shots()
        ev = [e for e in self._events() if "action" in e]
        steps = [_step(e, set(kept)) for e in ev[:MAX_STEPS]]
        if steps == self._live_last:
            return
        self._ensure_dest()
        common.atomic_write(os.path.join(self.keep_dir, "browser", LIVE_NAME),
                            json.dumps({"updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                        "steps": steps}).encode("utf-8"), 0o640)
        self._live_last = steps

    def _ensure_dest(self):
        dest = os.path.join(self.keep_dir, "browser")
        if not os.path.isdir(dest):
            os.makedirs(dest, 0o750, exist_ok=True)
            if not common.TEST_ROOT:
                os.chown(dest, 0, common.scanoria_ids()[1])
        return dest

    def _wait_ready(self):
        if common.TEST_ROOT and os.environ.get("SCANORIA_TEST_BROWSER_READY") == "1":
            return
        sock = os.path.join(self.dir, SOCKET_NAME)
        deadline = time.monotonic() + READY_TIMEOUT_S
        while time.monotonic() < deadline:
            if os.path.exists(sock):
                return
            failed = self._failure()
            if failed:
                raise Fail(E_BROWSER, "browser could not start: %s" % failed)
            r = common.run("podman", ["inspect", "--format", "{{.State.Running}}", self.name], timeout=60)
            if r.returncode != 0 or r.stdout.decode("utf-8", "replace").strip() != "true":
                raise Fail(E_BROWSER, "browser container stopped before it was ready")
            time.sleep(POLL_S)
        raise Fail(E_BROWSER, "browser not ready after %d s" % READY_TIMEOUT_S)

    def _events(self):
        import json
        path = os.path.join(self.logdir or "", LOG_NAME)
        if not self.logdir or not os.path.isfile(path) or os.path.islink(path):
            return []
        out = []
        try:
            with open(path, "rb") as f:
                for line in f.read(4 << 20).splitlines():
                    try:
                        e = json.loads(line.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if isinstance(e, dict):
                        out.append(e)
        except OSError:
            return []
        return out

    def _failure(self):
        for e in self._events():
            if e.get("event") == "failed":
                return str(e.get("error") or "unknown error")[:300]
        return None

    def module_args(self):
        """Arguments du conteneur du module : socket du courtier, rien d'autre."""
        return ["--volume", "%s:%s:rw" % (self.dir, DIR_MOUNT),
                "--env", "SCANORIA_BROWSER_SOCKET=%s/%s" % (DIR_MOUNT, SOCKET_NAME)]

    def summary(self, kept=()):
        """Actions faites par l'agent (G11, G20) : nombres, et depuis 1.1.43 le journal par étape (heure, action,
        réussite, chemin de la page, origine, capture), et depuis 1.1.44 son détail (élément, valeur envoyée,
        adresse, statut, boîte de dialogue, nature de la sonde, raison du modèle), masqué par le courtier.

        Relevé à la fermeture (le répertoire est alors supprimé) : lu ensuite dans self.final."""
        if self.logdir is None:
            return self.final
        ev = [e for e in self._events() if "action" in e]
        kept = set(kept)
        steps = [_step(e, kept) for e in ev[:MAX_STEPS]]
        return {"actions": len(ev), "refused": sum(1 for e in ev if e.get("ok") is not True),
                "steps": steps, "shots": len(kept)}

    def _keep_shots(self):
        """Copie les captures valides (nom attendu, fichier régulier sans lien, JPEG, taille bornée) dans
        keep_dir/browser/ ; noms gardés. Le courtier est un conteneur confiné, pas une source de confiance."""
        if not self.keep_dir or not self.logdir:
            return list(self._kept)
        src = os.path.join(self.logdir, SHOTS_NAME)
        try:
            if not stat.S_ISDIR(os.lstat(src).st_mode):
                return list(self._kept)
            names = sorted(n for n in os.listdir(src) if SHOT_RE.fullmatch(n))[:MAX_KEPT_SHOTS]
        except OSError:
            return list(self._kept)
        kept = list(self._kept)
        done = set(kept) | self._rejected
        for name in names:
            if name in done:
                continue
            try:
                fd = os.open(os.path.join(src, name), os.O_RDONLY | os.O_NOFOLLOW)
            except OSError:
                continue
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size > SHOT_MAX_BYTES:
                    self._rejected.add(name)
                    continue
                data = f.read(SHOT_MAX_BYTES + 1)
            if len(data) > SHOT_MAX_BYTES or not data.startswith(b"\xff\xd8\xff"):
                self._rejected.add(name)
                continue
            common.atomic_write(os.path.join(self._ensure_dest(), name), data, 0o640)
            kept.append(name)
        self._kept = kept
        return kept

    def __exit__(self, *exc):
        self._live_stop.set()
        if self._live is not None:
            self._live.join(timeout=30)
            self._live = None
        # Verrou : un relevé en direct encore en cours (thread au-delà de son délai) finit avant le
        # relevé final, et ne publie plus rien ensuite (arrêt demandé, vérifié sous le verrou).
        with self._lock:
            if self.keep_dir:
                try:
                    os.unlink(os.path.join(self.keep_dir, "browser", LIVE_NAME))
                except OSError:
                    pass
            if self.logdir and self.final is None:
                try:
                    kept = self._keep_shots()
                except Exception:  # noqa: BLE001 - le compagnon est retiré quoi qu'il arrive
                    kept = []
                self.final = self.summary(kept)
        try:
            if self.started and self.name:
                self.started = False
                common.run("podman", ["rm", "--force", "--ignore", "--time", "0", self.name], timeout=120)
        finally:
            for d in (self.dir, self.logdir):
                if d:
                    shutil.rmtree(d, ignore_errors=True)
            self.dir = self.logdir = None
        return False
