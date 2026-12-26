# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Garde d'une application en ligne pendant un test dynamique (1.6.0, T1).

La garde pose elle-même de petites requêtes GET à la cible, avant puis pendant
le passage de l'outil, et répond à deux questions que l'outil ne pose pas :

  - le test atteint-il l'application ? Un pare-feu applicatif qui répond
    « 403 » à tout laisse ZAP ou Nuclei finir « sans résultat » : ce n'est pas
    une application saine, c'est un test qui n'a pas eu lieu (G13) ;
  - le test gêne-t-il l'application ? Temps de réponse qui s'envole ou erreurs
    serveur répétées : le débit baisse, puis le test s'arrête.

États rendus (run.properties.scanoria.access) :
  reached        l'application a répondu normalement du début à la fin ;
  filtered       elle répond, mais une protection écarte une partie des
                 requêtes (accueil interdit, ou page de blocage sur les
                 requêtes sensibles) ;
  auth-required  elle demande une connexion (401 ou renvoi vers une page de
                 connexion) : seule sa porte est testée ;
  blocked        le test est refusé (avant ou pendant), ou renvoyé vers une
                 autre adresse que la cible : non concluant ;
  degraded       le test est arrêté pour ne pas gêner l'application : non
                 concluant ;
  unreachable    aucune réponse avant le test : non concluant.

Rien de la réponse n'est recopié : ni corps, ni en-tête, ni adresse d'une
redirection. Seuls des compteurs, des codes HTTP et des durées sortent d'ici.
"""

import http.client
import re
import secrets
import ssl
import statistics
import threading
import time
import urllib.parse

ID_HEADER = "X-Scanoria-Scan"
USER_AGENT = "Scanoria-DAST/1 (+authorized security test)"
TIMEOUT_S = 10
MAX_BODY = 64 << 10
MAX_SESSION_BODY = 256 << 10   # repère de session cherché dans la page entière
STRIKES = 3                 # sondes de suite avant de réagir
SLOW_FACTOR, SLOW_MIN_MS = 4, 1500
CHALLENGE_STATUS = (403, 405, 406, 429, 503)
# Pages de blocage ou de vérification des pare-feu applicatifs courants. Cherchées seulement dans une
# réponse d'erreur : le script de Cloudflare figure aussi dans des pages normales.
CHALLENGE_MARKS = ("cf-chl", "cf-error-details", "attention required! | cloudflare", "just a moment...",
                   "incapsula incident", "_incapsula_resource", "request unsuccessful. incapsula",
                   "akamai reference", "errors.edgesuite.net", "the requested url was rejected. please consult",
                   "sucuri website firewall", "mod_security", "modsecurity", "awswafcaptcha", "aws-waf-token",
                   "request blocked", "web application firewall")
# Renvoi vers une page de connexion ou un fournisseur d'identité.
LOGIN_RE = re.compile(r"(?:^|[/._?&=-])(?:log-?in|log-?on|sign-?in|sso|saml2?|oauth2?|oidc|openid|authorize|auth|connexion|cas)(?:$|[/._?&=-])")
# Cadence (requêtes par seconde) : prudente sur une application permanente, celle d'avant sur une recette.
PACES = {"production": {"start": 15, "min": 5, "max": 25, "every_s": 5},
         "recette": {"start": 50, "min": 10, "max": 50, "every_s": 5}}


def pace_name(kind):
    """Une cible éphémère est une recette ; toute autre, inconnue comprise, est traitée comme une production."""
    return "recette" if kind == "ephemeral" else "production"


def origin(u):
    return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)


def classify(status, headers, body, url=""):
    """Classe d'une réponse : ok, auth, elsewhere, challenge, throttled, refused ou error."""
    h = {k.lower(): (v or "").lower() for k, v in headers}
    if "cf-mitigated" in h or h.get("x-amzn-waf-action") in ("challenge", "captcha"):
        return "challenge"
    if status in CHALLENGE_STATUS:
        low = body[:MAX_BODY].decode("utf-8", "replace").lower()
        if any(m in low for m in CHALLENGE_MARKS):
            return "challenge"
    if status == 429:
        return "throttled"
    if status == 401:
        return "auth"
    if status == 403:
        return "refused"
    if status in (301, 302, 303, 307, 308) and url:
        try:
            to = urllib.parse.urlsplit(urllib.parse.urljoin(url, h.get("location", "")))
            if LOGIN_RE.search("%s%s?%s" % (to.hostname or "", to.path, to.query)):
                return "auth"
            if origin(to) != origin(urllib.parse.urlsplit(url)):
                return "elsewhere"   # une autre adresse que la cible déclarée : elle n'est pas testée
        except ValueError:
            pass
    return "error" if status >= 500 else "ok"


class Guard:
    def __init__(self, url, kind, auth=None, target_id="", clock=time.monotonic, sleep=time.sleep, session=None):
        u = urllib.parse.urlsplit(url)
        self.scheme, self.host = u.scheme, u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.path = (u.path or "/") + ("?" + u.query if u.query else "")
        self.base = (u.path or "/").rsplit("/", 1)[0] + "/"
        self.url = "%s://%s%s" % (u.scheme, u.netloc, self.path)
        # Un en-tête (nom, valeur), ou plusieurs : authentification de la cible et session du compte de test.
        self.auth = [auth] if isinstance(auth, tuple) else list(auth or [])
        self.target_id = target_id
        # 1.6.7 (T3) : état de la connexion rejouée par le navigateur, et sonde qui dit si elle tient encore.
        self.session = session
        self.session_checks = self.session_misses = 0
        self.pace_kind = pace_name(kind)
        self.pace = PACES[self.pace_kind]
        self.rate = self.pace["start"]
        self.clock, self.sleep = clock, sleep
        self.state, self.reason = "reached", None
        self.probes = self.refused = self.slowdowns = 0
        self.baseline_ms, self.baseline_class, self.last_status = None, None, None
        self.times = []
        self.stopped = threading.Event()
        self._halt = threading.Event()
        self._thread = None
        self._strikes = {"refused": 0, "error": 0, "slow": 0, "fast": 0}

    # -- sondes ------------------------------------------------------------

    def headers(self, auth=None):
        h = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5", "Connection": "close"}
        if self.target_id:
            h[ID_HEADER] = self.target_id
        for name, value in self.auth if auth is None else auth:
            h[name] = value
        return h

    def connection(self):
        if self.scheme == "https":
            # Le certificat n'est pas vérifié, comme par ZAP et Nuclei : l'adresse est déjà épinglée par le
            # helper root, et un certificat autosigné est un constat du test, pas un empêchement.
            # S5527 et S4830 acceptées par le propriétaire du projet le 2026-12-25, pour la garde seulement.
            # À revoir avant le 2027-06-25.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR S5527, motif ci-dessus
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # NOSONAR S4830, motif ci-dessus
            return http.client.HTTPSConnection(self.host, self.port, timeout=TIMEOUT_S, context=ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=TIMEOUT_S)

    def fetch(self, path, limit=MAX_BODY, auth=None):
        """(code HTTP ou None, en-têtes, corps borné) d'un GET ; jamais de redirection suivie. auth : en-têtes
        d'un autre compte, ou d'aucun, à la place de ceux du test (1.6.15, T6)."""
        conn = self.connection()
        try:
            conn.request("GET", path, headers=self.headers(auth))
            r = conn.getresponse()
            return r.status, r.getheaders(), r.read(limit)
        except (OSError, http.client.HTTPException, ValueError):
            return None, [], b""
        finally:
            conn.close()

    def submit(self, path, auth, body=None):
        """Déconnexion d'un compte de test sur une recette (1.6.15, T6), seule requête qui agit : (code HTTP ou
        None, en-têtes). Refusée en production, quoi que demande l'appelant."""
        if self.pace_kind != "recette":
            raise ValueError("signing out is never done in production")
        conn = self.connection()
        try:
            headers = self.headers(auth)
            if body is not None:
                headers.update({"Content-Type": "application/x-www-form-urlencoded", "Origin": self.url.split("/", 3)[0] + "//" + self.url.split("/", 3)[2],
                                "Referer": self.url})
            conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
            r = conn.getresponse()
            r.read(MAX_BODY)
            return r.status, r.getheaders()
        except (OSError, http.client.HTTPException, ValueError):
            return None, []
        finally:
            conn.close()

    def probe(self, path=None, keep=False):
        """(classe, code HTTP ou None, durée en ms) d'un GET."""
        t0 = self.clock()
        self.probes += 1
        status, headers, body = self.fetch(path or self.path, MAX_SESSION_BODY if keep else MAX_BODY)
        self.last_body = body if keep else b""
        cls = "unreachable" if status is None else classify(status, headers, body, self.url)
        ms = int((self.clock() - t0) * 1000)
        if cls in ("challenge", "throttled", "refused"):
            self.refused += 1
        self.last_status = status
        return cls, status, ms

    def preflight(self):
        """Avant l'outil. Vrai si le test peut commencer."""
        if self.session and self.session.get("state") != "verified":
            return self._stop("login-failed", self.session.get("reason") or "page-error")
        seen = [self.probe() for _ in range(3)]
        classes = [c for c, _, _ in seen]
        good = [ms for c, _, ms in seen if c in ("ok", "auth")]
        self.baseline_ms = int(statistics.median(good)) if good else None
        if all(c == "unreachable" for c in classes):
            return self._stop("unreachable", "no-response")
        for cls in ("challenge", "throttled"):
            if classes.count(cls) >= 2:
                return self._stop("blocked", cls)
        control = self.probe(self.base + "scanoria-%s" % secrets.token_hex(8))[0]
        if classes.count("elsewhere") >= 2:
            return self._stop("blocked", "redirected")
        if classes.count("refused") >= 2 and control in ("refused", "challenge", "throttled"):
            # Même une page qui n'existe pas est refusée : rien de l'application n'est visible.
            return self._stop("blocked", "refused")
        if classes.count("error") + classes.count("unreachable") >= 2:
            return self._stop("degraded", "already-failing")
        self.baseline_class = max(set(classes), key=classes.count)
        if self.baseline_class == "auth":
            self.state, self.reason = "auth-required", "login"
        elif self.baseline_class == "refused":
            self.state, self.reason = "filtered", "home-refused"
        elif control != "challenge" and self.probe(self.base + ".env")[0] == "challenge":
            self.state, self.reason = "filtered", "challenge"
        return True

    def check_session(self):
        """La session tient-elle encore ? Deux réponses négatives de suite arrêtent le test ; une réponse qui ne
        dit rien de la session (panne, limite, blocage) est laissée à la garde."""
        probe = (self.session or {}).get("probe")
        if not probe:
            return True
        cls, status, _ = self.probe(probe["path"], keep=True)
        if cls in ("unreachable", "throttled", "challenge", "error"):
            return True
        self.session_checks += 1
        held = status == 200 and (probe["kind"] != "marker" or
                                  self.session["marker"].encode("utf-8") in self.last_body)
        self.session_misses = 0 if held else self.session_misses + 1
        return self._stop("login-failed", "session-lost") if self.session_misses >= 2 else True

    def observe(self, cls, ms):
        """Réagit à une sonde faite pendant l'outil ; faux quand le test doit s'arrêter."""
        s = self._strikes
        if cls == "throttled":
            self._slow_down()
        blocked = cls in ("challenge", "throttled") or (cls == "refused" and self.baseline_class != "refused")
        s["refused"] = s["refused"] + 1 if blocked else 0
        s["error"] = s["error"] + 1 if cls in ("error", "unreachable") else 0
        if s["refused"] >= STRIKES:
            return self._stop("blocked", cls)
        if s["error"] >= STRIKES:
            return self._stop("degraded", "errors")
        if cls not in ("ok", "auth", "refused") or blocked:
            return True
        self.times.append(ms)
        slow = self.baseline_ms is not None and ms > max(SLOW_MIN_MS, SLOW_FACTOR * self.baseline_ms)
        s["slow"] = s["slow"] + 1 if slow else 0
        s["fast"] = 0 if slow else s["fast"] + 1
        if s["slow"] >= STRIKES:
            if self.rate <= self.pace["min"]:
                return self._stop("degraded", "slow")
            s["slow"] = 0
            self._slow_down()
        elif s["fast"] >= STRIKES and self.rate < self.pace["max"]:
            s["fast"] = 0
            self.rate = min(self.pace["max"], self.rate + 5)
        return True

    def _slow_down(self):
        if self.rate > self.pace["min"]:
            self.rate = max(self.pace["min"], self.rate // 2)
            self.slowdowns += 1

    def _stop(self, state, reason):
        self.state, self.reason = state, reason
        self.stopped.set()
        return False

    # -- surveillance pendant l'outil ----------------------------------------

    def start(self):
        def loop():
            while not self._halt.wait(self.pace["every_s"]):
                cls, _, ms = self.probe()
                if not self.observe(cls, ms) or not self.check_session():
                    return
        self._thread = threading.Thread(target=loop, daemon=True)
        self._thread.start()

    def finish(self):
        """Arrête la surveillance ; une dernière sonde voit un blocage posé en toute fin de test."""
        self._halt.set()
        if self._thread:
            self._thread.join()   # borné : une sonde dure au plus quelques délais de socket
        if self.stopped.is_set():
            return
        last = [self.probe() for _ in range(STRIKES)]
        for cls, _, ms in last:
            if not self.observe(cls, ms):
                return
        for _ in range(2):
            if not self.check_session():
                return

    @property
    def conclusive(self):
        return self.state in ("reached", "filtered", "auth-required")

    def report(self, **extra):
        after = int(statistics.median(self.times)) if self.times else None
        out = {"state": self.state, "reason": self.reason, "pace": self.pace_kind, "rate": self.rate,
               "slowdowns": self.slowdowns, "probes": self.probes, "refused": self.refused,
               "baseline_ms": self.baseline_ms, "during_ms": after, "last_status": self.last_status}
        if self.session:
            out["session"] = {"during": bool(self.session.get("probe")), "checks": self.session_checks}
        out.update(extra)
        return out
