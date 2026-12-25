# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Client du navigateur confiné (1.1, contrat 60), pour les agents DAST par IA.

Le courtier (scan-tools/browser/broker.cjs) tourne dans un conteneur
compagnon relié à la seule cible ; l'agent n'a que le relais IA. Ce client
lui parle par la socket Unix SCANORIA_BROWSER_SOCKET : une requête JSON par
ligne, une réponse JSON par ligne. Le vocabulaire est fermé (ACTIONS) : un
nom d'action inconnu est refusé ici avant d'être envoyé, puis par le courtier.
"""

import json
import os
import socket

ACTIONS = ("status", "goto", "back", "read", "click", "fill", "select", "press", "requests", "http", "session")
DEFAULT_SOCKET = "/run/scanoria-browser/broker.sock"
MAX_REPLY = 512 * 1024


class BrowserError(Exception):
    """Action refusée ou en échec dans le navigateur (message court, déjà masqué par le courtier)."""


class Unavailable(Exception):
    """Courtier injoignable : le module se termine « skipped » (code 3), jamais en résultat vide."""


class Browser:
    def __init__(self, path=None, timeout=60):
        self.path = path or os.environ.get("SCANORIA_BROWSER_SOCKET") or DEFAULT_SOCKET
        self.timeout = timeout
        self.sock = None
        self.buf = b""

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
        except OSError as e:
            s.close()
            raise Unavailable("browser broker unreachable: %s" % type(e).__name__)
        self.sock = s

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def call(self, action, **args):
        if action not in ACTIONS:
            raise BrowserError("unknown action")
        if self.sock is None:
            self.connect()
        req = dict(args, action=action)
        try:
            self.sock.sendall(json.dumps(req, separators=(",", ":")).encode("utf-8") + b"\n")
            line = self._line()
        except (OSError, socket.timeout) as e:
            self.close()
            raise Unavailable("browser broker connection lost: %s" % type(e).__name__)
        try:
            res = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise Unavailable("browser broker sent an invalid reply")
        if not isinstance(res, dict):
            raise Unavailable("browser broker sent an invalid reply")
        if res.get("ok") is not True:
            raise BrowserError(str(res.get("error") or "action failed")[:300])
        return res

    def _line(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise OSError("closed")
            self.buf += chunk
            if len(self.buf) > MAX_REPLY:
                raise OSError("reply too large")
        line, _, self.buf = self.buf.partition(b"\n")
        return line
