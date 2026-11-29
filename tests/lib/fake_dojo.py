# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Faux DefectDojo pour tests/b47-registre.sh (boucle locale, sans réseau).

  python3 fake_dojo.py ETAT.json PORT.txt JOURNAL.jsonl

Reproduit les seuls points d'accès utilisés par la mise en service (dojo.py) :
santé derrière le nginx de l'amont, jeton d'API de l'administrateur
(api-token-auth, jeton statique de 40 caractères hexadécimaux) et contrôle du
jeton (users).

ETAT.json (relu à chaque requête) :
  up              false : uwsgi_health répond 502
  admin_password  mot de passe admin courant
  token           jeton d'API de l'administrateur (aléatoire)
  revoked         true : le jeton est refusé (401)
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE, PORT_FILE, LOG = sys.argv[1:4]


def load():
    with open(STATE) as f:
        return json.load(f)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj=None):
        data = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self, method):
        st = load()
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        with open(LOG, "a") as f:
            f.write(json.dumps({"m": method, "p": self.path, "proto": self.headers.get("X-Forwarded-Proto"),
                                "auth": (self.headers.get("Authorization") or "").split(" ")[0]}) + "\n")
        if self.path == "/uwsgi_health":
            return self.reply(200 if st.get("up", True) else 502)
        if self.path == "/api/v2/api-token-auth/" and method == "POST":
            try:
                body = json.loads(raw)
            except ValueError:
                return self.reply(400)
            if body.get("username") != "admin" or body.get("password") != st["admin_password"]:
                return self.reply(400, {"non_field_errors": ["Unable to log in with provided credentials."]})
            return self.reply(200, {"token": st["token"]})
        if self.path.startswith("/api/v2/users/"):
            if self.headers.get("Authorization") != "Token " + st["token"] or st.get("revoked"):
                return self.reply(401, {"detail": "Invalid token."})
            return self.reply(200, {"count": 1, "results": [{"id": 1, "username": "admin"}]})
        return self.reply(404)

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
with open(PORT_FILE + ".tmp", "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(PORT_FILE + ".tmp", PORT_FILE)
srv.serve_forever()
