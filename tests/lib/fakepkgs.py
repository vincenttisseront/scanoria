#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Faux registres npm et PyPI en HTTPS pour tests/b65-guarddog.sh.

  fakepkgs.py serve CERT KEY PORTFILE LOGFILE DIR

Sert les fichiers de DIR tels quels (chemin de la requête sous DIR), avec
« {BASE} » remplacé par l'adresse du serveur dans les fichiers JSON (.json ou json). Un chemin qui
contient « redirige » répond 302 vers un autre hôte. Chaque chemin demandé est
ajouté à LOGFILE.
"""

import http.server
import os
import ssl
import sys
import urllib.parse


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with open(self.server.logfile, "a") as f:
            f.write(self.path + "\n")
        path = urllib.parse.unquote(self.path.split("?", 1)[0])
        if "redirige" in path:
            self.send_response(302)
            self.send_header("Location", "https://192.0.2.1/x.tgz")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        full = os.path.realpath(os.path.join(self.server.root, path.lstrip("/")))
        if not full.startswith(self.server.root + os.sep) or not os.path.isfile(full):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with open(full, "rb") as f:
            data = f.read()
        if full.endswith((".json", "/json")):
            data = data.replace(b"{BASE}", ("https://127.0.0.1:%d" % self.server.server_address[1]).encode())
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


def main():
    _, cmd, cert, key, portfile, logfile, root = sys.argv
    assert cmd == "serve"
    srv = Server(("127.0.0.1", 0), H)
    srv.logfile, srv.root = logfile, os.path.realpath(root)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    with open(portfile, "w") as f:
        f.write(str(srv.server_address[1]))
    srv.serve_forever()


if __name__ == "__main__":
    main()
