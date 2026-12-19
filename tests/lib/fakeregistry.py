#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Faux registres de paquets en HTTPS pour tests/b22-package-dates.sh.

  fakeregistry.py serve CERT KEY PORTFILE LOGFILE

Un seul serveur, un préfixe par écosystème (SCANORIA_TEST_PKGDATES_BASE) :
/npm, /pypi, /cargo, /golang, /maven, /gem, /nuget, /composer. Réponses
normales pour les paquets « bon », piégées pour les autres :
- npm « geant » : document plus grand que la limite ;
- npm « casse » : JSON invalide ;
- npm « ailleurs » : redirection 302 vers un autre hôte ;
- npm « lent » : réponse après le délai ;
- npm « datebizarre » : date mal formée ;
- npm « surcharge » : 429 (erreur passagère, jamais mise en cache).
Signaux des registres (W9, tests/b66-veille-registres.sh) : versions retirées,
dépréciées, éditeur npm changé, provenance perdue, projet PyPI archivé ou en
quarantaine (/pypi-simple, 503 pour « instable »), dépôts GitHub archivés (/github, 403 = débit
épuisé) ; flux Atom des releases (/relnotes, W10) : flux normal, DOCTYPE,
XML cassé, UTF-16 (déclaration cachée), redirection, absent.
Dernière version stable (1.3.8, tests/b67-paquets-obsoletes.sh) : « bon » dans
chaque écosystème a une version plus récente ; npm « avance » n'a qu'une
préversion comme « latest », Go « pseudo » une pseudo-version.
Chaque chemin demandé est ajouté à LOGFILE.
"""

import http.server
import json
import ssl
import sys
import time
import urllib.parse

DATE = "2026-11-20T08:00:00.000Z"
ATT = {"url": "https://registry.npmjs.org/-/npm/v1/attestations/x", "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}


def npm_signals(name):
    """Documents npm des cas W9 (None si le nom n'en est pas un)."""
    if name == "retire":
        return {"name": name, "time": {"1.0.0": DATE, "2.0.0": "2026-11-23T10:00:00Z"},
                "versions": {"2.0.0": {"_npmUser": {"name": "alice"}}}}
    if name == "deprecie":
        return {"name": name, "time": {"1.0.0": DATE},
                "versions": {"1.0.0": {"deprecated": "utilisez\u0007 autre-paquet", "_npmUser": {"name": "alice"}}}}
    if name == "repris":
        return {"name": name, "repository": {"type": "git", "url": "git+https://github.com/Exemple/Repris.git"},
                "time": {"0.9.0": "2026-10-01T00:00:00Z", "0.9.1": "2026-10-15T00:00:00Z", "1.0.0": DATE},
                "versions": {"0.9.0": {"_npmUser": {"name": "alice"}, "dist": {"attestations": ATT}},
                             "0.9.1": {"_npmUser": {"name": "bob"}, "dist": {"attestations": ATT}},
                             "1.0.0": {"_npmUser": {"name": "mallory"}, "dist": {}}}}
    if name == "confiance":
        return {"name": name, "repository": "github:exemple/bon",
                "time": {"0.9.0": "2026-10-01T00:00:00Z", "1.0.0": DATE},
                "versions": {"0.9.0": {"_npmUser": {"name": "alice"}},
                             "1.0.0": {"_npmUser": {"name": "GitHub Actions", "trustedPublisher": {"id": "github"}},
                                       "dist": {"attestations": ATT}}}}
    if name == "limite":
        return {"name": name, "repository": "https://github.com/exemple/limite", "time": {"1.0.0": DATE},
                "versions": {"1.0.0": {"_npmUser": {"name": "alice"}}}}
    if name == "hostile":
        return {"name": name, "time": {"1.0.0": DATE}, "repository": ["pas", "une", "url"],
                "versions": {"1.0.0": {"_npmUser": "pas un objet", "deprecated": 42, "dist": "x"}}}
    if name == "bizarre":
        return {"name": name, "time": [1, 2], "versions": "pas un objet"}
    return None


FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xml:lang="en-US">
  <id>tag:github.com,2008:https://github.com/exemple/repris/releases</id>
  <title>Release notes from repris</title>
  <updated>2026-12-01T10:00:00Z</updated>
  <entry>
    <id>tag:github.com,2008:Repository/1/v1.1.0</id>
    <updated>2026-12-01T10:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/exemple/repris/releases/tag/v1.1.0"/>
    <title>v1.1.0
      : correctif</title>
    <content type="html">&lt;h2&gt;Security&lt;/h2&gt;&lt;p&gt;Fix a prototype pollution (CVE-2026-0001) &amp;amp; XSS&lt;/p&gt;&lt;script&gt;alert(1)&lt;/script&gt;</content>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1/v1.0.1</id>
    <updated>2026-11-25T10:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/exemple/repris/releases/tag/v1.0.1"/>
    <title>v1.0.1</title>
    <content type="html">&lt;p&gt;Docs only.&lt;/p&gt;</content>
  </entry>
  <entry>
    <updated>2026-11-26T10:00:00Z</updated>
    <link rel="alternate" href="https://github.com/autre/depot/releases/tag/v9"/>
    <title>Ailleurs</title>
  </entry>
  <entry>
    <updated>hier</updated>
    <link rel="alternate" href="https://github.com/exemple/repris/releases/tag/v0.1"/>
    <title>Date invalide</title>
  </entry>
</feed>
"""


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json", headers=()):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with open(self.server.logfile, "a") as f:
            f.write(self.path + "\n")
        path = urllib.parse.unquote(self.path)
        if path.startswith("/npm/"):
            name = path[len("/npm/"):]
            doc = npm_signals(name)
            if doc is not None:
                return self.send(200, doc)
            if name == "geant":
                return self.send(200, b"{" + b" " * (33 << 20) + b"}")
            if name == "casse":
                return self.send(200, b"{pas du json")
            if name == "ailleurs":
                return self.send(302, b"", headers=[("Location", "https://192.0.2.1/npm/bon")])
            if name == "lent":
                time.sleep(25)
                return self.send(200, {"time": {"1.0.0": DATE}})
            if name == "surcharge":
                return self.send(429, {"error": "too many requests"})
            if name == "datebizarre":
                return self.send(200, {"time": {"1.0.0": "hier soir"}})
            if name in ("bon", "@exemple/outil"):
                return self.send(200, {"name": name, "dist-tags": {"latest": "2.0.0", "next": "3.0.0-rc.1"},
                                       "time": {"1.0.0": DATE, "2.0.0": "2026-11-23T10:00:00Z"}})
            if name == "avance":
                return self.send(200, {"name": name, "dist-tags": {"latest": "3.0.0-beta.1"}, "time": {"1.0.0": DATE}})
            if name == "repli":
                return self.send(200, {"name": name, "dist-tags": {"latest": "3.0.0-rc.1"},
                                       "time": {"1.0.0": DATE, "2.10.0": "2026-11-30T00:00:00Z", "2.9.0": "2026-12-01T00:00:00Z"},
                                       "versions": {"1.0.0": {}, "2.9.0": {}, "2.10.0": {}, "3.0.0-rc.1": {}}})
            return self.send(404, {"error": "not found"})
        if path == "/pypi/pypi/bon/1.0.0/json":
            return self.send(200, {"urls": [{"upload_time_iso_8601": "2026-11-21T09:00:00.123456Z"},
                                            {"upload_time_iso_8601": "2026-11-22T09:00:00Z"}]})
        if path == "/cargo/api/v1/crates/bon/1.0.0":
            return self.send(200, {"version": {"num": "1.0.0", "created_at": "2026-11-19T07:00:00.5+00:00"}})
        if path == "/golang/github.com/!exemple/bon/@v/v1.0.0.info":
            return self.send(200, {"Version": "v1.0.0", "Time": "2026-11-18T06:00:00Z"})
        if path.startswith("/maven/solrsearch/select"):
            if "v%3A" in self.path or 'v:"' in path:
                return self.send(200, {"response": {"docs": [{"g": "org.exemple", "a": "bon", "v": "1.0.0", "timestamp": 1763625600000}]}})
            return self.send(200, {"response": {"docs": [{"g": "org.exemple", "a": "bon", "latestVersion": "3.1.0", "timestamp": 1764835200000}]}})
        if path == "/gem/api/v1/versions/bon.json":
            return self.send(200, [{"number": "2.0.0.rc1", "platform": "ruby", "prerelease": True, "created_at": "2026-12-01T05:00:00Z"},
                                   {"number": "1.1.0", "platform": "java", "created_at": "2026-11-30T05:00:00Z"},
                                   {"number": "1.0.1", "platform": "ruby", "created_at": "2026-11-28T05:00:00Z"},
                                   {"number": "1.0.0", "platform": "ruby", "created_at": "2026-11-17T05:00:00.000Z"}])
        if path == "/nuget/v3/registration5-semver1/bon/1.0.0.json":
            return self.send(200, {"published": "2026-11-16T04:00:00+00:00"})
        if path == "/composer/p2/exemple/bon.json":
            return self.send(200, {"packages": {"exemple/bon": [{"version": "v2.0.0-RC1", "time": "2026-12-02T03:00:00+00:00"},
                                                                {"version": "v1.2.0", "time": "2026-12-01T03:00:00+00:00"},
                                                                {"version": "v1.0.0", "time": "2026-11-15T03:00:00+00:00"}]}})
        # --- 1.3.8 : dernière version stable ---
        if path == "/pypi/pypi/bon/json":
            return self.send(200, {"info": {"version": "1.4.0"}, "urls": [{"upload_time_iso_8601": "2026-12-03T09:00:00Z"}]})
        if path == "/cargo/api/v1/crates/bon":
            return self.send(200, {"crate": {"max_stable_version": "1.2.0", "newest_version": "2.0.0-alpha.1"},
                                   "versions": [{"num": "2.0.0-alpha.1", "created_at": "2026-12-05T00:00:00Z"},
                                                {"num": "1.2.0", "created_at": "2026-12-04T00:00:00Z"}]})
        if path == "/golang/github.com/!exemple/bon/@latest":
            return self.send(200, {"Version": "v1.3.0", "Time": "2026-12-02T06:00:00Z"})
        if path == "/golang/github.com/!exemple/pseudo/@latest":
            return self.send(200, {"Version": "v0.0.0-20261201000000-abcdef012345", "Time": "2026-12-01T00:00:00Z"})
        if path == "/nuget/v3-flatcontainer/bon/index.json":
            return self.send(200, {"versions": ["1.0.0", "1.5.0", "2.0.0-preview1"]})
        # --- W9 : signaux des registres ---
        if path == "/pypi/pypi/retire/1.0.0/json":
            return self.send(200, {"info": {"yanked": True, "yanked_reason": "faille corrigée en 1.0.1",
                                            "project_urls": {"Homepage": "https://exemple.test", "Source": "https://github.com/exemple/retire"}},
                                   "urls": [{"upload_time_iso_8601": "2026-11-21T09:00:00Z", "yanked": True}]})
        if path == "/pypi/pypi/instable/1.0.0/json":
            return self.send(200, {"urls": [{"upload_time_iso_8601": "2026-11-21T09:00:00Z"}]})
        if path == "/pypi-simple/simple/instable/":
            return self.send(503, {"message": "indisponible"})
        if path == "/pypi-simple/simple/bon/":
            return self.send(200, {"name": "bon", "project-status": {"status": "active"}, "files": []})
        if path == "/pypi-simple/simple/retire/":
            return self.send(200, {"name": "retire", "project-status": {"status": "archived"}, "files": []})
        if path == "/pypi-simple/simple/quarantaine/":
            return self.send(200, {"name": "quarantaine", "project-status": {"status": "quarantined"}, "files": []})
        if path == "/cargo/api/v1/crates/retire/1.0.0":
            return self.send(200, {"version": {"num": "1.0.0", "created_at": "2026-11-19T07:00:00Z", "yanked": True,
                                               "yank_message": "build cassé", "repository": "https://github.com/exemple/retire-rs"}})
        if path == "/nuget/v3/registration5-semver1/retire/1.0.0.json":
            return self.send(200, {"published": "2026-11-16T04:00:00+00:00", "listed": False})
        if path == "/composer/p2/exemple/abandonne.json":
            return self.send(200, {"packages": {"exemple/abandonne": [{"version": "1.0.0", "time": "2026-11-15T03:00:00+00:00",
                                                                       "abandoned": "exemple/nouveau",
                                                                       "source": {"url": "https://github.com/exemple/abandonne.git"}}]}})
        if path == "/github/repos/exemple/repris":
            return self.send(200, {"full_name": "exemple/repris", "archived": True})
        if path in ("/github/repos/exemple/bon", "/github/repos/exemple/retire", "/github/repos/exemple/retire-rs"):
            return self.send(200, {"archived": False})
        if path == "/github/repos/exemple/limite":
            return self.send(403, {"message": "API rate limit exceeded"})
        # --- W10 : flux Atom des releases ---
        if path == "/relnotes/exemple/repris/releases.atom":
            return self.send(200, FEED.encode(), ctype="application/atom+xml")
        if path == "/relnotes/exemple/doctype/releases.atom":
            return self.send(200, b'<?xml version="1.0"?><!DOCTYPE feed [<!ENTITY a "aaaa">]><feed xmlns="http://www.w3.org/2005/Atom">&a;</feed>',
                             ctype="application/atom+xml")
        if path == "/relnotes/exemple/casse/releases.atom":
            return self.send(200, b"<feed xmlns='http://www.w3.org/2005/Atom'><entry>", ctype="application/atom+xml")
        if path == "/relnotes/exemple/redirige/releases.atom":
            return self.send(302, b"", headers=[("Location", "https://192.0.2.1/x.atom")])
        if path == "/relnotes/exemple/utf16/releases.atom":
            body = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE f [<!ENTITY x "y">]><feed xmlns="http://www.w3.org/2005/Atom"/>'
            return self.send(200, b"\xff\xfe" + body.encode("utf-16-le"), ctype="application/atom+xml")
        if path == "/relnotes/exemple/rss/releases.atom":
            return self.send(200, b"<rss><channel/></rss>", ctype="application/atom+xml")
        return self.send(404, {"error": "not found"})


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass                                  # client qui coupe (taille dépassée, délai) : attendu


def main():
    _, cmd, cert, key, portfile, logfile = sys.argv
    assert cmd == "serve"
    srv = Server(("127.0.0.1", 0), H)
    srv.logfile = logfile
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    with open(portfile, "w") as f:
        f.write(str(srv.server_address[1]))
    srv.serve_forever()


if __name__ == "__main__":
    main()
