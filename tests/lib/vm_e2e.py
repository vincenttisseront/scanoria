#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Parcours de bout en bout sur une appliance installée (docs/TESTING.md § 4).

Lancé par iso-boot-test.sh (ISO_BOOT_HOOK=.github/scripts/vm-e2e.sh) pendant
que la machine virtuelle tourne, par la seule API de la console, comme un
administrateur :
  1. (VM_E2E_UPDATE=répertoire du lot signé) mise à jour par téléversement
     manuel du lot (release.json, SHA256SUMS, SHA256SUMS.sig, archive), puis
     attente de la nouvelle version sur /api/health ;
  2. catalogue rafraîchi, modules installés (banc d'essai F12 compris) ;
  3. projet « archive » créé avec le dépôt témoin Python (tests/temoins/),
     analyse lancée, attendue jusqu'à la fin ;
  4. chaque module installé a tourné (statut ok) et trouvé les règles
     attendues du témoin ; aucune erreur interne du runner (EROFS de la 1.0.7).

Le certificat de la console est épinglé à la première connexion (AC interne
de l'appliance, contrôlée par scanoria-selftest). Le mot de passe arrive par
l'environnement (VM_E2E_ADMIN_PASSWORD), jamais par l'argv ni le journal.
Variables : VM_E2E_FQDN, VM_E2E_PORT, VM_E2E_MODULES (liste séparée par des
virgules), VM_E2E_WORK (répertoire de travail), VM_E2E_EXPECT_VERSION.
"""

import http.client
import io
import json
import os
import socket
import ssl
import sys
import tarfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import temoins  # noqa: E402

FQDN = os.environ.get("VM_E2E_FQDN", "analyse.exemple.test")
PORT = int(os.environ.get("VM_E2E_PORT", "8443"))
WORK = os.environ.get("VM_E2E_WORK", "/tmp")
DEFAULT_MODULES = "gitleaks,osv-scanner,trivy,bandit,shellcheck"
WITNESS = "python"


def log(msg):
    print("vm-e2e: " + msg, flush=True)


class Fail(Exception):
    pass


class Console:
    def __init__(self):
        self.cookie = None
        self.csrf = None
        pem = ssl.get_server_certificate(("127.0.0.1", PORT))
        self.ctx = ssl.create_default_context(cadata=pem)
        # Certificat présenté épinglé (feuille de l'AC interne, sans sa racine).
        self.ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

    def _conn(self, timeout):
        ctx = self.ctx

        class Conn(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.create_connection(("127.0.0.1", PORT), timeout)
                self.sock = ctx.wrap_socket(sock, server_hostname=FQDN)
        return Conn(FQDN, PORT, timeout=timeout)

    def call(self, method, path, body=None, raw=None, timeout=120, expect=(200, 201, 202)):
        headers = {"Accept": "application/json", "X-Real-IP": "192.0.2.2"}
        data = None
        if raw is not None:
            data = raw
            headers["Content-Type"] = "application/octet-stream"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            headers["x-csrf-token"] = self.csrf
        c = self._conn(timeout)
        try:
            c.request(method, path, body=data, headers=headers)
            r = c.getresponse()
            text = r.read().decode("utf-8", "replace")
            setc = r.getheader("Set-Cookie")
        finally:
            c.close()
        try:
            obj = json.loads(text) if text else {}
        except ValueError:
            obj = {"raw": text[:300]}
        if r.status not in expect:
            raise Fail("%s %s → HTTP %d : %s" % (method, path, r.status, json.dumps(obj)[:600]))
        return obj, setc

    def login(self, password):
        obj, setc = self.call("POST", "/api/auth/login", {"username": "admin", "password": password})
        if not setc:
            raise Fail("connexion : aucun cookie de session")
        self.cookie = setc.split(";")[0]
        self.csrf = obj["csrf"]

    def health(self):
        try:
            obj, _ = self.call("GET", "/api/health", timeout=15)
            return obj
        except (Fail, OSError, ssl.SSLError, http.client.HTTPException):
            return None


def wait_request(con, rid, label, timeout):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        obj, _ = con.call("GET", "/api/requests/%s" % rid)
        st = obj.get("status")
        if st != last:
            log("%s : %s%s" % (label, st, " (%s)" % obj["step"] if obj.get("step") else ""))
            last = st
        if st == "ok":
            return obj
        if st in ("error", "rejected", "lost"):
            # Ligne de helper_requests : code, message et sortie (1.4.1 : le diagnostic
            # lisait result/error, absents, et n'affichait que « null »).
            why = {k: obj.get(k) for k in ("code", "message", "output") if obj.get(k) is not None}
            raise Fail("%s : demande %s en %s : %s" % (label, rid, st, json.dumps(why, ensure_ascii=False)[:800]))
        time.sleep(10)
    raise Fail("%s : demande %s non terminée en %d s" % (label, rid, timeout))


def update(con, password, bundle_dir, version):
    up, _ = con.call("POST", "/api/system/updates/uploads", {})
    uid = up["upload_id"]
    names = ["release.json", "SHA256SUMS", "SHA256SUMS.sig", "scanoria-%s.tar.zst" % version]
    for name in names:
        with open(os.path.join(bundle_dir, name), "rb") as f:
            con.call("PUT", "/api/system/updates/uploads/%s/%s" % (uid, name), raw=f.read(), timeout=600)
    log("lot %s téléversé" % version)
    req, _ = con.call("POST", "/api/system/updates/apply", {"source": "upload", "upload_id": uid})
    # La console redémarre pendant la mise à jour : la demande se suit par /api/health.
    deadline = time.time() + 1800
    while time.time() < deadline:
        h = con.health()
        if h and h.get("version") == version and h.get("status") == "ok":
            log("console en %s" % version)
            break
        time.sleep(15)
    else:
        raise Fail("mise à jour : /api/health ne rend pas la version %s" % version)
    con.login(password)
    # La demande reste « running » après le redémarrage : la version installée la
    # termine après sa surveillance de santé (retour automatique, 1.1.1).
    wait_request(con, req["request_id"], "mise à jour", 1800)


def install_modules(con, mods):
    req, _ = con.call("POST", "/api/catalog/refresh", {})
    wait_request(con, req["request_id"], "catalogue", 900)
    body = {"modules": [{"id": m} for m in mods], "accept_licenses": []}
    plan, _ = con.call("POST", "/api/catalog/plan", {"modules": body["modules"]})
    body["accept_licenses"] = plan.get("licenses_to_accept") or []
    req, _ = con.call("POST", "/api/catalog/install", body)
    wait_request(con, req["request_id"], "installation de %s" % ",".join(mods), 3600)


def witness_archive():
    src = os.path.join(WORK, "temoin-" + WITNESS)
    temoins.materialize(WITNESS, src, git=False)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(src, arcname=".")
    return buf.getvalue()


def scan_witness(con, mods):
    up, _ = con.call("PUT", "/api/projects/uploads", raw=witness_archive())
    proj, _ = con.call("POST", "/api/projects", {"source": "archive", "upload_id": up["upload_id"], "name": "Témoin Python"})
    pid = proj["project"]["id"]
    scan, _ = con.call("POST", "/api/projects/%s/scans" % pid, {"ref": "archive"})
    sid = scan.get("scan_id") or scan.get("id") or (scan.get("scan") or {}).get("id")
    if not sid:
        raise Fail("analyse : identifiant absent de %s" % json.dumps(scan)[:300])
    deadline = time.time() + 3600
    last = None
    while time.time() < deadline:
        s, _ = con.call("GET", "/api/scans/%s" % sid)
        if s.get("status") != last:
            log("analyse : %s" % s.get("status"))
            last = s.get("status")
        if s.get("status") in ("done", "error", "cancelled"):
            break
        time.sleep(15)
    else:
        raise Fail("analyse non terminée en 1 h")
    with open(os.path.join(WORK, "scan.json"), "w", encoding="utf-8") as f:
        json.dump(s, f, indent=2)
    problems = []
    if s.get("status") != "done":
        problems.append("analyse en %s (%s)" % (s.get("status"), s.get("error_code") or s.get("error") or ""))
    by_mod = {m["module_id"]: m for m in s.get("modules") or []}
    for m in sorted(by_mod.values(), key=lambda x: x["module_id"]):
        log("  %-12s %-14s %s résultat(s) %s" % (m["module_id"], m["status"], m.get("results_count"), m.get("error_class") or ""))
    found = {}
    offset = 0
    while True:
        page, _ = con.call("GET", "/api/findings?scan_id=%s&limit=200&offset=%d" % (sid, offset))
        items = page.get("items") or []
        for it in items:
            keys = found.setdefault(it["tool"], set())
            keys.add(it.get("rule_id"))
            keys.update(it.get("vuln_ids") or [])
        if len(items) < 200:
            break
        offset += 200
    for tool in sorted(found):
        # Relevé des règles par outil (comme b57-live), pour comprendre un écart sans relancer.
        log("  relevé %s : %s" % (tool, ", ".join(sorted(str(k) for k in found[tool] if k))[:600]))
    spec = temoins.load_yaml(os.path.join(temoins.TEMOINS, WITNESS, "attendus.yaml"))["modules"]
    for mid in mods:
        m = by_mod.get(mid)
        if not m:
            problems.append("%s absent de l'analyse" % mid)
            continue
        if m["status"] != "ok":
            problems.append("%s en %s (%s)" % (mid, m["status"], m.get("error_class") or "-"))
            continue
        e = spec.get(mid) or {}
        for x in e.get("expect") or []:
            rule = x["rule"]
            # La console range la règle telle que l'outil la nomme, parfois sans le préfixe du module.
            short = rule.split("/", 1)[-1]
            if not ({rule, short} & found.get(mid, set())):
                problems.append("%s : règle %s attendue, absente des résultats" % (mid, rule))
    if problems:
        raise Fail("analyse du témoin : " + " ; ".join(problems))
    log("analyse du témoin conforme (%d modules)" % len(mods))


def main():
    password = os.environ.pop("VM_E2E_ADMIN_PASSWORD", "")
    if not password:
        raise Fail("VM_E2E_ADMIN_PASSWORD absent")
    mods = [m for m in os.environ.get("VM_E2E_MODULES", DEFAULT_MODULES).split(",") if m]
    con = Console()
    con.login(password)
    log("connecté à la console (%s)" % (con.health() or {}).get("version"))
    bundle = os.environ.get("VM_E2E_UPDATE", "")
    if bundle:
        update(con, password, bundle, os.environ["VM_E2E_EXPECT_VERSION"])
    want = os.environ.get("VM_E2E_EXPECT_VERSION")
    got = (con.health() or {}).get("version")
    if want and got != want:
        raise Fail("version %s ≠ %s" % (got, want))
    install_modules(con, mods)
    scan_witness(con, mods)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Fail as e:
        print("::error::vm-e2e: %s" % e, flush=True)
        sys.exit(1)
