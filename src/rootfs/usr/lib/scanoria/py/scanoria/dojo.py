# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Mise en service automatique de DefectDojo (0.10, chantier B, principe 8).

Appelé par provision.run après la santé du service (installation, réactivation,
mise à jour, restauration), sur le port local publié par le moteur (nginx de
l'amont, devant uwsgi) :
  - le compte « admin » est créé par l'initialisation de l'amont avec le secret
    admin-password du module (DD_ADMIN_PASSWORD, fichier root 0600, jamais
    affiché, jamais en base) ; on vérifie ici qu'il ouvre bien une session ;
  - le jeton d'API de ce compte (api-token-auth, jeton statique de l'amont)
    sert à l'export des analyses. Il est chiffré avec la clé de la console
    (seal.mjs, même format que credentials, contrat 2) puis rangé en base :
    credentials « dojo-token », identifiant dans appliance_settings
    « defectdojo.credential_id ». La console ne voit jamais le mot de passe.
reset_admin : nouveau mot de passe admin (demande reset-service-admin), posé
par le shell Django du conteneur uwsgi (l'API de l'amont ne permet pas de le
changer) ; le script passe par l'entrée standard, jamais par la ligne de
commande. Le jeton d'API ne change pas.
forget : désinstallation sans conservation des données, le jeton est retiré.
"""

import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import common
from .common import Fail

ADMIN = "admin"
ADMIN_FILE = "admin-password"
SETTING = "defectdojo.credential_id"
CRED_KIND = "dojo-token"
UWSGI_CONTAINER = "scanoria-mod-defectdojo_uwsgi"
HTTP_TIMEOUT = 30
MAX_RESPONSE = 1 << 20
TOKEN_RE = re.compile(r"[0-9a-f]{40}\Z")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
B64_RE = re.compile(r"[A-Za-z0-9+/]{40,4000}={0,2}\Z")
SEAL = os.path.join(common.LIB_DIR, "dojo", "seal.mjs")
SECRET_KEY = common.VARLIB + "/console/secret.key"
E_UNAVAILABLE, E_ADMIN, E_API = "E_DOJO_UNAVAILABLE", "E_DOJO_ADMIN", "E_DOJO_API"


class Http:
    """Client minimal de l'API DefectDojo sur la boucle locale (aucun mandataire)."""

    def __init__(self, port):
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise Fail("E_INVALID_PARAM", "invalid service port")
        # Boucle locale seulement (port publié sur 127.0.0.1) : le proxy TLS n'est pas sur ce chemin.
        self.base = urllib.parse.urlunsplit(("http", "127.0.0.1:%d" % port, "/", "", ""))
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, method, path, body=None, token=None):
        """(code HTTP, JSON ou None)."""
        headers = {"Accept": "application/json", "X-Forwarded-Proto": "https"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Token " + token
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=HTTP_TIMEOUT) as r:
                code, raw = r.status, r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read(65536)
        except (urllib.error.URLError, OSError):
            return 0, None
        if not raw or len(raw) > MAX_RESPONSE:
            return code, None
        try:
            return code, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return code, None


def _provision():
    from . import provision
    return provision


def wait_up(http, deadline):
    """Attend que l'application réponde derrière le nginx de l'amont (migrations comprises)."""
    while True:
        code, _ = http.call("GET", "uwsgi_health")
        if code == 200:
            return
        if time.monotonic() > deadline:
            raise Fail(E_UNAVAILABLE, "DefectDojo did not answer in time")
        _provision()._sleep(5)


def api_token(http, password):
    """Jeton d'API de l'administrateur, ou None si le mot de passe ne vaut pas."""
    code, v = http.call("POST", "api/v2/api-token-auth/", body={"username": ADMIN, "password": password})
    if code == 200 and isinstance(v, dict) and isinstance(v.get("token"), str) and TOKEN_RE.match(v["token"]):
        return v["token"]
    if code in (400, 401, 403):
        return None
    raise Fail(E_API, "DefectDojo API api-token-auth failed (HTTP %d)" % code)


def token_valid(http, token):
    code, v = http.call("GET", "api/v2/users/?limit=1", token=token)
    return code == 200 and isinstance(v, dict)


# --------------------------------------------------------------------------
# Jeton chiffré pour la console (credentials « dojo-token »)
# --------------------------------------------------------------------------

def _psql(script, timeout=60, limit=64 << 10):
    r = common.run("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q",
                               "-v", "ON_ERROR_STOP=1", "-d", "scanoria"],
                   input=script.encode("utf-8"), timeout=timeout, stdout_limit=limit)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "cannot update the console database")
    return (r.text or "").strip()


CURRENT_SQL = r"""\set setting '%s'
SELECT c.id FROM appliance_settings s JOIN credentials c ON c.id::text = s.value #>> '{}'
 WHERE s.key = :'setting' AND c.kind = 'dojo-token';
"""

STORE_SQL = r"""\set cid '%s'
\set enc '%s'
\set hint '%s'
\set setting '%s'
BEGIN;
INSERT INTO credentials (id, kind, secret_enc, hint) VALUES (:'cid'::uuid, 'dojo-token', decode(:'enc', 'base64'), :'hint')
  ON CONFLICT (id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, hint = EXCLUDED.hint, rotated_at = now()
  WHERE credentials.kind = 'dojo-token';
INSERT INTO appliance_settings (key, value) VALUES (:'setting', to_jsonb(:'cid'::text))
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
COMMIT;
"""

FORGET_SQL = r"""\set setting '%s'
BEGIN;
DELETE FROM credentials WHERE kind = 'dojo-token' AND id::text IN
  (SELECT value #>> '{}' FROM appliance_settings WHERE key = :'setting');
DELETE FROM appliance_settings WHERE key = :'setting';
COMMIT;
"""


def seal(token, cid, timeout=30):
    if not TOKEN_RE.match(token or "") or not UUID_RE.match(cid or ""):
        raise Fail("E_INVALID_PARAM", "invalid token or credential id")
    r = common.run("node", [SEAL, SECRET_KEY, cid], input=token.encode("ascii"), timeout=timeout, stdout_limit=8192)
    out = r.stdout.decode("ascii", "replace").strip() if r.returncode == 0 and r.stdout else ""
    if not B64_RE.match(out):
        raise Fail("E_DOJO_TOKEN", "the DefectDojo token cannot be sealed for the console")
    return out


def store_token(token, timeout=60):
    """Range le jeton chiffré pour la console ; même identifiant d'une mise en service à l'autre."""
    cur = _psql(CURRENT_SQL % SETTING, timeout)
    cid = cur if UUID_RE.match(cur) else str(uuid.uuid4())
    enc = seal(token, cid)
    _psql(STORE_SQL % (cid, enc, "…" + token[-4:], SETTING), timeout)
    return cid


def forget(m=None):
    """Désinstallation sans conservation : le jeton chiffré quitte la base de la console."""
    try:
        _psql(FORGET_SQL % SETTING)
    except Fail:
        common.log("defectdojo: token not removed from the console database")


# --------------------------------------------------------------------------
# Mise en service et réinitialisation
# --------------------------------------------------------------------------

def provision(m, info):
    p = _provision()
    info = info or {}
    http = Http(info.get("host_port"))
    sdir = p.secrets_dir(m["id"], info)
    wait_up(http, p._deadline(info))
    path = os.path.join(sdir, ADMIN_FILE)
    token = None
    for file in (path, path + ".new"):
        cand = p.read_secret(file, p.PASSWORD_RE)
        token = api_token(http, cand) if cand else None
        if token:
            if file != path:  # réinitialisation interrompue après le changement : on termine
                os.replace(file, path)
            break
    if not token:
        raise Fail(E_ADMIN, "the DefectDojo admin password is unknown to the appliance: reset it")
    if not token_valid(http, token):
        raise Fail(E_API, "the DefectDojo API token is refused")
    stored = True
    try:
        store_token(token, min(60, max(5, int(info.get("timeout") or 60))))
    except Fail as f:
        # Le service reste utilisable ; l'export attend la prochaine mise en service.
        stored = False
        common.log("provision: DefectDojo token not stored for the console (%s)" % f.code)
    common.log("provision: DefectDojo ready (phase %s%s)" % (info.get("phase", "?"), "" if stored else ", export unavailable"))
    return {"token_stored": stored, "admin_known": True}


def new_password():
    return "Dd#" + secrets.token_hex(16) + "-" + secrets.token_urlsafe(12).replace("-", "x").replace("_", "y") + "9a"


SET_PASSWORD_PY = """from django.contrib.auth import get_user_model
u = get_user_model().objects.get(username=%r)
u.set_password(%r)
u.save()
print("scanoria-ok")
"""


def reset_admin(http, sdir, deadline):
    """Nouveau mot de passe admin ; renvoie la valeur (déposée une fois par l'appelant)."""
    p = _provision()
    wait_up(http, deadline)
    path = os.path.join(sdir, ADMIN_FILE)
    cur = p.read_secret(path, p.PASSWORD_RE)
    if not cur or not api_token(http, cur):
        raise Fail(E_ADMIN, "the current DefectDojo admin password is unknown to the appliance")
    pw = new_password()
    if not p.PASSWORD_RE.match(pw):
        raise Fail("E_INTERNAL", "generated password has an unexpected form")
    pending = path + ".new"
    p.write_secret(pending, pw)  # écrit avant le changement : jamais de mot de passe perdu
    left = max(30, int(deadline - time.monotonic()))
    r = common.run("podman", ["exec", "-i", UWSGI_CONTAINER, "python3", "manage.py", "shell"],
                   input=(SET_PASSWORD_PY % (ADMIN, pw)).encode("ascii"), timeout=min(left, 300), stdout_limit=64 << 10)
    if r.returncode != 0 or (not common.TEST_ROOT and b"scanoria-ok" not in (r.stdout or b"")):
        raise Fail(E_API, "the DefectDojo admin password cannot be changed")
    os.replace(pending, path)
    return pw
