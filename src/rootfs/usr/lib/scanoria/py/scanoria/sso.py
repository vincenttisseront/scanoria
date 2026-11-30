# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Connexion unique des modules « service » par le fournisseur OIDC de la console (1.0, chantier B, contrat 56).

Demande du helper :
  configure-service-sso {module_id}

Le helper ne fait confiance à rien dans la demande, qui ne porte que l'identifiant
du module. Il relit lui-même en base (psql en tant que postgres) :
  - le fournisseur OIDC actif (auth_providers, kind = oidc et enabled : au plus un,
    index unique de la migration 025) : émetteur, identifiant client, revendication
    des groupes et du nom, AC propre facultative, correspondance group_roles ;
  - le réglage voulu par la console (appliance_settings « sso.modules ») :
    {"<module>": {"enabled": bool, "client_id": str|null}}.
Puis il applique l'état voulu : connexion unique active si le réglage le demande
ET qu'un fournisseur OIDC est actif, sinon retour au seul compte local. Un
fournisseur retiré ou changé fait donc repasser le module en compte local à la
demande suivante (la console la dépose d'elle-même, sso/reconcile.ts), et le
retour est publié dans l'état (« reverted »), jamais en silence.

Modules :
  dependency-track  OIDC natif de l'API (propriétés alpine.oidc.*, variables
                    ALPINE_OIDC_*), client PUBLIC (code d'autorisation avec PKCE
                    dans le navigateur, aucun secret client) : le secret client
                    de la console n'est donc jamais lu ni déchiffré pour lui. Le
                    frontal embarqué (image « bundled ») lit /static/config.json :
                    l'appliance le sert elle-même depuis nginx (émetteur,
                    identifiant client, portée, flux « code »). Équipes : les
                    groupes OIDC de group_roles sont créés dans Dependency-Track
                    et rattachés à l'équipe « Administrators » (rôle admin de la
                    console) ou à l'équipe « Scanoria (lecture) » (VIEW_PORTFOLIO
                    et VIEW_VULNERABILITY seulement, pour operator et viewer) ;
                    synchronisation des équipes à chaque connexion.
  sonarqube         Community Build : ni OIDC natif, ni greffon OIDC maintenu
                    compatible ; SAML demande les métadonnées d'un fournisseur
                    SAML, l'en-tête HTTP un mandataire d'authentification. Non
                    branché : compte local (docs/MODULES.md § 13).
  defectdojo        Édition libre 3.5 : plus aucun SSO (réservé à l'édition Pro,
                    seul ModelBackend de Django). Non branché : compte local.

Réseau : l'API de Dependency-Track valide les jetons d'identité par la découverte
et les clés (JWKS) de l'émetteur ; sa sortie fermée (dtmirror, table
scanoria_svc_egress) reçoit une seule exception, vers les adresses de l'émetteur
résolues et épinglées par le helper (jamais bouclage, lien local ni appliance),
sur son seul port. Le conteneur résout le nom de l'émetteur vers ces adresses
(--add-host). Une AC propre du fournisseur entre dans son magasin Java.

Fichiers (root 0600, jamais de secret : Dependency-Track n'en a pas besoin) :
  /etc/scanoria/sso/<id>/env           EnvironmentFile ajouté à l'unité ;
  /etc/scanoria/sso/<id>/idp-ca.crt    AC propre du fournisseur (facultative) ;
  /etc/scanoria/sso/<id>/applied.json  état appliqué (adresses épinglées, groupes gérés) ;
  /etc/nginx/scanoria-sso/<id>.inc     emplacement /static/config.json (0644) ;
  /var/lib/scanoria/sso/status.json    état publié pour la console (0640, groupe scanoria).
Retour arrière : si le module ne redevient pas sain ou si l'émetteur n'est pas
joignable depuis le module, tout est remis comme avant et l'unité redémarrée.
Le compte administrateur local du module reste valable dans tous les cas
(secours, reset-service-admin inchangé).
"""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import time

from . import common
from .common import Fail

SSO_ETC = common.ETC + "/sso"
NGINX_DIR = common.p("/etc/nginx/scanoria-sso")
STATUS_FILE = common.VARLIB + "/sso/status.json"
SETTINGS_KEY = "sso.modules"
DT_ID = "dependency-track"
SUPPORTED = (DT_ID,)
# Raison affichée par la console pour un module sans connexion unique possible.
UNSUPPORTED = {"sonarqube": "community-no-oidc", "defectdojo": "pro-only"}
ADMIN_TEAM = "Administrators"
READ_TEAM = "Scanoria (lecture)"
READ_PERMISSIONS = ("VIEW_PORTFOLIO", "VIEW_VULNERABILITY")
ROLES = ("admin", "operator", "viewer")
MAX_GROUPS = 50
MAX_ADDRESSES = 16

MODULE_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,40}\Z")
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
# https://hôte[:port][/chemin] : ni identifiants, ni requête, ni fragment, ni « .. ».
ISSUER_RE = re.compile(r"https://([a-z0-9.-]{1,253}|[0-9]{1,3}(?:\.[0-9]{1,3}){3})(?::([0-9]{1,5}))?"
                       r"(/[A-Za-z0-9._~/-]{0,200})?\Z", re.ASCII)
CLIENT_ID_RE = re.compile(r"[A-Za-z0-9._:@~-]{1,200}\Z", re.ASCII)
# Dependency-Track lit une revendication de premier niveau : pas de chemin pointé.
CLAIM_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
SCOPE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
GROUP_RE = re.compile(r"[^\x00-\x1f\x7f]{1,255}\Z")
E_PROVIDER, E_CLIENT, E_CLAIM, E_ISSUER = "E_SSO_PROVIDER", "E_SSO_CLIENT", "E_SSO_CLAIM", "E_SSO_ISSUER"
E_UNSUPPORTED, E_API, E_HEALTH = "E_SSO_UNSUPPORTED", "E_SSO_API", "E_SSO_ROLLED_BACK"


# --------------------------------------------------------------------------
# Lecture en base : fournisseur OIDC actif et réglage voulu par la console
# --------------------------------------------------------------------------

ROW_SQL = r"""SELECT json_build_object(
  'provider', (SELECT json_build_object('id', p.id, 'name', p.name, 'config', p.config,
                                        'group_roles', p.group_roles, 'public', p.credential_id IS NULL)
               FROM auth_providers p WHERE p.kind = 'oidc' AND p.enabled ORDER BY p.id LIMIT 1),
  'settings', (SELECT value FROM appliance_settings WHERE key = :'key'));
"""


def load_rows(timeout=60):
    script = "\\set key '%s'\n%s" % (SETTINGS_KEY, ROW_SQL)
    r = common.run("runuser", ["-u", "postgres", "--", common.SYSTEM_CMDS["psql"], "-X", "-A", "-t", "-q",
                               "-v", "ON_ERROR_STOP=1", "-d", "scanoria"],
                   input=script.encode("ascii"), timeout=timeout, stdout_limit=256 << 10)
    if r.returncode != 0:
        raise Fail("E_INTERNAL", "cannot read the identity provider")
    try:
        row = common.loads_strict(r.text.strip().encode("utf-8"))
    except common.JsonError:
        raise Fail("E_INTERNAL", "identity provider row unreadable")
    if not isinstance(row, dict):
        raise Fail("E_INTERNAL", "identity provider row unreadable")
    return row.get("provider"), row.get("settings")


def wanted(settings, mid):
    """(voulu, identifiant client propre au module ou None) ; réglage absent ou invalide : non voulu."""
    s = settings.get(mid) if isinstance(settings, dict) else None
    if not isinstance(s, dict) or s.get("enabled") is not True:
        return False, None
    cid = s.get("client_id")
    if cid is None or cid == "":
        return True, None
    if not isinstance(cid, str) or not CLIENT_ID_RE.match(cid):
        raise Fail(E_CLIENT, "invalid client id for %s" % mid)
    return True, cid


def parse_issuer(url):
    """(hôte, port, émetteur normalisé)."""
    if not isinstance(url, str):
        raise Fail(E_PROVIDER, "provider has no issuer")
    url = url.rstrip("/")
    m = ISSUER_RE.match(url)
    if not m or ".." in (m.group(3) or "").split("/"):
        raise Fail(E_PROVIDER, "issuer must be https://host[:port][/path]")
    port = int(m.group(2)) if m.group(2) else 443
    if not 1 <= port <= 65535:
        raise Fail(E_PROVIDER, "invalid issuer port")
    return m.group(1), port, url


def check_provider(p, module_client_id):
    """Fournisseur revalidé (forme exacte) ; rend la configuration utile au module."""
    if not isinstance(p, dict) or not isinstance(p.get("id"), str) or not UUID_RE.match(p["id"]):
        raise Fail(E_PROVIDER, "no active OIDC provider")
    conf = p.get("config")
    if not isinstance(conf, dict):
        raise Fail(E_PROVIDER, "provider configuration unreadable")
    host, port, issuer = parse_issuer(conf.get("issuer"))
    cid = module_client_id
    if cid is None:
        # Dependency-Track est un client public : le client de la console ne convient
        # que s'il est public lui aussi (aucun secret client enregistré).
        if p.get("public") is not True:
            raise Fail(E_CLIENT, "Dependency-Track needs a public OIDC client: declare its client id")
        cid = conf.get("client_id")
    if not isinstance(cid, str) or not CLIENT_ID_RE.match(cid):
        raise Fail(E_CLIENT, "invalid client id")
    groups_claim = conf.get("groups_claim", "groups") or "groups"
    user_claim = conf.get("username_claim", "preferred_username") or "preferred_username"
    for claim in (groups_claim, user_claim):
        if not isinstance(claim, str) or not CLAIM_RE.match(claim):
            raise Fail(E_CLAIM, "claims must be top-level names for this module")
    scopes = conf.get("scopes") or ["openid", "profile", "email"]
    if not isinstance(scopes, list) or not 1 <= len(scopes) <= 20 or \
            not all(isinstance(s, str) and SCOPE_RE.match(s) for s in scopes):
        raise Fail(E_PROVIDER, "invalid scopes")
    if "openid" not in scopes:
        scopes = ["openid"] + scopes
    ca = conf.get("ca")
    if ca not in (None, ""):
        from .aiendpoint import check_ca
        try:
            check_ca(ca)
        except Fail:
            raise Fail(E_PROVIDER, "provider CA must be PEM certificates")
    else:
        ca = None
    roles = p.get("group_roles")
    if not isinstance(roles, list) or len(roles) > MAX_GROUPS:
        raise Fail(E_PROVIDER, "invalid group mapping")
    groups = {}
    for g in roles:
        if not isinstance(g, dict) or not isinstance(g.get("group"), str) or not GROUP_RE.match(g["group"]) \
                or g.get("role") not in ROLES:
            raise Fail(E_PROVIDER, "invalid group mapping")
        # Rôle le plus élevé si un groupe est cité deux fois (comme resolveRole, contrat 55).
        cur = groups.get(g["group"])
        if cur is None or ROLES.index(g["role"]) < ROLES.index(cur):
            groups[g["group"]] = g["role"]
    if not groups:
        raise Fail(E_PROVIDER, "the provider maps no group to a role")
    return {"provider_id": p["id"], "issuer": issuer, "host": host, "port": port, "client_id": cid,
            "groups_claim": groups_claim, "username_claim": user_claim, "scopes": scopes, "ca": ca,
            "groups": groups}


def fingerprint(conf):
    """Empreinte de ce qui est appliqué : un changement du fournisseur la fait varier."""
    keep = {k: conf[k] for k in ("provider_id", "issuer", "client_id", "groups_claim", "username_claim",
                                 "scopes", "ca", "groups")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# --------------------------------------------------------------------------
# Rendu des fichiers
# --------------------------------------------------------------------------

def module_etc(mid):
    if not isinstance(mid, str) or not MODULE_RE.match(mid):
        raise Fail("E_INVALID_PARAM", "invalid module id")
    return os.path.join(SSO_ETC, mid)


def env_path(mid):
    return os.path.join(module_etc(mid), "env")


def ca_path(mid):
    return os.path.join(module_etc(mid), "idp-ca.crt")


def applied_path(mid):
    return os.path.join(module_etc(mid), "applied.json")


def nginx_inc(mid):
    return os.path.join(NGINX_DIR, mid + ".inc")


def nginx_json(mid):
    return os.path.join(NGINX_DIR, mid + ".config.json")


def render_env(conf):
    """Lignes de l'EnvironmentFile de Dependency-Track (valeurs revalidées par quadlet)."""
    from . import quadlet
    pairs = [
        ("ALPINE_OIDC_ENABLED", "true"),
        ("ALPINE_OIDC_ISSUER", conf["issuer"]),
        ("ALPINE_OIDC_CLIENT_ID", conf["client_id"]),
        ("ALPINE_OIDC_USERNAME_CLAIM", conf["username_claim"]),
        ("ALPINE_OIDC_USER_PROVISIONING", "true"),
        ("ALPINE_OIDC_TEAMS_CLAIM", conf["groups_claim"]),
        # Équipes relues à chaque connexion : un groupe retiré retire l'équipe.
        ("ALPINE_OIDC_TEAM_SYNCHRONIZATION", "true"),
    ]
    out = []
    for k, v in pairs:
        if not quadlet.ENV_KEY_RE.match(k) or not quadlet.ENV_VALUE_RE.match(v):
            raise Fail("E_INVALID_PARAM", "unsafe value for %s" % k)
        out.append("%s=%s" % (k, v))
    return "\n".join(out) + "\n"


def frontend_config(conf):
    """/static/config.json du frontal embarqué de Dependency-Track."""
    scopes = list(conf["scopes"])
    if conf["groups_claim"] == "groups" and "groups" not in scopes:
        scopes.append("groups")
    return {
        "API_BASE_URL": "",
        "API_WITH_CREDENTIALS": "false",
        "OIDC_ISSUER": conf["issuer"],
        "OIDC_CLIENT_ID": conf["client_id"],
        "OIDC_SCOPE": " ".join(scopes),
        "OIDC_FLOW": "code",
        "OIDC_LOGIN_BUTTON_TEXT": "Scanoria SSO",
    }


NGINX_INC = """# Généré par scanoria-helper (connexion unique, sso.py) : ne pas modifier.
location = /static/config.json {
	default_type application/json;
	expires -1;
	alias %s;
}
"""


def write_nginx(mid, conf):
    os.makedirs(NGINX_DIR, mode=0o755, exist_ok=True)
    common.atomic_write(nginx_json(mid), json.dumps(frontend_config(conf), sort_keys=True) + "\n", 0o644,
                        group_scanoria=False)
    # Chemin réel (sans préfixe de test) : c'est nginx de l'appliance qui le lit.
    common.atomic_write(nginx_inc(mid), NGINX_INC % ("/etc/nginx/scanoria-sso/%s.config.json" % mid), 0o644,
                        group_scanoria=False)


def remove_nginx(mid):
    for path in (nginx_inc(mid), nginx_json(mid)):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


# --------------------------------------------------------------------------
# Crochets du moteur des modules (modules.write_units, dtmirror)
# --------------------------------------------------------------------------

def load_applied(mid):
    try:
        v = common.load_json_file(applied_path(mid), 1 << 20)
    except (OSError, common.JsonError):
        return None
    return v if isinstance(v, dict) else None


def env_files(mid):
    """EnvironmentFile supplémentaires de l'unité du module (connexion unique active)."""
    try:
        path = env_path(mid)
    except Fail:
        return []
    return [path] if os.path.isfile(path) and not os.path.islink(path) else []


def unit_hosts(mid):
    """[(nom, IPv4)] de l'émetteur épinglé, ajoutés au /etc/hosts du conteneur."""
    a = load_applied(mid) if env_files(mid) else None
    if not a or a.get("literal"):
        return []
    host = a.get("host")
    return [(host, ip) for ip in a.get("addresses") or [] if isinstance(host, str)]


def egress_rules(mid):
    """[(adresses IPv4, port)] permis en sortie du réseau du module, ou []."""
    a = load_applied(mid) if env_files(mid) else None
    if not a:
        return []
    addrs = [x for x in a.get("addresses") or [] if isinstance(x, str)]
    port = a.get("port")
    if not addrs or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        return []
    out = []
    for x in addrs:
        try:
            out.append(str(ipaddress.IPv4Address(x)))
        except (ipaddress.AddressValueError, ValueError):
            return []
    return [(out, port)]


def extra_ca(mid):
    """Chemin de l'AC propre du fournisseur à ajouter au magasin Java, ou None."""
    try:
        p = ca_path(mid)
    except Fail:
        return None
    return p if env_files(mid) and os.path.isfile(p) and not os.path.islink(p) else None


# --------------------------------------------------------------------------
# État publié
# --------------------------------------------------------------------------

def load_status():
    try:
        v = common.load_json_file(STATUS_FILE, 1 << 20)
    except (OSError, common.JsonError):
        v = None
    if not isinstance(v, dict) or not isinstance(v.get("modules"), dict):
        v = {"version": 1, "modules": {}}
    return v


def publish(mid, entry):
    st = load_status()
    if entry is None:
        st["modules"].pop(mid, None)
    else:
        st["modules"][mid] = entry
    os.makedirs(os.path.dirname(STATUS_FILE), mode=0o750, exist_ok=True)
    common.write_json(STATUS_FILE, st, 0o640)


def forget(mid):
    """Désinstallation : configuration de connexion unique retirée (sans redémarrage)."""
    try:
        shutil.rmtree(module_etc(mid), ignore_errors=True)
    except Fail:
        return
    remove_nginx(mid)
    publish(mid, None)


# --------------------------------------------------------------------------
# Dependency-Track : groupes OIDC et équipes
# --------------------------------------------------------------------------

def _dt_list(http, jwt, path, what):
    code, v, _ = http.call("GET", path, jwt=jwt)
    if code != 200 or not isinstance(v, list):
        raise Fail(E_API, "Dependency-Track API %s failed (HTTP %d)" % (what, code))
    return [x for x in v if isinstance(x, dict)]


def _uuid(obj, what):
    u = obj.get("uuid") if isinstance(obj, dict) else None
    if not isinstance(u, str) or not UUID_RE.match(u):
        raise Fail(E_API, "Dependency-Track returned a malformed %s" % what)
    return u


def dt_team(http, jwt, name, permissions=None):
    teams = _dt_list(http, jwt, "api/v1/team", "team (list)")
    team = next((t for t in teams if t.get("name") == name), None)
    if team is None:
        if permissions is None:
            raise Fail(E_API, "Dependency-Track team %s not found" % name)
        code, team, _ = http.call("PUT", "api/v1/team", body={"name": name}, jwt=jwt)
        if code not in (200, 201) or not isinstance(team, dict):
            raise Fail(E_API, "Dependency-Track API team (create) failed (HTTP %d)" % code)
    uuid = _uuid(team, "team")
    if permissions is not None:
        have = {x.get("name") for x in team.get("permissions") or [] if isinstance(x, dict)}
        for perm in permissions:
            if perm not in have:
                code, _, _ = http.call("POST", "api/v1/permission/%s/team/%s" % (perm, uuid), jwt=jwt)
                if code not in (200, 201, 304):
                    raise Fail(E_API, "Dependency-Track API permission %s failed (HTTP %d)" % (perm, code))
        # Jamais plus que la lecture : toute autre permission ajoutée à la main est retirée.
        for perm in sorted(have - set(permissions)):
            if isinstance(perm, str) and re.fullmatch(r"[A-Z_]{1,64}", perm):
                http.call("DELETE", "api/v1/permission/%s/team/%s" % (perm, uuid), jwt=jwt)
    return uuid


def dt_apply_groups(http, jwt, groups, managed):
    """Groupes OIDC de group_roles rattachés à leur équipe ; groupes gérés obsolètes retirés.
    Rend la liste des groupes désormais gérés."""
    admin = dt_team(http, jwt, ADMIN_TEAM)
    reader = dt_team(http, jwt, READ_TEAM, READ_PERMISSIONS)
    existing = {g.get("name"): g for g in _dt_list(http, jwt, "api/v1/oidc/group", "oidc/group (list)")}
    # Seule la console décide qui est admin : tout groupe OIDC rattaché à l'une de
    # nos deux équipes sans figurer dans la cible est retiré, y compris un reste
    # d'une désactivation ou d'une activation échouée (jamais de droit hérité).
    stale = set(managed or ()) - set(groups)
    for name, g in existing.items():
        if name in groups or name in stale or not isinstance(name, str):
            continue
        teams = {_uuid(t, "team") for t in _dt_list(http, jwt, "api/v1/oidc/group/%s/team" % _uuid(g, "group"),
                                                      "oidc/group/team")}
        if teams & {admin, reader}:
            stale.add(name)
    for name in sorted(stale):
        g = existing.get(name)
        if g is not None:
            _dt_delete(http, jwt, "api/v1/oidc/group/%s" % _uuid(g, "group"))
    for name in sorted(groups):
        g = existing.get(name)
        if g is None:
            code, g, _ = http.call("PUT", "api/v1/oidc/group", body={"name": name}, jwt=jwt)
            if code not in (200, 201) or not isinstance(g, dict):
                raise Fail(E_API, "Dependency-Track API oidc/group (create) failed (HTTP %d)" % code)
        guuid = _uuid(g, "group")
        want = admin if groups[name] == "admin" else reader
        mapped = {_uuid(t, "team") for t in _dt_list(http, jwt, "api/v1/oidc/group/%s/team" % guuid,
                                                       "oidc/group/team")}
        for t in sorted(mapped - {want}):
            # Un groupe géré ne donne jamais qu'une seule équipe : la sienne.
            _dt_delete(http, jwt, "api/v1/oidc/group/%s/team/%s/mapping" % (guuid, t))
        if want not in mapped:
            code, _, _ = http.call("PUT", "api/v1/oidc/mapping", body={"team": want, "group": guuid}, jwt=jwt)
            if code not in (200, 201, 304):
                raise Fail(E_API, "Dependency-Track API oidc/mapping failed (HTTP %d)" % code)
    return sorted(groups)


def _dt_delete(http, jwt, path):
    code, _, _ = http.call("DELETE", path, jwt=jwt)
    if code not in (200, 204, 404):
        raise Fail(E_API, "Dependency-Track API %s failed (HTTP %d)" % (path.split("/")[2], code))


def dt_remove_groups(http, jwt, managed):
    existing = {g.get("name"): g for g in _dt_list(http, jwt, "api/v1/oidc/group", "oidc/group (list)")}
    for name in sorted(set(managed or ())):
        g = existing.get(name)
        if g is not None:
            _dt_delete(http, jwt, "api/v1/oidc/group/%s" % _uuid(g, "group"))


def dt_oidc_available(http, deadline):
    """True quand l'API voit l'émetteur (découverte joignable depuis le conteneur)."""
    while True:
        code, v, text = http.call("GET", "api/v1/oidc/available")
        if code == 200 and (v is True or text.strip() == "true"):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05 if common.TEST_ROOT else 3)


# --------------------------------------------------------------------------
# configure-service-sso
# --------------------------------------------------------------------------

def _snapshot(mid):
    snap = {}
    for path in (env_path(mid), ca_path(mid), applied_path(mid), nginx_inc(mid), nginx_json(mid)):
        try:
            with open(path, "rb") as f:
                snap[path] = f.read()
        except FileNotFoundError:
            snap[path] = None
    return snap


def _restore(snap):
    for path, data in snap.items():
        if data is None:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        else:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            mode = 0o644 if path.startswith(NGINX_DIR) else 0o600
            common.atomic_write(path, data, mode, group_scanoria=False)


def pin(conf, timeout=20):
    from . import aiendpoint, netutil
    literal = netutil.parse_address(conf["host"])
    if literal is None and not netutil.check_fqdn(conf["host"]):
        raise Fail(E_ISSUER, "invalid issuer host")
    try:
        addrs = aiendpoint.resolve(conf["host"], literal, timeout=timeout)
    except Fail as f:
        raise Fail(E_ISSUER, "issuer %s: %s" % (conf["host"], f.message), f.output or {})
    v4 = [a for a in addrs if ":" not in a]
    if not v4:
        raise Fail(E_ISSUER, "issuer has no IPv4 address reachable from the module network")
    return v4[:MAX_ADDRESSES], literal is not None


def _apply_units(reg, mid, e, c):
    """Unités réécrites (EnvironmentFile, hôtes, magasin Java), aiguillage et sortie, redémarrage, santé."""
    from . import dtmirror, modules, quadlet
    m = e["manifest"]
    modules.write_units(m, e, e.get("options") or {})
    modules.systemctl("daemon-reload")
    modules.systemctl("restart", quadlet.unit_name(mid), timeout=min(c.left(), 900))
    svc = m.get("service") or {}
    modules.wait_http(e["host_port"], svc.get("health_path") or "/", min(c.left(), modules.HEALTH_TIMEOUT),
                      unit=quadlet.unit_name(mid))
    modules.route(reg)
    dtmirror.apply_egress(reg)


def _dt_session(e):
    from . import dtrack, provision
    http = dtrack.Http(e.get("host_port"))
    sdir = provision.secrets_dir(DT_ID)
    return http, dtrack.admin_session(http, sdir)


def act_configure_service_sso(c):
    from . import modules
    mid = c.params["module_id"]
    if not MODULE_RE.match(mid):
        raise Fail("E_INVALID_PARAM", "invalid module id")
    if mid not in SUPPORTED:
        reason = UNSUPPORTED.get(mid, "no-oidc")
        raise Fail(E_UNSUPPORTED, "module %s cannot use the console's single sign-on (%s)" % (mid, reason),
                   {"reason": reason})
    reg = modules.load_registry()
    e = reg["modules"].get(mid)
    if not isinstance(e, dict) or e.get("status") != "healthy" or not e.get("enabled"):
        raise Fail("E_PRECONDITION", "module %s is not installed, healthy and enabled" % mid)
    provider, settings = load_rows()
    want, module_cid = wanted(settings, mid)
    prev = load_applied(mid) if env_files(mid) else None
    now = common.iso(common.now())
    if want and provider is None and prev is None:
        publish(mid, {"state": "disabled", "reason": "no-provider", "at": now})
        return {"module_id": mid, "state": "disabled", "reason": "no-provider", "changed": False}
    conf = None
    if want and provider is not None:
        try:
            conf = check_provider(provider, module_cid)
        except Fail as f:
            if prev is None:
                publish(mid, {"state": "error", "code": f.code, "error": f.message[:500], "at": now})
                raise
            # Fournisseur devenu inutilisable : le module repasse en compte local (signalé).
            common.log("sso: provider no longer usable for %s (%s), back to local accounts" % (mid, f.code))
            conf = None
    if conf is not None:
        fp = fingerprint(conf)
        if prev and prev.get("fingerprint") == fp:
            # Fournisseur modifié sans effet pour le module : la console ne rejoue plus.
            prev["applied_at"] = now
            common.write_json(applied_path(mid), prev, 0o600, group_scanoria=False)
            publish(mid, dict(_public(prev), state="active", at=now))
            return {"module_id": mid, "state": "active", "changed": False}
        return _enable(c, reg, mid, e, conf, fp, prev, now)
    if prev is None:
        publish(mid, {"state": "disabled", "reason": "not-requested" if not want else "no-provider", "at": now})
        return {"module_id": mid, "state": "disabled", "changed": False}
    reason = "not-requested" if not want else ("provider-removed" if provider is None else "provider-unusable")
    return _disable(c, reg, mid, e, prev, reason, now)


def _public(a):
    return {k: a.get(k) for k in ("provider_id", "issuer", "client_id", "fingerprint", "applied_at",
                                  "groups_count")}


def _enable(c, reg, mid, e, conf, fp, prev, now):
    addrs, literal = pin(conf, timeout=min(30, max(5, int(c.left() / 10))))
    snap = _snapshot(mid)
    applied = {"version": 1, "provider_id": conf["provider_id"], "issuer": conf["issuer"],
               "client_id": conf["client_id"], "host": conf["host"], "port": conf["port"],
               "addresses": addrs, "literal": literal, "fingerprint": fp, "applied_at": now,
               "groups_count": len(conf["groups"]), "managed_groups": (prev or {}).get("managed_groups") or []}
    touched = False
    try:
        # Groupes posés avant que l'OIDC soit actif : sans OIDC, ils ne donnent rien.
        http, jwt = _dt_session(e)
        touched = True
        applied["managed_groups"] = dt_apply_groups(http, jwt, conf["groups"], applied["managed_groups"])
        os.makedirs(module_etc(mid), mode=0o700, exist_ok=True)
        common.atomic_write(env_path(mid), render_env(conf), 0o600, group_scanoria=False)
        if conf["ca"]:
            common.atomic_write(ca_path(mid), conf["ca"].strip() + "\n", 0o600, group_scanoria=False)
        elif os.path.exists(ca_path(mid)):
            os.unlink(ca_path(mid))
        common.write_json(applied_path(mid), applied, 0o600, group_scanoria=False)
        write_nginx(mid, conf)
        _apply_units(reg, mid, e, c)
        wait = min(120, max(10, c.left() / 4))
        if common.TEST_ROOT:
            t = os.environ.get("SCANORIA_TEST_SSO_WAIT", "2")
            wait = int(t) if t.isdigit() else 2
        if not dt_oidc_available(_dt_http(e), time.monotonic() + wait):
            raise Fail(E_ISSUER, "Dependency-Track cannot reach the issuer discovery document")
    except Exception as exc:  # noqa: BLE001 — retour arrière dans tous les cas
        err = exc if isinstance(exc, Fail) else Fail("E_INTERNAL", "single sign-on of %s failed" % mid)
        common.log("sso: %s on %s, rolling back: %s" % (err.code, mid, err.message))
        _restore(snap)
        rolled = _rollback_units(reg, mid, e, c)
        if prev is None and touched:
            _drop_groups(e, set(conf["groups"]))
        publish(mid, {"state": "error" if prev is None else "active", "code": err.code, "error": err.message[:500],
                      "at": now, **({} if prev is None else _public(prev))})
        code = err.code if err.code.startswith("E_SSO_") else E_HEALTH
        raise Fail(code, err.message if rolled else err.message + " (rollback incomplete)",
                   {"module_id": mid, "rolled_back": rolled})
    publish(mid, dict(_public(applied), state="active", at=now))
    return {"module_id": mid, "state": "active", "changed": True, "issuer": conf["issuer"],
            "client_id": conf["client_id"], "groups": len(conf["groups"])}


def _disable(c, reg, mid, e, prev, reason, now):
    snap = _snapshot(mid)
    try:
        for path in (env_path(mid), ca_path(mid)):
            if os.path.exists(path):
                os.unlink(path)
        remove_nginx(mid)
        _apply_units(reg, mid, e, c)
        # Sans OIDC, un groupe restant ne donne rien ; la prochaine activation
        # retire tout groupe rattaché à nos équipes hors de sa cible.
        _drop_groups(e, prev.get("managed_groups"))
        if os.path.exists(applied_path(mid)):
            os.unlink(applied_path(mid))
    except Exception as exc:  # noqa: BLE001
        err = exc if isinstance(exc, Fail) else Fail("E_INTERNAL", "single sign-on of %s failed" % mid)
        _restore(snap)
        rolled = _rollback_units(reg, mid, e, c)
        publish(mid, dict(_public(prev), state="error", code=err.code, error=err.message[:500], at=now))
        raise Fail(err.code if err.code.startswith("E_SSO_") else E_HEALTH, err.message,
                   {"module_id": mid, "rolled_back": rolled})
    entry = {"state": "disabled", "reason": reason, "at": now}
    if reason != "not-requested":
        # Retour au compte local imposé par le fournisseur : signalé dans la console.
        entry["reverted"] = True
    publish(mid, entry)
    return {"module_id": mid, "state": "disabled", "changed": True, "reason": reason}


def _drop_groups(e, names):
    try:
        http, jwt = _dt_session(e)
        dt_remove_groups(http, jwt, names)
    except Fail as f:
        common.log("sso: OIDC groups of %s not removed: %s" % (DT_ID, f.message))


def _dt_http(e):
    from . import dtrack
    return dtrack.Http(e.get("host_port"))


def _rollback_units(reg, mid, e, c):
    try:
        _apply_units(reg, mid, e, c)
        return True
    except Exception as exc:  # noqa: BLE001
        common.log("sso: rollback of %s incomplete: %r" % (mid, exc))
        return False
