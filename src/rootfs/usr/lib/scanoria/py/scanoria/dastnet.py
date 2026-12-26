# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Réseau « target » d'un module DAST (CLAUDE.md § 6.5, 0.10 chantier A, contrat 50).

Un module qui déclare scan.network: target ne tourne que pour une analyse qui
porte un bloc « dast » (scan-job.schema.json). Le runner ne fait pas confiance
à ce bloc pour ce qui ouvre le réseau : il relit l'enregistrement root écrit
par le helper (resolve-dast-target, dast.py) et refuse l'analyse si
l'enregistrement manque, si la cible a expiré, si l'URL diffère de celle que
le helper a résolue, ou si le mode actif est demandé sans être permis.

Le conteneur reste jetable et confiné (§ 6.4) ; il reçoit seulement :
- un réseau Podman propre au module de l'analyse (scanoria-dast-<n>, tranche
  /28 de dast-network.conf, sans DNS), supprimé à la fin, en échec compris ;
- dans la table nftables « inet scanoria_dast », les triplets (adresse du
  conteneur, adresse épinglée de la cible, port de la cible), retirés à la
  fin ; tout le reste venant de ces réseaux est rejeté : autre adresse, autre
  port, DNS, l'appliance elle-même. Le filtrage porte sur l'adresse du
  conteneur et non sur « meta skuid » : le trafic d'un conteneur est routé
  (chaîne forward), où l'UID du processus n'est pas connu ;
- --dns=none et --add-host <hôte>:<adresse épinglée> : le conteneur ne résout
  rien lui-même ;
- les variables SCANORIA_DAST_URL, _HOST, _PORT, _MODE (mode effectif) et
  _TARGET_ID, et SCANORIA_DAST_AUTH_HEADER (« Nom: valeur ») passé par nom,
  jamais dans l'argv ni un journal (masqué).
Avant le conteneur, le runner vérifie que la cible répond (connexion TCP vers
une adresse épinglée) : une cible injoignable rend le module en erreur
d'infrastructure (G12), donc le verdict non concluant (G13), jamais « aucun
résultat ».
"""

import ipaddress
import json
import os
import re
import socket
import threading

from . import common, dast

NETWORK_PREFIX = "scanoria-dast-"
BRIDGE_PREFIX = "scdast"
NFT_TABLE = "scanoria_dast"
NFT_TEMPLATE = os.path.join(common.SHARE_DIR, "nftables", "scanoria-dast.nft")
NETWORK_RE = re.compile(r"scanoria-dast-(testbed)?[0-9a-f]{2,8}-[0-9]{1,2}\Z")
PROBE_TIMEOUT = 10
ROUTES_MODULE = "online-check"   # seul module qui reçoit les routes du code
CVES_MODULE = "nuclei"           # seul module qui reçoit les CVE à vérifier
TMP_SIZE = "1g"


class DastNetError(Exception):
    """Réseau « target » refusé ou indisponible (codes de résultat du runner, classes G12)."""

    def __init__(self, code, cls, message):
        super().__init__(message)
        self.code, self.cls, self.message = code, cls, str(message)[:2000]


def _subnet():
    conf = {}
    with open(os.path.join(common.SHARE_DIR, "runner", "dast-network.conf"), encoding="utf-8") as f:
        for line in f:
            key, sep, value = line.partition("=")
            if sep and not key.lstrip().startswith("#"):
                conf[key.strip()] = value.strip()
    net = ipaddress.ip_network(conf["subnet"])
    if net.version != 4 or not net.is_private or net.prefixlen != 24:
        raise ValueError("the DAST network must be a private IPv4 /24")
    return net


SUBNET = _subnet()
SLICES = list(SUBNET.subnets(new_prefix=28))

_lock = threading.Lock()
_slots_in_use = set()


def uses_target(m):
    # 0.10 (D) : « target+ai-relay », la cible plus le relais IA (modules DAST par IA, aidast.py).
    return ((m or {}).get("scan") or {}).get("network") in ("target", "target+ai-relay", "browser+ai-relay")


def _nft(args, input=None):
    r = common.run("nft", args, input=input, timeout=60)
    return r.returncode == 0


def ensure_table():
    """Table nftables chargée si elle manque (jamais « delete table »)."""
    with _lock:
        if not _nft(["list", "table", "inet", NFT_TABLE]):
            with open(NFT_TEMPLATE, encoding="utf-8") as f:
                rules = f.read().replace("@SUBNET@", str(SUBNET))
            if not _nft(["-f", "-"], input=rules.encode()):
                raise DastNetError("E_DAST_NETWORK", "infra", "cannot load the DAST firewall table")


def _alloc_slot(exclude=(), reverse=False):
    """Tranche libre dans ce processus ; le banc d'essai (helper) part de la fin, le runner du début."""
    order = range(len(SLICES) - 1, -1, -1) if reverse else range(len(SLICES))
    with _lock:
        for i in order:
            if i not in _slots_in_use and i not in exclude:
                _slots_in_use.add(i)
                return i
    raise DastNetError("E_DAST_NETWORK", "infra", "no free DAST network (too many DAST modules running)")


def create_network(name_of, reverse=False):
    """(tranche, nom) : réseau Podman créé sur une tranche libre. Une tranche déjà prise par
    l'autre processus (runner ou helper) est refusée par Podman : on passe à la suivante."""
    tried = set()
    while True:
        slot = _alloc_slot(tried, reverse)
        net = SLICES[slot]
        name = name_of(slot)
        if not NETWORK_RE.match(name):
            _free_slot(slot)
            raise DastNetError("E_DAST_NETWORK", "infra", "invalid DAST network name")
        r = common.run("podman", ["network", "create", "--driver", "bridge", "--subnet", str(net),
                                  "--gateway", str(net.network_address + 1),
                                  "--interface-name", "%s%d" % (BRIDGE_PREFIX, slot),
                                  "--disable-dns", name], timeout=120)
        if r.returncode == 0:
            return slot, name
        _free_slot(slot)
        tried.add(slot)
        if len(tried) >= len(SLICES):
            raise DastNetError("E_DAST_NETWORK", "infra", "cannot create a DAST network")


def _free_slot(i):
    with _lock:
        _slots_in_use.discard(i)


def _elements(src_ip, addrs, port):
    return "{ %s }" % ", ".join("%s . %s . %d" % (src_ip, a, port) for a in addrs)


def reset():
    """Au démarrage du runner : aucune autorisation ni aucun réseau DAST hérités."""
    if _nft(["list", "table", "inet", NFT_TABLE]):
        _nft(["flush", "set", "inet", NFT_TABLE, "allow4"])
    r = common.run("podman", ["network", "ls", "--format", "{{.Name}}"], timeout=60)
    for name in r.text.split() if r.returncode == 0 else []:
        if NETWORK_RE.match(name):
            common.run("podman", ["network", "rm", "--force", name], timeout=120)


def check_job(job, m):
    """(bloc dast de la tâche, enregistrement root) ; lève DastNetError si l'analyse est refusée."""
    d = job.get("dast")
    if not isinstance(d, dict):
        raise DastNetError("E_DAST_NO_TARGET", "input", "module %s needs an authorized DAST target" % m.get("id"))
    rec = dast.load_record(d.get("target_id") or "")
    why = dast.record_usable(rec)
    if why:
        raise DastNetError("E_DAST_TARGET_REFUSED", "input",
                           "DAST target refused by the appliance (%s): resolve it again from the console" % why)
    if rec["url"] != d.get("url"):
        raise DastNetError("E_DAST_TARGET_REFUSED", "input", "the analysis URL differs from the authorized target")
    if d.get("mode") not in ("passive", "active"):
        raise DastNetError("E_DAST_TARGET_REFUSED", "input", "invalid DAST mode")
    if d["mode"] == "active" and rec["active_allowed"] is not True:
        raise DastNetError("E_DAST_TARGET_REFUSED", "input", "active mode is not allowed for this target")
    try:
        dast.parse_url(rec["url"])
    except common.Fail as f:
        raise DastNetError("E_DAST_TARGET_REFUSED", "input", f.message)
    return d, rec


def probe(addrs, port):
    """Vrai si une adresse épinglée accepte une connexion TCP sur le port de la cible."""
    if common.TEST_ROOT and "SCANORIA_TEST_DAST_REACHABLE" in os.environ:
        return os.environ["SCANORIA_TEST_DAST_REACHABLE"] == "1"
    for a in addrs:
        try:
            with socket.create_connection((a, port), timeout=PROBE_TIMEOUT):
                return True
        except OSError:
            continue
    return False


class Lease:
    """Réseau propre au module, triplets nftables et variables ; à fermer après le conteneur."""

    def __init__(self, job, ws=None, manifest=None):
        self.job = job
        self.ws = ws
        self.m = manifest or {}
        self.slot = None
        self.name = None
        self.ip = None
        self.allowed = None
        self.created = False

    def __enter__(self):
        self.d, self.rec = check_job(self.job, self.m)
        addrs, port = self.rec["addresses"], self.rec["port"]
        if not probe(addrs, port):
            raise DastNetError("E_DAST_UNREACHABLE", "infra",
                               "DAST target %s does not answer on port %d" % (self.rec["host"], port))
        try:
            ensure_table()
            short = (self.job.get("id") or "0" * 8)[:8]
            self.slot, self.name = create_network(lambda i: "%s%s-%d" % (NETWORK_PREFIX, short, i))
            self.created = True
            self.ip = str(SLICES[self.slot].network_address + 2)
            if not _nft(["add", "element", "inet", NFT_TABLE, "allow4", _elements(self.ip, addrs, port)]):
                raise DastNetError("E_DAST_NETWORK", "infra", "cannot open the firewall towards the DAST target")
            self.allowed = (addrs, port)
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc):
        if self.allowed:
            addrs, port = self.allowed
            _nft(["delete", "element", "inet", NFT_TABLE, "allow4", _elements(self.ip, addrs, port)])
            self.allowed = None
        if self.created:
            common.run("podman", ["network", "rm", "--force", self.name], timeout=120)
            self.created = False
        if self.slot is not None:
            _free_slot(self.slot)
            self.slot = None
        return False

    def hosts(self):
        """[(nom, adresse)] épinglés pour le conteneur (vide pour une cible donnée par adresse)."""
        try:
            ipaddress.ip_address(self.rec["host"])
            return []
        except ValueError:
            return [(self.rec["host"], self.rec["addresses"][0])]

    def args(self, args, add_hosts=True):
        """Arguments podman : réseau de l'analyse à la place de --network=none.

        add_hosts=False : le nom de la cible est écrit ailleurs (fichier hosts du relais IA, chantier D)."""
        out = []
        for a in args:
            if a == "--network=none":
                continue
            if a.startswith("/tmp:rw,"):  # nosec B108  # /tmp du conteneur (tmpfs), pas de l'hôte
                a = "/tmp:rw,nosuid,nodev,size=%s,mode=1777" % TMP_SIZE  # nosec B108  # /tmp du conteneur (tmpfs), pas de l'hôte
            out.append(a)
        out += ["--network", self.name, "--ip", self.ip, "--dns=none"]
        for name, addr in self.hosts() if add_hosts else []:
            out += ["--add-host", "%s:%s" % (name, addr)]
        for k, v in sorted(self.env_plain().items()):
            out += ["--env", "%s=%s" % (k, v)]
        for k in sorted(self.secret_env()):
            out += ["--env", k]   # valeur héritée de l'environnement de podman
        return out

    def env_plain(self):
        return {"SCANORIA_DAST_URL": self.rec["url"], "SCANORIA_DAST_HOST": self.rec["host"],
                "SCANORIA_DAST_PORT": str(self.rec["port"]), "SCANORIA_DAST_MODE": self.d["mode"],
                "SCANORIA_DAST_KIND": str(self.rec.get("kind")),   # cadence de la garde (1.6.0, guard.py)
                "SCANORIA_DAST_TARGET_ID": self.rec["target_id"]}

    def secret_env(self):
        h = self.d.get("auth_header")
        out = {"SCANORIA_DAST_AUTH_HEADER": h} if h else {}
        if self.m.get("id") == ROUTES_MODULE and isinstance(self.d.get("routes"), dict):
            # 1.6.9 (T4) : routes du code, par nom comme le reste (trop longues pour l'argv).
            out["SCANORIA_DAST_ROUTES"] = json.dumps(self.d["routes"], separators=(",", ":"))
        if self.m.get("id") == ROUTES_MODULE and isinstance(self.d.get("version"), dict):
            # 1.6.18 (T9) : fichiers publics des releases et source déclarée de la version.
            out["SCANORIA_DAST_VERSION"] = json.dumps(self.d["version"], separators=(",", ":"))
        if self.m.get("id") == CVES_MODULE and isinstance(self.d.get("cves"), dict):
            # 1.6.17 (T10) : CVE à haut risque de la veille, à vérifier seules ou en premier.
            out["SCANORIA_DAST_CVES"] = json.dumps(self.d["cves"], separators=(",", ":"))
        return out

    def secrets(self):
        h = self.d.get("auth_header")
        if not h:
            return []
        value = h.split(":", 1)[1].strip() if ":" in h else h
        return [v for v in (h, value) if len(v) >= 4]

    def summary(self):
        """Ce que l'analyse a visé (G11) : cible, mode, adresses épinglées ; jamais l'authentification."""
        return {"target_id": self.rec["target_id"], "url": self.rec["url"], "mode": self.d["mode"],
                "addresses": list(self.rec["addresses"]), "port": self.rec["port"]}


# --------------------------------------------------------------------------
# Banc d'essai (F12) : application d'essai locale, jamais exposée
# --------------------------------------------------------------------------
# L'application d'essai est un site statique du banc d'essai (fichiers
# ordinaires seulement, extraits par testbed.extract), servi en HTTPS par le
# helper lui-même, avec un certificat jetable, sur la seule passerelle du
# réseau DAST du banc : aucune autre interface, aucun autre conteneur
# (nftables : set testbed4). Volontairement faible : aucun en-tête de
# sécurité, en-tête Server détaillé. GET et HEAD seulement : rien n'y est
# modifiable, en mode passif comme en mode actif.

TESTBED_TARGET_ID = "00000000-0000-4000-8000-000000000000"
IP_FREEBIND = 15     # linux/in.h : écoute sur la passerelle avant que Podman ne crée le pont


def _testbed_handler(site):
    import http.server

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=site, **kw)

        def log_message(self, *args):
            return

        def _refuse(self):
            self.send_error(405, "Method Not Allowed")

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _refuse

    return Handler


def _self_signed(work, ip):
    """(certificat, clé) jetables pour l'adresse de la passerelle ; jamais réutilisés."""
    key, cert = os.path.join(work, "testbed-key.pem"), os.path.join(work, "testbed-cert.pem")
    r = common.run("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                               "-nodes", "-days", "1", "-subj", "/CN=scanoria-dast-testbed",
                               "-addext", "subjectAltName=IP:%s" % ip, "-keyout", key, "-out", cert], timeout=60)
    if r.returncode != 0:
        raise DastNetError("E_DAST_NETWORK", "infra", "cannot create the testbed certificate")
    return cert, key


# Entrée propre à un module, lue dans son banc d'essai comme l'appliance la transmet : routes du code
# (1.6.3, T4) et sessions fictives de deux comptes (1.6.15, T6).
TESTBED_INPUTS = {ROUTES_MODULE: ("routes.json", "SCANORIA_DAST_ROUTES"), "roles-check": ("roles.json", "SCANORIA_DAST_ROLES")}


def testbed_input(module_id, src):
    if module_id not in TESTBED_INPUTS:
        return {}
    name, var = TESTBED_INPUTS[module_id]
    try:
        fd = os.open(os.path.join(src, name), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return {}
    with os.fdopen(fd, encoding="utf-8") as f:
        return {var: f.read(64 << 10)}


class TestbedLease:
    """Réseau du banc d'essai, application d'essai sur sa passerelle ; à fermer après le conteneur."""

    def __init__(self, site, work, mode="passive", handler=None):
        # handler (0.10, D) : application d'essai propre au module (application LLM, aidast.py).
        self.site, self.work, self.mode, self.handler = site, work, mode, handler
        self.slot = self.name = self.ip = self.gateway = self.port = None
        self.server = self.thread = None
        self.created = False
        self.allowed = False

    def __enter__(self):
        import socketserver
        import ssl
        try:
            ensure_table()
            tag = os.urandom(2).hex()
            self.slot, self.name = create_network(lambda i: "%stestbed%s-%d" % (NETWORK_PREFIX, tag, i), reverse=True)
            self.created = True
            net = SLICES[self.slot]
            self.gateway, self.ip = str(net.network_address + 1), str(net.network_address + 2)
            cert, key = _self_signed(self.work, self.gateway)

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)

            class Server(socketserver.ThreadingTCPServer):
                # Serveur TLS seulement (chaque connexion acceptée est enveloppée ci-dessous).
                # Poignée de main TLS dans le fil de chaque connexion : un module qui ouvre
                # plusieurs connexions à la fois (Nuclei) n'attend pas les autres, et un
                # client lent ou interrompu ne bloque pas la boucle d'acceptation.
                daemon_threads = True
                allow_reuse_address = True
                request_queue_size = 128

                def server_bind(inner):
                    inner.socket.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)
                    super().server_bind()

                def get_request(inner):
                    sock, addr = inner.socket.accept()
                    return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

                def handle_error(inner, request, client_address):
                    return

            self.server = Server((self.gateway, 0), self.handler or _testbed_handler(self.site))
            self.port = self.server.server_address[1]
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            if not _nft(["add", "element", "inet", NFT_TABLE, "testbed4",
                         _elements(self.ip, [self.gateway], self.port)]):
                raise DastNetError("E_DAST_NETWORK", "infra", "cannot open the firewall towards the testbed")
            self.allowed = True
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc):
        if self.allowed:
            _nft(["delete", "element", "inet", NFT_TABLE, "testbed4", _elements(self.ip, [self.gateway], self.port)])
            self.allowed = False
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.created:
            common.run("podman", ["network", "rm", "--force", self.name], timeout=120)
            self.created = False
        if self.slot is not None:
            _free_slot(self.slot)
            self.slot = None
        return False

    @property
    def url(self):
        return "https://%s:%d/" % (self.gateway, self.port)

    def network(self):
        """Arguments qui remplacent --network=none (testbed.run_confined)."""
        return ["--network", self.name, "--ip", self.ip, "--dns=none"]

    def env(self):
        return {"SCANORIA_DAST_URL": self.url, "SCANORIA_DAST_HOST": self.gateway,
                "SCANORIA_DAST_PORT": str(self.port), "SCANORIA_DAST_MODE": self.mode,
                "SCANORIA_DAST_TARGET_ID": TESTBED_TARGET_ID, "SCANORIA_DAST_KIND": "ephemeral",
                "SCANORIA_TESTBED": "1"}
