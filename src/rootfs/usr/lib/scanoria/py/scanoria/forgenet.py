# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Réseau « forge » d'un module (0.9, chantier C, H8 : Renovate CE).

Un module qui déclare scan.network: forge ne tourne que pour une tâche qui
porte un bloc « remediation » (scan-job.schema.json). Son conteneur reste
jetable et confiné (§ 6.4) ; il reçoit seulement :
- le réseau de récupération « scanoria-fetch » et ses triplets nftables
  (conteneur, adresse, port), ouverts pour la durée du module puis retirés :
  exactement le mécanisme de git-fetch (fetch.allow / fetch.revoke), sans
  autre règle ni table. Les hôtes sont la forge (adresse de l'API) et les
  hôtes de registres de la tâche, résolus ici par le runner et épinglés par
  --add-host, sans DNS dans le conteneur ; mêmes adresses interdites que pour
  une récupération (fetch.resolve) ;
- le jeton de forge du projet, passé par nom (--env RENOVATE_TOKEN), jamais
  dans l'argv ni le journal (masqué) ;
- une configuration Renovate CONSTRUITE ICI à partir des seuls champs typés
  de la tâche (dépendances vulnérables, version corrigée, priorité) : aucune
  option libre n'arrive de la console. Les réglages de sûreté sont imposés :
  aucun script d'installation, aucune commande après mise à jour, aucune
  fusion automatique, configuration du dépôt ignorée, pas de tableau de bord.
"""

import json
import os
import re
import urllib.parse

from . import fetch, testbed


class ForgeNetError(Exception):
    """Réseau « forge » refusé ou indisponible (codes de résultat du runner, classes G12)."""

    def __init__(self, code, cls, message):
        super().__init__(message)
        self.code, self.cls, self.message = code, cls, str(message)[:2000]

NETWORK = "forge"
CONFIG_MOUNT = "/renovate"
CONFIG_FILE = CONFIG_MOUNT + "/config.json"
TMP_SIZE = "3g"
DEFAULT_MAX_PRS = 10
URGENT_PRIORITY = 90

# Gestionnaires dont la mise à jour n'exécute aucun code du dépôt : pas de
# Gemfile (Ruby), ni de build.gradle, ni de setup.py, ni de poetry (build).
MANAGERS = {
    "npm": ["npm"],
    "pypi": ["pip_requirements"],
    "go": ["gomod"],
    "maven": ["maven"],
    "crate": ["cargo"],
    "nuget": ["nuget"],
    "packagist": ["composer"],
}


def uses_forge(m):
    return ((m or {}).get("scan") or {}).get("network") == NETWORK


def _host_port(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        raise ForgeNetError("E_REMEDIATION_INVALID", "input", "endpoint must be an https URL without credentials")
    return u.hostname.lower(), (u.port or 443)


def endpoints(rem):
    """[(hôte, port)] joignables : l'API de la forge, puis les hôtes de registres (443)."""
    host, port = _host_port(rem["endpoint"])
    out = [(host, port)]
    for h in rem.get("hosts") or []:
        if not fetch.HOST_RE.match(h):
            raise ForgeNetError("E_REMEDIATION_INVALID", "input", "invalid registry host")
        if (h.lower(), 443) not in out:
            out.append((h.lower(), 443))
    for r in rem.get("registries") or []:
        hp = _host_port(r["url"])
        if hp not in out:
            out.append(hp)
    return out[:24]


_MAJOR_RE = re.compile(r"^v?(\d{1,9})(?:[.+-]|$)")


def allowed_versions(datasource, fixed):
    """Plage permise à Renovate : au moins la version corrigée, sur sa version majeure.

    La PR ne propose donc jamais une version encore vulnérable ni un saut de
    version majeure que le correctif n'exige pas. Syntaxe de chaque écosystème."""
    m = _MAJOR_RE.match(fixed)
    nxt = str(int(m.group(1)) + 1) if m else None
    f = fixed[1:] if datasource == "go" and fixed.startswith("v") else fixed
    if datasource in ("maven", "nuget"):
        return "[%s,%s)" % (f, nxt) if nxt else "[%s,)" % f
    if datasource == "pypi":
        return ">=%s,<%s" % (f, nxt) if nxt else ">=%s" % f
    if datasource == "crate":
        return ">=%s, <%s" % (f, nxt) if nxt else ">=%s" % f
    return ">=%s <%s.0.0" % (f, nxt) if nxt else ">=%s" % f


def build_config(rem):
    """Configuration globale de Renovate (JSON), construite par le runner."""
    pkgs = rem["packages"]
    datasources = sorted({p["datasource"] for p in pkgs})
    managers = sorted({x for d in datasources for x in MANAGERS[d]})
    rules = [{"matchPackageNames": ["*"], "enabled": False}]
    # H5 : une version publiée depuis moins de N jours n'est pas proposée (le gate de
    # release la bloquerait) ; un paquet malveillant ou KEV (priorité >= 90) n'attend pas.
    # internalChecksFilter reste « strict » (défaut de Renovate) : aucune branche ni PR
    # tant que la seule version corrigée est trop récente.
    age = int(rem.get("min_release_age_days") or 0)
    for p in sorted(pkgs, key=lambda x: (-x["priority"], x["datasource"], x["name"])):
        rule = {
            "matchDatasources": [p["datasource"]],
            "matchPackageNames": [p["name"]],
            "enabled": True,
            "prPriority": int(p["priority"]),
            "allowedVersions": allowed_versions(p["datasource"], p["fixed"]),
            "labels": ["scanoria-remediation"],
        }
        if age > 0 and int(p["priority"]) < URGENT_PRIORITY:
            rule["minimumReleaseAge"] = "%d days" % age
            # Registre sans date de publication (registre interne) : la PR part quand même,
            # comme le gate H5 qui ne bloque que sur une date connue.
            rule["minimumReleaseAgeBehaviour"] = "timestamp-optional"
        rules.append(rule)
    for r in rem.get("registries") or []:
        rules.append({"matchDatasources": [r["datasource"]], "registryUrls": [r["url"]]})
    cfg = {
        "platform": rem["platform"],
        "endpoint": rem["endpoint"],
        "repositories": [rem["repository"]],
        "baseBranches": [rem["base_branch"]],
        "enabledManagers": managers,
        "packageRules": rules,
        # Une PR par dépendance (aucun regroupement par type de mise à jour).
        "separateMajorMinor": False,
        "separateMultipleMajor": False,
        "separateMinorPatch": False,
        "branchPrefix": "scanoria/renovate-",
        "branchTopic": "{{{depNameSanitized}}}",
        "prConcurrentLimit": int(rem.get("max_prs") or DEFAULT_MAX_PRS),
        "prHourlyLimit": 0,
        "commitMessagePrefix": "fix(deps):",
        # Sûreté : rien du dépôt n'est exécuté, rien n'est fusionné, rien d'autre n'est lu.
        "requireConfig": "ignored",
        "onboarding": False,
        "dependencyDashboard": False,
        "configMigration": False,
        "ignoreScripts": True,
        "allowScripts": False,
        "allowPlugins": False,
        "allowCustomCrateRegistries": False,
        "exposeAllEnv": False,
        "automerge": False,
        "platformAutomerge": False,
        "automergeType": "pr",
        "rebaseWhen": "conflicted",
        "recreateWhen": "never",
        "binarySource": "global",
        "fetchChangeLogs": "off",
        "osvVulnerabilityAlerts": False,
        "vulnerabilityAlerts": {"enabled": False},
        "persistRepoData": False,
        "repositoryCache": "disabled",
        "gitAuthor": "Scanoria <scanoria@exemple.test>",
        "updateNotScheduled": True,
        # Rapport (--report-type/--report-path), clones et cache : répertoire privé
        # créé par renovate_scan.mjs, passés en ligne de commande.
    }
    return cfg


def write_config(ws, rem):
    """ws/renovate/config.json (lecture seule pour l'utilisateur du conteneur)."""
    d = os.path.join(ws, "renovate")
    os.mkdir(d, 0o700)
    path = os.path.join(d, "config.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(build_config(rem), f, sort_keys=True, separators=(",", ":"))
    testbed._give_to_container(d)
    os.chmod(d, 0o500)
    return d


class Lease:
    """Adresse sur le réseau de récupération et triplets nftables ; à fermer après le conteneur."""

    def __init__(self, job, ws):
        rem = job.get("remediation")
        if not isinstance(rem, dict):
            raise ForgeNetError("E_NETWORK_UNSUPPORTED", "input", "module needs a remediation task")
        self.rem = rem
        self.ws = ws
        self.ip = None
        self.allowed = []
        self.hosts = []

    def __enter__(self):
        try:
            for host, port in endpoints(self.rem):
                addrs = fetch.resolve(host, port)
                self.hosts.append((host, port, addrs))
            fetch.ensure_network()
            self.ip = fetch._alloc_ip()
            for host, port, addrs in self.hosts:
                fetch.allow(self.ip, addrs, port)
                self.allowed.append((addrs, port))
            self.config_dir = write_config(self.ws, self.rem)
        except fetch.SourceError as e:
            self.__exit__(None, None, None)
            raise ForgeNetError(e.code, e.cls, e.message)
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc):
        for addrs, port in self.allowed:
            fetch.revoke(self.ip, addrs, port)
        self.allowed = []
        if self.ip:
            fetch._free_ip(self.ip)
            self.ip = None
        return False

    def args(self, args):
        """Arguments podman : réseau de récupération à la place de --network=none, /tmp agrandi."""
        out = []
        for a in args:
            if a == "--network=none":
                continue
            if a.startswith("/tmp:rw,"):  # nosec B108  # /tmp du conteneur (tmpfs), pas de l'hôte
                a = "/tmp:rw,nosuid,nodev,size=%s,mode=1777" % TMP_SIZE  # nosec B108  # /tmp du conteneur (tmpfs), pas de l'hôte
            out.append(a)
        out += ["--network", fetch.NETWORK, "--ip", self.ip, "--dns=none",
                "--volume", "%s:%s:ro" % (self.config_dir, CONFIG_MOUNT)]
        for host, _, addrs in self.hosts:
            out += ["--add-host", "%s:%s" % (host, addrs[0])]
        ca = fetch._ca_bundle()
        if ca:
            out += ["--volume", "%s:/etc/scanoria-ca.crt:ro" % ca, "--env", "NODE_EXTRA_CA_CERTS=/etc/scanoria-ca.crt",
                    "--env", "SSL_CERT_FILE=/etc/scanoria-ca.crt", "--env", "GIT_SSL_CAINFO=/etc/scanoria-ca.crt"]
        for k, v in sorted(self.env_plain().items()):
            out += ["--env", "%s=%s" % (k, v)]
        out += ["--env", "RENOVATE_TOKEN"]          # valeur héritée de l'environnement de podman
        return out

    def env_plain(self):
        env = {"RENOVATE_CONFIG_FILE": CONFIG_FILE, "LOG_LEVEL": "info", "LOG_FORMAT": "json",
               "npm_config_ignore_scripts": "true", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "2",
               "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null",
               "GIT_CONFIG_KEY_1": "core.symlinks", "GIT_CONFIG_VALUE_1": "false"}
        # HOME, clones et cache : répertoire privé (0700) créé par renovate_scan.mjs dans le /tmp jetable.
        return env

    def secret_env(self):
        return {"RENOVATE_TOKEN": self.rem["token"]}

    def secrets(self):
        return fetch.secret_values({"kind": "token", "token": self.rem["token"]})
