# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
"""Résolution en ligne des dépendances transitives d'un scanner (1.1.29).

Décision du 2026-12-07 : OSV-Scanner peut compléter un manifeste sans fichier
de verrouillage (requirements*.txt) en interrogeant le service de résolution
déclaré par son manifeste (scan.resolution.hosts, deps.dev), au lieu de ne
vérifier que les dépendances directes. Ce qui sort : les noms et contraintes
de version des paquets déclarés, jamais le code ni un secret.

Le conteneur reste jetable et confiné (§ 6.4). Il reçoit seulement le réseau
de récupération « scanoria-fetch » et ses triplets nftables (conteneur,
adresse, port 443), ouverts pour la durée du module puis retirés : le
mécanisme de git-fetch (fetch.allow / fetch.revoke), sans autre règle. Les
hôtes sont résolus ici et épinglés par --add-host, sans DNS dans le conteneur,
avec les mêmes adresses interdites qu'une récupération (fetch.resolve), plus
toute adresse de l'appliance quel que soit le port, et jamais une adresse IP
littérale : seul un nom déclaré par le manifeste est joint.

Appliance qui sort par un proxy HTTPS (https_proxy de /etc/environment) : pas
de résolution en ligne. Ouvrir la sortie vers le proxy laisserait le conteneur
joindre tout ce que le proxy relaie, pas seulement les hôtes déclarés.

Hôte introuvable ou interdit, proxy, pare-feu indisponible : Unavailable, et
le runner lance la commande hors ligne du module (--no-resolve), en le notant
dans la couverture (G15). Jamais une erreur au sens de G13.
"""

import ipaddress

from . import feeds, fetch

PORT = 443
MAX_HOSTS = 4


class Unavailable(Exception):
    """Résolution en ligne impossible ici : le module tourne hors ligne."""

    def __init__(self, message):
        super().__init__(message)
        self.message = str(message)[:500]


def spec_of(m):
    """scan.resolution du manifeste, ou None."""
    res = ((m or {}).get("scan") or {}).get("resolution")
    return res if isinstance(res, dict) and res.get("command") and res.get("hosts") else None


def _no_proxy_matches(no_proxy, host):
    for item in (no_proxy or "").split(","):
        item = item.strip().lower().lstrip("*").lstrip(".")
        if item and (host == item or host.endswith("." + item)):
            return True
    return False


def behind_proxy(hosts):
    """Vrai si l'appliance sort par un proxy HTTPS pour l'un des hôtes (résolution refusée)."""
    env = feeds.proxy_env()
    return bool(env.get("https_proxy")) and not all(_no_proxy_matches(env.get("no_proxy"), h) for h in hosts)


def _is_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Lease:
    """Adresse sur le réseau de récupération et triplets nftables ; à fermer après le conteneur."""

    def __init__(self, m):
        res = spec_of(m)
        hosts = [h.lower() for h in (res or {}).get("hosts") or []][:MAX_HOSTS]
        if not hosts or not all(fetch.HOST_RE.match(h) and not _is_literal(h) for h in hosts):
            raise Unavailable("no valid resolution host in the manifest")
        self.hosts = hosts
        self.targets = []       # (hôte, port, adresses) ouverts
        self.ip = None
        self.allowed = []

    def __enter__(self):
        if behind_proxy(self.hosts):
            raise Unavailable("the appliance reaches the Internet through a proxy: online resolution disabled")
        try:
            local = fetch.local_addresses()
            for h in self.hosts:
                addrs = fetch.resolve(h, PORT)
                if any(a in local for a in addrs):
                    raise Unavailable("resolution host %s resolves to this appliance" % h)
                self.targets.append((h, PORT, addrs))
            fetch.ensure_network()
            self.ip = fetch._alloc_ip()
            for _, port, addrs in self.targets:
                fetch.allow(self.ip, addrs, port)
                self.allowed.append((addrs, port))
        except fetch.SourceError as e:
            self.__exit__(None, None, None)
            raise Unavailable(e.message)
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
        """Arguments podman : réseau de récupération à la place de --network=none."""
        out = [a for a in args if a != "--network=none"]
        out += ["--network", fetch.NETWORK, "--ip", self.ip, "--dns=none"]
        for host, _, addrs in self.targets:
            out += ["--add-host", "%s:%s" % (host, addrs[0])]
        ca = fetch._ca_bundle()
        if ca:
            out += ["--volume", "%s:/etc/scanoria-ca.crt:ro" % ca, "--env", "SSL_CERT_FILE=/etc/scanoria-ca.crt"]
        return out
