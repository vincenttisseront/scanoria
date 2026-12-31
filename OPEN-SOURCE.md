<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Composants tiers livrés dans l'ISO

Scanoria est distribué sous [AGPL-3.0-or-later](LICENSE). L'ISO d'installation
et les lots de mise à jour contiennent aussi des **composants tiers, non
modifiés**, qui gardent chacun leur licence. Cette page les liste pour la
version 1.0.

Elle sert d'information : le texte qui fait foi est celui livré avec chaque
composant.

- Paquets du système : `/usr/share/doc/<paquet>/copyright` sur l'appliance.
- Node.js : `/opt/scanoria/node/LICENSE`.
- Dépendances npm de la console : le fichier `LICENSE` de chaque paquet, ou le
  champ `license` de son `package.json`.

## Système de base

L'ISO repose sur l'image officielle d'**Ubuntu Server** publiée par Canonical,
non modifiée à part la configuration d'installation ajoutée. Elle comprend des
milliers de paquets sous licences libres (GPL, LGPL, MIT, BSD, Apache…).
Chaque paquet porte sa licence dans `/usr/share/doc/<paquet>/copyright`.
Les sources sont disponibles sur les dépôts publics de la distribution.
Scanoria n'est ni affilié à Canonical ni approuvé par elle.

## Paquets ajoutés par l'appliance

Ces paquets sont listés dans `src/iso/packages.list` et embarqués hors ligne
dans l'ISO. La colonne « Licence principale » donne l'information ; le
fichier `copyright` du paquet fait foi.

| Composant | Paquets | Licence principale |
|---|---|---|
| PostgreSQL 16 | `postgresql-16`, `postgresql-client-16` | PostgreSQL License |
| nginx | `nginx` | BSD-2-Clause |
| Podman | `podman` | Apache-2.0 |
| netavark, aardvark-dns (réseau et résolution des noms entre conteneurs) | `netavark`, `aardvark-dns` | Apache-2.0 |
| skopeo (récupération et vérification des images par empreinte) | `skopeo` | Apache-2.0 |
| shadow (uidmap) | `uidmap` | BSD-3-Clause (et GPL-2.0-or-later pour certains fichiers) |
| slirp4netns | `slirp4netns` | GPL-2.0-or-later |
| catatonit | `catatonit` | GPL-2.0-or-later |
| nftables | `nftables` | GPL-2.0-only |
| jq | `jq` | MIT |
| Zstandard | `zstd` | BSD-3-Clause OR GPL-2.0-only |
| OpenSSL 3 | `openssl` | Apache-2.0 |
| curl | `curl` | curl (licence de type MIT) |
| Certificats racines | `ca-certificates` | MPL-2.0 (données), GPL-2.0-or-later (scripts) |
| Python 3 | `python3` | PSF-2.0 |
| newt (whiptail) | `whiptail` | LGPL-2.0-only |
| console-setup, kbd | `console-setup`, `kbd` | GPL-2.0-or-later |
| Fuseaux horaires | `tzdata` | domaine public |
| Locales (glibc) | `locales` | LGPL-2.1-or-later |
| unattended-upgrades (mises à jour de sécurité automatiques, 1.0) | `unattended-upgrades` | GPL-2.0 (voir son fichier `copyright`) |

Les dépendances que ces paquets tirent viennent elles aussi de la
distribution, chacune avec son fichier `copyright`.

## Node.js

**Node.js 22** est installé dans `/opt/scanoria/node`, depuis l'archive
officielle `nodejs.org`, épinglée par empreinte dans
`src/iso/node-release.env`. Licence **MIT**. Les composants inclus dans
Node.js (V8, libuv, OpenSSL, ICU, npm…) gardent leur propre licence, reprise
dans `/opt/scanoria/node/LICENSE`.

## Console web

La console est construite avec Nitro (`webui/.output`). Elle embarque une
partie des dépendances npm de production de `webui/package.json` :

| Composant | Licence |
|---|---|
| Nuxt, Nitro, h3 | MIT |
| Vue, Vue Router | MIT |
| Nuxt UI, @nuxtjs/i18n | MIT |
| React, React DOM, React Router (pages migrées vers React, construites par Vite) | MIT |
| Astryx (`@astryxdesign/core`, `@astryxdesign/theme-neutral`), StyleX | MIT |
| Icônes Lucide pour React (`lucide-react`) | ISC |
| Tailwind CSS | MIT |
| zod | MIT |
| node-postgres (`pg`) | MIT |
| yaml (lecture sûre de `.scanoria.yml` et de la configuration exportée) | ISC |
| smol-toml (reprise des fichiers TOML de gitleaks et OSV-Scanner) | BSD-3-Clause |
| nodemailer (envoi des notifications par SMTP chiffré, F10) | MIT-0 |
| pdf-lib (PDF du rapport mensuel, sans navigateur ni service externe, F10), avec @pdf-lib/standard-fonts et @pdf-lib/upng (MIT), pako (MIT et Zlib), tslib (0BSD) | MIT |
| Icônes Lucide (`@iconify-json/lucide`) | ISC |

Ce qui est réellement livré est la sortie Nitro : le code de la console,
regroupé, et les modules npm que le serveur charge à l'exécution
(`webui/server/node_modules/` du lot). Pour la 1.0, ce sont 58 paquets :
49 sous MIT, 3 sous ISC, 2 sous BSD-3-Clause, 1 sous BSD-2-Clause, 1 sous
MIT-0, 1 sous MIT et Zlib, et 1 sous 0BSD (relevé sur la construction du
2026-11-30 ; leur `package.json` et leur `LICENSE` voyagent avec eux dans le
lot).

L'arbre complet des dépendances de production (`npm ls --omit=dev --all`),
utilisé seulement pendant la construction, compte environ 850 paquets. Ils
sont pour l'essentiel sous MIT, ISC, Apache-2.0, BSD-2-Clause, BSD-3-Clause
ou BlueOak-1.0.0, avec quelques paquets sous MPL-2.0, 0BSD, CC0-1.0,
CC-BY-4.0 ou Python-2.0. Aucun n'est sous une licence incompatible avec
l'AGPL-3.0-or-later.

## Modules du catalogue

Les outils du catalogue (scanners, SonarQube, Dependency-Track…) **ne sont pas
dans l'ISO** : ils s'installent après coup, chacun dans son conteneur, non
modifié. Chaque module déclare sa licence dans son manifeste, et la console
l'affiche. L'AGPL de l'appliance ne les couvre pas.

### Outils livrés avec l'appliance pour un module

Le module `modelscan` (0.6, K8) n'a pas d'image publiée par son auteur. Ses
sources Python sont donc livrées **non modifiées** dans l'ISO, sous
`/usr/lib/scanoria/scan-tools/modelscan/vendor/`, avec leurs textes de
licence ; elles ne servent que dans le conteneur du module, une fois celui-ci
installé.

| Composant | Version | Licence |
|---|---|---|
| ModelScan (Protect AI) | 0.8.8 | Apache-2.0 ; `modelscan/tools/` (picklescan) : MIT |
| tomlkit | 0.13.3 | MIT |

Le module `watermarks-remover` (1.6.22) utilise huit fichiers Python du projet du
même nom, livrés **non modifiés** sous
`/usr/lib/scanoria/scan-tools/watermarks-remover/vendor/` avec leur texte de licence.

| Composant | Version | Licence |
|---|---|---|
| watermarks-remover (Guillaume Meyer et contributeurs) | 0.7.0 | MIT |

De même, le module `vulnhuntr` (0.7, K3) n'a ni image ni paquet publiés par
Protect AI : son paquet Python est livré **non modifié** sous
`/usr/lib/scanoria/scan-tools/vulnhuntr/vendor/`, avec son texte de licence,
et ne sert que dans le conteneur du module.

| Composant | Version | Licence |
|---|---|---|
| Vulnhuntr (Protect AI) | 0.1.0, commit ead88c5 | AGPL-3.0 |

### Données de vulnérabilités

Les bases `epss`, `kev`, `eol`, `cvelist`, `euvd`, `exploitdb`,
`metasploit-meta`, `nuclei-cves`, `cert-fr`, `nvd-cpe` et `retire-db` ne sont pas dans
l'ISO : l'appliance les télécharge après installation du module correspondant.

| Données | Fournisseur | Conditions |
|---|---|---|
| EPSS (probabilité d'exploitation) | FIRST.org | Diffusion gratuite, sans inscription ; attribution demandée dans les produits : « EPSS, FIRST.org », affichée dans les Résultats et la page À propos |
| Known Exploited Vulnerabilities | CISA | CC0-1.0 |
| Fins de vie des produits (1.3.0, W8) | endoflife.date | MIT ; attribution affichée dans la page À propos |
| Enregistrements CVE (1.3.1, W2) | CVE Program (MITRE, dépôt `CVEProject/cvelistV5`) | conditions d'utilisation du programme CVE (reproduction libre, mention du programme CVE) ; attribution affichée dans la page À propos |
| Vulnrichment : SSVC, CVSS et CWE ajoutés par la CISA (1.3.1, W2) | CISA | CC0-1.0 |
| Base européenne des vulnérabilités EUVD (1.3.1, W4) | ENISA | avis juridique de l'ENISA : reproduction autorisée si la source est citée ; attribution affichée dans la page À propos |
| Bibliothèques JavaScript vulnérables (1.6.13, T7, base `retire-db`) | projet Retire.js | Apache-2.0 ; attribution affichée dans la page À propos |
| Exploits publics, métadonnées seulement (1.3.1, W7) | Exploit-DB (OffSec) | GPL-2.0-only |
| Modules Metasploit, métadonnées seulement (1.3.1, W7) | Rapid7 | BSD-3-Clause |
| Modèles Nuclei par CVE (1.3.1, W7) | ProjectDiscovery | MIT |
| Avis et alertes du CERT-FR (1.3.3, W5) | CERT-FR (ANSSI) | Licence Ouverte 2.0 (Etalab), réutilisation avec mention de la source ; attribution affichée dans la page À propos |
| Vulnérabilités et correspondances CPE du NVD (1.3.3, W3) | NIST (NVD) | données sans droit d'auteur ; mention « This product uses data from the NVD API but is not endorsed or certified by the NVD » affichée dans la page À propos |
