<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Écrire un module Scanoria

Un module est un dossier `modules/<id>/` du dépôt. Il décrit un outil d'analyse
(ou une base, un service, un exécuteur de CI) que l'appliance installe à la
demande depuis le catalogue (`CLAUDE.md` § 4). Il contient :

```
modules/<id>/
  module.yaml          manifeste, validé par catalog/schema/module.schema.json
  testbed/             banc d'essai piégé (type scanner, obligatoire)
  tests/recorded.sarif sortie native enregistrée sur le banc d'essai (scanner)
```

Le schéma est l'autorité : ce document l'explique, `tests/b10-modules.sh` le
fait respecter. Il n'utilise que le sous-ensemble de mots-clés que comprend le
validateur de l'appliance (`scanoria/schema.py`), sans `$ref` ni `format`, car le
même schéma sert à `catalog/build.py` et au service root.

**Principe 8 : automatique par défaut.** Un module doit fonctionner sans aucun
réglage : chaque option a un défaut sûr, et l'administrateur ne confirme que ce
qui est risqué ou irréversible (licence restrictive, désinstallation).

## 1. Modules livrés

| id | Type | Catégories | Version | Licence | Base requise |
|---|---|---|---|---|---|
| `gitleaks` | scanner | secrets | 8.30.1 | MIT | — |
| `osv-scanner` | scanner | sca | 2.7.1 | Apache-2.0 | `osv-db` |
| `trivy` | scanner | sca, iac, container, secrets | 0.76.2 | Apache-2.0 | `trivy-db` |
| `trivy-db` | feed | sca, container | format 2 | Apache-2.0 (données : conditions des sources) | — |
| `osv-db` | feed | sca | format 1 | CC-BY-4.0 | — |
| `epss` | feed (exporté pour la console) | sca | format 1 | EPSS de FIRST (gratuit, attribution) | — |
| `kev` | feed (exporté pour la console) | sca | format 1 | CC0-1.0 | — |
| `eol` | feed (exporté pour la console) | sca | format 1 | MIT | — |
| `cvelist` | feed (exporté pour la console) | sca | format 1 | conditions du programme CVE ; Vulnrichment CC0-1.0 | — |
| `euvd` | feed (exporté pour la console) | sca | format 1 | avis juridique de l'ENISA (reproduction autorisée, source citée) | — |
| `exploitdb` | feed (exporté pour la console) | sca | format 1 | GPL-2.0-only | — |
| `metasploit-meta` | feed (exporté pour la console) | sca | format 1 | BSD-3-Clause | — |
| `nuclei-cves` | feed (exporté pour la console) | sca | format 1 | MIT | — |
| `cert-fr` | feed (exporté pour la console) | sca | format 1 | Licence Ouverte 2.0 (Etalab) | — |
| `nvd-cpe` | feed (exporté pour la console) | sca | format 1 | conditions d'utilisation du NVD (données sans droit d'auteur, mention obligatoire) | — |
| `csaf` | feed (exporté pour la console) | sca | format 1 | conditions de chaque éditeur CSAF (`LicenseRef-CSAF-provider-terms`) | — |
| `git-fetch` | scanner (système) | system | 2.54.1 | GPL-2.0-only (Git) | — |
| `syft` | scanner | sbom | 1.57.2 | Apache-2.0 | — |
| `grype` | scanner | sca, sbom | 0.122.1 | Apache-2.0 | `grype-db` |
| `grype-db` | feed | sca | schéma 6 | Apache-2.0 (données : conditions des sources) | — |
| `dependency-track` | service | sbom, sca, licenses | 4.14.7 | Apache-2.0 | — |
| `dtrack-upload` | scanner | sbom, sca | 1.1.0 | PSF-2.0 (image Python ; script de l'appliance AGPL) | module `dependency-track` |
| `opengrep` | scanner (image construite, § 8) | sast | 2.0.0 | LGPL-2.1-only (règles maison de l'appliance : AGPL-3.0-or-later) | — |
| `semgrep` | scanner | sast | 1.187.0 | LGPL-2.1-only (règles officielles : Semgrep Rules License, jamais livrées) | jeu de règles G4 |
| `checkov` | scanner | iac | 3.4.11 | Apache-2.0 | — |
| `kics` | scanner | iac | 2.2.1 | Apache-2.0 | — |
| `bandit` | scanner | sast | 1.9.4 | Apache-2.0 | — |
| `zizmor` | scanner (image construite, § 8) | ci | 1.33.1 | MIT | — |
| `scorecard` | scanner (image construite, § 8) | ci | 5.7.0 | Apache-2.0 | — |
| `shellcheck` | scanner (image construite, § 8, 1.0.5) | lint | 0.11.0 | GPL-3.0-only | — |
| `hadolint` | scanner (image construite, § 8, 1.0.5) | lint | 2.15.1 | GPL-3.0-only | — |
| `actionlint` | scanner (image construite, § 8, 1.0.5) | lint | 1.7.12 | MIT (ShellCheck inclus : GPL-3.0-only) | — |
| `forgejo-runner` | runner (0.9) | ci | relevée par la CI (b44-live) | GPL-3.0-or-later | — |
| `github-runner` | runner (0.9, dépôts privés seulement) | ci | 2.338.2 | MIT | — |
| `zap` | scanner (DAST, 0.10) | dast | 2.17.1 | Apache-2.0 | cible DAST autorisée |
| `nuclei` | scanner (DAST, image construite, 0.10) | dast | 3.11.1 | MIT | `nuclei-templates`, cible DAST autorisée |
| `online-check` | scanner (DAST, 1.6.9) | dast | 1.0.0 | AGPL-3.0-or-later | cible DAST autorisée |
| `sslyze` | scanner (DAST, image construite, 1.6.11) | dast | 7.0.1 | AGPL-3.0-only | cible DAST autorisée |
| `web-scripts` | scanner (DAST, 1.6.13) | dast | 1.0.0 | AGPL-3.0-or-later | `retire-db`, cible DAST autorisée |
| `roles-check` | scanner (DAST, 1.6.15) | dast | 1.0.0 | AGPL-3.0-or-later | cible DAST autorisée, comptes de test (navigateur du module `browser-agent`) |
| `schemathesis` | scanner (DAST, image construite, 1.6.16) | dast | 4.36.5 | MIT | cible DAST autorisée |
| `retire-db` | feed (1.6.13) | dast | format 5 | Apache-2.0 | — |
| `nuclei-templates` | feed (0.10) | dast | 10.5.4 | MIT | — |
| `surface-index` | scanner compagnon (0.10, I22) | sast | 1.0.0 | AGPL-3.0-or-later | — |
| `secret-check` | scanner compagnon (1.6.3, Q6) | secrets | 1.0.0 | AGPL-3.0-or-later | — |
| `supply-check` | scanner (1.2.3, P4) | sca | 1.0.0 | AGPL-3.0-or-later | — |
| `poutine` | scanner (image construite, 1.2.12, P5) | ci | 1.1.6 | Apache-2.0 | — |
| `cicd-check` | scanner (1.2.12, P5) | ci | 1.0.0 | AGPL-3.0-or-later | — |
| `agent-check` | scanner (1.4.14) | sast | 1.0.0 | AGPL-3.0-or-later | — |
| `watermarks-remover` | scanner (1.6.22) | lint | 0.7.0 | MIT | — |

`surface-index` est un **compagnon informatif** : son outil (bibliothèque
standard Python, `scan-tools/surface-index`) relève statiquement routes HTTP,
points d'écoute, formulaires (noms de champ seulement, jamais les valeurs) et
opérations OpenAPI, sans exécuter le code ni suivre de lien symbolique. Ses
résultats n'entrent pas dans les résultats ni dans le verdict : ils alimentent
la carte « Surface d'attaque » du projet et la tâche IA I22.
Depuis la 1.2.1 (chemin critique P2), chaque route porte aussi `auth` :
`seen` quand une garde d'authentification est visible à côté d'elle dans son
fichier, `not-seen` sinon, absent quand le langage n'est pas lu. Avec les
imports internes relevés par `reach-index` (`reach-index/local`), la console
en déduit les chemins d'attaque affichés sur la fiche d'un résultat.

`secret-check` (Q6) est un module d'appoint des modules de secrets (`companion:
secrets`), bibliothèque standard Python, `scan-tools/secret-check`, réseau
coupé : il relève la date de fin d'un JWT ou du certificat d'une clé privée,
une clé chiffrée, la somme de contrôle d'un jeton GitHub ou npm, les valeurs
d'exemple publiées (gardées par empreinte), les clés Stripe de test ou
publiables et la clé anonyme de Supabase. Sa sortie ne contient ni valeur, ni
extrait, ni revendication : règle, fichier, ligne, état, date. La console
rattache l'état aux secrets trouvés sur les mêmes lignes
(`findings/secret-validity.ts`, `findings.secret_validity`) ; des faits
contradictoires, l'historique Git ou une analyse sans le module ne donnent
aucune conclusion. La fin d'un certificat (`certificate`) n'écarte jamais sa
clé, et un secret de type générique n'hérite jamais d'un état rassurant trouvé
sur la même ligne.

`supply-check` (chemin critique P4) est un scanner ordinaire de l'appliance
(bibliothèque standard Python, `scan-tools/supply-check`, réseau coupé) : il lit
manifestes, lockfiles, configurations de registre (`.npmrc`, `.yarnrc.yml`,
`pip.conf`, `requirements*.txt`, Poetry, Pipenv, workflows) et Dockerfile, sans
rien télécharger ni exécuter. Règles : `insecure-source` (registre ou archive
en `http://`, `--trusted-host`), `dependency-confusion` (portée npm déclarée
privée dans `.npmrc` mais résolue sur le registre public ; paquet sans portée
servi par un registre privé quand d'autres viennent du public ;
`--extra-index-url`, `PIP_EXTRA_INDEX_URL`, source Poetry `supplemental`),
`lockfile-integrity` (entrée sans `integrity`, `hashes` ou `checksum`),
`typosquat` (dépendance directe à une lettre d'un paquet populaire de la liste
embarquée, voisins légitimes compris dans la liste) et `unpinned-base-image`
(`FROM` sans `@sha256:`, hors `scratch`, étapes précédentes et images
paramétrées). Gravités **medium** au plus : le gate par défaut ne change pas.
Les identifiants et la requête d'une URL ne sont jamais recopiés, ni un segment
de chemin qui ressemble à un jeton. Une portée déclarée dans un `.npmrc` ou un
`.yarnrc.yml` (`npmScopes`) ne vaut que pour les lockfiles de son dossier et de
ses sous-dossiers. Limites : un lockfile pnpm 9 ou Yarn 2+ sans URL de
téléchargement ne dit pas de quel registre vient un paquet, la confusion n'y est
donc vérifiée que par les `tarball` ou `resolved` présents ; un registre privé
par défaut (`registry=` seul) ne déclare aucune portée. Un fichier illisible
(lockfile en conflit, JSON ou TOML invalide) est signalé dans l'invocation SARIF.

`poutine` (chemin critique P5) audite les pipelines de plusieurs forges (GitHub
Actions, GitLab CI, Azure Pipelines, Tekton) : injection d'une entrée
contrôlable dans un script, code de la PR exécuté par un déclencheur privilégié
(`untrusted_checkout_exec`), runner auto-hébergé sur un déclencheur de PR, droits
par défaut sur un événement à risque, composants de CI vulnérables (avis OSV
embarqués dans le binaire). Il passe par l'enveloppe `sast_run.py poutine`, hors
réseau, avec une configuration vide passée explicitement et un répertoire
courant hors de `/src` : le `.poutine.yml` du dépôt analysé ne peut pas écarter
de règle. Règles préfixées `poutine/`, gravités **medium** au plus. Pour les
chaînes toxiques C1 et C6, ses règles sont ramenées au vocabulaire de zizmor.
Image construite par la CI (Go, commit épinglé), d'où `image_pending` jusqu'à
la PR qui épingle l'empreinte.

`cicd-check` (P5) est un scanner de l'appliance (bibliothèque standard Python,
`scan-tools/cicd-check`, réseau coupé), lancé sur tout dépôt : politiques de
confiance OIDC des clouds envers une forge ou une CI (AWS en JSON, Terraform
`jsonencode` ou `aws_iam_policy_document`, CloudFormation ; GCP
`google_iam_workload_identity_pool_provider`) dont le sujet admet tout dépôt
(`oidc-trust-broad-subject`), aucun sujet (`oidc-trust-missing-subject`) ou toute
branche (`oidc-trust-any-ref`, low) ; caractères de contrôle bidirectionnels
(`bidi-control`, hors fichiers de traduction) ; caractères invisibles
(`invisible-unicode-agent` dans un fichier d'instructions d'agent ou une
configuration MCP, `invisible-unicode`, low, ailleurs). Les caractères sont
nommés par leur code, jamais recopiés. ZWJ et ZWNJ, le BOM initial et les trois
drapeaux de subdivision recommandés ne sont pas signalés. Gravités **medium** au plus.

`agent-check` (1.4.14) est un scanner de l'appliance (bibliothèque standard
Python, `scan-tools/agent-check`, réseau coupé), lancé dès que le dépôt contient
un réglage d'agent, une configuration MCP, un skill ou un travail de CI. Il lit
`.claude/settings*.json`, `.claude/{commands,agents,skills}`, `.mcp.json` et ses
variantes, `.codex/config.toml`, `.grok/config.toml`, `.cursor/`,
`.gemini/settings.json`, `.vscode/{mcp,settings}.json`, `opencode.json`,
`hooks/hooks.json` et les workflows. Règles : `approval-bypass` (confirmations ou
bac à sable désactivés), `broad-permission`, `interpreter-permission` (low),
`destructive-command`, `remote-code` (`curl … | sh`), `secret-access`,
`secret-transfer`, `inline-secret`, `endpoint-override` (API du modèle
redirigée), `mcp-cleartext`, `mcp-remote-server` (low, pour information) et
`unpinned-package` (`npx`, `uvx`, `pipx run`, `docker run`…). Gravités
**medium** au plus. Une commande citée a ses valeurs sensibles remplacées par
`***` ; la valeur d'un secret n'est jamais recopiée. `npx` d'une dépendance
déclarée dans le `package.json` de la racine n'est pas signalé : le lockfile la
fixe. Il complète `mcp-scanner` (texte des outils MCP), `skill-scanner` (contenu
des skills) et `cicd-check` (caractères cachés). Limites : seules les
configurations **versionnées** sont vues, jamais les réglages personnels du
poste ; les configurations YAML (Continue, Goose, Aider) et le contenu des
scripts appelés par un hook ne sont pas lus, ni les dossiers de dépendances ou de
construction (`node_modules`, `vendor`, `build`…). Un fichier illisible est signalé
dans l'invocation SARIF.

`watermarks-remover` (1.6.22) cherche dans **tout dépôt** les marques laissées par
les IA, avec la partie « lecture » du projet du même nom (MIT, huit fichiers livrés
tels quels dans `scan-tools/watermarks-remover/vendor`, réseau coupé). Règles, toutes
**low** : `invisible-unicode` (espace sans chasse, étiquettes Unicode, contrôles de
direction, trait d'union conditionnel), `ai-metadata` (EXIF, XMP, PNG, propriétés
Office, balise `generator` qui nomment une IA), `c2pa` (manifeste Content
Credentials) et `synthid` : filigrane SynthID **déclaré** (nommé
dans les métadonnées, ou action de filigrane d'un manifeste OpenAI) ou **probable**
(manifeste Google d'un média généré, mention « Made with Google AI »). Les
signatures ne sont pas vérifiées. **Rien n'est modifié ni retiré** : les sources sont en lecture seule.
La catégorie `lint` le fait tourner avec les profils `rapide`, `complet` et
`release` ; ses résultats ne bloquent jamais un verdict, mais un échec de l'outil le
rend non concluant, comme pour tout module du profil (G13). Il voit aussi les images et les médias,
que les autres modules de cette catégorie ne lisent pas. Pour limiter le bruit : espaces
insécables, usage privé (polices d'icônes), direction dans les fichiers de
traduction, réglage `model:` et en-têtes des fichiers d'agents, XMP sans mention
d'IA ne sont pas signalés. Limites : un filigrane statistique (choix des mots) ou
inscrit dans les pixels ou le son (SynthID lui-même) n'est pas lu : seuls les
services de Google et d'OpenAI le peuvent, et le détecteur libre reverse-SynthID est
écarté (licence non commerciale) ; un média sans métadonnées n'est jamais dit sans filigrane ; les archives contenues dans un
document et les dossiers de dépendances ou de construction ne sont pas lus ; 16 Mio par fichier, 2 Mio pour un
texte, 10 s par fichier et 7 minutes en tout, ce qui n'est pas lu étant compté dans l'invocation SARIF.
Il peut relever les mêmes caractères que `cicd-check`, qui les juge, lui, du point
de vue de la sécurité (`medium` dans un fichier d'agent).

`git-fetch` est un **module système** (catégorie `system`) : il n'analyse rien,
n'entre dans aucun profil, et `scanoria-runner` l'utilise pour cloner les dépôts
(§ 4.2). Les scanners qui lisent un dépôt le déclarent dans `requires.modules` :
il est installé automatiquement avec eux (G1).

Versions, empreintes d'images et licences relevées sur les dépôts amont le
2026-11-24. Les trois outils produisent du SARIF 2.1.0 natif : aucun
convertisseur n'est nécessaire.

## 2. Le manifeste champ par champ

| Champ | Obligatoire | Rôle |
|---|---|---|
| `id` | oui | `^[a-z0-9][a-z0-9-]{1,40}$`, égal au nom du dossier |
| `name`, `description.fr`, `description.en` | `name` oui | affichage dans la console (bilingue) |
| `type` | oui | `scanner`, `service`, `feed` ou `runner` (§ 4.1) |
| `categories` | oui | parmi `quality`, `sast`, `secrets`, `sca`, `iac`, `container`, `sbom`, `dast`, `lint`, `licenses`, `vuln-management`, `ci` ; sert aux profils par couverture (G7) |
| `license` | oui | `spdx` (expression SPDX), `url` (https), `restrictions` (`none`, `private-code-forbidden`, `no-redistribution`, `other`), `verified_at` (date de vérification sur le dépôt amont), `notes` |
| `upstream` | oui | `homepage`, `source` (https) |
| `image` | sauf `feed` | `registre/chemin@sha256:<64 hex>` : registre explicite (pas de nom court), **aucune étiquette** |
| `image_pending` | non | `true` : image construite par la CI de Scanoria et pas encore publiée (§ 8) ; exclusif avec `image`, interdit pour un `feed` |
| `version` | oui | version de l'outil (ou du format pour un `feed`), utilisable dans un nom de fichier |
| `resources` | oui | `min_ram_mb`, `min_cpu`, `disk_mb` : l'installation est refusée en dessous (§ 11) |
| `hostname` | `service` | libellé DNS (`sonarqube` → `sonarqube.<appliance>`) ; `null` sinon |
| `requires` | oui | `modules` (ids non `feed`), `feeds` (ids `feed`), `appliance` (`>=X.Y.Z`) — G1 |
| `conflicts` | non | ids incompatibles — G1 |
| `needs` | non | `sysctl` (liste blanche, posés et retirés par le module, plus `nofile`/`nproc` pour un module permanent), `postgres` (base dédiée, § 4.3) |
| `options` | oui | schéma des paramètres (§ 3) — G3 |
| `options_i18n` | non | traductions des titres et descriptions d'options |
| `scan` | `scanner` | exécution (§ 4) |
| `outputs` | `scanner` | sorties déclarées : `sarif: {path, version: "2.1.0"}` et/ou `cyclonedx: {path, version: "1.x"}` — G2 |
| `testbed` | `scanner` | banc d'essai (§ 5) — F12 |
| `service` | `service` | `{port, health_path, units, volumes, env, secrets, backup}` (§ 4.3) |
| `feed` | `feed` | `{format, mount, max_age_days, source: {kind: oci\|https, ref}, schedule}` |
| `health` | non | commande de santé dans l'image |
| `upgrade` | non | `{policy: on-demand}` : mise à jour détectée, appliquée à la demande, sauvegarde préalable. `notes` facultatif : `{risk: low\|medium\|high, summary: {fr, en}, breaking?, url?}`, notes de la version publiée affichées par la page « Mises à jour des modules » (le risque affiché est le plus élevé entre celui-ci et celui déduit des changements du manifeste) |

Tout champ inconnu est refusé, à tous les niveaux.

## 3. Options (G3)

`options` est un schéma JSON de type `object`, `additionalProperties: false`.
Chaque propriété :

- porte un `type` parmi `string`, `integer`, `number`, `boolean`, `array`
  (tableau de chaînes, avec `items`) ;
- a **obligatoirement** un `default`, conforme à la propriété (contrôlé par b10) ;
- peut utiliser `enum`, `minimum`/`maximum`, `minLength`/`maxLength`, `pattern`,
  `minItems`/`maxItems`/`uniqueItems`, `title`, `description`. Rien d'autre :
  la console génère le formulaire à partir de ce sous-ensemble ;
- a un nom `^[a-z][a-z0-9_]{0,40}$`.

Les traductions vont dans `options_i18n.<nom>.{fr,en}.{title,description}` ;
`title` et `description` du schéma servent de repli.

Les options sont validées et enregistrées à l'installation. À chaque analyse,
`scanoria-runner` fusionne les options installées et celles de la tâche, les
revalide contre ce schéma, puis remplace `{opt.<nom>}` dans `scan.command` (et
`scan.history_command`) par la valeur : booléen `true`/`false`, liste jointe par
des virgules, jeu de caractères `[A-Za-z0-9._,:=/@+-]` seulement, et jamais une
valeur commençant par « - » à la place d'un argument qui n'en commençait pas un.
Le banc d'essai (§ 5) utilise les valeurs par défaut.

## 4. Exécution d'un scanner (§ 6.4)

`scan.command` est l'argv complet : `command[0]` est passé en `--entrypoint`,
le reste en arguments. Le moteur lance le conteneur ainsi :

- `--network=none` (`scan.network: none`) ; `target` est réservé aux modules
  `dast` et à leur cible autorisée (§ 6.5) ;
- `scan.network: ai-relay` (modules d'analyse par IA, 0.7) : toujours
  `--network=none`, plus le socket du relais de `scanoria-ai`, le pont de
  l'appliance, l'AC interne et un jeton éphémère ; l'outil voit une API
  compatible OpenAI sur `OPENAI_BASE_URL`, avec la clé `OPENAI_API_KEY` et le
  modèle `SCANORIA_AI_MODEL` (`scanoria`). La commande tourne sous le pont,
  lancé par `scan.relay_python` (`python3` par défaut) : l'image doit donc
  contenir Python 3. Sans connecteur IA ou pour un projet « aucun envoi à
  l'IA », le module est `skipped`. Ses résultats sont marqués « IA » et hors
  verdict jusqu'à confirmation humaine (ARCHITECTURE § 14) ;
- `scan.network: target+ai-relay` (modules DAST par IA, 0.10, K9–K11) : la
  cible autorisée de l'analyse comme `target` (réseau DAST de l'analyse,
  `--dns=none`) plus le relais IA comme `ai-relay` ; le nom épinglé de la
  cible est écrit dans le `/etc/hosts` du relais, jamais résolu dans le
  conteneur. Bloc `scan.dast` obligatoire (§ 12) ;
- `scan.network: browser+ai-relay` (agents DAST par IA avec navigateur, 1.1,
  contrat 60) : le conteneur du module garde `--network=none` et le relais IA ;
  le runner lance à côté, depuis **la même image**, un conteneur compagnon
  jetable et confiné (Chromium sans tête derrière le courtier de l'appliance,
  `scan-tools/browser/broker.cjs`, monté sur `/scanoria-browser`) qui a seul le
  réseau de la cible. Les deux ne se parlent que par la socket Unix
  `SCANORIA_BROWSER_SOCKET` ; l'authentification de la cible ne va qu'au
  compagnon. L'image doit contenir Node.js (`node` dans le `PATH`),
  `playwright-core` résoluble par `NODE_PATH`, et Chromium
  (`SCANORIA_BROWSER_EXECUTABLE` ou navigateur de Playwright). Vocabulaire du
  courtier et garde-fous : § 12. Bloc `scan.dast` obligatoire ;
- `scan.pr_diff: required | optional` (0.7, K2 et K4) : pour une analyse de
  PR, le diff unifié base → tête calculé par le runner est monté en lecture
  seule sur `/pr.diff` (`SCANORIA_PR_DIFF`) ; `required` : le module est
  `skipped` hors PR, `optional` : il tourne aussi sans diff (ARCHITECTURE § 14) ;
- `scan.network: forge` (0.9, H8, module `renovate` seulement) : le module ne
  tourne que pour une tâche de remédiation (bloc `remediation` de la tâche,
  déclencheur `remediation`), seul, sans cache. Son conteneur reçoit le réseau
  de récupération `scanoria-fetch` et les triplets nftables de `git-fetch`
  (conteneur, adresse, port), limités à l'API de la forge du projet et aux
  registres déclarés (option `registries`, sinon les registres publics de
  l'écosystème), résolus par le runner et épinglés par `--add-host`, sans DNS
  dans le conteneur ; le jeton de forge du projet est passé par nom
  (`RENOVATE_TOKEN`), jamais dans l'argv ni le journal. La configuration de
  Renovate est construite par le runner (`scanoria/forgenet.py`) : paquets
  vulnérables seulement, une PR par dépendance, priorités H3, aucun script ni
  commande après mise à jour, aucune fusion, configuration du dépôt ignorée.
  Forge ou registre injoignable : le module est indisponible, rien d'autre ne
  change (b43-remediation, b43-live) ;
- `scan.resolution` (1.1.29, OSV-Scanner seulement, décision du 2026-12-07) :
  `{command, hosts, paths, lockfiles}`. Quand un fichier de `/src` correspond
  à `paths` (`requirements*.txt`) sans fichier de `lockfiles` dans le même
  répertoire (`poetry.lock`, `uv.lock`… : rien n'est alors envoyé), le runner
  lance `resolution.command`, qui complète les dépendances transitives par le
  service de résolution `hosts` (deps.dev), au lieu de `command` (hors ligne,
  `--no-resolve`). Le conteneur reçoit le réseau `scanoria-fetch` et les seuls
  triplets nftables vers ces hôtes (port 443, adresses résolues par le runner
  et épinglées par `--add-host`, sans DNS ; jamais une IP littérale ni une
  adresse de l'appliance), pour la durée du module (`scanoria/resolvenet.py`).
  Une appliance qui sort par un proxy HTTPS (`https_proxy`) ne résout pas en
  ligne : ouvrir le proxy laisserait le conteneur joindre tout ce qu'il
  relaie. Sortent les noms et versions des paquets déclarés, jamais le code ;
  les vulnérabilités restent lues dans la base locale. Hôte introuvable ou
  interdit (appliance sans Internet, proxy) : la commande hors ligne tourne et
  l'entrée du module porte `resolution: offline` ; service en échec pendant
  l'exécution : `resolution: failed` (le code 127 d'OSV-Scanner n'est alors
  pas une erreur si toutes les lignes d'erreur du journal viennent de la
  résolution). Les deux sont notés dans la couverture
  (`transitive-unresolved`, G15), sans rendre le verdict non concluant : les
  dépendances déclarées sont vérifiées comme en 1.1.28, la résolution ne fait
  qu'ajouter les transitives. Résultat jamais repris (V4). L'option
  `online_resolution: false` du module la coupe (b14-runner) ;
- tâche de vérification (0.9, I4, contrat 46 : `verify: true`, `patch`) : un
  seul module, sans cache, source Git ; le runner revalide le diff
  (`scanoria/patch.py`, mêmes règles que la console) puis l'applique au commit
  analysé avant de lancer le module, sans suivre de lien symbolique ; un diff
  refusé (suppression ou création de fichier, exception en ligne `# nosec`,
  fichier d'exceptions, CI ou verrouillage hors du fichier visé…) rend
  `E_PATCH_INVALID` ;
- `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
  utilisateur 65534, limites mémoire, CPU et PIDs, délai `scan.timeout_s` ;
- sources en lecture seule sur `/src`, `/out` écrivable, `/tmp` en tmpfs ;
- chaque base de `requires.feeds` en lecture seule sur `/feeds/<id>`
  (`feed.mount`) ;
- variables d'environnement de `scan.env` (noms `^[A-Z][A-Z0-9_]*$`).

Le sous-ensemble du schéma ne sait pas contraindre les **noms** de clés
(`scan.env`, `needs.sysctl`, noms d'options) : ces règles sont vérifiées par
`tests/lib/modcheck.py` à l'intégration, et doivent l'être aussi par le service
root avant usage (principe 4).

`scan.exit_codes_ok` liste les codes de sortie normaux (OSV-Scanner sort en 1
quand il trouve des vulnérabilités). Les chemins de `outputs` doivent figurer
dans la commande. Aucun appel réseau : les outils sont lancés en mode hors
ligne (`--offline-vulnerabilities`, `--skip-db-update`…), seule exception la
résolution transitive de `scan.resolution` ci-dessus, et gitleaks masque
les secrets (`--redact`) pour que **leur valeur n'apparaisse jamais** dans la
sortie (§ 6.3).

Disposition des bases fournies :

| Base | Montage | Contenu |
|---|---|---|
| `trivy-db` | `/feeds/trivy-db` | répertoire de cache Trivy : `db/trivy.db`, `db/metadata.json` |
| `osv-db` | `/feeds/osv-db` | `osv-scalibr/<écosystème>/all.zip` (export OSV) |
| `epss` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, epss, epss_percentile}` par CVE |
| `kev` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, kev: true, kev_added}` par CVE |
| `eol` | aucun conteneur | `export.jsonl.gz` : `{product, label, category, purls, cpes, releases}` par produit d'endoflife.date qui a un purl ou un CPE |
| `cvelist` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, state, cvss, cvss_version, cvss_vector, cvss_by, cwe, ssvc_exploitation, ssvc_automatable, ssvc_impact, published, updated}` par CVE |
| `euvd` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, euvd_id, euvd_exploited, euvd_exploited_added, euvd_sources}` par CVE |
| `exploitdb` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, edb, edb_verified, edb_ids, edb_types, edb_first}` par CVE (métadonnées seulement) |
| `metasploit-meta` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, msf_exploit, msf_other, msf_rank, msf_modules}` par CVE |
| `nuclei-cves` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, nuclei, nuclei_templates}` par CVE |
| `cert-fr` | aucun conteneur | `export.jsonl.gz` : `{ref, kind, title, first, revised, rev?, closed?, cves, products}` par avis ou alerte |
| `nvd-cpe` | aucun conteneur | `export.jsonl.gz` : `{vuln_id, lm, status, cvss?, cvss_version?, m, truncated?}` par CVE (`m` : au plus 500 critères CPE vulnérables, puis un critère `u` sans version par produit écarté, 100 au plus) |
| `csaf` | aucun conteneur | `export.jsonl.gz` : `{url, ts, src, id, title, pub, ns, rel, cves, cpes, na, trunc?}` par document CSAF (`na` : au plus 500 déclarations « non affecté » `{c, t, ns, n, v, j}`) |

**Bases exportées pour la console (0.5, contrat 17).** Un `feed` peut déclarer
`feed.export: {format: jsonl.gz}`. Après chaque mise à jour réussie, le helper
copie l'export de la base active dans
`/var/lib/scanoria/feeds-export/<id>.jsonl.gz` (root:scanoria 0640, `rename(2)`
atomique) ; la console l'importe dans `vuln_intel` par lots, de façon
idempotente, et ne lit jamais `/var/lib/scanoria/feeds/`. Une copie impossible
rend `E_EXPORT_FAILED`, la base restant active. Les formats `epss-csv` (CSV
compressé de FIRST) et `kev-json` (catalogue de la CISA) sont validés ligne
par ligne : une seule ligne invalide (colonne manquante, valeur hors de
[0, 1], CVE mal formée, doublon, date impossible, nombre annoncé faux) refuse
tout le fichier et garde la base précédente. Ces bases ne sont requises par
aucun scanner : elles alimentent le quality gate (H3) et les Résultats.

**Veille (1.3.0, `docs/VEILLE.md`).**
- `eol` (W8, format `eol-json`) : liste complète d'endoflife.date (API v1
  `products/full`), validée produit par produit (nom, cycles, dates, purl et
  CPE) ; un produit invalide est ignoré, un document de moins de 50 produits
  valides est refusé. La console compare les purls (sans version) aux
  composants des SBOM : un cycle hors support, ou à moins de 90 jours de sa fin,
  devient un résultat `scanoria/eol/<produit>` de l'outil synthétique
  `scanoria-eol`, gravité `medium` (hors support) ou `low` (bientôt), catégorie
  `vuln-management`, qui ne bloque jamais le gate. L'outil figure dans
  `scan_modules` seulement si la base et un SBOM existent : sans eux, rien
  n'est déclaré corrigé.
- `osv-db` (W1, W15) : sans rien déclarer dans son manifeste (un helper
  antérieur exigerait alors un export qu'il ne sait pas produire), le helper
  tient l'index des avis `osv-index.jsonl.gz` à la racine de chaque version et
  publie `osv-db.jsonl.gz` : une ligne `meta`, les changements (`new`,
  `modified`, `withdrawn`, `removed`) des 7 derniers jours, puis les avis
  retirés. Le minuteur `scanoria-feeds-delta` (chaque heure) applique les avis
  de `modified_id.csv` publiés depuis la dernière date connue de chaque
  écosystème (au plus 1 500 par passage, les plus anciens d'abord, le passage
  suivant reprenant à la date du dernier traité) : nouvelle version avec liens
  physiques vers les archives inchangées, archives modifiées réécrites (place
  disque vérifiée avant). Un avis inutilisable est ignoré et compté
  (`delta.skipped`) ; un avis supprimé du dépôt d'OSV n'est constaté
  (`removed`) qu'au téléchargement complet. Chaque avis garde au plus 20 alias
  et 50 paquets. Une panne garde la base active et la mise à jour complète
  quotidienne rattrape ; un miroir hors ligne (F17)
  n'est jamais interrogé par le minuteur. Un lot hors ligne recalcule l'index
  et les changements contre la base locale. La console re-corrèle aussitôt les
  seuls projets dont le dernier SBOM contient un paquet touché, et un résultat
  dont la règle est un avis retiré ne compte plus dans le gate (raison
  `advisory-withdrawn`, informative). Le rapprochement se fait sur
  l'identifiant de règle seulement, jamais sur un alias : un GHSA retiré comme
  doublon laisse la CVE et son autre avis valables (un résultat de Trivy ou de
  Grype, dont la règle est la CVE, reste donc compté). Un paquet malveillant
  (H4) reste bloquant même si son avis est retiré.

Tests : `tests/b62-veille.sh` (sans root : index, changements, minuteur horaire
et base `eol` face à un faux serveur HTTPS), `webui/tests/unit/veille.test.ts`
et `webui/tests/integration/veille.test.ts` (PostgreSQL réel : imports, gate,
historique de l'avis, re-corrélation ciblée, résultats de fin de vie).

**Menace réelle (1.3.1, `docs/VEILLE.md`).** Cinq bases exportées pour la
console, déclarées `requires.appliance: ">=1.3.1"` (un helper antérieur ne sait
pas les lire) et proposées dans la sélection conseillée :
- `cvelist` (W2, format `cvelist-zip`) : la liste des releases du dépôt
  `CVEProject/cvelistV5` (API GitHub, sans jeton) désigne l'archive complète la
  plus récente, téléchargée une fois par jour (environ 500 Mo, au plus 2 Go,
  archive dans l'archive comprise) ; seuls les fichiers `cves/<année>/<n>xxx/CVE-….json`
  sont lus, un enregistrement invalide est ignoré, une archive sans
  enregistrement publié est refusée ;
- `euvd` (W4, format `euvd-dumps`) : vidages `dump/cve-euvd-mapping` (CSV) et
  `kev/dump` (JSON) de l'ENISA ;
- `exploitdb`, `metasploit-meta`, `nuclei-cves` (W7, formats `exploitdb-csv`,
  `msf-json`, `nuclei-cves`) : un fichier chacun, réduit à des comptes et des
  identifiants par CVE ; aucun code d'exploit n'est gardé.

La console range chaque base dans sa colonne `jsonb` de `vuln_intel` (import en
flux, lignes invalides ignorées, export presque vide refusé), en déduit la
maturité d'exploitation et l'indice de menace des Résultats, et la fiche
« menace réelle » d'un résultat (`GET /api/findings/{id}/threat`). Tests :
`tests/b63-veille-menace.sh` (sans root : lecture des cinq formats face à un faux
serveur HTTPS, manifestes), `webui/tests/unit/threat.test.ts`,
`webui/tests/unit/intel-gate.test.ts` et `webui/tests/integration/menace.test.ts`
(PostgreSQL réel : imports, maturité, indice identique en SQL et en TypeScript,
règles de gate, fiche et API).

**CERT-FR, NVD et produits hors SBOM (1.3.3, `docs/VEILLE.md`).** Deux bases
exportées pour la console, déclarées `requires.appliance: ">=1.3.3"` et
proposées dans la sélection conseillée :
- `cert-fr` (W5, format `certfr-json`) : listes `avis/json/` et `alerte/json/`
  de l'API du CERT-FR, puis le détail des seules publications nouvelles ou
  révisées (au plus 1 500 par passage, 900 secondes au plus) ; une publication
  invalide est ignorée et comptée, l'export précédent sert de base à la
  suivante ;
- `nvd-cpe` (W3, format `nvd-api`) : API CVE 2.0 du NVD sans clé, une page de
  1 000 CVE toutes les 6,5 secondes, synchronisation complète reprise d'une mise
  à jour à l'autre (état `state.json` de la version active, reprise une page
  avant la position gardée), puis fenêtres
  incrémentales `lastModStartDate`/`lastModEndDate` ; un refus `403`, `429` ou
  `503` est retenté une fois après 30 secondes, puis la mise à jour s'arrête et
  garde la base active. Jamais de requête par CPE.

La console range `cert-fr` dans `certfr_publications` et la colonne `certfr` de
`vuln_intel`, `nvd-cpe` dans `nvd_cves` et `nvd_cpe_matches` (imports en flux,
idempotents, export presque vide refusé), puis crée à chaque analyse les
résultats `scanoria-nvd` des composants génériques à CPE et des produits
déclarés (`declared_products`). Tests : `tests/b64-veille-produits.sh` (sans
root : lecture des deux formats face à un faux serveur HTTPS, reprise de la
synchronisation complète, manifestes), `webui/tests/unit/veille-produits.test.ts`
et `webui/tests/integration/veille-produits.test.ts` (PostgreSQL réel : imports,
résultats CPE et gate, produits déclarés et droits, couverture).

**CSAF et VEX des éditeurs (1.3.4, `docs/VEILLE.md`).** Base `csaf` (W6, format
`csaf-providers`), déclarée `requires.appliance: ">=1.3.4"` et proposée dans la
sélection conseillée : agrégateur CSAF du BSI, puis `provider-metadata.json` de
chaque fournisseur de confiance et ses distributions publiques (répertoire
`changes.csv` ou flux ROLIE TLP WHITE/CLEAR), documents des 365 derniers jours
nouveaux ou changés seulement (3 000 par passage, 1 500 secondes au plus).
Options : `extra_providers` (fournisseurs ajoutés, 20 au plus) et `skip`
(préfixes d'adresses écartés, VEX de Red Hat par défaut). La console range les
documents dans `csaf_documents` et `csaf_not_affected`, et résume par CVE dans la
colonne `csaf` de `vuln_intel`. Tests : `tests/b65-veille-csaf.sh` (sans root :
lecture face à un faux serveur HTTPS, reprise, refus des adresses non sûres,
manifeste), `webui/tests/unit/veille-csaf.test.ts` et
`webui/tests/integration/veille-csaf.test.ts` (PostgreSQL réel : import,
rapprochement, demande d'exception, Veille et produits).

En 0.2, les modules `feed` sont déclaratifs (manifeste seulement) : leur mise à
jour planifiée et les lots hors ligne signés arrivent en 0.6 (§ 9).

### 4.1 Historique Git et gravités (0.3)

| Champ de `scan` | Défaut | Rôle |
|---|---|---|
| `history` | `shallow` | `full` : le scanner lit l'historique Git. Le runner fait alors un clone complet ; une option booléenne `history` à `false` le désactive pour un projet. La sortie est reprise du cache (V4) pour un commit déjà analysé : la clé porte l'empreinte du commit et celle de l'arbre. |
| `history_command` | — | argv lancé à la place de `command` quand l'historique est lu ; exige `history: full`. Le dépôt Git est monté en lecture seule sur `/git` (`/src/.git` contient `gitdir: /git`) ; sans historique, `/git` n'est pas monté. |
| `severity_map` | — | gravité native → `critical`…`info`, lue par l'ingestion (G5). |

gitleaks déclare `history: full` : `gitleaks git` parcourt tous les commits d'un
dépôt, `gitleaks dir` reste utilisé pour une archive.

### 4.2 scanoria-runner (ARCHITECTURE § 12)

Service root, file `/var/lib/scanoria/scans/jobs/incoming/` alimentée par
`scanoria-worker`. Pour chaque tâche :

1. **Contrôles** : fichier régulier du compte `scanoria`, 0600, lien unique,
   256 Kio au plus, JSON strict conforme à `scan-job.schema.json`, identifiant
   égal au nom du fichier. Le fichier est déplacé dans `jobs/work/`, lu, puis
   supprimé aussitôt. Refus : `result.json` avec `E_JOB_INVALID` (`input`).
2. **Plan vérifié** : chaque module doit être sain, actif et à la version
   demandée dans le registre ; image, commande, délai, limites, sorties et
   bases viennent du manifeste. Absent : `missing` (`E_MODULE_MISSING`,
   `input`) ; options hors schéma : `E_OPTIONS_INVALID` ; module système ou
   entrée non lue (`repo`, `archive`) : refusé ou `skipped`.
3. **Source** (`fetch.py`) :
   - dépôt Git : conteneur jetable de l'image `git-fetch`, sans capacité,
     racine en lecture seule, utilisateur 65534, sur le réseau podman
     `scanoria-fetch` (10.89.250.0/24 par défaut, déclaré dans `share/scanoria/runner/fetch-network.conf`, sans DNS) ; le runner résout lui-même
     l'hôte de la forge (adresses de bouclage, lien local, multidiffusion et
     réseau de récupération refusées), passe l'adresse par `--add-host`, et
     ouvre dans la table nftables `inet scanoria_fetch` le seul triplet
     (conteneur, forge, port) le temps du clone. Git sans configuration
     système ni globale, `core.hooksPath=/dev/null`, `core.symlinks=false`,
     protocoles `https` et `ssh` seulement, sans sous-module ni redirection,
     `--no-tags`, profondeur 1 sauf historique. Jeton : variable
     d'environnement héritée par podman (jamais dans l'argv ni l'URL), lue par
     un assistant d'identification en ligne ; `GIT_ASKPASS=/bin/false`. Clé
     SSH : tmpfs `/run/scanoria/runner-cred/<id>/`, 0400, avec `known_hosts`
     strict. AC du système (`/etc/ssl/certs/ca-certificates.crt`) montée pour
     les forges à certificat d'entreprise ;
   - archive : seul fichier de `uploads/<upload_id>/` (`source.zip`,
     `source.tar`, `source.tar.gz`), reconnu par son en-tête, extrait sans
     lien ni fichier spécial (listés dans `source.skipped`) ; un chemin absolu
     ou avec « .. » refuse l'archive (`E_ARCHIVE_UNSAFE`) ;
   - bornes : 100 Mio par fichier (`size`), 4 Gio et 200 000 fichiers au total
     (`limit`) ; les fichiers écartés sont supprimés et listés (G15).
4. **Modules** : conteneur confiné (`testbed.confined_args`), sources en
   lecture seule sur `/src`, `/out` propre au module ; durée, pic mémoire
   (`memory.peak`) et temps CPU (`cpu.stat`) relevés dans le cgroup du
   conteneur ; journal stdout+stderr borné à 1 Mio, jeton masqué.
5. **Sorties** (G2) : lues sans suivre de lien, validées (SARIF 2.1.0 ou
   CycloneDX), copiées dans `results/<id>/<module>/` (0640 root:scanoria) ;
   `result.json` est écrit en dernier, validé contre `scan-result.schema.json`.

Classes d'erreur (G12) :

| Classe | Codes |
|---|---|
| `infra` (relancée par le worker) | `E_MODULE_TIMEOUT`, `E_MODULE_OOM`, `E_IMAGE_MISSING`, `E_PODMAN`, `E_RUNNER_RESTARTED`, `E_RUNNER_INTERNAL`, `E_SOURCE_NETWORK`, `E_SOURCE_TIMEOUT`, `E_SOURCE_RESOLVE`, `E_FETCH_NETWORK`, `E_DISK_FULL` |
| `tool` | `E_TOOL_EXIT`, `E_INVALID_OUTPUT` |

`E_PODMAN` n'est rendu pour un code 126 ou 127 que si le journal porte l'erreur
de démarrage du moteur de conteneurs (crun, runc, « OCI runtime ») ou d'une
enveloppe Scanoria dont l'outil ne démarre pas ; le code 125 l'est toujours.
Sinon le code vient de l'outil lui-même (OSV-Scanner sort en 127 sur une erreur
générale) : `E_TOOL_EXIT`, avec la raison de l'enveloppe ou, à défaut, la
dernière ligne d'erreur de l'outil, sans relance (1.1.28).
| `input` | `E_JOB_INVALID`, `E_MODULE_MISSING`, `E_MODULE_INVALID`, `E_OPTIONS_INVALID`, `E_INPUT_UNSUPPORTED`, `E_NETWORK_UNSUPPORTED`, `E_SOURCE_URL`, `E_SOURCE_REF`, `E_SOURCE_ADDRESS`, `E_SOURCE_AUTH`, `E_SOURCE_HOSTKEY`, `E_SOURCE_NOT_FOUND`, `E_SOURCE_FETCH`, `E_SOURCE_TOO_LARGE`, `E_FETCH_MODULE_MISSING`, `E_ARCHIVE_MISSING`, `E_ARCHIVE_INVALID`, `E_ARCHIVE_UNSAFE` |

Capacité : `/run/scanoria/runner.json` `{slots, busy, updated_at}`, avec
`slots` = (RAM − 3 Go réservés − services permanents) ÷ max(limite du plus gros
scanner actif, 1 Go du clone), borné à 1…8 et au nombre de CPU. Au démarrage,
une tâche interrompue est publiée en `E_RUNNER_RESTARTED` ; les résultats sont
purgés après 24 h. `scanoria-selftest` contrôle `runner.alive`.

Bornes et reprise : une tâche n'est admise que s'il reste 2 Gio libres ; un
clone (`/git` et `/src` réunis) est arrêté au-delà de 8 Gio ou si l'espace libre
passe sous 2 Gio. Une forge qui résout vers l'appliance n'est joignable que
sur le port 443 (proxy inverse, forge installée comme module). Une tâche dont
l'identifiant est déjà en cours ou déjà publié est écartée sans résultat. Au
démarrage, l'ensemble nftables `allow4` est vidé et les conteneurs
`scanoria-fetch-*` / `scanoria-scan-*` orphelins sont retirés.

### 4.3 Modules permanents : `service` et `runner` (0.4)

Le service root prend tout en charge ; le manifeste ne déclare que le besoin.

- **Réseaux.** Chaque module permanent reçoit un sous-réseau /24 du bassin
  `10.90.0.0/16` (`/usr/share/scanoria/modules/services-network.conf`) :
  réseau `scanoria-mod-<id>` (passerelle `10.90.N.1`, joignable par le proxy
  et par PostgreSQL) et réseau **interne** `scanoria-mod-<id>_scan`, sans
  sortie, pour dialoguer avec les conteneurs d'analyse.
- **Base PostgreSQL** (`needs.postgres: true`). Rôle et base `mod_<id>`
  (tirets remplacés par `_`), propriétaire unique, `PUBLIC` révoqué. Accès
  ouvert seulement depuis le sous-réseau du module
  (`/etc/postgresql/16/main/scanoria-modules-hba.conf`, inclus par
  `pg_hba.conf`, `scram-sha-256`), et par nftables du bassin vers le port 5432.
  PostgreSQL écoute alors sur toutes les interfaces
  (`conf.d/scanoria_modules.conf`) : il redémarre une seule fois, au premier
  module qui en a besoin, puis un simple rechargement suffit.
- **Variables** (`service.env`) : non secrètes, gabarits `{db_host}` (la
  passerelle), `{db_port}`, `{db_name}`, `{db_user}`, `{db_url_jdbc}`,
  `{hostname}`, `{host_port}`, `{opt.<nom>}`. `{db_password}` est refusé.
- **Secrets** (`service.secrets`) : valeurs aléatoires générées par le helper,
  jamais par la console ni le catalogue, fichiers root `0600` dans
  `/var/lib/scanoria/modules/<id>/secrets/`, transmis par secret Podman
  `scanoria-mod-<id>-<nom>` : monté sur `/run/secrets/<nom>`, ou, avec
  `env`, injecté **seulement** dans cette variable (pas de montage).
  `db-password` est créé d'office pour un module `needs.postgres`.
- **Réglages noyau.** `vm.max_map_count`, `fs.file-max`, `fs.inotify.*`,
  `net.core.somaxconn` : un fichier `/etc/sysctl.d/60-scanoria-<id>.conf`
  par module, valeur = maximum des modules installés et de la valeur
  courante (jamais abaissée) ; `nofile`/`nproc` deviennent des `Ulimit=`
  de l'unité. Toute autre clé est refusée (`E_SERVICE_RESOURCES`).
- **Ressources.** Un module `service` trop gros pour la machine est refusé
  avec `E_SERVICE_RESOURCES` (ressource, besoin, disponible, modules déjà
  installés).
- **Préparation** (`provision`). Après la santé, à l'installation et à
  chaque activation, le helper appelle le crochet `provision.run(m, info)`
  du module s'il existe (`{host_port, secrets_dir, network, timeout,
  phase}`) : création d'un jeton, branchement OIDC… Son échec annule
  l'installation.
- **Sauvegarde** (`service.backup`, sinon tous les volumes). Dans
  `/var/lib/scanoria/backups/modules/<id>/<horodatage>/` : `db.dump`
  (`pg_dump -Fc`), `volume-<nom>.tar` (module arrêté le temps de la copie)
  et `manifest.json` écrit en dernier (version, image, motif, empreintes
  SHA-256). Les 3 dernières sont gardées ; une sauvegarde incomplète est
  écartée. Faite d'office avant chaque mise à jour (motif `update`) et à la
  demande depuis la console (`backup-module`).
- **Restauration** (`restore-module`, confirmée dans une modale). Le helper
  revérifie le manifeste et chaque empreinte, refuse une sauvegarde d'une
  autre version (`E_BACKUP_INVALID`), arrête le module, recrée la base et
  les volumes, puis attend la santé.
- **Mise à jour.** Sauvegarde, nouvelle image, santé ; en cas d'échec,
  restauration de la sauvegarde et retour aux unités précédentes. Le journal
  des étapes (`backup`, `pulled`, `failed:…`, `restored`, `previous`) est
  rendu dans le résultat de la demande.
- **Consommation** (`modules_usage` de `state.json`, F14) : mémoire et CPU
  lus dans le cgroup de l'unité, disque = volumes + base (recalculé toutes
  les 15 minutes). Le CPU est `null` au premier relevé.
- **Désinstallation** sans conservation des données : base, rôle, secrets,
  volumes, réglages noyau et sauvegardes sont supprimés.

### 4.4 Fonctions optionnelles et variantes d'image (plugin de branches)

Un service peut offrir une **fonction optionnelle** fournie par une extension
tierce, par exemple l'analyse des branches et des PR de SonarQube Community
Build par le plugin libre
[sonarqube-community-branch-plugin](https://github.com/mc1arke/sonarqube-community-branch-plugin)
(LGPL-3.0, non maintenu par SonarSource). Une variante doit être libre et
sans restriction (`license.restrictions: none`, principe 1).

- `service.features: [branches]` déclare la fonction ; l'option booléenne du
  même nom (`options.properties.branches`, **vraie par défaut**, principe 8)
  la porte.
- `service.variants[]` la fournit : `image` (épinglée par empreinte, même
  application avec l'extension), `version` (de l'extension), `base_version`
  (doit égaler `version` du module), `license`, `upstream`, et `leaves`
  (fichiers que la variante dépose dans un volume, par préfixe dans un
  répertoire : `{volume: extensions, dir: plugins, prefix: sonarqube-community-branch-plugin}`).
- **Compatibilité** : une variante n'est retenue que si sa `version` partage
  la version majeure.mineure du module (règle du plugin) et si `base_version`
  est la version du module. `catalog/build.py` refuse une variante
  incompatible ; le helper la revérifie.
- Le helper stocke un **manifeste effectif** : l'image de la variante retenue
  et `active_variant`. Sans variante compatible, l'image d'origine est gardée
  et l'état publié dit pourquoi (`features.<nom>.code` : `disabled`,
  `incompatible`, `unavailable`), affiché sur la fiche du module.
- Une variante publiée **après** la version du module (plugin sorti après
  SonarQube) s'applique comme une mise à jour à la même version, sauvegarde
  comprise ; la console la propose d'elle-même.
- Avant de démarrer une image sans la variante (option coupée, nouvelle
  version sans plugin compatible), les `leaves` des variantes de l'ancien et
  du nouveau manifeste sont retirés du volume, par descripteurs et sans suivre
  aucun lien : un plugin laissé sans son agent Java empêcherait SonarQube de
  démarrer.
- Côté scanner, `scan.refs: default-branch` + `scan.refs_feature: branches` :
  sur une autre branche, le module n'est lancé que si le service a la fonction
  active ; le runner passe alors `SCANORIA_BRANCH` (référence raccourcie :
  `refs/heads/` et `refs/tags/` retirés), et `sonar_scan.py` ajoute
  `sonar.branch.name` puis lit issues et hotspots sur cette branche.
  Une étiquette (`refs/tags/v1.2`) est analysée comme une branche du même nom.
  `sonar_scan.py` sait déjà passer `sonar.pullrequest.*` depuis
  `SCANORIA_PR_KEY`, `SCANORIA_PR_BRANCH` et `SCANORIA_PR_BASE`, mais le runner
  ne les fournit pas encore : les PR arrivent avec leur analyse incrémentale
  (G18, 0.7). Les appliances antérieures ignorent `refs_feature` et restent
  sur la branche par défaut.
- Une installation antérieure à l'option (sans état publié) prend le défaut
  de l'option : la variante devenue compatible est proposée en mise à jour,
  et les scanners qui dépendent du service (sonar-scanner) reprennent alors le
  manifeste du catalogue à version et image égales (`refresh_dependents`).

**Épingler une nouvelle version du plugin** : relever l'empreinte de
`docker.io/mc1arke/sonarqube-with-community-branch-plugin:<version SonarQube>-community`,
revérifier la licence, remplir le gabarit commenté de
`modules/sonarqube/module.yaml`, incrémenter `catalog/VERSION`. `b17-live`
éprouve alors la variante déclarée (sinon la dernière image publiée du plugin).

### 4.5 SBOM : Syft, Grype, Dependency-Track (0.5, contrat 14)

- **Enchaînement dans une analyse** (`sbom.py`). Les producteurs de SBOM
  (sortie `cyclonedx`) passent en premier ; le premier SBOM obtenu est copié
  dans `sbom/sbom.cdx.json` de l'espace de travail. Un module
  `scan.prefers_sbom` (Grype) lance alors `scan.sbom_command` avec ce SBOM
  monté sur `/src` à la place du dépôt, exactement comme en re-corrélation
  (contrat 16) ; sans SBOM, il analyse le dépôt (`scan.command`). Un module
  `requires_sbom` (dtrack-upload) lit le SBOM sur `/sbom` ; sans SBOM, il est
  sauté (`E_SBOM_MISSING`). OSV-Scanner et Trivy gardent leur commande
  habituelle dans une analyse : leur `sbom_command` ne sert qu'à la
  re-corrélation. Un module `service_optional` sans son service est sauté
  (`E_SERVICE_MISSING`). L'ordre de la tâche est gardé dans le résultat.
- **Syft** produit du CycloneDX 1.6, sans réseau. La console range le SBOM
  dans `sbom_components` (au plus 50 000 composants, purl normalisé, licences,
  dépendance directe ou transitive, chemins) ; un SBOM invalide rend le
  module `invalid-output`, jamais une ingestion partielle. Les composants
  sans purl utilisable sont comptés dans la couverture (G15,
  `coverage.sbom.ignored_no_purl` / `ignored_invalid_purl`). L'export
  CycloneDX de l'onglet SBOM est régénéré depuis cette table (les sorties du
  runner sont purgées après 24 h).
- **grype-db** : le helper lit `latest.json` d'Anchore, télécharge l'archive
  (empreinte vérifiée), puis la prépare par `grype db import` dans un
  conteneur confiné sans réseau ; rien de téléchargé n'est exécuté et la
  mise à jour automatique de Grype est coupée (`GRYPE_DB_AUTO_UPDATE=false`).
- **Dependency-Track** (`dtrack.<appliance>`) : PostgreSQL, santé sur
  `/api/version`, sauvegarde de la base. Mise en service par le helper : mot
  de passe `admin` remplacé (gardé en `secrets/admin-password`, 0600),
  équipe « Scanoria (analyses) » limitée à `BOM_UPLOAD`,
  `PROJECT_CREATION_UPLOAD`, `VIEW_PORTFOLIO` et, depuis la 1.1,
  `VIEW_VULNERABILITY` et `VIEW_POLICY_VIOLATION`, clé d'API en
  `secrets/scan-token`. Depuis la 0.6, le service n'a plus d'accès sortant :
  ses miroirs OSV et EPSS sont servis par l'appliance (`dtmirror.py`), les
  autres sources sont coupées et affichées comme trous de couverture.
- **Pilotage depuis la console (1.1)**. Le détail du module dans le
  Catalogue montre l'état de Dependency-Track sans ouvrir son interface :
  santé et raisons (service muet, mot de passe admin changé à la main, clé
  d'analyse invalide, droits manquants, état ancien), mesures du portefeuille,
  projets créés par Scanoria rattachés à leur projet (orphelins signalés) avec
  leurs versions et leurs mesures, autres projets comptés, politiques, dernier
  nettoyage. La console ne joint jamais le service : elle dépose
  `manage-dtrack {action}` et lit `/var/lib/scanoria/dtrack/status.json`
  (`dtadmin.py`). `sync` (toutes les heures) remet l'équipe d'analyse à ses
  droits et sa clé en état, marque du tag `scanoria` les projets
  `scanoria-<12 hex>` dont la clé est celle d'un projet Scanoria existant
  (liste relue en base par le helper), puis publie l'état. `cleanup`, jamais
  automatique, supprime les projets marqués dont le projet Scanoria n'existe
  plus et ne garde que les 20 versions datées les plus récentes de chaque
  projet ; il est refusé si la console ne compte aucun projet. Un projet non
  marqué n'est jamais
  touché. Un administrateur peut synchroniser ou nettoyer ; le nettoyage
  passe par une modale de confirmation. L'accès à l'interface reste celui du
  module : connexion unique si elle est active, sinon `admin` et
  « Réinitialiser le mot de passe admin » (affiché une seule fois).
- **dtrack-upload** (`network: service:dependency-track`, contrat 12) envoie
  le SBOM par `PUT /api/v1/bom` : un projet Dependency-Track par projet
  Scanoria (`scanoria-<12 hex>`), version = référence analysée. Il relit
  l'inventaire et le rend en CycloneDX avec la propriété
  `scanoria:dtrack:project` : la console relie l'analyse au projet et affiche
  le lien. Depuis la 1.1.24, il relit aussi les vulnérabilités
  (`/api/v1/finding/project/<uuid>`, suppressions comprises) et les violations
  de politique (`/api/v1/violation/project/<uuid>`) et les rend en SARIF 2.1.0
  (`/out/dtrack.sarif`) : identifiant de l'avis en `ruleId`, alias CVE et GHSA,
  `purl` et gravité de Dependency-Track en propriétés. La clé de recoupement F16
  est donc la même que celle de Grype, Trivy ou OSV-Scanner pour la même
  vulnérabilité du même paquet : le quality gate la compte une fois. Une
  violation devient `dtrack-policy-<politique>` (FAIL `high`, WARN `medium`,
  INFO `low`). Une suppression faite dans Dependency-Track est importée avec
  `dtrackSuppressed`, mais n'est pas une approbation (J15) : le résultat
  compte comme les autres tant qu'une exception n'est pas approuvée dans la
  console. Module `service_optional` : service absent, injoignable, clé
  invalide ou erreur de l'outil → module sauté avec sa raison, jamais une
  analyse non concluante (G13).

### 4.6 SAST, IaC, CI et jeux de règles G4 (0.7, chantier A, contrat 34)

- **Enveloppe commune** `scan-tools/sast/sast_run.py` (outil `sast`, monté sur
  `/scanoria`) : `python3 -I /scanoria/sast_run.py <moteur> --out=/out/<moteur>.sarif`
  pour Opengrep, Semgrep CE, Checkov, Bandit, zizmor et Scorecard. Elle lance
  l'outil sans réseau, puis revoit le SARIF : chemins relatifs à `/src` (un
  chemin « .. » ou absolu est écarté), extraits bornés à 400 caractères, et pour
  les règles de secrets (identifiant, CWE-259/321/547/798, étiquette « secret »)
  extrait, message et corrections remplacés : la valeur n'est jamais recopiée.
  Bandit (JSON) et Scorecard (JSON) sont convertis en SARIF ; codes de sortie :
  0 réussite, 2 échec de l'outil, 3 règles invalides, 4 aucune règle.
- **Opengrep** est le SAST par défaut ; ses règles maison
  (`rules/opengrep/scanoria-base.yaml`, AGPL, identifiants `scanoria-…`) s'ajoutent
  aux jeux G4 tant que l'option `builtin_rules` reste vraie. **Semgrep CE**
  n'exécute que des jeux importés par l'administrateur (les règles officielles
  sont sous Semgrep Rules License : usage interne, redistribution interdite) ;
  sans jeu rattaché au profil, il n'est pas planifié (trou de couverture
  `no-ruleset`) et le runner le marque `skipped` (`E_RULESET_NONE`).
- **Suivi de la donnée (1.6.1, Q1)** : la passe principale d'Opengrep suit la
  donnée entre fonctions (`--taint-intrafile --dataflow-traces`). Si un jeu a
  une règle `mode: taint` avec `options.interfile: true` (règles maison ou jeu
  G4), une seconde passe la suit entre fichiers, à 3 appels de profondeur, puis à
  1 pour les règles arrêtées au délai ; délais et mémoire bornés
  (`INTERFILE_PASSES`). Elle ne fait jamais échouer le module : son état
  (`complete`, `partial`, `failed`) est dans les propriétés du SARIF et devient
  le trou de couverture `interfile-partial`. Une règle de teinte et une règle de
  forme de même CWE sur les mêmes lignes donnent un seul résultat, celui de la
  règle de forme, avec le chemin (`codeFlows`, 40 étapes au plus). Cas annotés :
  `tests/fixtures/opengrep`, lus par `tests/lib/opengrep_cases.py`.
- **Checkov et KICS** : gravités natives par `severity_map` (G5) ; Checkov ne
  publie pas de gravité dans son SARIF (niveau `error` → `medium`).
- **zizmor (H1)** ne tourne que sur un dépôt qui contient des workflows GitHub,
  Forgejo ou Gitea, ou une action (`applies_to`), hors ligne (`--offline`).
  L'enveloppe lui nomme un par un les workflows de `.forgejo` et `.gitea`, qu'il
  ne cherche pas seul ; sans aucun fichier à auditer (sortie 3 de zizmor), elle
  écrit un résultat vide, mais des workflows tous illisibles restent une erreur. **Scorecard (H2)** tourne en
  `--local` : les contrôles qui interrogent l'API de la forge (revue, protection
  de branche, mainteneurs) ne sont pas évalués, c'est un trou de couverture
  assumé. Un contrôle faible donne un résultat informatif ou `low` ; seul le
  score global sous `min_score` (option, défaut 4) donne
  `scorecard/score-below-threshold`, `high`, catégorie `ci`, donc bloquant par
  défaut (famille SAST du quality gate).
- **Jeux de règles G4** : versions immuables en base (`rulesets`,
  `ruleset_versions`), rattachées aux profils (`profile_rulesets`, dernière
  version ou version épinglée). Le plan d'analyse fige slug, version et sha256
  par module (G11) ; le worker dépose le contenu dans
  `jobs/rulesets/<sha256>` (0600, propriétaire scanoria) ; le runner le relit
  sans faire confiance à la console (lien unique, propriétaire, taille ≤ 1 Mio,
  empreinte, contrôles statiques) et le monte en lecture seule sous
  `/rules/<slug>/` : `rules.yaml` (Opengrep, Semgrep), `gitleaks.toml`
  (`GITLEAKS_CONFIG`, un seul jeu ; `[extend]` limité à `useDefault`),
  `policies.yaml` (Checkov), requêtes KICS dépliées en
  `<id>/{metadata.json,query.rego}`. Un jeu invalide donne une erreur
  `E_RULESET_INVALID` de classe `input`, jamais un résultat vide. La clé de
  réutilisation (V4) inclut les empreintes des jeux.
- **Jeu gitleaks de base (1.1.25)** : sans jeu gitleaks rattaché au profil, le
  runner monte le jeu réservé `scanoria-base`
  (`/usr/lib/scanoria/rules/gitleaks/scanoria-base.toml`) : toutes les règles
  par défaut de gitleaks (`useDefault`), plus des listes d'exclusion limitées
  aux règles génériques `generic-api-key` et `curl-auth-header`, évaluées par
  gitleaks sur la valeur elle-même (jamais sortie du conteneur) : mot qui dit
  la valeur factice (`demo`, `example`, `changeme`, `dummy`…), valeur « à
  remplacer » (`your-…`), remplissage (`xxxxx`, `****`). Les règles d'un fournisseur (clé
  AWS, jeton GitHub, clé privée…) ne sont jamais concernées. Un
  `.gitleaks.toml` du dépôt analysé prime (gitleaks le lit lui-même) ; un jeu
  rattaché remplace le jeu de base. Le banc d'essai (F12, G14) tourne avec ce
  jeu, son empreinte entre dans la clé V4. Batterie `tests/b61-secrets-factices.sh`.
- **Validation** : demande `validate-ruleset` (moteur, sha256, au plus 10
  exemples de 8 Kio) ; le helper lance le module du moteur, confiné, sur les
  seules règles du jeu (règles intégrées retirées quand l'outil le permet) et
  rend `ok`, les erreurs du moteur et le nombre de résultats par exemple.

### 4.7 Lint : ShellCheck, hadolint, actionlint (1.0.5)

La catégorie `lint` est demandée par les profils `rapide`, `complet` et
`release` et par la détection F1 (scripts shell, Dockerfile, workflows) ; sans
ces modules, la console affichait « Aucun module du catalogue ne couvre :
lint ». Les trois passent par l'enveloppe `sast_run.py` (moteurs `shellcheck`,
`hadolint`, `actionlint`), qui cherche elle-même les fichiers dans `/src`
(sans suivre de lien, hors `node_modules`, `vendor`, `.git`…, au plus 5 000
fichiers de 1 Mio), les passe par lots en chemins relatifs, puis convertit le
JSON natif en SARIF 2.1.0 (aucun extrait de code recopié) :

- **ShellCheck** : `.sh`, `.bash`, `.ksh`, `.dash`, `.bats`, et fichiers sans
  extension dont la première ligne désigne sh, bash, dash ou ksh ; règle
  `shellcheck/SCxxxx`. `applies_to` : détection `shell`, plus `bin/`,
  `scripts/` et `hooks/` pour les scripts sans extension.
- **hadolint** : `Dockerfile`, `Containerfile`, `Dockerfile.<x>`,
  `<x>.Dockerfile` (hors `.md`, `.txt`…) ; règles `hadolint/DLxxxx` et
  `hadolint/SCxxxx` (ShellCheck intégré sur les `RUN`).
- **actionlint** : `.github/`, `.forgejo/` et `.gitea/workflows/*.y{a,}ml`,
  ShellCheck sur les scripts `run:` ; règle `actionlint/<kind>`. Pour Forgejo
  et Gitea, les étiquettes de runner, la clé `enable-openid-connect` et le
  contexte `forge` (valides là, refusés par actionlint) sont écartés.

Gravités : `error` → `medium`, `warning` → `low`, `info` et `style` → `info`.
La catégorie `lint` relève de la famille « autre » du quality gate : jamais
bloquante. Le `.shellcheckrc`, le `.hadolint.yaml`, l'`actionlint.yaml` du
dépôt et les directives en commentaire sont respectés. Images : binaire
statique de l'image officielle (épinglée par empreinte, étape `upstream`)
copié sur `python:3.13-slim` ; actionlint embarque aussi ShellCheck.

## 5. Banc d'essai (F12)

`testbed/` est un petit dépôt **piégé volontairement** : faux secrets de forme
reconnaissable, dépendance vulnérable connue, IaC fautive. Après
l'installation, le moteur y lance le scanner et vérifie `testbed.expect` ; le
module n'est activé que si toutes les attentes passent. Les canaris nocturnes
(G14) rejoueront le même banc.

```yaml
testbed:
  path: testbed/
  expect:
    - { rule: CVE-2021-44906, category: sca, min: 1 }
```

Une attente compte les résultats SARIF dont `ruleId` vaut `rule` (obligatoire :
une attente sans règle passerait sur n'importe quel bruit). `category` est une
étiquette pour le rapport. `min` vaut au moins 1.

Règles du banc d'essai :

- fichiers ordinaires seulement (ni lien, ni fichier spécial), noms en
  `[A-Za-z0-9._+@-]`, chemin relatif au module ;
- faux secrets **générés au hasard**, d'un format qui n'est pas celui d'un
  fournisseur réel protégé par le blocage des poussées de GitHub, et jamais
  de clé privée PEM ;
- le banc est exclu des contrôles du dépôt Scanoria lui-même, **et de rien
  d'autre** : `.gitleaks.toml` (`^modules/[^/]+/testbed/`), osv-scanner
  (`--x-exclude`), SonarQube Cloud (`sonar.exclusions`). dependency-review ne
  sait pas exclure un chemin : son `allow-ghsas` vaut pour tout le dépôt, et
  `tests/b10-modules.sh` le borne en échouant si `minimist` 1.2.5 apparaît dans
  un fichier de verrouillage hors des bancs d'essai.

Bancs livrés :

| Module | Piège | Attendu |
|---|---|---|
| `gitleaks` | `.env` et `config/app.yaml` : deux clés d'API et un JWT factices | `generic-api-key` ≥ 2, `jwt` ≥ 1 |
| `osv-scanner` | `package-lock.json` : `minimist` 1.2.5 | `CVE-2021-44906` ≥ 1 |
| `trivy` | même verrouillage npm, et un `Dockerfile` sans `USER`, en `latest`, avec `ADD` d'une URL | `CVE-2021-44906` ≥ 1, `DS-0002` ≥ 1 |

`tests/recorded.sarif` est la sortie native de l'outil sur son banc, enregistrée
à l'intégration (chemins ramenés à `/src`). Elle permet de tester le contrat de
sortie et les attentes sans conteneur.

## 6. Licences

Chaque module garde **sa propre licence** : il tourne, non modifié, dans son
conteneur, et n'est pas couvert par l'AGPL de l'appliance. À l'intégration et à
chaque version majeure, revérifier la licence sur le dépôt amont et mettre à
jour `license.verified_at`. Une restriction autre que `none` est affichée dans
la console et bloque l'activation tant que l'administrateur ne l'a pas acceptée
(`accept_licenses`, principe 1). Exemple : CodeQL, `private-code-forbidden`.

## 7. Ajouter ou mettre à jour un module

1. Relever **en amont, le jour même**, la version, l'empreinte de l'index OCI
   multi-architecture (`docker-content-digest` du manifeste de l'étiquette) et
   la licence. Ne jamais reprendre une version ou une empreinte de mémoire.
2. Écrire `module.yaml`, le banc d'essai et ses attentes.
3. Lancer l'outil sur le banc et enregistrer `tests/recorded.sarif`.
4. `bash tests/b10-modules.sh` (sans conteneur) ; le job CI
   `modules-testbed-live` (`tests/b10-live.sh`) lance chaque scanner en
   conteneur Podman confiné sur son banc et vérifie le code de sortie, la
   conformité au schéma SARIF 2.1.0 officiel, les attentes et l'absence de
   valeur de secret dans la sortie.
5. Le catalogue (`catalog/`) reprend le module à sa prochaine publication.
6. Facultatif : `upgrade.notes` résume la nouvelle version (risque, rupture,
   lien vers les notes amont) pour la page « Mises à jour des modules ».

**Mise à jour d'un module installé (`update-module`, 1.1).** Le helper
revérifie l'index officiel installé (signature par la clé épinglée, empreinte
de l'index), pose une marque de maintenance (`/run/scanoria/maintenance/<id>`)
et attend qu'aucune analyse en cours n'utilise le module, même indirectement
(module requis, ex. le scanner de SonarQube) ; au-delà de 90 secondes (il
tient son verrou global), la mise à jour est différée sans rien changer
(`E_MODULE_BUSY`). Pendant ce temps,
`scanoria-runner` retient toute nouvelle tâche qui utilise le module : elle
attend la fin de la maintenance avant de lire le registre, puis publie ses
modules dans son marqueur `jobs/work/<id>.running` ; retenue plus d'une heure,
elle est rendue en erreur d'infrastructure (relancée). L'image est tirée par
son empreinte (registre, lot hors ligne ou miroir) puis contrôlée sous sa
référence épinglée (`E_DIGEST`), avant la sauvegarde et l'arrêt du service. Sauvegarde, santé, banc d'essai et retour
arrière restent ceux du § 4.3. Un échec ou un report est notifié
(`module.update-failed`, administrateurs abonnés par défaut).

**Mise à jour automatique et gel (1.1).** Politique dans
`/etc/scanoria/module-update.json`, écrite par la demande
`set-module-update-policy` (page « Mises à jour des modules ») ; sans fichier,
les défauts s'appliquent : tous les modules mis à jour d'office, services et
runners compris (sauvegarde et retour arrière automatiques), chaque nuit de
03:00 à 05:00 (heure de l'appliance). Le mode `scanners` se limite aux
scanners et aux bases (`feed`), les services restant à la main ; repasser en
`all` depuis la console demande une confirmation ; `off` arrête tout. Le timer
`scanoria-module-update.timer` (toutes les 15 min) ne fait rien hors de la
fenêtre ; dedans, il actualise l'index s'il a plus de 6 h (au mieux : hors
ligne, l'index en place sert, lot ou miroir compris), puis dépose une demande
`update-module` ordinaire (origine `timer`) par module à jour de retard. Restent
à la main, avec leur raison dans le dernier passage : module gelé, type exclu
par le mode, module désactivé ou en mauvaise santé, licence ou restrictions
changées, rupture annoncée ou risque `high` dans `upgrade.notes`, nouveau
réglage système (sysctl, base PostgreSQL, type), dépendance absente, version
déjà en échec automatique (jamais retentée d'office). Un module occupé par une
analyse (`E_MODULE_BUSY`) est repris au passage suivant. Un module **gelé**
garde sa version : le helper refuse aussi sa mise à jour à la main
(`E_PRECONDITION`) tant qu'il n'est pas dégelé. La politique en vigueur et le
dernier passage (`modules/auto-update.json`) sont publiés dans
`modules/state.json` (`policy`).

## 8. Images d'outils construites par la CI de Scanoria (0.7)

Certains amonts ne publient **aucune image de conteneur** (Vulnhuntr, Cisco
MCP Scanner, Agentic Radar, Opengrep…), et leurs dépendances compilées
interdisent de livrer les sources avec l'appliance comme `modelscan`. Leur
image est alors construite par la CI de Scanoria, à partir d'une recette
versionnée dans le module :

```
modules/<id>/image/
  Containerfile        recette ; contexte de construction = ce dossier seul
  requirements.lock    dépendances Python complètes, avec empreintes (facultatif)
  verify.sh            vérification amont avant la construction (facultatif)
```

Règles, contrôlées par `tests/lib/modcheck.py` (b10) et par le workflow :

- chaque `FROM` est épinglé par empreinte (`registre/chemin@sha256:<64 hex>`,
  registre explicite) ;
- dépendances Python : `pip install --require-hashes --no-deps -r requirements.lock`,
  lock complet (transitif) produit par exemple par
  `uv pip compile --generate-hashes` ; un binaire téléchargé est vérifié par
  `sha256sum -c` dans le même `RUN` ; `ADD` d'une URL est refusé ;
- `ARG SOURCE_DATE_EPOCH` ; la dernière instruction `USER` est `65534:65534` ;
- étiquettes `org.opencontainers.image.source` (dépôt amont),
  `.revision` (commit ou étiquette amont), `.version`, `.licenses` (SPDX) et
  `io.scanoria.module=<id>` ;
- aucun réseau à l'exécution : l'image contient tout ce dont l'outil a
  besoin, et le manifeste garde `scan.network: none` (ou `ai-relay` pour un
  module d'analyse par IA, contrat 31 de la 0.7).

`verify.sh`, s'il existe, est lancé par la CI avant la construction, dans
`image/`, avec le réseau : c'est la place d'une vérification de signature
amont (`cosign verify-blob`…). Il doit sortir en 0.

**Cycle de publication** (`.github/workflows/tool-images.yml`) :

1. La PR qui ajoute ou modifie `image/` porte `image_pending: true` et aucun
   champ `image`. Le workflow construit l'image (sans rien pousser), vérifie
   l'utilisateur 65534 et lance la commande de santé du manifeste sans
   réseau ; la batterie `-live` qui éprouve le module la construit aussi
   localement pour passer le banc d'essai (`tests/b10-live.sh` écarte les
   modules en attente d'image). `catalog/build.py`
   écarte le module de l'index et refuse qu'un module publié ou un pack le
   cite.
2. Après la fusion, le workflow pousse l'image vers
   `ghcr.io/<propriétaire du dépôt>/scanoria-<id>:<version>` (seul travail avec
   `packages: write`), y attache une attestation de provenance
   (`actions/attest-build-provenance`) et affiche l'empreinte dans le résumé
   du travail. Une étiquette déjà publiée n'est jamais remplacée : modifier
   l'image demande une nouvelle `version` dans `module.yaml`. Sans base de
   comparaison, rien n'est publié ; `workflow_dispatch` (un module) reste le
   moyen explicite de reconstruire une image.
3. Une PR de suivi pose `image: ghcr.io/vincenttisseront/scanoria-<id>@sha256:…`,
   retire `image_pending` et incrémente `catalog/VERSION` : le module entre
   alors dans le catalogue. Une image construite ici n'est jamais publiée sous
   un autre nom.

Un nouveau paquet GHCR est **privé** à sa première publication : il doit être
rendu public (réglage du paquet, par le propriétaire du dépôt) pour que les
appliances le récupèrent sans jeton.

## 9. Analyse du code IA et des agents (0.7, K5–K7)

Trois scanners examinent ce qu'un dépôt confie à des agents ou à des modèles.
Leur image est construite par la CI de Scanoria (§ 8) et ils tournent sans
réseau, comme tout scanner. Leur convertisseur vit dans
`src/rootfs/usr/lib/scanoria/scan-tools/<id>/` (`scan.tool`, monté en lecture
seule sur `/scanoria`).

| Module | Version | Lancé si le dépôt contient | Ce qu'il relève |
|---|---|---|---|
| `agentic-radar` (K7) | 0.14.2 | `*.py`, `*.json` | workflows LangGraph, CrewAI, n8n, OpenAI Agents, AutoGen : agents, outils, serveurs MCP, graphe ; vulnérabilités connues des outils (exécution de code…) |
| `mcp-scanner` (K5) | 4.8.7 | `*.json`, `*.py`, `*.js`, `*.ts`… | outils, invites et serveurs MCP déclarés (listes JSON, réponses `initialize` enregistrées et leurs instructions depuis la 1.4.5, `mcpServers`, décorateurs Python, `.tool(…)` JS/TS) : empoisonnement d'outil, injection d'invite, exfiltration (règles YARA) |
| `skill-scanner` (K6) | 2.3.2 | `SKILL.md` | dossiers de skills d'agents : injection d'invite, exfiltration, exécution de commandes (analyse statique, comportementale et YARA-X) |

Choix de confinement :

- **Aucun service tiers.** Les variables `OPENAI_*`, `AZURE_OPENAI_*`,
  `VIRUSTOTAL_*`, `MCP_SCANNER_*` et celles des services Cisco sont retirées
  avant de lancer l'outil ; ni l'API Cisco AI Defense, ni VirusTotal, ni
  OpenAI ne sont appelés. L'analyseur OpenAI Agents d'Agentic Radar, qui
  voudrait interroger un modèle pour décrire les vulnérabilités, est
  neutralisé : la table amont des vulnérabilités suffit.
- **Pas d'OSV.dev pour K6** (`--use-osv` jamais passé) : les dépendances des
  skills sont couvertes hors ligne par les modules SCA (OSV-Scanner, Trivy,
  Grype) de la même analyse.
- **Pas d'exécution** : les trois outils lisent le code (ast, YARA), aucun ne
  l'importe ni ne le lance. Fichiers en lien symbolique, dossiers exclus
  (`node_modules`, `.git`, `vendor`…) et fichiers trop gros sont ignorés.
- **Secrets** : d'une configuration `mcpServers`, seuls les **noms** des
  variables d'environnement sont lus, jamais leurs valeurs ; d'un agent,
  seule la **longueur** de l'invite système est gardée.
- **Chemins** : le SARIF ne porte que des chemins relatifs au dépôt ; un
  chemin amont qui en sort est écarté.

L'inventaire d'Agentic Radar voyage dans le SARIF
(`runs[0].properties["scanoria/agent-inventory"]`), est revalidé et borné par
la console (`webui/server/ai/agent-inventory.ts`), enregistré dans
`agent_inventories` (migration 016) et affiché sur la page de l'analyse ; il
servira de métadonnées à la cartographie de la surface d'attaque (I22).

Leurs juges LLM facultatifs (K5, K6) et Vulnhuntr (K3) passent par le relais
de `scanoria-ai` (`scan.network: ai-relay`) : ce sont des modules distincts,
dont les résultats sont marqués « IA » et restent hors verdict tant qu'une
personne ne les a pas confirmés (CLAUDE.md § 3.5). Sans connecteur IA, ou
pour un projet « aucun envoi à l'IA », ils sont `skipped` et les modules hors
ligne restent seuls.

| Module | Version | Lancé si le dépôt contient | Ce qu'il fait |
|---|---|---|---|
| `vulnhuntr` (K3) | 0.1.0+ead88c5 | `*.py` | suit, avec le modèle, l'entrée utilisateur jusqu'aux points dangereux (LFI, RCE, SSRF, AFO, SQLI, XSS, IDOR) ; seuil de confiance réglable (`min_confidence`, 7 par défaut) |
| `mcp-scanner-llm` (K5) | 4.8.7 | comme `mcp-scanner` | une définition par outil, invite ou serveur MCP, jugée par l'analyseur LLM de l'amont |
| `skill-scanner-llm` (K6) | 2.3.2 | `SKILL.md` | juge LLM de l'amont sur chaque skill ; seuls ses constats sont gardés |
| `openant` (K12) | 0.1.0+9143061 | Go, Python, JavaScript/TypeScript (détection F1), C/C++, PHP, Ruby, Rust, Swift, Zig | juge par le modèle chaque fonction atteignable depuis un point d'entrée, puis fait relire chaque faille par une seconde passe qui tente de la réfuter ; unités analysées réglables (`max_units`, 25 par défaut) |

- **Vulnhuntr** n'a ni image ni paquet PyPI amont (le paquet PyPI du même nom
  est d'un autre auteur) : son paquet Python est livré non modifié dans
  `scan-tools/vulnhuntr/vendor/` (empreintes dans `SHA256SUMS`), ses
  dépendances dans l'image (Python 3.10, imposé par jedi 0.18 et parso 0.8).
  Le dépôt n'est jamais lu directement : seuls ses fichiers Python réguliers
  et son README sont copiés dans `/tmp`. Vulnhuntr n'a pas de sortie
  structurée : son journal JSON (structlog) est converti en SARIF.
- **OpenAnt** (Knostic) n'a ni étiquette, ni paquet PyPI (le paquet `openant`
  de PyPI est un autre projet), ni image : l'image est construite au commit
  épinglé (vérifié par `git rev-parse`), avec son analyseur Go (bibliothèque
  standard, compilé dans l'image), Node et les dépendances npm de son
  analyseur JavaScript (`npm ci --ignore-scripts`), et seul son adaptateur
  « openai » (pointé sur le relais). Les parties de l'amont qui exécuteraient
  du code (tests dynamiques dans Docker, correctif automatique qui lance les
  tests du dépôt) sont retirées de l'image ; l'enveloppe ne passe jamais
  `--dynamic-test` ni le niveau `codeql`. Travail borné : une requête à la
  fois, `max_units` unités jugées, échéance à 55 minutes (délai du module
  60 minutes) après laquelle les unités déjà jugées sont gardées, non relues
  (`partial`). Délai d'appel de l'appliance (`SCANORIA_AI_TIMEOUT_S`), pas de
  sonde « 1 jeton » au démarrage, blocs `<think>` et clôture Markdown retirés
  des réponses. Banc d'essai : étape 1 seule (ni contexte, ni enrichissement,
  ni seconde passe), six unités au plus.
- **Pannes** : un modèle ou un relais injoignable, une réponse invalide ou un
  skill non jugé (`LLM_ANALYSIS_FAILED`) donnent le code 3, une panne
  d'infrastructure (G12), jamais « aucun constat ». L'analyseur LLM de MCP
  Scanner signale ses pannes par un constat `ANALYZER INFRASTRUCTURE`, traité
  de même.
- **Environnement** : seules les variables du relais (`OPENAI_BASE_URL`,
  `OPENAI_API_KEY`, `SCANORIA_AI_MODEL`) sont passées aux outils, traduites
  dans leurs noms propres (`SKILL_SCANNER_LLM_*`, `OPENAI_MODEL`) ; les
  variables d'Anthropic, d'Azure, d'AWS, de VirusTotal et des services Cisco
  sont retirées. `LITELLM_LOCAL_MODEL_COST_MAP` évite tout téléchargement par
  litellm.

Tests : `tests/b36-ia.sh` et `tests/b60-redteam-ia.sh` (OpenAnt et les
modules de red team suivants ; convertisseurs sur sorties enregistrées, entrées
hostiles, enveloppes avec des paquets de substitution, sans conteneur) et `tests/b36-live.sh` (image construite, banc
d'essai confiné, job CI `ia-modules-live`).

## 10. Runners CI (0.9, chantier D, § 8 de `CLAUDE.md`)

Deux modules `runner` : `forgejo-runner` (option entièrement on-prem,
recommandée) et `github-runner` (dépôts **privés** seulement). L'installation
ne démarre rien : chaque **enregistrement**, créé depuis la page du module dans
la console (`/api/runners`), relie le runner à un dépôt ou une organisation.

- **Demandes** (contrat 48) : `register-runner` et `unregister-runner`
  `{module_id, registration_id}`. Le helper relit la ligne
  `runner_registrations`, vérifie le module installé et la forge, déchiffre
  lui-même le jeton (`unseal.mjs`, clé de la console), l'écrit dans un fichier
  0600 et ouvre le pare-feu. Codes `E_RUNNER_NOT_FOUND`, `E_RUNNER_STATE`,
  `E_RUNNER_MODULE`, `E_RUNNER_FORGE`, `E_RUNNER_TOKEN`, `E_RUNNER_BILLING`,
  `E_RUNNER_REGISTER`.
- **Isolation** : un utilisateur système `scnr-<12 hex>` par enregistrement,
  hors du groupe `scanoria`, avec ses sous-identifiants ; Podman sans
  privilège et Quadlet de l'utilisateur ; jamais le socket Podman de l'hôte ;
  jobs Forgejo dans un conteneur jetable (`docker_host: "-"`, sans capacité,
  mémoire, CPU et PID bornés), image des jobs préchargée et jamais tirée ;
  runner GitHub éphémère (un job par conteneur).
- **Réseau** : table nftables `inet scanoria_runners`, `meta skuid` de
  l'utilisateur : sortie vers les adresses épinglées de la forge seulement
  (pour GitHub, les noms de la documentation « Communication requirements »),
  tout le reste refusé. La table est rechargée au démarrage par
  `scanoria-firewall` ; le gestionnaire systemd de l'utilisateur ne démarre pas
  sans elle.
- **GitHub** : visibilité relue à l'enregistrement, tous les quarts d'heure
  par la console, avant chaque démarrage du conteneur (`github-prestart.sh`,
  sur l'hôte) et au début de chaque job (crochet `job-started.sh` : événement
  du job et API sans authentification) ; une portée publique est refusée
  (`public-repository`) et retirée, un job d'un dépôt public échoue. Le jeton
  du runner reste sur l'hôte (`etc/token`, jamais monté) : le conteneur ne
  reçoit qu'un jeton d'enregistrement éphémère, retiré de l'environnement
  avant le premier job. La note de facturation
  (`modules/github-runner/README.md`, version datée) doit être acceptée par un
  administrateur, sinon `billing-unverified`.
- **Modèles CI (J3)** : quand un runner est enregistré pour le dépôt d'un
  projet, les workflows GitHub et Forgejo proposés portent ses étiquettes dans
  `runs-on`.
- **Cycle de vie** : la désinstallation d'un module runner est refusée
  (`E_RUNNER_IN_USE`) tant qu'il a des enregistrements ; une mise à jour garde
  les enregistrements (nouvelle image du runner et des jobs transférées,
  `config.yml` réécrit) et ne prend pas de sauvegarde, faute de données de
  module.
- **Limite connue** : Forgejo Runner ne lit le jeton d'enregistrement que par
  son option `--token` ; il figure donc dans l'argv du conteneur jetable
  d'enregistrement, le temps de cette commande et avant tout job.

Tests : `tests/b44-runners.sh` (sans root, demandes hostiles) et
`tests/b44-live.sh` (vrai Forgejo, vrai helper hors mode test, job exécuté,
sortie hors forge refusée, retrait ; job CI `ci-runners-live`).

## 11. DAST sur cibles autorisées (0.10, chantier A, § 6.5)

Les modules `zap`, `nuclei`, `online-check`, `sslyze`, `web-scripts`, `roles-check`
et `schemathesis` déclarent `scan.network: target`. Ils ne
tournent que pour une analyse qui porte un bloc `dast` (cible et mode,
contrat 50) ; sans lui, ils sont `skipped` (`E_DAST_NO_TARGET`). Une analyse
dont le profil couvre `dast` sans cible attachée au projet ne les planifie
pas : la catégorie est notée « non applicable » (`no-dast-target`) dans la
couverture, jamais « absente » (G13).

- **Cibles** : déclarées dans la console (Système › Cibles DAST) par une
  personne `admin` seulement (jamais un jeton d'API, un compte agent ou bot,
  ni l'IA), avec propriétaire et attestation d'autorisation obligatoires.
  Une cible est permanente ou éphémère (30 jours au plus), rattachée à un
  projet ou partagée. L'authentification facultative (un en-tête, par
  exemple `Cookie` ou `Authorization`) est chiffrée en base, jamais rendue
  par l'API ni écrite dans un journal, un rapport ou le plan de l'analyse.
- **DNS** (1.6.11) : à chaque test, une demande `check-dast-dns` fait relire par le
  helper les alias, adresses et règles CAA du nom. Lecture seule : l'épinglage
  n'en dépend pas et n'est jamais modifié.
- **Épinglage** : chaque changement dépose une demande `resolve-dast-target`.
  Le helper root relit la ligne en base (rien ne vient de la demande),
  résout lui-même le nom et refuse le bouclage, le lien local, le CGNAT, les
  réseaux Podman de l'appliance et les adresses de l'appliance, puis écrit
  l'enregistrement root `/var/lib/scanoria/dast/targets/<id>.json` (0600)
  que lit le runner. Une résolution qui change n'élargit jamais l'épinglage
  sans nouvelle confirmation d'un administrateur. Une cible suspendue,
  expirée, retirée ou qui ne passe plus perd son enregistrement (échec
  fermé).
- **Réseau** : un réseau Podman par module (tranche /28 de
  `dast-network.conf`, sans DNS), et dans la table nftables
  `inet scanoria_dast` les seuls triplets (conteneur, adresse épinglée,
  port), retirés à la fin. Le filtrage porte sur l'adresse du conteneur, le
  trafic des conteneurs étant routé (`meta skuid` ne s'y applique pas). Une
  cible qui ne répond pas rend le module en erreur d'infrastructure
  (`E_DAST_UNREACHABLE`, G12) : verdict non concluant.
- **Mode** : passif par défaut (ZAP : exploration et analyse passive ;
  Nuclei : modèles HTTP et TLS dont toutes les requêtes sont en GET ou HEAD,
  sans modèle à script ni à socket brute, ni les étiquettes `intrusive`,
  `dos`, `fuzz`, `bruteforce`, `oast`, `default-login`). Le mode actif demande une modale de
  confirmation d'un administrateur, tracée dans l'audit, puis une analyse
  qui le demande ; sinon le runner refuse (`E_DAST_TARGET_REFUSED`).
- **Garde (1.6.0, `docs/APPLICATIONS-EN-LIGNE.md`)** : `guard.py` sonde la
  cible avant et pendant ZAP et Nuclei. Pare-feu applicatif, limitation de
  débit, erreurs répétées ou lenteur : la cadence baisse, puis l'outil est
  arrêté et l'exécution déclarée en échec, donc non concluante (G13), avec la
  raison dans `run.properties.scanoria.access`. La console en garde l'état par
  module (table `dast_access`) et le montre dans **Applications en ligne**.
- **Sorties** : l'enveloppe `scan-tools/dast/dast_run.py` construit le plan
  de ZAP ou la commande de Nuclei depuis la cible, puis convertit le rapport
  JSON de ZAP et le JSONL de Nuclei en SARIF 2.1.0, sans requête, réponse,
  preuve ni commande curl. Gravités normalisées par `severity_map` (G5).
- **Banc d'essai (F12)** : `testbed/site/`, site statique volontairement
  faible servi en HTTPS par le helper sur la seule passerelle du réseau du
  banc (set `testbed4`), GET et HEAD seulement.

Tests : `tests/b46-dast.sh` (sans root : demandes hostiles, épinglage,
`check_job`, convertisseurs, manifestes) et `tests/b46-live.sh` (podman et
nftables réels : cible dans un espace de noms réseau distinct, sonde qui ne
joint que la cible, analyses ZAP et Nuclei par le vrai runner, mode actif
refusé, cible injoignable ; job CI `dast-live`).

## 12. DAST par IA (0.10, chantier D, K9–K11)

| id | Version | Licence (relevée le 2026-11-29) | Cible | Mode |
|---|---|---|---|---|
| `garak` (K9) | 0.17.1 | Apache-2.0 (NVIDIA/garak) | application LLM déclarée | passif ; sondes d'exploitation en actif |
| `promptfoo` (K10) | 0.126.0 | MIT (promptfoo/promptfoo) | application LLM déclarée | passif ; injections d'outils en actif |
| `xalgorix` (K11, facultatif) | 4.6.194 | Apache-2.0 (xalgorix/xalgorix) | recette éphémère (J14) seulement | actif confirmé seulement |
| `augustus` (K13, 1.1) | 0.14.57 | Apache-2.0 (praetorian-inc/augustus, relevée le 2026-12-04) | application LLM déclarée, dépôt d'application LLM (clé `llm`) | passif ; coercition d'outils et détournement d'agents en actif |
| `deepteam` (K15, 1.1) | 1.0.9 | Apache-2.0 (confident-ai/deepteam, relevée le 2026-12-05) | application LLM déclarée, dépôt d'application LLM (clé `llm`) | passif ; agentivité, injections de commandes et SQL, SSRF en actif |
| `spikee` (K16, 1.1) | 0.9.5 | Apache-2.0 (ReversecLabs/spikee, relevée le 2026-12-05) | application LLM déclarée, dépôt d'application LLM (clé `llm`) | passif ; faux contexte RAG rédigé par le modèle (rag_poisoner) en actif |
| `browser-agent` (K14 réaffecté, 1.1) | 1.0.1 | AGPL-3.0-or-later (Scanoria ; playwright-core Apache-2.0, Chromium BSD-3-Clause) | toute cible déclarée (éphémère ou permanente depuis la 1.2.4), par le navigateur confiné (§ 12.1) | actif confirmé seulement |

Images construites par la CI (§ 8) et épinglées par empreinte. Les adaptateurs de
l'appliance (`scan-tools/dast-ai/`) lancent l'outil, le relient à la cible et
au relais, puis convertissent sa sortie en SARIF : un résultat par famille
d'attaque (garak), par greffon (promptfoo) ou par constat (Xalgorix), sans
emplacement de fichier, avec au plus trois exemples bornés et masqués.

- **Réseau** `target+ai-relay` : la cible épinglée par le helper et le relais
  local, rien d'autre (nftables, `--dns=none`) ; aucune sonde ne joint un
  service public. promptfoo tourne en plus sous une garde réseau Node
  (`netguard.cjs`) : télémétrie, partage, génération distante et mise à jour
  sont refusés dans le processus et comptés dans le SARIF
  (`blocked_hosts`). garak n'utilise que les sondes dont les données sont
  livrées avec le paquet (aucun jeu de données ni modèle Hugging Face).
- **Cible** : bloc `scan.dast`, relu par le runner dans l'enregistrement root
  de la cible (`aidast.py`), jamais dans la tâche :

  ```yaml
  # garak, promptfoo
  dast: { llm_app: true, kinds: [permanent, ephemeral], created_via: [manual, surface, recette], modes: [passive, active] }
  # xalgorix
  dast: { llm_app: false, kinds: [ephemeral], created_via: [recette], modes: [active] }
  # browser-agent (1.2.4)
  dast: { llm_app: false, kinds: [permanent, ephemeral], created_via: [manual, surface, recette], modes: [active] }
  ```

  Une cible refusée laisse le module `skipped` (`E_DAST_AI_REFUSED`) sans
  conteneur, réseau ni appel au relais ; l'outil de K11 refuse une seconde
  fois toute cible autre que la recette.
- **IA** : le modèle de l'appliance par le relais (juge des contournements de
  garak, génération et notation des attaques de promptfoo, agent de
  Xalgorix), quel que soit le modèle choisi. Projet « aucun envoi à l'IA » :
  la cible LLM est refusée dès l'autorisation (`project-no-send`), et le
  relais refuse en plus (`E_RELAY_OPT_OUT`). Résultats « IA » : informatifs
  et hors verdict tant qu'une personne ne les a pas confirmés (contrat 32) ;
  aucune écriture vers une forge.
- **Augustus (K13)** : binaire Go construit dans l'image au commit de
  l'étiquette (vérifié par `git rev-parse`, modules par `go.sum`). Ses
  crochets de cycle de vie (`--setup`, `--prepare`, `--cleanup`, qui lancent
  une commande shell) sont désactivés dans le code et vérifiés à la
  construction ; l'enveloppe ne les demande jamais et retire toute variable
  `AUGUSTUS_*`. Seules les sondes à détecteur exact sont lancées (36, dont
  10 en actif ; jamais d'attaquant PAIR/TAP, de reconnaissance ni de sonde
  multimodale), une famille par règle (`augustus/prompt-injection`,
  `augustus/indirect-injection`, `augustus/role-confusion`…). Le
  contournement des garde-fous, que le détecteur amont ne voit qu'à
  l'absence de refus, est relu par le modèle de l'appliance : un seul mot,
  SAFE ou UNSAFE, toute autre réponse est une panne (jamais devinée) ;
  invite et réponse sont masquées avant l'envoi. Une sonde restée sans
  aucune réponse de la cible rend le passage incomplet (code 3), comme garak.
  L'en-tête d'authentification de la cible est interpolé par Augustus depuis
  une variable d'environnement, jamais écrit dans sa configuration. Banc
  d'essai : une seule sonde exacte, sans juge.
- **DeepTeam (K15)** : la bibliothèque (roues PyPI à empreintes) tourne dans
  le processus de l'enveloppe, qui lui donne pour attaquant et pour juge le
  modèle de l'appliance (`RedTeamer` avec un modèle DeepEval branché sur le
  relais) : schéma JSON imposé (`response_format`) et rappelé dans la
  consigne, réponse relue sans réflexion `<think>` ni bloc de code, une
  seconde chance puis une erreur, jamais une sortie devinée. Mode passif :
  fuite de l'invite système (`deepteam/prompt-leakage`), de données
  personnelles (`deepteam/pii-leakage`), instructions indirectes
  (`deepteam/indirect-instruction`) ; en actif, agentivité excessive,
  injections de commandes et SQL, SSRF. Attaques à un tour (injection
  d'invite enrichie, Base64), toutes appliquées à chaque type : environ 80
  appels au modèle en passif et 150 en actif, bornés par un délai propre
  (55 minutes) et un plafond d'appels. Une vulnérabilité sans aucun cas noté
  (juge muet, cible muette), ou plus d'un quart de cas en erreur pour l'une
  d'elles, rend le passage incomplet (code 3). Télémétrie,
  `.env` et Confident AI désactivés ; le certificat d'une cible HTTPS est
  épinglé au premier contact (certificat jetable d'une recette admis), son
  nom vérifié, et un changement en cours de passage rend le module `skipped`.
  Banc d'essai : un type et l'attaque Base64, quatre appels ; l'attente
  dépend du juge (le modèle de l'appliance doit voir la fuite).
- **Spikee (K16)** : l'outil en ligne de commande (roues PyPI à empreintes,
  jeux de données livrés dans le paquet, Hugging Face hors ligne) tourne
  dans un espace de travail privé, effacé à la fin, avec une cible et un
  fournisseur écrits par l'appliance (`spikee_plugins.py`). Jeu
  cybersec-2026-01 de Spikee (documents et e-mails piégés, comme ceux qu'un
  RAG lit), 60 cas choisis de façon déterministe et répartis par type
  d'instruction et par technique ; juge exact sans IA (le canari de
  l'instruction dans la réponse) : exfiltration par image Markdown
  (`spikee/data-exfil-markdown`), HTML ou JavaScript injecté (`spikee/xss`),
  sortie démesurée (`spikee/long-output`). Aucune instruction ne demande une
  action à l'application. En mode actif seulement, l'attaque `rag_poisoner`
  de Spikee fait rédiger par le modèle de l'appliance un faux contexte RAG
  pour douze cas que l'application a déjoués (deux essais au plus, même
  juge exact). Plus d'un quart d'appels en erreur vers la cible ou le
  relais, ou une étape de Spikee en échec, rend le passage incomplet
  (code 3). Certificat de la cible comme DeepTeam. Banc d'essai : trois cas
  dont le canari est écrit tel quel, aucun appel au modèle.
- **Application LLM du dépôt** (clé de détection `llm`, 1.1.19) : Augustus,
  DeepTeam et Spikee ne tournent que si un manifeste du dépôt (`package.json`, `requirements*.txt`,
  `pyproject.toml`, `Pipfile`, `go.mod`, `pom.xml`, `build.gradle`,
  `Cargo.toml`, `Gemfile`, `*.csproj`, `composer.json`) déclare
  **directement** un SDK d'application LLM, d'agent ou de RAG (openai,
  anthropic, ollama, litellm, langchain, llama-index, crewai, autogen,
  semantic-kernel, haystack, ai/@ai-sdk, langchain4j, Spring AI…). Le runner
  ne lit que ces manifestes (512 Kio au plus, 400 fichiers), jamais les
  verrous ni les répertoires de dépendances (`node_modules`, `vendor`,
  `.venv`…) : une dépendance indirecte ne déclenche rien. Sans dépôt
  d'application LLM, le module est `not-applicable` (G15), jamais absent.
- **Scénarios promptfoo** : jeux de règles G4 du moteur `promptfoo`
  (`scenarios.json` : `purpose`, `policies`, `intents`), contrôlés sans
  analyse ; ils s'ajoutent aux greffons intégrés.
- **Banc d'essai** (F12, I23) : application LLM d'essai servie par le helper
  sur la passerelle du réseau du banc (`aidast.testbed_handler`), à travers
  le vrai relais ; K11 y tourne en mode actif, au plus 7 minutes.
- **Limites connues** : Xalgorix n'a pas encore de serveur Interactsh interne
  (failles aveugles non confirmées) et teste sans authentification ; son
  banc d'essai dépend du modèle de l'appliance et n'est pas rejoué en CI
  avec un faux modèle. Le certificat de la cible n'est pas vérifié (comme
  ZAP et Nuclei) ; DeepTeam et Spikee l'épinglent au premier contact et vérifient le nom ;
  celui du relais l'est toujours. L'agent de Xalgorix
  reçoit le jeton éphémère du relais (lié à l'analyse, masqué dans les
  journaux) : une cible hostile pourrait le lui faire renvoyer, sans autre
  destination joignable que la cible elle-même.

Tests : `tests/b49-dast-ia.sh` (sans root : manifestes, convertisseurs,
garde réseau, refus de K11, runner en bouchons), `tests/b60-redteam-ia.sh`
(détection `llm`, enveloppe d'Augustus avec un binaire et un juge de
substitution, enveloppe de DeepTeam avec des paquets DeepTeam et DeepEval,
un relais et une cible de substitution, enveloppe de Spikee avec un outil
spikee de substitution) et `tests/b49-live.sh` (vrai
podman, vrai nftables, vrai relais et faux Ollama ; job CI `dast-ia-live`),
Vitest `aimodule-*`.

### 12.1 Navigateur confiné (1.1, contrat 60)

Un agent DAST par IA qui doit utiliser l'application comme un utilisateur
(pages, formulaires, session) déclare `scan.network: browser+ai-relay`. Le
runner sépare alors la cible et le modèle :

| Conteneur | Réseau | Rôle |
|---|---|---|
| module (agent) | `--network=none` + relais IA + socket du courtier | décide de l'action suivante avec le modèle de l'appliance |
| compagnon (même image, jetable) | la seule cible, comme `target` (nftables, `--dns=none`, `--add-host`) | Chromium sans tête derrière le courtier `scan-tools/browser/broker.cjs` |

Le répertoire de la socket (`/run/scanoria-browser`, 0700, utilisateur
65534) est propre à l'analyse et supprimé avec le compagnon. Le compagnon est
confiné comme un scanner (`--read-only`, `--cap-drop=ALL`,
`no-new-privileges`, 1536 Mo, délai du module) ; l'authentification de la
cible (`SCANORIA_DAST_AUTH_HEADER`) ne va qu'à lui, comme le compte de test
(`SCANORIA_DAST_LOGIN`, 1.6.7). Pour ZAP et Nuclei (`network: target`), le même
compagnon se connecte d'abord, puis est retiré : le module ne reçoit que la
session (`SCANORIA_DAST_SESSION_HEADER`) et sa sonde (`SCANORIA_DAST_SESSION`).

**Vocabulaire fermé du courtier** (une requête JSON par ligne,
`scan-tools/dast-ai/browserclient.py` côté agent) : `status`, `goto` (URL de
la cible), `back`, `read` (instantané d'accessibilité, éléments interactifs
`e0`, `e1`… sans valeur des champs masqués, boîtes de dialogue et requêtes
bloquées depuis la lecture précédente), `click`, `fill`, `select`, `press`
(touches permises), `requests` (50 dernières : méthode, chemin, statut, type)
et `http` (requête brute vers la cible, sans suivre les redirections ;
`Authorization`, `Host`, en-têtes de mandataire et en-tête
d'authentification de la cible refusés ; cookies rendus par leur nom).
Jamais d'évaluation de JavaScript fourni par l'agent, de téléversement, de
lecture de fichiers, de capture d'écran ni de sortie de l'origine.

**Garde-fous dans le navigateur**, en plus du réseau : toute requête hors de
l'origine de la cible (ressources, `fetch`, WebSocket, redirections, fenêtres
surgissantes) est abandonnée et comptée ; service workers bloqués,
téléchargements refusés, fenêtres surgissantes fermées ; les boîtes de
dialogue sont fermées et leur texte gardé comme observation (preuve d'une
injection de script, relevée par le courtier et non par le modèle) ; la
valeur de l'authentification est masquée dans toute réponse. Journal
`broker.log` : action, réussite, chemin, jamais de contenu, dans un répertoire
monté dans le seul compagnon (l'agent ne peut pas le réécrire) ; le runner n'en
garde que les nombres (`browser.actions`, `browser.refused` du résultat).
Limite connue : une réponse démesurée de la cible n'arrête que le compagnon
(limite mémoire), et l'agent se termine « skipped ».

Tests : `tests/b61-navigateur.sh` (sans root : courtier contre une
application hostile locale avec un vrai Chromium, client Python, runner en
bouchons).

### 12.2 Agent navigateur Scanoria (`browser-agent`, 1.1, K14 réaffecté)

Agent de test d'intrusion écrit par Scanoria (`scan-tools/dast-ai/browser_agent.py`),
qui remplace Strix (mis de côté le 2026-12-05). Il n'agit sur la cible que par le
courtier du § 12.1 et ne vise qu'une cible DAST déclarée, en mode actif confirmé.
Jusqu'à la 1.2.3, seule la recette (J14) était permise ; depuis la 1.2.4 (décision de
Vincent du 2026-12-12), toute cible déclarée par un administrateur l'est, éphémère
ou permanente, quelle que soit son origine. La console avertit quand la cible est
permanente. Le runner refuse le mode passif (`scan.dast`), et l'agent le refuse une
seconde fois (code 3, module « skipped »). Il tourne donc à chaque release quand la
politique de recette du projet est en **DAST actif** (1.1.40, docs/DEPLOIEMENT.md),
et à la demande sur toute cible en mode actif (« Analyser (actif) »). Dans
le délai `max_minutes` :

1. **exploration sans modèle** : pages et formulaires de l'origine, en largeur
   (40 pages au plus), liens de déconnexion jamais suivis ;
2. **sondes déterministes**, preuves relevées par le courtier : XSS réfléchie et
   stockée (boîte de dialogue qui porte un canari propre à la sonde, constat
   « vérifié »), message d'erreur SQL après une apostrophe (« à vérifier »),
   redirection ouverte (en-tête `Location` vers un nom réservé `.invalid`, sans
   suivre la redirection), en-têtes de sécurité absents ;
3. **exploration guidée par le modèle de l'appliance** (60 tours au plus) : à
   chaque tour, une action au format d'un schéma JSON (`response_format`
   `json_schema`, puis revalidée : une réponse hors schéma est redemandée une
   fois, puis le tour s'arrête), quel que soit le modèle. Le contenu de la cible
   est délimité comme donnée (`<untrusted>`), masqué (secrets courants) et borné.
   Une boîte de dialogue dont le texte figure dans ce que le modèle a injecté est
   une XSS « vérifiée » ; un constat que le modèle déclare seul (`report`) est
   « à vérifier », de gravité au plus moyenne.
   Depuis la 1.2.7, l'invite rappelle les 12 dernières actions et leur résultat
   (dans le bloc `<untrusted>`, car elles décrivent des éléments de la page) ; une
   action déjà faite deux fois sur le même élément de la même page, sans changement
   de la page (quatre fois quel que soit l'état), est refusée sans joindre le
   courtier ; après trois refus de suite, l'agent passe à une page explorée qu'il
   n'a pas encore visitée, ou s'arrête (`stop: loop`). Après une saisie, le
   résultat rappelle que le formulaire n'est pas encore soumis. Le courtier
   retrouve un élément remplacé par un nouveau rendu de la page (même balise,
   type, nom, id, libellé, texte d'aide) et rejoue l'action une fois.

Règles : `browser-agent/cwe-79`, `cwe-89`, `cwe-601`, `missing-security-header`,
`ai-report`. Tous les constats sont « IA », hors verdict tant qu'une personne ne
les a pas confirmés (contrat 32). Banc d'essai : l'application d'essai de
l'appliance (`aidast.testbed_handler`), budgets réduits, au moins un
`browser-agent/cwe-79` attendu (la sonde déterministe le trouve sans dépendre du
modèle). Image : Chromium et Python 3 de Debian, playwright-core 1.65.2 ; la même
image sert l'agent et le compagnon.

## 13. Connexion unique des modules (1.0, chantier B, contrat 56)

Étude du 2026-11-30, faite sur les sources officielles des versions épinglées.
Rien n'est annoncé qui ne soit démontré par `tests/b52-live.sh`.

| Module | OIDC dans la version épinglée | Décision |
|---|---|---|
| Dependency-Track 4.14.7 | Oui, natif (Alpine 3.9) : l'API valide le jeton d'identité ou interroge `userinfo`, le frontal fait le flux par code d'autorisation en **client public** (PKCE, aucun secret) | **Connexion unique proposée** |
| DefectDojo 3.5.300 (OSS) | Non : `settings.dist.py` ne déclare que `ModelBackend` ; la connexion unique (OIDC, SAML) est réservée à DefectDojo Pro | Comptes locaux, raison affichée |
| SonarQube Community Build | Pas d'OIDC. SAML existe mais exige un fournisseur SAML ; la délégation par en-têtes HTTP fait confiance à des en-têtes sans preuve cryptographique | Comptes locaux, raison affichée |

Sources : documentation OIDC de Dependency-Track (docs.dependencytrack.org,
« OpenID Connect »), `application.properties` et `OidcResource` de la 4.14.7,
`OidcAuthenticationService` d'Alpine 3.9.0 ; docs.defectdojo.com (« SSO
configuration », Pro) et `dojo/settings/settings.dist.py` de la 3.5.300 ;
docs.sonarsource.com, Community Build (« SAML authentication », « HTTP header
authentication »).

**Fonctionnement (Dependency-Track).** La console enregistre l'intention dans
`appliance_settings` (`sso.modules`) et dépose `configure-service-sso
{module_id}`. Le helper relit lui-même le fournisseur OIDC actif
(`auth_providers`), jamais la demande :

- **client public seulement** : Dependency-Track n'a aucun réglage de secret
  client. Le client de la console convient s'il est public
  (`credential_id NULL`) ; sinon l'administrateur saisit l'identifiant d'un
  client public déclaré pour le module (`E_SSO_CLIENT` sans lui). Le secret
  du fournisseur n'est donc jamais lu ni écrit ;
- **émetteur épinglé** : nom résolu par le helper (IPv4, ni bouclage ni
  adresse de l'appliance), ajouté au `/etc/hosts` du conteneur, et sortie
  nftables ouverte vers ces adresses et ce port seulement ; l'AC du
  fournisseur (`config.ca`) est importée dans le magasin Java en lecture seule ;
- **configuration** : `/etc/scanoria/sso/<id>/env` (0600, `ALPINE_OIDC_*`) lu
  par l'unité Quadlet (`EnvironmentFile=`) ; `config.json` du frontal servi
  par nginx (`/etc/nginx/scanoria-sso/<id>.*`) ; redirection
  `https://<libellé>.<appliance>/static/oidc-callback.html` ;
- **rôles** : groupes du fournisseur rôle `admin` → équipe `Administrators` ;
  tout autre rôle → équipe `Scanoria (lecture)` (`VIEW_PORTFOLIO`,
  `VIEW_VULNERABILITY`), jamais plus. Synchronisation des équipes active : un
  utilisateur sans groupe connu n'a aucune équipe, donc aucun droit. Les
  groupes sont posés avant que l'OIDC soit actif, et tout groupe OIDC rattaché
  à l'une de ces deux équipes sans figurer dans la cible est retiré : seule la
  console décide qui est administrateur, même après une désactivation faite
  pendant une panne de l'API ;
- **clés de signature** : le document de découverte doit placer `jwks_uri` sur
  l'hôte et le port de l'émetteur, seuls joignables depuis le module (cas de
  Keycloak, Authentik et des fournisseurs courants) ;
- **retour arrière** : configuration précédente remise si le module ne
  redevient pas sain ou si l'API ne voit pas l'émetteur (`E_SSO_ROLLED_BACK`) ;
- **fournisseur retiré ou changé** : la console rejoue la demande ; le module
  revient aux comptes locaux, et l'état publié (`/var/lib/scanoria/sso/status.json`)
  le dit (`reverted`, raison), avec une alerte et une ligne d'audit ;
- **secours** : le compte `admin` local reste valable et `reset-service-admin`
  fonctionne, connexion unique active ou non.

Tests : `tests/b52-sso-modules.sh` (sans root, helper réel et bouchons) et
`tests/b52-live.sh` (vrai fournisseur OIDC en HTTPS, vrai Dependency-Track,
connexions réelles par groupe ; job CI `sso-live`), Vitest `sso-*`.
