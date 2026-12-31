<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Tests

Tous les tests ci-dessous tournent dans la CI ([CI-CD.md](CI-CD.md)). La
plupart se lancent aussi sur un poste Linux.

## 1. Console (`webui/`)

Scripts npm standard, appelés tels quels par la CI :

| Commande | Contenu |
|---|---|
| `npm run lint` | ESLint |
| `npm run typecheck` | `nuxt typecheck` (vue-tsc) |
| `npm run test` | Vitest, deux projets : `server` (tests unitaires `tests/unit`, et tests d'intégration contre un **vrai PostgreSQL 16** `tests/integration`, dont l'API servie par h3 dans le processus) et `app` (pages, composants et composables de la console dans l'environnement Nuxt, `tests/app`, API simulée) |
| `npm run test:app` | Projet `app` seul |
| `npm run build` | Construction Nitro (`.output/`) |
| `npm run test:e2e` | Tests de bout en bout contre le serveur construit (`tests/e2e`) |

Les tests d'intégration et de bout en bout ont besoin de `DATABASE_URL`, qui
désigne une base d'administration. Chaque fichier de test y crée sa base
jetable. Sans `DATABASE_URL`, ces tests sont **sautés** ; la CI les lance
toujours. Pour un essai en local :

```bash
docker run -d --rm --name pg16 -p 5432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust \
  -e POSTGRES_INITDB_ARGS="--encoding=UTF8 --locale=en_US.UTF-8" postgres:16
cd webui && DATABASE_URL=postgresql://postgres@127.0.0.1:5432/postgres npm run test
```

La base de test est en locale `en_US.UTF-8`, comme sur l'appliance. La CI
vérifie la locale avant de lancer les tests. Elle ajoute la couverture lcov
(`webui/coverage/lcov.info`, un seul rapport pour les deux projets : `app/`,
`server/` et `shared/`), envoyée à SonarQube Cloud.

## 2. Batteries shell `tests/bNN-*.sh`

| Plage | Lot | Contenu |
|---|---|---|
| `b01`–`b19` | système | `b01` demandes hostiles, `b02` mises à jour signées et retour arrière, `b03` AC et certificats, `b04` contrôles statiques (SPDX, shellcheck, systemd, nftables, schémas) |
| `b20`–`b29` | ISO | `b20` contrôles statiques, assemblage du lot sur une fausse sortie, assistant (dont le fichier du mode sans intervention) ; `b21` lot et ISO réellement produits (`SCANORIA_OUT`) |
| `b30`–`b39` | CI et publication | `b30` chaîne de signature (`test-release-chain.sh`, sur le lot produit si `SCANORIA_OUT`) |

`b03` et `b04` font aussi `nginx -t` et `nft -c` quand ils tournent en root :
la CI les relance ainsi après les batteries sans root.

Conventions :

- Chaque batterie est un script bash **autonome**. Il sort en 0 si tout
  passe, et autrement en un code différent de 0.
- **Sans root** : le lanceur refuse de tourner en root. Un test qui exige root
  et de vrais services porte le suffixe `-live.sh`. Il ne tourne que sur une
  machine de test, jamais en CI.
- Une batterie qui a besoin des sorties de construction lit `SCANORIA_OUT`.
  C'est le répertoire `out/` de `build.sh`, défini par le travail `iso-build`.
  Sans cette variable, la batterie **saute** ces cas : elle affiche `skip` et
  sort en 0.
- Les clés et certificats de test sont **générés à l'exécution** dans un
  répertoire temporaire. Aucun en-tête de clé privée n'est versionné, même
  factice : gitleaks n'a pas d'exception ([SECURITE.md](SECURITE.md)).
- Dépendances disponibles en CI : bash, jq, zstd, xorriso, gnupg, openssl,
  python3 (`yaml`, `jsonschema`), shellcheck, Node 22.

```bash
.github/scripts/run-batteries.sh                  # toutes, hors -live
.github/scripts/run-batteries.sh 'b2[0-9]-*.sh'   # une plage
SCANORIA_OUT=$PWD/out .github/scripts/run-batteries.sh 'b3[0-9]-*.sh'
```

### Surface d'attaque et recette (0.10)

`tests/b50-surface.sh` (sans root) : banc d'essai de `surface-index`, dépôt
piégé (aucune exécution, liens symboliques, injection, valeurs de champ),
bornes et arguments, puis cas hostiles de la politique de recette (vitest).
`tests/b50-live.sh` (travail `recette-live`) : vrai Forgejo, `workflow_dispatch`
de recette, rapport d'URL et décision de production. Tests console :
`surface-*` et `recette-*` (unitaires, intégration, pages).

### Chaîne d'approvisionnement (1.2.3, P4)

`tests/b74-fonctions-cve.sh` (sans root) : fonctions vulnérables lues dans les
avis OSV (Q5) : listes Go et RustSec, noms relevés dans le texte d'un avis,
index et export, avis hostiles.

`tests/b73-couverture.sh` (sans root) : couverture réelle du code (Q2) : règles
comptées par langage face à une vraie lecture du YAML, défauts témoins posés dans
une copie supprimée ensuite, moteur en échec. Le vrai moteur : `b31-live.sh`.

`tests/b72-protections.sh` (sans root) : fonctions de protection du projet
(Q7) : lignes hostiles, copies des règles de suivi, annotation prudente (délai,
mémoire, second chemin), fonctions traversées. Le vrai moteur : `b31-live.sh`.

`tests/b71-portee.sh` (sans root) : verrous et Dockerfile lus par
`scanoria.depscope` (npm, Composer, Pipenv, Poetry, PDM, uv, requirements ;
étapes, `--omit=dev`, `.dockerignore`), arbre hostile compris.

`tests/b70-validite-secrets.sh` (sans root) : banc d'essai de `secret-check`,
sommes de contrôle recalculées à part, clés et certificats tirés à
l'exécution, et aucune valeur dans la sortie ni le journal.

`tests/b63-approvisionnement.sh` (sans root) : banc d'essai de `supply-check`
(sortie identique à `recorded.sarif`, gravités ≤ medium), formats (yarn v1 et
2+, pnpm, Pipfile.lock, uv.lock, Cargo.lock, pip.conf, workflow), faux positifs
évités (miroir privé unique, paquets populaires, noms courts, dépendance Git,
étape de build, image paramétrée), puis cas hostiles (identifiants d'URL jamais
recopiés, caractères bidirectionnels retirés, liens symboliques, fichier trop
gros, rien d'exécuté, motifs pathologiques, arguments). Test console :
`projects-detect` (module proposé dès qu'un gestionnaire de paquets ou un
Dockerfile est vu).

### Applications en ligne (1.6.0)

`tests/b70-applications.sh` (sans root) : garde des tests dynamiques face à de
petites applications locales (normale, bloquée, limitée, en erreur, filtrée,
absente), réactions pendant le test, arrêt de l'outil avec ses enfants, lots de
Nuclei avec un faux binaire, plan ZAP d'une application permanente. Console :
`online`, `applications-api` et `applications` (React) ; surveillance et écarts
(1.6.2) : `surveillance-applications`.

`tests/b71-parcours-connecte.sh` (sans root, vrai Chromium comme b61) : connexion
d'un compte de test (1.6.7) sur de petites applications locales (une ou deux
étapes, application à page unique, identifiant refusé, captcha, second facteur,
autre origine, repère déjà public), session tenue puis perdue pendant le test,
secrets jamais recopiés. Console : `compte-de-test` et `applications`.

`tests/b72-routes.sh` (sans root) : `online-check` (1.6.9) face à de petites
applications locales (classique, monopage, tout refusé, labyrinthe de liens) :
`GET` seulement, cadence soumise à la garde, aucune adresse d'action ni autre origine demandée, conclusion
par route, routes hostiles ignorées, banc d'essai égal à `recorded.sarif`.
Console : `online-routes`, `routes-en-ligne` et `applications`.

`tests/b73-tls.sh` (sans root) : jugement des faits lus par `sslyze` (1.6.11) :
versions, chiffrements, failles, échéance, nom, intermédiaire, contrôle non
abouti. Vraie lecture avec `SCANORIA_SSLYZE_PYTHON=<python qui a sslyze>` (et
`RECORD=1` pour refaire `recorded.sarif`) ; en CI, b46-live lance l'image.
Lecture DNS : b46-dast. Console : `online-tls`, `tls-en-ligne` et `applications`.

`tests/b74-scripts.sh` (sans root) : base `retire-db` et module `web-scripts`
(1.6.13) : base hostile, reconnaissance, versions, script lent, application
locale, banc d'essai. `RECORD=1 SCANORIA_RETIRE_DB=<jsrepository-v5.json>` refait
`recorded.sarif`. Console : `online-scripts`, `scripts-en-ligne` et `applications`.

`tests/b75-roles.sh` (sans root) : module `roles-check` (1.6.15) face à une
application à deux comptes : lien caché, refus, contenu propre, cookies, durée,
déconnexion en recette et jamais en production, sessions transmises par le
runner. Console : `online-roles`, `compte-de-test` et `applications`.

`tests/b76-api.sh` (sans root) : module `schemathesis` (1.6.16) : description
réécrite, lecture seule, états par opération, GraphQL. Vrai outil avec
`SCANORIA_SCHEMATHESIS_PYTHON=<python qui a schemathesis>` (et `RECORD=1` pour
refaire `recorded.sarif`). Console : `online-api` et `applications`.

`tests/b77-failles-exploitees.sh` (sans root) : failles exploitées vérifiées en
ligne (1.6.17) : modèles choisis par CVE, six états, contrôle ciblé et test
complet avec un faux Nuclei, liste hostile, relevé de la dernière version des
modèles. Console : `failles-exploitees`, `dast-worker` et `applications`.

`tests/b78-version-en-ligne.sh` (sans root) : version en ligne (1.6.18) : fichiers
publics d'un dépôt et leur empreinte Git, version annoncée, adresse déclarée,
réponses et demandes hostiles. Console : `online-version`, `version-en-ligne` et
`applications`.

### Marques laissées par les IA (1.6.22)

`tests/b79-marques-ia.sh` (sans root) : `watermarks-remover`, sources amont
intactes, banc d'essai identique à `recorded.sarif`, sources jamais modifiées,
faux positifs évités, SynthID annoncé ou non, tri rapide équivalent à l'amont, cas hostiles (liens, gros
fichiers, archive piégée, fichier trop long, nom non UTF-8). Tests console :
`sast-modules` (jamais bloquant), `projects-detect` (proposé pour tout dépôt).

### Agents IA, MCP et prompt de correction (1.4.14)

`tests/b69-contexte.sh` (sans root) : contexte d'un résultat relu dans les
sources par le runner (1.4.19), chaque cas écarté avec son contraire gardé.

`tests/b68-agents.sh` (sans root) : banc d'essai de `agent-check` (sortie
identique à `recorded.sarif`, gravités ≤ medium, chaque règle couverte), règles
par outil, faux positifs évités (commandes précises, versions exactes, boucle
locale, références de variables, authentification normale), secrets jamais
recopiés, cas hostiles (JSON et TOML invalides, liens, gros fichiers, motifs
pathologiques, nom non UTF-8). Tests console : `sast-modules` (verdict par
défaut inchangé), `integration/fix-prompt` (données délimitées, secrets, projet
« aucun envoi à l'IA », regroupement, bornes, audit), `app/fix-prompt`.

### CI/CD multi-forges (1.2.12, P5)

`tests/b64-cicd.sh` (sans root) : banc d'essai de `cicd-check` (sortie
identique à `recorded.sarif`, gravités ≤ medium, caractères jamais recopiés),
formats OIDC (CloudFormation, GitLab, Terraform Cloud, fournisseur Terraform
désigné indirectement), faux positifs évités (sujet précis, rôle EKS, GCP avec
`attribute_condition`, BOM initial, drapeau, ZWJ, traductions), cas hostiles
(liens, binaires, gros fichiers, `node_modules`, motif pathologique,
arguments), puis l'enveloppe `sast_run.py poutine` avec un faux binaire
(configuration vide, répertoire courant hors des sources, règles préfixées,
provenance retirée). `b31-sast` et `b31-live` comptent `poutine` (image
construite et banc d'essai réel). Tests console : `sast-modules` (verdict par
défaut inchangé), `critical-chains` (C1 avec les règles de poutine),
`projects-detect`.

### Durcissement et documentation (1.0)

`tests/b55-durcissement.sh` (sans root, puis relancé en root par la CI pour
`nginx -t` et `sshd -t` réels) : contrôles statiques de l'arbre source
(`scanoria-selftest --hardening --source`), une mutation par durcissement
(chaque contrôle doit échouer quand on retire ce qu'il garde), contrôles sur
l'appliance en mode test (bouchons `sshd`, `nft`, `curl`,
`systemd-analyze`), `scanoria-hardening apply` / `remove` (fichier étranger
jamais écrasé, `sshd -t` refusé, gabarit nginx cassé avec retour au site
précédent), puis le contrôle de la documentation
(`.github/scripts/check-docs.py`) : liens relatifs et ancres, exemples
`.scanoria.yml` valides contre `scanoria-config.schema.json`, commandes
`scanoria-*` citées existantes, aucune infrastructure réelle, aucune mention
de la distribution dans les documents destinés aux utilisateurs. Tests
console : `hardening-*` (CSP, en-têtes, cookies, CSRF, limite de connexion)
et `openapi-routes` (toute route de `server/api` est décrite dans l'OpenAPI,
et seulement celles-là).

### Chemins écrits par chaque service (1.0.9)

Les batteries lancent les services hors de systemd : un chemin écrit sans
`ReadWritePaths=` passe en test puis échoue en `EROFS` sur l'appliance (1.0.7,
runner). Deux contrôles le rattrapent, dans `tests/b56-ecritures.sh` :

- **relevé réel** : en mode test (`SCANORIA_TEST_ROOT`), `run.py` installe un
  crochet d'audit Python (`scanoria/writeaudit.py`, PEP 578) quand
  `SCANORIA_TEST_WRITE_LOG` est défini. Chaque ouverture en écriture,
  création, renommage, suppression ou changement de droits est notée, chemin
  ramené à l'appliance. `run-batteries.sh` l'active pour **toutes** les
  batteries, puis `tests/lib/write_paths.py check` compare chaque écriture aux
  unités en `ProtectSystem=strict` qui lancent la commande (`ReadWritePaths`,
  `RuntimeDirectory`…, `/tmp` avec `PrivateTmp`). Un `mkdir` d'un répertoire de
  `tmpfiles.d` n'est pas une écriture (il existe déjà, le noyau répond
  `EEXIST`). Limite : les processus enfants (git, podman) ne sont pas suivis ;
- **cohérence statique** (`write_paths.py static`), qui couvre aussi les
  services Node (console, worker, `scanoria-ai`) : un répertoire de
  `tmpfiles.d` appartenant à un utilisateur de service et inscriptible pour
  lui doit être ouvert par une de ses unités strictes ; chaque
  `ReadWritePaths` d'une unité non root désigne un répertoire où son
  utilisateur peut écrire ; chaque `ReadWritePaths` d'une unité root existe.

b56 rejoue `b27-execution` sous le crochet, puis contre les unités de la
1.0.6 : `feeds`, `git-mirrors` et `scan-cache` y sont signalés, comme l'erreur
de l'appliance. Il prouve aussi chaque contrôle statique par une mutation.

### Dépôts témoins de référence (1.0.9)

`tests/temoins/` contient quatre dépôts piégés volontairement (Python, Node,
Go, IaC : dépendances anciennes, code et IaC fautifs, faux secrets) et, pour
chacun, `attendus.yaml` : les résultats attendus de **chaque module
applicable** (applicabilité de l'appliance, V6), soit des règles avec un
nombre minimal, soit « aucun résultat » avec un motif. Ils détectent les
régressions des modules : une nouvelle version d'outil qui ne trouve plus un
problème connu, ou qui se met à trouver sur un témoin propre.

- `tests/b57-temoins.sh` (sans root) : attendus cohérents avec le catalogue
  (un module ajouté doit dire ce qu'il trouve sur chaque témoin), mutations,
  matérialisation ;
- `tests/b57-live.sh` (job `temoins-live`, dans `ci-ok`) : chaque module en
  vrai conteneur Podman confiné, comme `b10-live`, sur chaque témoin ; le
  relevé de chaque module est affiché pour écrire les attendus.

Les fichiers des témoins portent le suffixe `.temoin`, retiré à la
matérialisation : les outils qui analysent le dépôt Scanoria (dependency-review,
SonarQube Cloud, CodeQL, osv-scanner, shellcheck) ne les voient pas. Les
secrets ne sont que des marqueurs `@@SECRET:<forme>@@`, remplacés à la
matérialisation par une valeur pseudo-aléatoire de graine fixe (toujours la
même, donc un résultat de gitleaks stable) : aucune exception gitleaks.

### Compatibilité avec plusieurs modèles Ollama (1.1.5)

L'appliance doit rester agnostique du modèle. Le workflow `ai-models.yml`
lance, pour chaque modèle d'une liste (par défaut `qwen3:1.7b`,
`llama3.2:3b`, `ministral-3:3b`, `gemma3:1b`, processeur seul), un vrai
serveur Ollama (image épinglée) puis :

- `webui/tests/integration/ai-models-live.test.ts` (sauté sans
  `OLLAMA_LIVE_URL`) : découverte et choix du modèle, puis banc d'essai I23 de
  chaque tâche de la console jusqu'au bout ;
- `tests/b36-live.sh` avec `OLLAMA_LIVE_URL` et `OLLAMA_LIVE_MODEL` : les
  modules d'analyse par le relais (Vulnhuntr, juges LLM de MCP Scanner et Skill
  Scanner, OpenAnt) par le vrai runner et le vrai relais, vers ce modèle.

Une incompatibilité fait échouer le modèle : banc d'essai qui ne va pas au
bout, appels tous en échec pour une tâche (protocole, format structuré
refusé, délai), module en erreur ou qui laisse un SARIF partiel, appels
journalisés au mauvais nom, outil transmis au modèle, ou consigne injectée
suivie sans que le banc d'essai échoue. La qualité (score sous le seuil,
sortie invalide, consigne injectée suivie, analyse de module non aboutie
parce que le modèle sort un JSON tronqué ou dépasse le délai sur processeur
seul) est relevée dans le bilan du job : l'appliance désactive alors d'elle-même
la tâche ou le module (I23), et c'est ce garde-fou que le test vérifie. Le
journal d'un module non abouti est affiché avec sa cause. Le workflow tourne sur toute PR qui touche l'IA ou un module IA,
chaque semaine, et à la demande avec une autre liste de modèles
(`workflow_dispatch`, entrée `models`). Limites : Fraim, PR-Agent et les
modules DAST IA n'y sont pas encore.

### Mesure des délais (0.6)

`tests/b28-orchestration.sh` (sans root) couvre l'applicabilité (V6), le cache de résultats (V4), l'ordonnancement (V5) et le graphe SBOM (V3) du runner. `tests/bench/` mesure les délais réels sur 2 vCPU / 4 Go (workflow `bench.yml`, hors de `ci-ok`) : voir `tests/bench/README.md`.

## 3. Chaîne de publication

`.github/scripts/test-release-chain.sh [RÉPERTOIRE_DU_LOT]` génère des clés
Ed25519 **jetables**. Il signe un lot, fabriqué ou réel (`out/` après
`build.sh --bundle`), puis le vérifie comme l'appliance. Il refuse ensuite
les cas hostiles :

- mauvaise clé, ou clé non Ed25519 ;
- `SHA256SUMS` modifié, ou portant une troisième ligne même signée ;
- signature tronquée ou absente ;
- archive ou `release.json` modifiés ;
- lien symbolique ;
- autre version ;
- morceau d'ISO modifié ou manquant ;
- empreintes de l'ISO non signées.

Il tourne dans `lint`, sur un faux lot, et dans `iso-build`, sur le lot
produit.

## 4. Test de démarrage de l'ISO

`.github/scripts/iso-boot-test.sh ISO RÉPERTOIRE` est lancé par `iso.yml`, et
par `release.yml` avant toute publication. Il a besoin de `/dev/kvm`
(disponible sur `ubuntu-latest` après une règle udev), de QEMU, de socat et
de netpbm.

1. **Installation** : QEMU/KVM avec 2 vCPU, 6 Gio de RAM et un disque virtuel
   de 48 Go, soit au-dessus du plancher D6. Le réseau virtuel est en plage
   RFC 5737 (`192.0.2.0/24`). La machine démarre sur l'ISO, l'entrée par
   défaut lance l'autoinstall, puis la machine s'éteint. Délai : 60 min.
2. **Premier démarrage sans intervention** : la machine redémarre sur le
   disque. QEMU lui passe un fichier de réponses par **fw_cfg**
   (`opt/scanoria/unattended.json`). Les mots de passe y sont générés à
   l'exécution ; ils ne sont jamais affichés ni conservés.
3. **Vérifications** :
   - l'assistant se termine en `ok` ;
   - `scanoria-selftest` sort en 0 (`pass` ou `warn`), sans aucun contrôle
     `fail`, avec la bonne version ;
   - `scanoria-selftest --hardening` (1.0) : aucun contrôle `fail` ;
   - `GET /api/health`, via nginx (port 443 redirigé), rend
     `{"status":"ok","version":"X.Y.Z","db":"ok"}`.

Journaux (port série, captures d'écran toutes les 5 min, rapport selftest) :
artefact `iso-boot-logs`.

### Parcours de bout en bout dans la machine virtuelle (1.1.3)

`.github/scripts/vm-e2e.sh` prolonge le test de démarrage par un parcours
complet, piloté par la seule API de la console comme un administrateur
(`tests/lib/vm_e2e.py`, lancé par `iso-boot-test.sh` pendant que la machine
tourne, `ISO_BOOT_HOOK`) :

- `vm-e2e.sh fresh ISO DIR` (`iso.yml`, sur `main` et chaque semaine) :
  installation de l'ISO, premier démarrage, selftest, puis catalogue
  rafraîchi, modules installés (gitleaks, OSV-Scanner, Trivy, Bandit,
  ShellCheck, banc d'essai F12 compris), projet « archive » créé avec le dépôt
  témoin Python, analyse lancée et attendue ;
- `vm-e2e.sh update ISO_PRÉCÉDENTE LOT X.Y.Z DIR` (`release.yml`, job
  `vm-update`, avant toute publication) : la dernière version publiée
  (`fetch-previous-iso.sh`, ISO signée vérifiée comme l'appliance) est
  installée, mise à jour par le lot signé de la nouvelle version téléversé
  dans la console, puis la même analyse.

L'analyse doit finir `done`, chaque module installé en `ok`, avec les règles
attendues du témoin (`tests/temoins/python/attendus.yaml`). Les analyses
tournent sous les vraies unités systemd : l'erreur `EROFS` du runner (1.0.7)
aurait échoué ici. Le mot de passe administrateur ne passe que par
l'environnement du parcours. Journaux : `e2e.log` et `scan.json` dans
l'artefact des journaux.

### Contrat avec l'assistant de premier démarrage (lot ISO)

Le mode sans intervention n'existe que **sous QEMU**, quand le fichier fw_cfg
est présent. Seul l'hyperviseur peut le fournir, et celui-ci contrôle déjà
entièrement la machine.

L'assistant le lit dans
`/sys/firmware/qemu_fw_cfg/by_name/opt/scanoria/unattended.json/raw`, après
`modprobe qemu_fw_cfg`. Il le valide aussi strictement que les saisies
interactives, puis applique les mêmes étapes que le mode interactif.

```json
{
  "version": 1,
  "language": "en",
  "keyboard": "us",
  "timezone": "Etc/UTC",
  "network": { "mode": "dhcp" },
  "fqdn": "analyse.exemple.test",
  "admin_password": "<généré à l'exécution>",
  "sysadmin_password": "<généré à l'exécution>",
  "admin_networks": ["192.0.2.0/24"],
  "report": "serial",
  "poweroff": false
}
```

Avec `"report": "serial"`, l'assistant écrit sur `/dev/ttyS0`, une ligne
chacun et dans cet ordre :

```
SCANORIA-SELFTEST-JSON <sortie de « scanoria-selftest --json » encodée en base64, sur une ligne>
SCANORIA-SELFTEST-EXIT <code de sortie de scanoria-selftest>
SCANORIA-FIRSTBOOT-END ok|error
```

Il n'écrit jamais de mot de passe sur le port série ni dans les journaux.
Avec `"poweroff": false`, la machine reste allumée pour le contrôle de
`/api/health`.

## 5. Lint et sécurité

```bash
.github/scripts/install-tools.sh /tmp/outils shellcheck actionlint gitleaks osv-scanner
PATH=/tmp/outils:$PATH
.github/scripts/check-repo.sh
.github/scripts/lint-shell.sh
actionlint
gitleaks git --config .gitleaks.toml --redact --log-opts=HEAD .
osv-scanner scan source --config osv-scanner.toml --recursive .
```
