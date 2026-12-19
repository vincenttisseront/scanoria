<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Sécurité de Scanoria

Ce document résume les choix de sécurité de l'appliance et de sa chaîne de
publication. Les contrats détaillés sont dans [ARCHITECTURE.md](ARCHITECTURE.md).
Pour signaler une vulnérabilité, voir [SECURITY.md](../SECURITY.md).

## 1. Appliance

- **Frontière de privilèges** : la console web tourne sans privilège, sous
  l'utilisateur `scanoria`. Pour toute action système, elle dépose une demande
  JSON, que `scanoria-helper` (root) valide strictement puis exécute :
  - liste fermée de types ;
  - schéma de chaque type ;
  - contrôles `lstat` (fichier régulier, un seul lien, bon propriétaire) ;
  - taille bornée.

  Le résultat rapporte un code d'une liste fermée, jamais un secret.
- **Configuration** : `/etc/scanoria` est écrit par le helper seul. Une mise à
  jour ne touche à `/etc` que par les **fichiers d'appoint marqués Scanoria**
  (`managed-by: scanoria-hardening`) posés par `scanoria-hardening` (§ 4) :
  SSH, noyau, journal et mises à jour automatiques. Un fichier de même nom
  qui n'est pas marqué n'est jamais écrasé.
- **Accès réseau** : nftables n'ouvre l'administration (22, 80, 443) qu'aux
  réseaux déclarés.
- **TLS** : une AC interne (ECDSA P-256) émet le certificat de `<nom>` et
  `*.<nom>`. Ses `nameConstraints` la limitent au nom de l'appliance, ou à un
  certificat importé et vérifié.
- **Comptes** : mots de passe hachés en PBKDF2-SHA256 (600 000 itérations,
  format PHC). Pour les sessions, seule l'empreinte SHA-256 du jeton est en
  base. Un déclencheur interdit toute modification du journal d'audit, qui
  reste en ajout seul.
- **Mises à jour signées** : avant toute installation, la clé publique
  Ed25519 épinglée par l'ISO vérifie `SHA256SUMS`, puis les empreintes, puis
  `release.json`. Le helper refuse une rétrogradation, extrait l'archive sous
  contrôle (ni lien, ni chemin absolu, ni `..`) et sauvegarde la base
  avant l'installation. Il revient en arrière automatiquement si la console ne
  redémarre pas.
- **Sans jeton** : l'appliance interroge l'API publique de GitHub sans
  identifiant, en HTTPS seul.

### Relais IA des modules d'analyse par IA (0.7)

**Pourquoi aucune règle nftables.** Un module d'IA ne reçoit aucun réseau :
son conteneur est lancé en `--network=none`, comme tout scanner. Il n'y a donc
ni interface, ni route, ni adresse à filtrer, et rien à ouvrir dans nftables.
La seule sortie vers Ollama reste celle de `scanoria-ai` (règle `meta skuid`
du connecteur, inchangée). Un réseau Podman dédié aurait demandé une passerelle,
des règles de filtrage et un contrôle qu'aucun autre conteneur ne s'y attache :
le socket Unix supprime ces trois points.

**Ce que voit le conteneur**, en lecture seule, en plus de `/src` et `/out` :

- `/run/scanoria-relay/relay.sock` : le socket du relais, seul fichier monté
  du répertoire d'exécution de `scanoria-ai` (0700 sur l'hôte : aucun autre
  compte que root et `scanoria-ai` ne peut le joindre sur l'hôte) ;
- `/run/scanoria-relay/ca.pem` : le certificat public de l'AC interne ;
- `/scanoria-relay/bridge.py` : le pont de l'appliance ;
- `/etc/hosts` : `ai-relay.<nom>` vers `127.0.0.1`, rien d'autre ;
- `/run/scanoria-relay/command.json` : la commande de l'outil, liste JSON
  validée par le runner (`airelay.command_doc` : 256 arguments au plus, sans
  NUL) puis relue et revalidée par le pont, qui la lance sans shell. Elle ne
  passe pas par les arguments du pont. Ce fichier et `/etc/hosts` sont créés
  en 0400 pour l'utilisateur 65534 (`O_EXCL`, `O_NOFOLLOW`) et retirés après
  le module ;
- `/run/secrets/relay-token` : son jeton éphémère (secret Podman, 0400,
  utilisateur 65534).

Il ne voit ni la clé du certificat, ni la configuration du connecteur, ni le
jeton porteur d'Ollama, ni la base, ni les jetons des autres modules (le
répertoire des jetons n'est pas monté).

**Ce que le pont permet.** Il écoute sur la boucle locale du conteneur
(`127.0.0.1:8443`) et recopie les octets de chaque connexion vers le socket
du relais, sans les lire ni les modifier : 32 connexions au plus, refermées
après 10 minutes sans échange. Il ne permet de joindre que le relais, qui
n'expose que `/v1/models`, `/v1/chat/completions`, `/v1/embeddings` et
`/v1/relay/check`, chacune après vérification du jeton. Le TLS (certificat
`ai-relay.<nom>`, vérifié par l'outil avec l'AC interne) va de l'outil au
relais : le pont ne voit que du chiffré.

**Jeton éphémère** par module et par analyse, lié au projet et au module, avec
une expiration au-delà du délai du module ; jamais en argument ni en variable
visible de `podman inspect` (secret Podman lu par le pont), masqué dans les
journaux, retiré après le module ; jetons et secrets orphelins purgés au
démarrage du runner.

**Garde-fous du relais** (CLAUDE.md § 3.5), à chaque requête : outils
retirés, secrets masqués (messages système et schéma JSON compris), consigne
de l'appliance en tête, « aucun envoi à l'IA » et cloisonnement par projet,
taille bornée, modèle choisi par l'appliance, journal sans contenu.

**Verdict** : les résultats d'un module d'IA n'entrent dans aucun verdict sans
confirmation d'une personne (compte humain, rôle operator ou plus, audit) ; un
compte « agent » ou « bot » et un jeton d'API ne confirment jamais. Une panne
de l'IA (relais, modèle, sortie invalide) ne rend jamais un verdict non
concluant : le module est « skipped », la panne figure dans la couverture de
l'analyse (G15, `ai-module-failed`) et dans la santé des analyses (G20).

**Diff de la PR (K2, K4).** Le diff est calculé dans le conteneur de
récupération, avec la configuration Git imposée (aucun hook, aucun lien
symbolique) et `--no-ext-diff --no-textconv` : un pilote de diff déclaré par
le dépôt (`.gitattributes`) n'est jamais lancé (b35). Le commit de base est
revalidé (SHA-1 ou SHA-256) par la console, le contrat de tâche et le runner.
Le diff est monté en lecture seule dans le conteneur du module, borné à
4 Mio. PR-Agent et Fraim ne reçoivent ni jeton de forge, ni URL de PR, ni
webhook Slack : ils ne peuvent rien publier, et Fraim lit le diff dans ce
fichier au lieu de lancer git. Les outils tree-sitter que Fraim propose au
modèle sont retirés par le relais, comme tout outil.

**OpenAnt (K12).** Ses tests dynamiques (exploits construits et lancés dans
Docker) et son correctif automatique (qui lance les tests du dépôt) sont
retirés de l'image, et l'enveloppe ne passe que des arguments fixes (niveau
« reachable », jamais `--dynamic-test`) : rien du dépôt analysé n'est exécuté
(principe 5). Ses analyseurs lisent le code (go/ast, ts-morph, tree-sitter)
sans le compiler. Seul son adaptateur « openai » est installé, pointé sur le
relais ; les clés d'autres fournisseurs sont retirées de l'environnement.

**Augustus (K13).** Comme garak, il ne joint que la cible déclarée
« application LLM » et le relais (`target+ai-relay`). Ses crochets de cycle
de vie, qui lanceraient une commande shell (`--setup`, `--prepare`,
`--cleanup`, ou leur équivalent en configuration ou en variable
`AUGUSTUS_HOOKS__*`), sont désactivés dans le binaire de l'image et vérifiés
à sa construction ; l'enveloppe n'écrit qu'une configuration fixe (générateur
REST vers la cible, sans juge ni classifieur tiers) et retire toute variable
`AUGUSTUS_*`. L'en-tête d'authentification de la cible passe par une
variable que seul le processus d'Augustus reçoit, jamais par son argv ni sa
configuration. La détection « application LLM » du runner lit le contenu des
seuls manifestes de dépendances, bornés, sans rien exécuter.

**DeepTeam (K15).** Même réseau qu'Augustus (`target+ai-relay`). La
bibliothèque tourne dans le processus de l'enveloppe : son attaquant et son
juge sont le modèle de l'appliance par le relais, sans outil, avec un schéma
JSON imposé et revalidé ; tout ce qui part au relais est masqué, réponses de
la cible comprises. Avant l'import, l'enveloppe vide l'environnement (aucune
clé tierce, aucun mandataire, ni le jeton du relais ni l'en-tête de la
cible), coupe la télémétrie (posthog, Sentry) et la lecture des fichiers
`.env`, et place le répertoire courant, `HOME` et le cache dans un
répertoire privé ; la plateforme Confident AI n'est jamais appelée. Le
certificat d'une cible HTTPS est épinglé au premier contact (un certificat
jetable de recette est admis, comme pour les autres modules DAST) et son nom
vérifié ; les redirections ne sont pas suivies.

**Spikee (K16).** Même réseau (`target+ai-relay`). L'outil tourne dans un
espace de travail privé (0700, sous le répertoire temporaire de l'analyse),
effacé à la fin : sa configuration, qui porte l'en-tête de la cible et le
jeton du relais, n'en sort jamais, et son environnement ne garde ni clé
tierce, ni mandataire, ni variable de l'appliance ; Hugging Face reste hors
ligne (jeux de données du paquet seulement) et un fichier `.env` n'existe
pas dans l'espace de travail. La cible et le fournisseur que Spikee charge
sont écrits par l'appliance : la cible n'envoie qu'à l'adresse déclarée,
avec la confiance de DeepTeam (certificat épinglé, nom vérifié, ni
mandataire ni redirection), sans jamais l'invite système de Spikee ; le
fournisseur n'appelle que le relais, messages masqués (réponses de la cible
comprises), sans outil, réflexion retirée. Le juge est exact (canari), sans
IA ; le modèle ne rédige qu'en mode actif. La sortie de Spikee (documents,
réponses) ne va jamais au journal de l'analyse.

**Navigateur confiné (1.1, contrat 60).** Un agent DAST par IA
(`browser+ai-relay`) ne joint jamais la cible lui-même : un conteneur
compagnon jetable, lancé depuis la même image, fait tourner Chromium sans
tête derrière le courtier de l'appliance, avec le seul réseau de la cible.
L'agent n'a que le relais ; aucun conteneur ne voit à la fois la cible et le
modèle, et ils ne se parlent que par une socket Unix propre à l'analyse. Le
courtier n'offre qu'un vocabulaire fermé (aller, lire, cliquer, saisir,
choisir, touche, retour, requêtes observées, requête HTTP vers la cible) :
jamais de JavaScript fourni par l'agent, de fichier, de téléversement ni de
téléchargement. Dans le navigateur, toute requête hors de l'origine de la
cible est abandonnée, redirections et WebSocket compris ; service workers et
fenêtres surgissantes sont bloqués. L'authentification de la cible n'est
connue que du compagnon et masquée dans toute réponse, donc jamais envoyée au
modèle. Le certificat de la cible n'est pas vérifié par le navigateur
(recette jetable, souvent autosignée) : l'adresse est épinglée par le pare-feu
et le nom par `--add-host`, rien d'autre n'est joignable. Le JavaScript de
l'application cible s'exécute, comme dans tout DAST, mais seulement dans le
compagnon confiné ; le code du dépôt n'est jamais exécuté (principe 5).
Chromium y tourne sans son bac à sable interne (`--no-sandbox`). Le
conteneur ne donne aucun droit pour en créer un : utilisateur non root,
`--cap-drop=ALL` et `no-new-privileges`. Le confinement repose donc sur le
conteneur jetable lui-même : système de fichiers en lecture seule, limites de
mémoire, de CPU et de PIDs, et réseau limité à la seule cible.

**Agent navigateur Scanoria (1.1.37, K14).** L'agent (`browser-agent`) refuse
une autre cible que la recette éphémère (J14) en mode actif, en plus du
runner. Tout ce qui vient de la cible est placé dans le bloc `<untrusted>` de
l'invite : page, corps HTTP, constats et pages explorées. Ce bloc est
neutralisé (la cible ne peut pas le refermer), masqué (secrets courants,
paramètres d'URL sensibles comme `token`, `session` ou `code`) et borné
section par section. Le modèle ne choisit qu'une action du vocabulaire du
courtier, revalidée par l'agent, et ne clique jamais un lien de
déconnexion. Une XSS n'est « vérifiée » que si le texte exact de la boîte de
dialogue est le canari d'une sonde ou un marqueur passé à `alert()` par le
modèle. Une alerte propre à l'application ne compte donc pas.

### Sauvegardes (1.0)

**Contenu.** Une sauvegarde globale réunit la base de la console
(`pg_dump -Fc`), la clé des secrets de la console (et celle du jeton IA),
`/etc/scanoria` (AC interne, certificats, configuration) et la sauvegarde de
chaque module permanent (base et volumes). Un manifeste donne la taille et le
SHA-256 de chaque fichier ; l'inventaire rangé dans `backup_runs.contents` ne
porte aucun secret.

**Chiffrement avant tout départ.** L'archive (tar, puis zstd) est chiffrée en
flux par `crypt.mjs` **avant** d'être écrite, même sur le disque local :
AES-256-GCM par enregistrements de 1 Mio, clé de fichier dérivée par
HKDF-SHA256 de la clé de sauvegarde et d'un sel aléatoire, nonce = numéro
d'enregistrement, données associées = en-tête, drapeau de fin et numéro. Une
altération, une troncature, un réordonnancement ou une autre clé sont refusés,
sans sortie partielle jugée valable. Choix de l'outil : Node.js 22 est déjà
livré avec la console et son module `node:crypto` (OpenSSL) fournit AEAD et
HKDF sans aucune dépendance nouvelle ; `openssl enc` n'offre pas d'AEAD en
ligne de commande, et `gpg` ou `age` ajouteraient un paquet et un format de
clé à gérer. La clé de sauvegarde en clair ne quitte jamais ce processus :
elle lui arrive scellée par la clé de la console (comme tout credential),
jamais en argument, fichier clair ni journal.

**Clé de sauvegarde.** Générée à la création de la première destination (ou
importée pour restaurer sur une appliance neuve), affichée **une seule fois**,
utilisable seulement après confirmation de sa copie. Elle n'est **jamais écrite dans une destination** : un compagnon
`<archive>.json` ne porte que son empreinte publique (HKDF à part), qui signale
tôt une clé erronée ; l'indice rangé en base n'en montre aucun caractère.
L'administrateur confirme sa copie en collant la clé entière. Perdre la clé
rend les sauvegardes illisibles, par construction. Le chiffrement protège le
contenu, pas la fraîcheur : qui peut écrire sur une destination peut y
reposer une archive plus ancienne de la même clé, que la console
présenterait comme trouvée ; elle reste une vraie sauvegarde de l'appliance.

**Destinations.** Locale (`/var/lib/scanoria/backups/local`, root 0700), SMB 3,
NFS 4.1/4.2 et S3 compatible (HTTPS, signature v4, client de la bibliothèque
standard). Le helper relit la destination en base, valide l'adresse (aucun
bouclage, lien local, adresse de l'appliance ni réseau interne), la résout et
l'**épingle** ; une configuration changée exige un nouvel essai. Les partages
sont montés par le helper sous `/run/scanoria/backup/<id>` avec
`nosuid,nodev,noexec`, vers l'adresse épinglée, et parcourus sans jamais
suivre un lien. nftables (table `inet scanoria_backup`) n'ouvre 445 et 2049
que vers les serveurs épinglés, et le client S3 tourne sous le compte
`scanoria-backup`, qui ne sort que vers les serveurs S3 épinglés. Mot de passe
SMB et secret S3 sont des credentials chiffrés, jamais renvoyés par l'API.

**Restauration.** Toujours précédée d'une vérification complète (empreinte,
déchiffrement, manifeste, restauration de la base dans une base jetable). La
restauration confirmée prend d'abord une copie de sécurité de l'état courant
(root 0700, disque de l'appliance seulement, retirée dès la fin de l'opération),
puis remet la base de la console, ses clés et, si l'appliance porte le même
nom, l'AC interne et les certificats ; le réseau, le nom et le pare-feu ne sont
jamais remis. Si la console ne redevient pas saine, ou si la restauration est
interrompue, l'état précédent est remis (`E_BACKUP_ROLLED_BACK`). Un module qui
ne se restaure pas rend la demande en échec, jamais réussie. Une vérification
mensuelle de chaque destination tient `restore_tested_at` à jour ; une
sauvegarde jamais vérifiée est signalée. Tests : `tests/b53-sauvegardes.sh`,
`tests/b53-live.sh` (vrais PostgreSQL, module, SMB et S3).

## 2. Dépôt et CI

- **Dépôt public, mais non annoncé** : aucun nom d'hôte, domaine, adresse ou
  identifiant réel. Les exemples utilisent `exemple.test` et les plages
  RFC 5737 ou RFC 3849.
- **Aucun secret versionné**, même factice. gitleaks parcourt tout
  l'historique avec ses règles par défaut, **sans exception** pour un fichier
  versionné. Les clés de test sont générées à l'exécution. Une valeur qui
  ressemble à une clé privée, même tronquée, se construit à l'exécution dans
  le test.
- **Chaîne d'approvisionnement** :
  - actions épinglées par SHA ;
  - outils téléchargés vérifiés par empreinte ;
  - image PostgreSQL de CI épinglée par empreinte ;
  - `dependency-review` sur les PR ;
  - osv-scanner, avec des exceptions datées et motivées ;
  - Dependabot ;
  - CodeQL (JavaScript/TypeScript et workflows) ;
  - SonarQube Cloud.
- **Droits minimaux** : `permissions: {}` par défaut, droits explicites par
  travail, `persist-credentials: false`. Aucun `pull_request_target`, aucun
  runner auto-hébergé.
- **Clé de signature** : secret `UPDATE_SIGNING_KEY` de l'environment
  `release`, limité à `main`. Seuls les travaux de signature le lisent ;
  ils vérifient que la clé correspond à `update-pubkey.pem` avant de signer,
  puis l'effacent. Toute signature est vérifiée avec la clé publique
  versionnée avant publication.
- **Publication** : refusée hors de `main`. Un numéro n'est jamais
  reconstruit. La promotion exige le statut de validation `scanoria/validation`
  et un `ci-ok` vert ([RELEASING.md](RELEASING.md)).

## 3. Limites connues

- Changer de clé de signature n'est pas prévu : cela demande une nouvelle ISO.
- Le retour à N-1 restaure la base sauvegardée avant la mise à jour : les
  données écrites depuis sont perdues, et la console l'annonce.
- Le mode sans intervention du premier démarrage n'existe que sous QEMU, via
  fw_cfg ([TESTING.md](TESTING.md#4-test-de-démarrage-de-liso)).

### Surface d'attaque et recette (0.10)

- `surface-index` ne lance rien du dépôt (b50 vérifie un fichier témoin),
  ignore les liens symboliques, `node_modules`, `vendor` et les fichiers de
  plus de 1 Mio, et ne relève jamais la valeur d'un champ de formulaire.
- Les propositions I22 ne créent aucune cible DAST : seule la modale de
  l'administrateur le fait.
- Une politique de recette ne s'écrit que par un administrateur humain ; la
  CD (jeton du projet, OIDC) peut seulement rapporter une URL, acceptée si
  elle correspond au modèle (cas hostiles : b50 et `recette-pattern.test.ts`).
  Aucun secret de la cible n'apparaît dans les journaux, le rapport ou l'API.


## 4. Durcissement de l'appliance (1.0)

Chaque contrôle ci-dessous est vérifié automatiquement par
`scanoria-selftest --hardening` sur l'appliance (rapport au schéma de
`scanoria-selftest`, option `--json`) et, pour les contrôles statiques, par
`tests/b55-durcissement.sh` sur l'arbre source, sans root
(`scanoria-selftest --hardening --source src/rootfs`). La batterie retire
chaque durcissement l'un après l'autre et vérifie que le contrôle échoue.
Le test de démarrage de l'ISO ([TESTING.md](TESTING.md)) relève le rapport
`--hardening` de l'appliance installée : un contrôle en échec le fait échouer.

### 4.1 Liste des contrôles

| N° | Contrôle (`hardening.…`) | Ce qui est vérifié | Où |
|---|---|---|---|
| H01 | `units-unprivileged` | Console, worker et `scanoria-ai` : utilisateur dédié, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel*`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `RemoveIPC`, aucune capacité, `SystemCallFilter=@system-service ~@privileged`, `SystemCallArchitectures=native`, `RestrictAddressFamilies`, `IPAddressDeny`, `UMask=0077` | source, appliance |
| H02 | `units-root` | Services root (helper, runner, minuteurs) : `PrivateTmp`, `ProtectHome`, `ProtectKernelLogs`, `ProtectClock`, `RestrictRealtime`, masque sans écriture pour les autres | source, appliance |
| H03 | `exposure` | `systemd-analyze security` de chaque unité sous le niveau documenté (§ 4.3) | appliance |
| H04 | `state-dirs` | Répertoires d'état (`tmpfiles.d`) : aucun droit pour les autres utilisateurs ; configuration, clés, mises à jour et sauvegardes à root | source, appliance |
| H05 | `nginx-tls` | TLS 1.2 et 1.3 seulement, suites ECDHE + AEAD seulement, pas de tickets de session, sur la console, les modules et le miroir des bases | source, appliance |
| H06 | `nginx-headers` | HSTS d'un an avec `includeSubDomains`, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`, `Permissions-Policy`, `server_tokens off` dans chaque serveur | source, appliance |
| H07 | `nginx-limits` | Connexion limitée par adresse (POST `/api/auth/`, 30 par minute, rafale de 10, puis 429) ; corps limité à 1 Mio hors téléversements ; délais d'en-tête, de corps et d'envoi bornés | source, appliance |
| H08 | `http-headers` | Page de la console servie par nginx : HSTS, `nosniff`, CSP sans `unsafe-inline` ni `unsafe-eval` pour les scripts, `object-src 'none'`, `frame-ancestors 'none'`, aucune version de serveur, aucun `X-Powered-By` | appliance |
| H09 | `templates`, `ssh` | SSH : pas de connexion root, pas de mot de passe vide, 4 tentatives, 30 s pour s'authentifier, aucun transfert (X11, agent, TCP, tunnel), algorithmes sans CBC, SHA-1 ni MD5. Configuration effective lue par `sshd -T` | source, appliance |
| H10 | `templates`, `sysctl` | Réglages noyau appliqués (pointeurs et `dmesg` masqués, BPF non privilégié coupé, liens et FIFO protégés, pas de vidage des programmes privilégiés, redirections ICMP et routage par la source refusés) | source, appliance |
| H11 | `accounts`, `accounts-live` | Comptes de service sans shell ; aucun autre uid 0 ; aucun mot de passe vide ; `sudo` toujours avec mot de passe | source, appliance |
| H12 | `templates`, `auto-updates` | Mises à jour de sécurité des paquets système automatiques (`unattended-upgrades`) | source, appliance |
| H13 | `templates`, `journal` | Journal système persistant, compressé et borné (2 Gio, 4 Gio laissés libres, un an) | source, appliance |
| H14 | `secrets` | Clé de la console, clé du certificat et clé de l'AC en 0600 au bon propriétaire ; répertoires de clés fermés | appliance |
| H15 | `world-writable` | Aucun fichier inscriptible par tous dans `/opt/scanoria`, `/etc/scanoria`, `/var/lib/scanoria`, `/usr/lib/scanoria`, `/usr/share/scanoria` | appliance |
| H16 | `firewall-input` | Table `inet scanoria` chargée, entrée refusée par défaut | appliance |
| H17 | `residual` | Une fois le runner et le helper au repos : aucune règle DAST restante (`scanoria_dast`), aucun partage de sauvegarde monté sous `/run/scanoria/backup/` | appliance |
| H18 | `applied` | Dernière exécution de `scanoria-hardening apply` sans étape refusée (avertissement seulement, aussi dans le `scanoria-selftest` ordinaire) | appliance |

Les cookies (`__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`), le CSRF, la
même origine, la limite de connexion de la console et la CSP sont vérifiés par
les tests Vitest `hardening-*` ; `openapi-routes` garantit que toute route de
l'API est décrite dans l'OpenAPI.

### 4.2 `scanoria-hardening`

Unité `scanoria-hardening.service` (oneshot), lancée au premier démarrage, à
chaque démarrage et après chaque mise à jour ou retour arrière (`units.list`).

- `scanoria-hardening apply` pose les fichiers d'appoint depuis
  `/usr/share/scanoria/hardening/` :
  `/etc/ssh/sshd_config.d/50-scanoria.conf`, `/etc/sysctl.d/99-scanoria.conf`,
  `/etc/systemd/journald.conf.d/60-scanoria.conf`,
  `/etc/apt/apt.conf.d/52scanoria-auto-upgrades`. Il régénère aussi les sites
  nginx de la console et des modules quand leur gabarit a changé : jusqu'en
  0.10, seul un changement de nom les réécrivait.
- **Jamais bloquant** : chaque étape est indépendante ; une étape refusée est
  journalisée (`journalctl -u scanoria-hardening`) et signalée par
  `hardening.applied`, sans faire échouer le démarrage ni une mise à jour.
- **SSH** : `sshd -t` contrôle le fichier avant le rechargement ; refusé, il
  est retiré et la configuration précédente reste. Ni le port, ni
  l'authentification par mot de passe, ni la liste des comptes ne changent ;
  le rechargement ne coupe pas les sessions ouvertes.
- **nginx** : `nginx -t` avant rechargement, site précédent remis sinon.
- `scanoria-hardening remove` retire les seuls fichiers marqués
  (désinstallation propre).

### 4.3 Exposition des unités (`systemd-analyze security`)

Relevé du 2026-11-30 (systemd 255), échelle de 0 (fermé) à 10 :

| Unités | Exposition | Justification |
|---|---|---|
| `scanoria-console`, `scanoria-worker`, `scanoria-ai` | 1,4 | Sans privilège. Restent ouverts : réseau IP (PostgreSQL local, forges, Ollama) et écriture-exécution de la mémoire, exigée par le compilateur à la volée de Node.js (`MemoryDenyWriteExecute` impossible) |
| `scanoria-runner` | 7,4 | Root par nature : lance Podman (espaces de noms, cgroups, réseau des conteneurs). `ProtectControlGroups=no` et `/run` en écriture sont exigés par Podman. Le confinement réel est celui de chaque conteneur (§ 6.4 de CLAUDE.md) |
| `scanoria-helper` et ses minuteurs (`catalog-refresh`, `cert-renew`, `dns-check`, `feeds-refresh`, `feeds-delta`, `prefetch-images`, `self-sbom`, `canaries`, `bundle-export`, `state`, `update-*`, `ai-check`, `hardening`, `backup`) | 8,4 | Frontière de privilèges : ils écrivent `/etc`, pilotent systemd, nftables, Podman et `apt`. Ils ne lisent aucune entrée réseau directe : seulement des demandes validées strictement (§ 1). Les conteneurs qu'ils lancent héritent de leurs filtres : `SystemCallArchitectures`, `LockPersonality` et `ProtectSystem` ne leur sont pas imposés pour ne pas casser une image de module |
| `scanoria-firewall` | 9,4 | Chargé avant le réseau (`DefaultDependencies=no`) : `/tmp` n'est pas encore monté. Une seule commande `nft`, sans entrée extérieure |
| `scanoria-firstboot` | 9,4 | Assistant sur la console texte, une seule fois, avant toute exposition : règle l'heure, le réseau et les mots de passe |

### 4.4 Revue de la surface exposée (1.0)

| Constat | Gravité | Correction ou justification |
|---|---|---|
| Services root sans `ProtectKernelLogs`, `ProtectClock` ni `RestrictRealtime` ; `scanoria-ai-check` sans `/tmp` privé ni masque | moyenne | Corrigé (H02) |
| Le gabarit nginx de la console n'était réappliqué qu'au changement de nom : une mise à jour ne livrait jamais un durcissement nginx | moyenne | Corrigé : `scanoria-hardening` régénère les sites quand le gabarit change (§ 4.2) |
| Connexion limitée par la console seule, en mémoire (une adresse IPv6 tournante pouvait vider la table) | moyenne | Corrigé : limite par adresse dans nginx en plus (H07) ; la console garde sa limite et le verrouillage du compte |
| Aucune politique de sécurité du contenu sur la console | moyenne | Corrigé : CSP par empreintes des trois scripts en ligne de Nuxt, calculée sur la page servie ; styles en ligne permis (attributs de Vue et de Nuxt UI), aucune autre origine (H08) |
| HSTS sans `includeSubDomains`, alors que tous les modules répondent en HTTPS sous le nom de l'appliance | faible | Corrigé (H06) |
| Miroir des bases (port 9790) sans liste de suites TLS explicite | faible | Corrigé (H05) |
| Délais d'en-tête et de corps de nginx aux valeurs par défaut (60 s) | faible | Corrigé : 15 s pour les en-têtes, 60 s entre deux lectures du corps (H07) |
| SSH aux réglages de la distribution : transferts permis, 6 tentatives, connexion root par clé permise | moyenne | Corrigé (H09) ; l'accès par mot de passe du compte de maintenance est gardé volontairement (seul accès de secours, pas de clé distribuée par l'ISO) |
| Noyau aux réglages de la distribution | faible | Corrigé (H10), sans toucher `ip_forward` ni `rp_filter`, réglés par Podman |
| Journal non borné explicitement ; mises à jour de sécurité dépendant de la seule installation de base | faible | Corrigé (H12, H13) ; `unattended-upgrades` ajouté aux paquets de l'ISO |
| Cookie de langue de la console sans `Secure` | faible | Corrigé ; il ne porte que `fr` ou `en` |
| Chaîne nftables de **sortie** ouverte (seuls `scanoria-ai` et le client du miroir sont restreints par `meta skuid`) | moyenne | **Reporté après la 1.0**, avec l'accord de l'intégrateur : le helper (catalogue, bases, images), la console (forges, SMTP, webhooks, annuaire, fournisseur OIDC) et les modules ont des destinations déclarées par l'administrateur ; un refus par défaut demande une refonte du pare-feu. Les conteneurs scanners n'ont aucun réseau (`--network=none`), et le DAST est limité à ses cibles (H17) |
| `MemoryDenyWriteExecute` absent des services Node.js | info | Accepté : le compilateur à la volée de V8 l'exige |
| PostgreSQL joignable depuis les réseaux des modules permanents (10.90.0.0/16, port 5432) | info | Accepté : nécessaire à SonarQube, Dependency-Track et DefectDojo ; `pg_hba` n'accepte que le sous-réseau propre à chaque module et sa base |
| Cookies de session, CSRF, même origine, réponses sans cache | — | Déjà conformes (`__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`) ; désormais testés (`hardening-http`) |
| Fichiers et répertoires d'état | — | Déjà conformes (aucun droit pour les autres) ; désormais vérifiés (H04, H14, H15) |
| Dépendances npm et Python, images de l'appliance | — | Analysées par la CI (osv-scanner, dependency-review, Dependabot, CodeQL, SonarQube Cloud) et par l'appliance elle-même (SBOM de la console et des images installées, F19). Revue 1.0 (2026-11-30) : `npm audit` sans aucune vulnérabilité (production et développement) ; seules restent les exceptions datées et motivées de `osv-scanner.toml` (nuxt 4.6.4, échéance 2026-12-31). Les outils root n'utilisent que la bibliothèque standard de Python |
