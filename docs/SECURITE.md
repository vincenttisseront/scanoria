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
  jour ne touche jamais `/etc`.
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

## 3. Limites connues (0.1)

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

