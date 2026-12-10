<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Guide d'administration

*English version: [ADMINISTRATION-GUIDE.md](ADMINISTRATION-GUIDE.md).*

Ce guide s'adresse à la personne qui installe et exploite l'appliance
Scanoria. Les personnes qui analysent leurs dépôts et trient les résultats
trouveront leur guide dans [GUIDE-UTILISATEUR.md](GUIDE-UTILISATEUR.md).
Les détails techniques sont dans [ARCHITECTURE.md](ARCHITECTURE.md) et
[SECURITE.md](SECURITE.md).

Dans les exemples, l'appliance s'appelle `analyse.exemple.test` et son
adresse est `192.0.2.20`.

## 1. Dimensionnement

| Usage | vCPU | RAM | Disque |
|---|---|---|---|
| Console seule (minimum, installation refusée en dessous) | 2 | 4 Go | 40 Go |
| + sélection conseillée de scanners | 4 | 8 Go | 80 Go |
| + SonarQube et Dependency-Track | 8 | 24 Go | 200 Go |
| + DefectDojo, DAST et runner CI | 8 à 12 | 32 Go | 300 Go |

Chaque module déclare ses besoins : le Catalogue refuse, avec un message
clair, d'installer un module `service` que la machine ne peut pas porter.
La page **Santé** montre la consommation réelle de chaque module et signale
ceux qui ne servent plus.

## 2. Installation

### 2.1 Récupérer et vérifier l'ISO

L'ISO est publiée en morceaux sur chaque release du dépôt, avec un fichier
`SHA256SUMS` signé. La procédure de reconstitution et de vérification est
décrite dans [RELEASING.md](RELEASING.md#3-actifs-dune-release). N'installez
jamais une ISO dont la signature n'a pas été vérifiée.

### 2.2 Installer

1. Créez une VM (ou préparez un serveur) aux dimensions de la section 1, avec
   un seul disque. **L'installation efface ce disque.**
2. Démarrez sur l'ISO. L'installation est entièrement automatique, puis la
   machine redémarre.

### 2.3 Assistant de premier démarrage

Au premier démarrage, un assistant en mode texte s'ouvre sur la console de
la machine. Il demande, dans l'ordre :

1. la langue (français ou anglais) et le clavier ;
2. le réseau : interface, DHCP ou adresse fixe (passerelle, DNS, domaine de
   recherche) ;
3. le **nom complet** de l'appliance, par exemple `analyse.exemple.test` ;
4. le fuseau horaire ;
5. le mot de passe du compte `admin` de la console web (12 à 128 caractères) ;
6. le mot de passe du compte système `sysadmin` (console locale et SSH) ;
7. les **réseaux d'administration** : les seuls réseaux autorisés à joindre la
   console et SSH (ports 22, 80 et 443), en notation CIDR, par exemple
   `192.0.2.0/24, 2001:db8::/48`.

Un récapitulatif permet de corriger avant d'appliquer. L'assistant affiche
ensuite l'adresse de la console et l'**empreinte de l'autorité de
certification interne** : notez-la, elle sert à vérifier le certificat que
vous importerez sur les postes.

En fin de premier démarrage, l'appliance lance elle-même ses tests de fumée
(`scanoria-selftest`) et le contrôle de durcissement
(`scanoria-selftest --hardening`).

### 2.4 DNS

Créez deux enregistrements dans le DNS de l'entreprise :

```
analyse.exemple.test.     IN A  192.0.2.20
*.analyse.exemple.test.   IN A  192.0.2.20
```

Le second rend chaque application accessible par son nom
(`sonarqube.analyse.exemple.test`, `dtrack.analyse.exemple.test`…). La console
affiche les enregistrements attendus et vérifie leur résolution avant
d'activer un module `service`. Ces enregistrements sont à créer à la main :
la mise à jour dynamique signée (RFC 2136, TSIG) n'est pas encore
disponible.

### 2.5 Certificats

À l'installation, l'appliance crée sa propre autorité de certification (AC)
et un certificat qui couvre `analyse.exemple.test` et
`*.analyse.exemple.test`, renouvelé automatiquement.

- **Système > Certificats TLS > Télécharger le certificat de l'AC** :
  importez ce certificat sur les postes et navigateurs, après avoir comparé
  son empreinte à celle affichée par l'assistant. L'AC ne peut signer que le
  nom de l'appliance et ses sous-domaines.
- **Importer un certificat** : un certificat de l'AC de l'entreprise peut
  remplacer le certificat interne. Il doit couvrir le nom et `*.nom` ; la
  console le vérifie. Un certificat importé n'est pas renouvelé
  automatiquement : la page Santé prévient avant son expiration.

### 2.6 Première connexion

Ouvrez `https://analyse.exemple.test` depuis un réseau d'administration et
connectez-vous avec le compte `admin`. La console propose aussitôt le
Catalogue avec une **sélection conseillée** de scanners légers (gitleaks,
OSV-Scanner, Trivy, Syft et Grype, ShellCheck, actionlint, Checkov). Rien
n'est installé sans votre confirmation.

## 3. Exploitation courante

### 3.1 Catalogue et modules

**Catalogue** liste les modules disponibles, avec leur licence, leurs
restrictions, leurs ressources et leur compatibilité avec la machine.

- **Installer** : l'appliance vérifie la signature du catalogue, les
  ressources et, pour un module `service`, le DNS ; elle récupère l'image
  (épinglée par empreinte), lance le banc d'essai du module et ne l'active
  que s'il passe. Échec de santé : retour arrière automatique.
- **Mettre à jour** : toujours à la demande, précédé d'une sauvegarde du
  module. **Mise à jour à l'essai** : la nouvelle version tourne à côté de
  l'ancienne sur les dernières analyses avant adoption.
- **Désactiver** ou **désinstaller** : la désinstallation demande s'il faut
  garder ou supprimer les données (irréversible).
- Une licence qui interdit l'usage sur du code privé ou la redistribution est
  signalée et bloque l'activation tant que vous ne l'avez pas acceptée.

Les **packs** installent en une fois les modules d'une technologie (Node,
Python, Java, IaC, conteneurs).

### 3.2 Utilisateurs et rôles

**Système > Utilisateurs** gère les comptes locaux. Trois rôles :

| Rôle | Peut |
|---|---|
| `viewer` | consulter projets, analyses et résultats |
| `operator` | lancer des analyses, trier, demander des exceptions, gérer les cibles DAST |
| `admin` | tout, dont modules, utilisateurs, approbation des exceptions, réglages système |

Le **Journal d'audit** garde la trace de chaque action ; une ligne ouvre son
détail dans un panneau latéral.

### 3.3 Forges et projets

Connectez la forge de l'entreprise (Forgejo d'abord, puis GitHub et GitLab)
depuis **Projets** : l'appliance crée son application avec les droits
minimaux, enrôle les dépôts de l'organisation et propose un profil à chacun.
Le détail est dans [FORGES.md](FORGES.md). Les releases de vos dépôts peuvent
passer par le gate de release : [RELEASING.md](RELEASING.md#7-gate-de-release-scanoria-pour-vos-dépôts-08).

### 3.4 Pare-feu et réseaux d'administration

Seuls les réseaux d'administration atteignent la console et SSH. Les
conteneurs scanners n'ont aucun réseau ; les sorties ouvertes (connecteur IA,
forges, destinations de sauvegarde, cibles DAST) le sont par adresse et par
port, pour le seul service qui en a besoin.

### 3.5 Hors ligne

Une appliance sans Internet reçoit des **lots hors ligne signés** (images de
modules, bases de vulnérabilités) produits par une appliance connectée :
**Système > Hors ligne**. La console affiche l'âge de chaque base et alerte
au-delà de 7 jours ; au-delà du seuil de fraîcheur, un verdict devient non
concluant.

### 3.6 Connecteur IA (facultatif)

**Système > IA** : saisissez l'adresse d'un serveur Ollama de l'entreprise,
vérifiez la connexion, puis confirmez l'activation dans la modale qui montre
ce qui sera envoyé. L'IA propose et explique, elle ne décide jamais ; sans
connecteur, l'appliance fonctionne à l'identique.

## 4. Identité : LDAP/AD et OIDC

**Système > Identité** (administrateur) ajoute un fournisseur d'identité :

- **LDAP / Active Directory**, en LDAPS seulement (`ldaps://hôte[:port]`) :
  compte de liaison, base de recherche des utilisateurs, filtre et attribut
  d'identifiant (les défauts conviennent à OpenLDAP comme à Active
  Directory), puis groupes de l'utilisateur, par l'attribut `memberOf` ou par
  une recherche des groupes. Une AC propre peut être fournie ; le certificat
  du serveur est toujours vérifié.
- **OpenID Connect** : émetteur en HTTPS (configuration lue à
  `/.well-known/openid-configuration`), identifiant client, secret client
  facultatif (sans secret : client public, PKCE seul), portées, revendication
  des groupes et libellé du bouton de connexion. La page affiche l'**URI de
  redirection** à déclarer chez le fournisseur, avec un bouton pour la copier.

Chaque fournisseur associe des **groupes à des rôles** (DN complet du groupe
pour un annuaire, nom transmis par le fournisseur pour OIDC). Une personne
dont aucun groupe ne correspond est refusée. Le rôle est relu à chaque
connexion. La **synchronisation quotidienne**, facultative, désactive les
comptes disparus de l'annuaire et met les rôles à jour ; sans elle, un compte
disparu est refusé à sa connexion suivante.

Sur la page de connexion, l'identifiant d'annuaire se saisit dans le même
formulaire que les comptes locaux, et chaque fournisseur OIDC actif a son
bouton.

Règles fixes :

- un fournisseur ne s'active qu'après un **essai de connexion réussi** ;
  modifier son adresse, ses réglages ou son secret le désactive jusqu'au
  prochain essai réussi ;
- au moins un **compte administrateur local** reste toujours actif, comme
  secours ;
- un compte existant n'est jamais rattaché à une identité externe par simple
  ressemblance de nom : un administrateur le **rattache explicitement**
  (« Rattacher une identité ») ;
- les secrets (mot de passe de liaison, secret client) sont chiffrés en base,
  jamais réaffichés ni exportés.

## 5. Connexion unique aux modules

Quand un fournisseur OIDC est actif, la console propose d'elle-même la
**connexion unique** sur la page des modules qui la permettent, avec une
confirmation. Les administrateurs de la console deviennent administrateurs
du module ; les autres rôles n'ont qu'un accès en lecture.

| Module | Connexion unique |
|---|---|
| Dependency-Track | oui, en client OIDC public (PKCE) ; l'adresse de rappel à déclarer chez le fournisseur est affichée |
| SonarQube Community Build | non : pas d'OIDC dans cette édition, compte local seulement |
| DefectDojo | non : réservée à l'édition Pro, compte local seulement |

Le compte administrateur local de chaque module reste valable en secours,
et **Réinitialiser le mot de passe admin** fonctionne toujours. Si le
fournisseur OIDC est retiré ou modifié, les modules concernés reviennent aux
comptes locaux et la console le signale. Les raisons techniques sont dans
[MODULES.md](MODULES.md).

## 6. Sauvegardes

**Sauvegardes** (administrateur) :

- **Destinations** : disque local, partage SMB ou NFS, stockage S3
  compatible en HTTPS. Le disque local suffit pour commencer ; un partage ou
  un stockage S3 protège aussi contre la perte de la machine. **Tester la
  destination** vérifie l'accès, et le pare-feu ne s'ouvre que vers ce
  serveur et ce port.
- **Sauvegarde externe** : si la machine entière est déjà sauvegardée par
  l'hyperviseur ou un outil de sauvegarde (Veeam…), cochez **L'appliance est
  sauvegardée en externe**. Sans destination, l'appliance ne signale plus
  d'absence de sauvegarde (page, bandeau et santé du tableau de bord) ; une
  destination déclarée reste surveillée.
- **Clé de chiffrement** : créée avec la première destination et affichée
  **une seule fois**. Rangez-la hors de l'appliance (gestionnaire de mots de
  passe, coffre), puis confirmez-la en la recollant : aucune sauvegarde ne se
  fait avant cette confirmation. Sans elle, les sauvegardes sont illisibles,
  même par l'appliance qui les a faites après une réinstallation. Sur une
  appliance réinstallée, **Reprendre une clé existante** permet de relire les
  anciennes sauvegardes.
- **Contenu** : base de la console, bases et volumes des modules,
  configuration, AC interne et certificats, tout chiffré avant de quitter
  l'appliance.
- **Planification** : quotidienne sans réglage, à la demande
  (**Sauvegarder maintenant**), et avant chaque mise à jour de l'appliance.
  Rétention par nombre et par âge, sans jamais supprimer la dernière
  sauvegarde réussie.
- **Vérifier** puis **Restaurer** : la sauvegarde est d'abord vérifiée
  (déchiffrement, empreintes, base de données) ; la restauration, confirmée
  dans une modale, met l'état actuel de côté, remplace la console par la
  sauvegarde et contrôle sa santé avant de valider.
- Une **restauration d'essai** mensuelle dans une base jetable prouve que les
  sauvegardes sont relisibles. La page signale une sauvegarde en échec,
  aucune réussite depuis plus de 48 heures, ou un essai de restauration trop
  ancien.

## 7. Supervision

**Système > Supervision** (administrateur) :

- **Prometheus** : `https://analyse.exemple.test/metrics` expose la santé des
  services et des modules, la file d'analyses, l'âge des bases, les verdicts,
  les sauvegardes, les sessions, les tâches IA, les cibles DAST, les
  certificats et les disques, sans donnée sensible. Par défaut, la collecte
  sans jeton est permise depuis les réseaux d'administration, et un **jeton
  de collecte** (portée `metrics`, durée de validité au choix) est exigé
  partout ailleurs ; un bouton exige le jeton partout. La valeur du jeton
  n'est montrée qu'à sa création. La page donne un exemple de configuration
  Prometheus ; un tableau de bord Grafana et des règles d'alerte d'exemple
  sont dans `docs/exemples/supervision/`.
- **Syslog RFC 5424** (UDP, TCP ou TLS) vers un SIEM, avec le journal d'audit
  en option, et **Mattermost, Microsoft Teams, Matrix** : ces canaux se
  règlent dans **Système > Notifications**, comme le courriel et le webhook
  signé, avec les mêmes abonnements et un essai d'envoi.

## 8. Mises à jour

**Mises à jour** affiche la version disponible et ses notes de version.

- Chaque mise à jour est **signée** et vérifiée avant installation.
- **Canal** : `stable` (défaut) ou `prerelease` (instance de validation).
- Installation **à la demande**, ou automatique dans une **fenêtre de
  maintenance** que vous définissez (jours, heure de début, durée).
- Avant installation : sauvegarde de la base et des fichiers remplacés.
  Après : tests de santé, et **retour arrière automatique** si la console ne
  redémarre pas.
- **Retour à la version précédente** en un clic : la version N-1 reste sur
  l'appliance.
- Une appliance sans Internet importe une archive signée sur la même page.

Les paquets système reçoivent leurs mises à jour de sécurité
automatiquement. L'index du catalogue se met à jour indépendamment de la
console.

## 9. Durcissement

L'appliance applique elle-même son durcissement au démarrage et après chaque
mise à jour (`scanoria-hardening apply`) : SSH sans connexion `root`, réglages
du noyau, journal persistant borné, mises à jour de sécurité automatiques.
Il ne change ni le port SSH ni l'authentification par mot de passe, et ne
coupe jamais une session ouverte. Le détail et le tableau des constats sont
dans [SECURITE.md](SECURITE.md#4-durcissement-de-lappliance-10).

Pour vérifier l'état à tout moment, depuis le compte `sysadmin` :

```
sudo scanoria-selftest --hardening
```

## 10. Dépannage

### 10.1 Tests de fumée

```
sudo scanoria-selftest           # contrôle complet
sudo scanoria-selftest --quick   # contrôle rapide
sudo scanoria-selftest --json    # rapport lisible par un outil
```

Code de sortie 0 : tout passe (ou simples avertissements) ; 1 : au moins un
contrôle échoue, nommé dans la sortie.

### 10.2 Journaux

| Service | Journal |
|---|---|
| Console web | `journalctl -u scanoria-console` |
| File d'analyses | `journalctl -u scanoria-worker` |
| Service système (modules, pare-feu, mises à jour) | `journalctl -u scanoria-helper` |
| Tâches IA | `journalctl -u scanoria-ai` |
| Durcissement | `journalctl -u scanoria-hardening` |

Chaque analyse garde son journal complet, téléchargeable depuis la page de
l'analyse. **Analyses > Santé** montre les taux d'échec et les durées par
outil.

### 10.3 Cas fréquents

| Symptôme | Cause probable | Action |
|---|---|---|
| Un module `service` refuse de s'installer | ressources ou DNS | comparer la machine à la section 1, vérifier `*.nom` (section 2.4) |
| Le navigateur signale un certificat inconnu | AC interne non importée | section 2.5 |
| Verdict « non concluant » | outil du profil en erreur ou base trop ancienne | page de l'analyse, puis **Système > Hors ligne** ou Catalogue |
| Une mise à jour est revenue en arrière | santé non revenue après l'installation | **Mises à jour** affiche la raison ; journal `scanoria-helper` |
| Console injoignable depuis un poste | poste hors réseau d'administration | ajouter son réseau dans **Système** |

Si le connecteur IA est actif, la console propose aussi un diagnostic en
clair des alertes de santé et des échecs d'installation.

## 11. Licence et code source

L'appliance est sous licence AGPL-3.0-or-later. **Système > À propos**
affiche la licence et le lien vers le code source de la version installée.
Chaque module garde sa propre licence, affichée dans le Catalogue ; la liste
des composants tiers est dans [OPEN-SOURCE.md](../OPEN-SOURCE.md).
