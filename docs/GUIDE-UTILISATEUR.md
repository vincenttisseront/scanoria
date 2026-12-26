<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Guide d'utilisation

*English version: [USER-GUIDE.md](USER-GUIDE.md).*

Ce guide s'adresse aux équipes qui font analyser leurs dépôts par Scanoria
et qui trient les résultats. L'installation et l'exploitation de l'appliance
sont décrites dans [GUIDE-ADMINISTRATION.md](GUIDE-ADMINISTRATION.md).

Dans les exemples, la console répond sur `https://analyse.exemple.test`.

## 1. Se connecter

Ouvrez la console dans un navigateur. Selon la configuration, connectez-vous
avec un compte local, avec votre identifiant d'annuaire (même formulaire) ou
avec le bouton du fournisseur d'identité de l'entreprise. La langue
(français ou anglais) se règle dans **Mon compte**.

Votre rôle détermine ce que vous pouvez faire :

- `viewer` : consulter ;
- `operator` : lancer des analyses, trier, demander des exceptions ;
- `admin` : en plus, approuver les exceptions et administrer l'appliance.

Le menu latéral est rangé en trois catégories : **Analyse** (projets,
analyses, résultats, puis les groupes *Suivi* et *Politiques*), **Modules**
(catalogue et applications des modules installés) et **Administration**
(groupes *Intégrations*, *Plateforme*, *Accès*, *Exploitation*). Un groupe
s'ouvre d'un clic ou au clavier (Entrée, Espace, flèches) ; le navigateur
retient les groupes ouverts, et celui de la page affichée s'ouvre seul. Vous
ne voyez que les entrées permises par votre rôle. Menu replié (icônes seules),
un clic sur un groupe (ou Entrée) affiche ses entrées.

## 2. Ajouter un projet

**Projets > Ajouter un projet** : indiquez l'adresse du dépôt Git (HTTPS avec jeton,
ou SSH avec clé de déploiement), ou téléversez une archive. L'assistant
détecte les langages, les gestionnaires de paquets, les Dockerfile, l'IaC et
les workflows CI, puis propose un **profil** et les modules utiles. Rien
n'est installé sans confirmation d'un administrateur.

Quand la forge est connectée, les dépôts de l'organisation sont ajoutés
automatiquement : vous n'avez souvent rien à faire.

Un dépôt peut porter sa configuration dans un fichier `.scanoria.yml`
facultatif, par exemple :

```yaml
version: 1
profiles:
  pr: rapide
  release: release
```

Le format complet et ses limites sont dans
[CONFIGURATION.md](CONFIGURATION.md).

## 3. Lancer une analyse

Une analyse démarre :

- à la main, depuis la page du projet ;
- selon un planning (chaque nuit, ou à chaque nouveau commit) ;
- à chaque push ou PR, par le webhook de la forge ;
- depuis votre CI, avec le client `scanoria-scan`.

Les profils courants :

| Profil | Contenu |
|---|---|
| `rapide` | secrets, dépendances, scripts shell, workflows |
| `complet` | tous les modules installés et actifs |
| `conteneur` | analyse d'une image |
| `dast` | test d'une application en fonctionnement, sur une cible autorisée |
| `release` | tous les modules applicables, pour décider de la publication |

Quand le profil choisi couvre le DAST (`dast`, `release`), la modale de
lancement affiche une section **Analyse dynamique (DAST)** : la cible (la
plus récente du projet par défaut), le mode (passif, ou actif pour un
administrateur, avec une confirmation sur l'URL de la cible), et pour chaque
module DAST installé ce qu'il fera ou ce qui lui manque, avec l'action qui le
complète :

- *Cible requise* : déclarer une cible autorisée (administrateur : URL,
  propriétaire, attestation, authentification facultative) ;
- *Application LLM requise* (garak, promptfoo…) : déclarer la cible comme
  application LLM ;
- *Mode actif requis* : passer en mode actif ;
- *Recette seulement* (agent navigateur, Xalgorix) : ces modules ne visent
  que la recette éphémère de la release ; cochez **DAST actif** dans la
  politique de recette du projet (carte « Déploiement après verdict
  favorable ») et ils tourneront à chaque release ;
- *Connecteur IA requis* : activer le connecteur IA (**Système**).

**Analyses** montre la file, l'historique et le journal de chaque analyse.

**Applications en ligne** montre, pour chaque cible déclarée, ce que le dernier
test a réellement atteint : *atteinte*, *en partie filtrée*, *connexion
demandée*, *test bloqué* par une protection, *test arrêté* pour ne pas gêner
l'application, ou *injoignable*. Un test bloqué ou arrêté n'est jamais compté
comme bon : la page dit pourquoi, et comment laisser passer l'appliance dans
votre pare-feu. Les résultats affichés viennent du dernier test qui a atteint
l'application.

Une application permanente est retestée **chaque semaine**, en lecture seule,
la nuit, même si le code n'a pas changé. Sa page montre les **changements
depuis le test précédent**, et un opérateur peut y régler la plage de départ ou
couper la surveillance. Vous n'êtes prévenu que s'il y a du nouveau
(notification « Changement sur une application en ligne »).

Pour tester aussi ce qui est derrière une **connexion**, un administrateur
ajoute un compte de test sur la page de l'application : identifiant, mot de
passe, page de connexion et repère, un texte visible seulement une fois
connecté. Utilisez un compte réservé aux tests, aux droits limités, sans second
facteur ni captcha. Si la connexion échoue, l'application n'est pas dite
testée, et la page en donne la raison.

Avec le module « Contrôles d'une application en ligne », la page compare aussi
les **routes du code** à ce que l'application expose : une route protégée dans
le code mais ouverte en ligne, une adresse réservée visible de tous, une route
introuvable. Rien n'est modifié : les routes qui pourraient changer des données
sont listées comme « non demandées ».

Avec le module « SSLyze », l'onglet **Contrôles** montre dans combien de jours
le certificat expire, les versions de TLS acceptées et les failles connues.
Vous êtes prévenu 30 jours puis 7 jours avant l'échéance. La partie « Nom de
domaine » signale une adresse qui a changé ou un alias abandonné.

Avec le module « Scripts servis par une application », le même onglet liste les
bibliothèques JavaScript que vos utilisateurs reçoivent vraiment, leurs failles
et la version qui les corrige, ainsi que les scripts venus d'un autre site.

Avec un second compte de test (onglet « Réglages ») et le module
« Sessions et droits par rôle », la page dit aussi si un compte peut lire les
pages réservées à l'autre, et si la session est bien protégée.

Avec le module « Schemathesis », l'onglet « Contrôles » montre enfin quelles
opérations de l'API ont été testées, leurs défauts, et celles qui ne l'ont pas
été avec la raison.

Quand la veille signale une **faille exploitée** dans un composant du projet, le
module Nuclei la cherche aussitôt sur l'application en ligne, en lecture seule.
Si elle y est visible, la page le montre en haut et vous êtes prévenu. « Rien
vu » ne veut pas dire « corrigé » : seule la mise à jour du composant le fait.

Le panneau **« Version en ligne et version validée »** dit si l'application qui
tourne est la dernière release acceptée par le quality gate, une plus ancienne, une
release refusée ou une version modifiée sur le serveur. Si l'application n'annonce
pas sa version, déclarez dans l'onglet « Réglages » l'adresse où la lire. « Version
inconnue » ne veut pas dire « conforme ».

## 4. Lire les résultats

**Résultats** réunit ce que tous les outils ont trouvé, dans un format
commun : outil, règle, gravité (`critical`, `high`, `medium`, `low`, `info`),
fichier et ligne. Un même problème trouvé par plusieurs outils n'apparaît
qu'une fois, avec un indice de confiance. Un résultat qui se déplace dans le
code n'est pas compté comme nouveau.

La liste et les exports s'ouvrent sur **À corriger** : seulement ce qui demande
une action. Le compteur « N masqué(s) » dit ce qui n'y est pas, et chaque raison
s'ouvre d'un clic :

- **Traités** : faux positifs, risques acceptés, résultats corrigés ;
- **Annotés dans le code** : la branche par défaut écarte le résultat
  (`nosemgrep`, `checkov:skip`, `NOSONAR`…) ;
- **Sans objet ici** : la règle de l'outil ne s'applique pas à cette ligne, d'après
  le code qui l'entoure (adresse locale, capacités réduites…) ; le détail dit
  pourquoi ;
- **Secrets retirés, à révoquer** : le secret n'est plus dans le code ; s'il était
  réel, il reste à révoquer ;
- **En attente d'un correctif** : aucune version corrigée n'est connue ; le
  résultat revient de lui-même dès qu'il en existe une ;
- **Déjà corrigés** : la version installée contient le correctif, l'avis d'OSV
  est mal borné et aucun autre outil ne signale la faille ;
- **Qualité et bonnes pratiques** : qualité du code, versions de paquets non
  figées, HEALTHCHECK absent… ; le filtre « qualité » affiche aussi la qualité ;
- **Règle mise de côté** : une personne a écarté cette règle, peu fiable ici,
  jusqu'à une date donnée (section 5) ;
- **Faibles et informatifs** : un filtre sur ces gravités les affiche aussi.

Les vulnérabilités d'une même version d'un composant tiennent sur **une ligne**,
avec la version qui les corrige toutes ; un clic les affiche une par une.

Tant qu'ils sont ouverts, un résultat critique, une vulnérabilité exploitée, un
secret, un paquet malveillant et ce qui bloque le dernier verdict restent
toujours affichés. Masquer ne change jamais le verdict : une annotation dans le
code n'est pas une exception approuvée.

La valeur d'un secret trouvé n'est **jamais** conservée : seulement son
emplacement et son type. Un secret reste « à révoquer » tant que personne ne
l'a marqué révoqué.

Un clic sur un résultat ouvre sa **fiche** dans un panneau latéral, sans
quitter la liste. En tête, trois repères : le **correctif suggéré** (version
corrigée d'une dépendance, révocation d'un secret ou correctif vérifié),
l'**atteignabilité** d'une vulnérabilité de dépendance (avis de l'IA, sans
effet sur le verdict) et l'**exploitation** (KEV, EPSS). Un clic sur un
repère descend à sa section. Les flèches de l'en-tête, ou les touches `J` et
`K`, passent au résultat suivant ou précédent ; le bouton lien copie
l'adresse de la fiche, que l'on peut partager.

Pour une dépendance vulnérable, la fiche montre aussi le **chemin
d'introduction** : un graphe, de l'application en haut jusqu'au composant
vulnérable en bas, qui dit par quelles dépendances directes il arrive. Le
chemin le plus court est mis en avant ; survoler un composant, ou choisir
un chemin dans la liste en dessous, éclaire les chemins qui passent par lui.
Le graphe vient du SBOM de la dernière analyse ; un SBOM relevé avant la
1.1.10 n'en contient pas, et la fiche dit seulement si la dépendance est
directe jusqu'à la prochaine analyse.

![Chemin d'introduction d'une dépendance vulnérable](captures/graphe-dependances/apres.webp)

Si l'IA est activée, un résultat peut porter une explication, une
suggestion de tri ou un correctif vérifié, toujours marqués « proposé par
IA ». Ce ne sont que des propositions : le statut ne change que par votre
clic.

Pour corriger avec votre propre agent de codage (Claude Code, Cursor…), le
bouton **Prompt de correction** de la fiche prépare un texte à coller dans
l'agent, ouvert sur le dépôt ; celui de la page d'une analyse reprend les 40
problèmes « À corriger » les plus prioritaires. Le texte s'affiche en entier
avant la copie : l'appliance n'envoie rien, mais ce que vous collez part chez
l'IA de votre agent. Les secrets y sont masqués. Un projet « aucun envoi à
l'IA » n'a pas de prompt. Relancez une analyse après la correction pour la
confirmer.

## 5. Trier

Chaque résultat a un statut : `nouveau`, `confirmé`, `faux positif`,
`accepté jusqu'au …` ou `corrigé`.

- **Tri en masse** : une règle (chemin, outil, règle, gravité) applique un
  statut à plusieurs résultats, avec justification et date de fin. Son effet
  est montré avant application.
- **Exception** : pour accepter un risque, demandez une exception avec un
  motif et une date de fin. Un administrateur l'approuve ou la refuse ; elle
  redevient bloquante à son échéance. Vous ne pouvez pas approuver votre
  propre demande, ni une exception qui concerne votre propre commit.
- **Fonction vulnérable** (fiche, filtre, pastille « fonction appelée ») : pour
  une CVE de dépendance, dit si votre code appelle la fonction visée par l'avis,
  avec les emplacements. « Déduites du texte de l'avis » veut dire moins fiable.
  « Pas appelée directement » n'est jamais « sans risque » : une autre dépendance
  peut l'appeler. La gravité et le verdict ne changent pas.
- **Portée** (fiche, filtre *Portée*, SBOM) : une dépendance qui ne sert qu'au
  développement, d'après les fichiers de verrouillage et les images du dépôt,
  quitte la vue *À corriger* (vue *Dépendances de développement*) et passe après
  ce qui est livré. Un fichier de code qu'aucune image ne copie passe aussi
  après, sans être masqué. Restent toujours affichés : paquet malveillant, faille
  critique ou exploitée, résultat qui bloque le verdict. « Indéterminée » veut
  dire traité comme livré.
- **Validité d'un secret** (fiche et filtre *Validité du secret*) : ce que sa
  forme apprend sans interroger le fournisseur, avec le module *Validité des
  secrets* : expiré, encore valable, chiffré, exemple connu, clé de test ou
  jeton impossible. « Inconnue » veut dire à traiter comme valide. La gravité et
  le verdict ne changent pas : c'est à vous de marquer le secret révoqué ou « pas
  un secret ».
- **Chemin de la donnée** (fiche d'un résultat d'analyse de code) : comment une
  valeur reçue atteint le point dangereux, étape par étape, d'une fonction ou
  d'un fichier à l'autre. Une étape qui valide ou nettoie déjà la valeur est un
  bon motif de faux positif.
- **Fiabilité des règles** (menu *Suivi*) : ce que valent les outils et leurs
  règles d'après vos jugements. Un résultat confirmé, un risque accepté ou un
  secret révoqué compte pour la règle, un faux positif compte contre elle.
  Rien n'est conclu avant 5 jugements, et ni les règles de tri ni les comptes
  « agent » ou « bot » ne comptent. Pour une règle *bruyante* (au moins 80 % de
  faux positifs), la page propose une règle de tri limitée au dossier de ses
  faux positifs, ou de la **mettre de côté** avec un motif et une date de fin :
  ses résultats quittent « À corriger », sauf ceux qui sont critiques, exploités,
  des secrets ou bloquants. **Le verdict ne change pas.** Pour toute
  l'appliance, il faut être administrateur.
- **Contre-expertise** (avec le connecteur IA) : sur la fiche d'un résultat de
  code, deux lectures séparées de l'IA, l'une pour le réfuter, l'autre pour
  prouver l'attaque, chacune avec ses citations du code. Si elles ne s'accordent
  pas, la conclusion est « à vérifier par une personne ». Le bouton
  *Contre-expertises* de la page des résultats les réunit, les désaccords
  d'abord. Vous seul changez le statut.
- **Variantes** (menu *Suivi*) : les endroits qui ressemblent à un défaut de code
  que vous avez confirmé, dans le même projet puis dans les autres (emplacement
  et règle seulement, jamais le code). « Même code » est le rapprochement le plus
  sûr ; « même règle », le plus large. Un opérateur peut en confirmer plusieurs à
  la fois, avec un motif. Une règle proposée par l'IA depuis la fiche et
  enregistrée par un administrateur y est suivie : le jeu de règles doit faire
  partie d'un profil pour servir.
- **Preuves croisées** (menu *Suivi*) : les défauts lus dans le code et constatés
  aussi sur l'application en ligne. *Prouvé en ligne* : la route touchée mène à ce
  code et la donnée y entre par le champ attaqué, ou l'application a répondu au test d'une CVE.
  *Probable* : même nature de faille, sur une route liée. Un résultat prouvé passe
  en tête de liste ; la gravité et le verdict ne changent pas. Un défaut sans
  preuve n'est pas innocenté : la page dit, par projet, ce qui empêche de prouver.
  Il faut une application déclarée, testée en **mode actif**, et une analyse du
  code. La version en ligne peut différer du code analysé.
- **Couverture du code** (menu *Suivi*) : ce que vos outils savent vraiment
  chercher, d'après la dernière analyse de la branche par défaut. Un langage n'est
  couvert que si un outil a des règles pour lui ; la page en donne le nombre par
  type de faille et propose les modules qui combleraient un manque. À chaque
  analyse, Opengrep doit aussi retrouver des **défauts témoins**, des failles
  connues posées dans une copie temporaire du projet, jamais exécutées. S'il en
  manque, regardez d'abord le fichier `.semgrepignore` du dépôt. Rien de tout cela
  ne bloque le verdict.
- **Fonctions de protection** (menu *Suivi → Protections*) : les fonctions de votre code qui
  rendent une valeur sûre, par langage et par type de faille. Choisissez un
  projet : la page propose celles que traversent au moins deux faux positifs et
  aucun vrai défaut. Avant de déclarer une fonction, regardez les résultats qui
  passent par elle. Un administrateur la valide avec un motif et une date de fin ;
  un opérateur la demande. Dès l'analyse suivante, les résultats concernés
  quittent « À corriger », sauf s'ils sont critiques, exploités ou bloquants ;
  à l'échéance, ils y reviennent avec l'analyse qui suit.
  **Le verdict ne change pas.** Validez une fonction seulement après l'avoir
  relue : l'appliance ne vérifie pas ce qu'elle fait.
- **Mes résultats** : les résultats qui vous sont affectés par le fichier
  `CODEOWNERS` du dépôt.

## 6. Quality gate et verdict

Le **quality gate** du projet rend un verdict pour chaque analyse :

- **favorable** : aucun seuil franchi ;
- **défavorable** : un seuil est franchi (secret, vulnérabilité au-dessus du
  seuil, résultat SAST `high`…) ;
- **non concluant** : un outil du profil a échoué, ou une base de
  vulnérabilités est trop ancienne. Ce verdict bloque aussi.

La page de l'analyse explique le verdict et liste les actions qui le
débloqueraient. Le verdict est aussi publié en statut de commit dans la
forge et en badge.

## 7. Dans la CI

Téléchargez le client depuis la console, puis appelez-le dans votre CI :

```
curl -fsSo scanoria-scan https://analyse.exemple.test/api/gates/client
SCANORIA_TOKEN=… scanoria-scan --url https://analyse.exemple.test \
    --project 12 --ref main --wait
```

Le jeton se lit dans `SCANORIA_TOKEN`, jamais en argument. Sur Forgejo,
GitHub ou GitLab, `--oidc` remplace le jeton par l'identité de la CI.

| Code de sortie | Signification |
|---|---|
| 0 | verdict favorable |
| 1 | verdict défavorable |
| 2 | verdict non concluant, analyse en erreur ou délai dépassé |
| 3 | erreur d'utilisation, d'accès ou de réseau |

Les modèles prêts à l'emploi (actions Forgejo et GitHub, GitLab CI, Jenkins,
Tekton) et le gate de release sont décrits dans
[RELEASING.md](RELEASING.md#7-gate-de-release-scanoria-pour-vos-dépôts-08).

Dans une PR, les nouveaux résultats sont publiés en commentaire et sur les
lignes du diff. Quand le gate bloque, un lien « demander une exception » ou
la commande de commentaire `/scanoria accept` ouvre une demande
([FORGES.md](FORGES.md#5-scanoria-accept-j15)).

## 8. Releases

Si votre dépôt passe ses releases par l'appliance, chaque tag candidat est
analysé avec le profil `release`. La release n'est publiée qu'avec un
verdict favorable. Le rapport de release, signé par l'appliance, se vérifie
avec `scanoria-verify` :

```
curl -fsSo scanoria-verify https://analyse.exemple.test/api/releases/client
scanoria-verify rapport.json --key appliance.pem --require-passed
```

## 9. Notifications

**Mes notifications** : abonnez-vous aux événements des projets qui vous
concernent (nouveau résultat critique, verdict défavorable, exception
bientôt expirée…). Les canaux disponibles (courriel, webhook, messagerie)
sont configurés par l'administrateur.

## 10. Kit développeur

La page du projet propose un kit à télécharger : hook pre-commit gitleaks
avec la configuration du projet, client `scanoria-scan` local et réglages
de lecture SARIF pour l'éditeur. Il permet de trouver un secret avant même
le push.

## 11. Se repérer dans la console

- **Recherche globale** : `Ctrl+K` (`⌘K` sur Mac), ou le bouton *Rechercher*
  en haut du menu, retrouve une page, un projet, une analyse récente, un
  résultat ouvert ou un terme du glossaire. Elle propose aussi des actions :
  *Lancer une analyse…* (choix du projet, puis la modale de lancement
  habituelle), résultats critiques, secrets trouvés, thème, langue et
  densité. Les derniers éléments ouverts reviennent en tête (*Récents*,
  gardés par le navigateur seulement). Hors d'un champ de saisie, `g` puis
  une lettre ouvre une page : `d` tableau de bord, `p` projets, `a`
  analyses, `r` résultats, `c` catalogue.
- **Affichage** : le bouton soleil et lune de l'en-tête choisit le thème
  (système, clair, sombre) et la densité (confortable, compacte). Le choix
  est retenu par le navigateur.
- **Glossaire** : un mot souligné en pointillés, ou l'icône d'aide à côté
  d'un titre, montre sa définition au survol ; la page **Glossaire** les
  réunit tous.
- **Erreurs** : un message d'erreur donne la cause probable, ce qu'il faut
  faire, une commande de diagnostic à lancer sur l'appliance (à transmettre à
  l'administrateur) et un lien vers la section d'aide.
- **Tableau de bord** : la page montre d'abord ce qui demande une action,
  et se relit chaque minute.
  - *Santé globale* : l'état de l'appliance d'un coup d'œil (*Bonne*,
    *À surveiller* ou *Critique*, avec un score sur 100) et les trois raisons
    principales, chacune menant à la page où la traiter ; les autres points
    se déplient. Elle regroupe les services, disques, certificat, tests de
    fumée, paquets malveillants, secrets à révoquer, résultats critiques et
    élevés, verdicts des quality gates, âge des bases, santé des modules et
    sauvegardes.
  - *Alertes*, seulement s'il y en a : projets nouvellement touchés après une
    mise à jour des bases, élément de l'appliance vulnérable, canari en
    échec, sauvegardes à corriger (administrateurs).
  - *Chiffres clés* : résultats à corriger par gravité, projets selon le
    dernier verdict de leur quality gate, analyses terminées sur 24 heures,
    avis de veille à haut risque de la semaine. Chaque tuile ouvre la page
    qui détaille le chiffre.
  - *Projets les plus exposés* : verdict, critiques et élevés, tendance des
    résultats ouverts sur 30 jours et écart sur la période ; survoler la
    courbe donne les valeurs d'un jour. À côté, les *dernières analyses*.
  - *Appliance*, en bas de page : nom, version et mise à jour disponible,
    certificat, pare-feu, services, disques et tests de fumée.

  Tant qu'aucun projet n'existe, les chiffres laissent la place aux premiers
  pas : ajouter un projet, ouvrir le catalogue.

  ![Tableau de bord](captures/tableau-de-bord/clair.webp)
- **Résultats** : *Regrouper par* fichier, module ou gravité donne les
  compteurs de chaque groupe ; un clic sur un groupe filtre la liste.
- **Analyse** : la frise chronologique montre quand chaque module a tourné
  et combien de temps, en direct pendant l'analyse.
