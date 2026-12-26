# Tests des applications déjà en ligne (T1–T10)

> Étude du 2026-12-25, retenue le même jour (`CLAUDE.md`, sections 13 à 15, fonctionnalités T1–T10).
> Base : Scanoria 1.4.21. Versions et licences des outils cités **à revérifier** à l'intégration (section 5 de `CLAUDE.md`).

## 1. But

Une application qui sert de vrais utilisateurs ne se teste pas comme une recette : le test ne doit pas la gêner, une protection placée devant elle peut le refuser, et elle change sans qu'un commit le dise. La série 1.6 ajoute dix tests pensés pour ce cas, chacun avec son écran.

## 2. Règles communes

- Rien n'est testé hors d'une cible DAST déclarée et attestée par un administrateur (section 6.5).
- Sur une application permanente, les tests lisent seulement (`GET`, `HEAD`). Le mode actif garde sa confirmation.
- **« Non atteint » n'est jamais « sain »** : un test refusé, arrêté ou incomplet est non concluant (G13), et la console n'affiche jamais « 0 résultat » pour lui.
- Aucun nouveau test ne change seul un verdict par une règle nouvelle.
- Les réponses de l'application sont des données hostiles : rien n'en est recopié hors de ce qu'un résultat demande.

## 3. Fonctionnalités et versions

| # | Fonctionnalité | Version |
|---|---|---|
| T1 | Mode production sûr et détection de blocage | 1.6.0 |
| T2 | Surveillance planifiée, avec comparaison d'un passage à l'autre | 1.6.2 |
| T3 | Parcours connecté vérifié (compte de test, navigateur confiné) | 1.6.7 |
| T4 | Routes du code comparées aux routes en ligne | 1.6.9 |
| T8 | TLS, certificats et DNS | 1.6.11 |
| T7 | Scripts et bibliothèques réellement servis | 1.6.13 |
| T6 | Sessions et droits par rôle, avec deux comptes de test | 1.6.15 |
| T5 | Tests d'API à partir de leur description | 1.6.16 |
| T10 | Vérification immédiate d'une nouvelle faille exploitée | 1.6.17 |
| T9 | Version en ligne comparée à la version validée | 1.6.18 |

![Liste des applications en ligne](captures/applications-en-ligne/liste.webp)

## 4. T1 : mode production sûr et détection de blocage

### 4.1 Constat
Mesure faite le 2026-12-25 avec Nuclei 3.11.1 et les réglages de la 1.4.21, contre une application locale qui répond « 403 » à tout, comme un pare-feu applicatif : 8 067 requêtes en 2 min 46 s, jusqu'à 100 en une seconde, dix constats d'en-têtes manquants et un code de sortie 0. L'analyse paraissait réussie alors que rien de l'application n'avait été vu.

### 4.2 La garde
`scan-tools/dast/guard.py` entoure ZAP et Nuclei. Elle pose elle-même de petites requêtes `GET`, trois avant l'outil puis une toutes les cinq secondes :

| État | Sens | Concluant |
|---|---|---|
| `reached` | l'application a répondu normalement du début à la fin | oui |
| `filtered` | elle répond, mais une protection écarte une partie des requêtes | oui, et dit |
| `auth-required` | elle demande une connexion (401 ou renvoi vers une page de connexion) : seule sa porte est testée | oui, et dit |
| `blocked` | page de blocage ou de vérification, 429 ou 403 sur tout, ou renvoi vers une autre adresse que la cible | non |
| `degraded` | test arrêté : erreurs répétées, ou lenteur même à la cadence minimale | non |
| `unreachable` | aucune réponse avant le test | non |

Un test bloqué dès le départ s'arrête après trois ou quatre requêtes. Pendant le test, trois signes de suite sont nécessaires pour s'arrêter, un seul 429 suffit pour ralentir.

### 4.3 Cadence
| Cible | Départ | Minimum | Maximum |
|---|---|---|---|
| permanente, ou nature inconnue | 15 requêtes par seconde | 5 | 25 |
| éphémère (recette) | 50 | 10 | 50 |

La cadence de Nuclei est revue entre deux lots de 400 modèles. ZAP n'a pas de limite de débit globale : sur une application permanente, il explore avec un seul fil, et son mode actif espace ses requêtes.

### 4.4 Reconnaître et autoriser l'appliance
ZAP et Nuclei envoient l'en-tête `X-Scanoria-Scan: <identifiant de la cible>`. Quelques requêtes brutes de Nuclei n'ont pas cet en-tête. Il sert à reconnaître le test dans les journaux, **pas à l'autoriser** : n'importe qui peut l'envoyer. La règle sûre porte sur l'adresse publique de sortie du réseau de l'appliance.

![Une application dont le test a été bloqué](captures/applications-en-ligne/bloquee.webp)

### 4.5 Limites connues
- Une protection qui rend une fausse page en 200, sans marque connue, n'est pas reconnue.
- Un ZAP arrêté en cours de route n'a pas de rapport : ses constats partiels sont perdus, et le module est non concluant.
- La garde ne vérifie pas le certificat de la cible, comme ZAP et Nuclei : une application dont le certificat est autosigné ou expiré doit pouvoir être testée, et son adresse est déjà épinglée. Les deux alertes SonarQube correspondantes (S5527, S4830) sont acceptées pour cette seule sonde, à revoir avant le 25 juin 2027.
- L'agent navigateur ne ralentit pas : il ouvre une page à la fois, et signale seulement qu'il n'a vu que des refus.
- Les tests antérieurs à la 1.6.0 n'ont pas de mesure d'accès ; la console le dit.

## 5. T2 : surveillance planifiée

- **Qui** : toute cible permanente, active, résolue et rattachée à un projet non archivé ni suspendu. Une recette n'est pas surveillée : sa chaîne de déploiement la teste.
- **Quand** : au moins six jours et demi après le dernier test, quelle que soit son origine, et seulement dans la plage de départ (1 h à 5 h par défaut, heure de l'appliance). Un test commencé peut finir après la plage. Une seule application à la fois.
- **Comment** : profil `dast`, toujours en lecture seule, même sur une cible où le mode actif est confirmé. Rien ne part si aucun outil DAST utilisable en lecture seule n'est installé.
- **Écarts** (`server/online/changes.ts`) : chaque outil est comparé à son dernier test qui a atteint l'application dans le même mode, avec une vue au moins aussi large (toute l'application, ou le même accès). Un résultat n'est dit « disparu » que si l'outil a vu toute l'application (accès « atteinte ») ; filtrée ou derrière une connexion, l'absence ne prouve rien.
- **Message** `online.changed` : un par test de surveillance au plus, s'il y a un résultat apparu au-dessus de « info » ou si l'accès vient d'être perdu. Un test refusé par une protection n'envoie pas en plus « Analyse en échec ». Un outil en panne reste signalé.
- Tables `dast_monitoring` (réglage ; sans ligne, les défauts) et `dast_monitor_runs` (tests lancés par la surveillance).

![Changements et surveillance](captures/applications-en-ligne/surveillance.webp)

## 6. T3 : parcours connecté vérifié

- **Compte de test** : identifiant, mot de passe, page de connexion (chemin dans l'application) et repère, un texte visible seulement une fois connecté. Réglé par un administrateur sur la page de l'application. Le mot de passe est chiffré ; il n'est jamais rendu, ni affiché en partie, ni écrit dans un journal.
- **Connexion** (`scan-tools/browser/login.cjs`) : avant chaque outil, le navigateur confiné (contrat 60, image de l'agent navigateur) ouvre la page de connexion, vérifie que le repère n'y est **pas** déjà visible, remplit le formulaire (en une ou deux étapes), puis cherche le repère. Lui seul reçoit l'identifiant et le mot de passe. Rien ne part vers une autre origine : une connexion chez un autre fournisseur est refusée.
- **Ce que reçoivent les outils** : l'en-tête de session obtenu, limité à la cible, et une sonde (une page et ce qu'elle doit rendre). L'agent navigateur se connecte lui-même par son courtier ; le modèle ne voit ni l'identifiant, ni le mot de passe, ni la session.
- **Pendant le test** : la garde relit la sonde. Deux réponses de suite sans session arrêtent le test. Les liens de déconnexion ne sont pas suivis, et les modèles Nuclei qui en appellent un sont écartés.
- **Échec** : état d'accès `login-failed` et module non concluant, avec la raison (formulaire absent, second facteur, captcha, identifiant refusé, repère absent, session perdue…). L'outil ne tourne jamais sans session à la place : le résultat serait pris pour un test connecté.
- Table `dast_accounts` ; une cible retirée emporte ses comptes et leurs secrets.

![Connexion de test](captures/applications-en-ligne/connexion.webp)

Limites : ni second facteur, ni captcha, ni clé physique, ni connexion par un autre site (OIDC, SAML). Quand aucune page simple ne distingue une session ouverte d'une session fermée, la session n'est vérifiée qu'au début : la console le dit, présente les résultats comme partiels et n'annonce aucun résultat disparu. Les outils qui parlent à une application LLM (garak, promptfoo, Augustus, DeepTeam, Spikee) n'utilisent pas ce compte ; le journal de l'analyse le note. L'agent navigateur doit être installé.

## 7. T4 : routes du code et routes en ligne

- **Module `online-check`** (outil de l'appliance, `scan-tools/dast/online_check.py`, image officielle `python`) : il s'installe depuis le catalogue et tourne à chaque test, avec la garde de T1. Toujours en lecture seule : des `GET`, une requête à la fois, même en mode actif et en recette. Il n'utilise jamais le compte de test : la question est ce que voit un visiteur non connecté.
- **Routes du code** : celles de la dernière cartographie du projet (I22, sans exécution), avec la protection vue à côté de chacune, et les opérations de la description OpenAPI du dépôt. 400 au plus.
- **Routes en ligne** : `robots.txt`, `sitemap.xml`, liens et formulaires des pages, dans la limite de 120 pages en production et 300 en recette. Une adresse dont un mot annonce une action (supprimer, accepter, rejoindre, déconnexion, réinitialiser…) n'est pas demandée, ni une autre origine. Trois réponses anormales de suite, ou une seule limite de débit, font réagir la garde aussitôt.
- **Conclusion par route** : ouverte, protégée (`401`, `403`, page de connexion), renvoi, introuvable, en erreur, sans conclusion, non demandée. Une application qui rend la même page pour toutes les adresses donne « sans conclusion », jamais « ouverte ». Une route avec un paramètre inventé qui répond « introuvable », même avec un code 200, reste sans conclusion.
- **Résultats** : `online-check/guard-missing-online` (protection vue dans le code, réponse sans connexion, `medium`), `online-check/sensitive-route-open` (adresse d'apparence réservée, `medium`), `online-check/undeclared-route-open` (adresse d'apparence réservée inconnue du code, `low`). Aucun n'atteint le seuil du quality gate par défaut. Quand la cible demande une authentification fournie par l'administrateur, aucun résultat n'est émis, et l'écran dit que « ouverte » ne vaut que derrière cette authentification. Sans aucune route du code connue, rien n'est comparé et la console le dit.
- Table `dast_facts`, un relevé par analyse, effacé avec elle.

![Routes du code et routes en ligne](captures/applications-en-ligne/routes.webp)

Limites : le choix des adresses à ne pas demander se fait sur leurs mots ; un lien `GET` qui modifie des données sans que son nom le dise reste possible, comme pour tout robot qui suit les liens. Une route construite pendant l'exécution n'est pas vue dans le code. Une page dessinée par JavaScript cache ses liens à ce module ; ZAP et l'agent navigateur les suivent. Une protection « vue » est un indice du code, pas une preuve.

## 8. T8 : TLS, certificats et DNS

- **Module `sslyze`** (SSLyze 7, AGPL-3.0, image construite ; `scan-tools/dast/tls_check.py`) : deux connexions TLS à la fois, vers la seule cible, en trois lots ; entre deux, l'outil s'arrête si la garde a vu l'application souffrir, et ce qui manque est « non vérifié ». Aucun magasin d'autorités n'est téléchargé. Il n'utilise jamais le compte de test.
- **Relevé** : versions SSL et TLS acceptées, chiffrements faibles (NULL, anonyme, export, RC4, DES, 3DES), Heartbleed, injection CCS, ROBOT, compression, et certificat (noms, clé, signature, chaîne, échéance la plus proche, intermédiaires compris). La renégociation demandée par le client, plus coûteuse pour le serveur, n'est essayée qu'en recette.
- **Résultats** : `sslyze/no-https`, `old-protocol`, `weak-cipher`, une règle par faille, `certificate-expired`, `certificate-expiring` (30 jours ou moins), `certificate-name`, `certificate-self-signed`, `certificate-weak`. Gravité `medium` au plus. Un certificat d'une autorité privée est montré, jamais compté comme un défaut.
- **Non vérifié** : un contrôle interrompu ou refusé est écrit « non vérifié ». Sans aucune connexion TLS aboutie, l'outil échoue et le test est non concluant.
- **DNS** : la console dépose `check-dast-dns` à chaque test (une lecture par heure au plus). Le helper root lit CNAME, A, AAAA et CAA, en remontant aux domaines parents pour CAA. Il ne modifie pas l'épinglage. La page signale une adresse différente de celle autorisée, un alias sans adresse, une IPv6 non couverte par les tests et l'absence de CAA. Un serveur DNS muet donne « non vérifié ».
- **Alerte d'échéance** : pour une application permanente et active, un message à 30 jours, à 7 jours, puis à l'expiration (événement `online.changed`), avec la date de lecture du certificat. Un certificat renouvelé repart de zéro au test suivant.

![Certificat, chiffrement et nom de domaine](captures/applications-en-ligne/tls.webp)

Limites : la lecture DNS se fait depuis l'appliance ; un DNS interne peut répondre autrement que celui d'Internet. Un alias sans adresse n'est pas la preuve qu'un tiers peut le réserver. Seule l'adresse épinglée est testée : derrière un répartiteur, un autre serveur peut avoir d'autres réglages. L'échéance vient du dernier relevé : sans module actif, les alertes suivent ce dernier relevé, et la page le dit.

## 9. T7 : scripts et bibliothèques réellement servis

- **Module `web-scripts`** (outil de l'appliance, `scan-tools/dast/web_scripts.py`) : il visite les pages (40 en production, 120 en recette), relève les scripts qu'un navigateur chargerait (`script`, `modulepreload`, `preload`), puis lit ceux de l'application (60 ou 150 au plus, 4 Mio chacun). Rien n'est exécuté et le compte de test n'est jamais utilisé.
- **Base `retire-db`** : document `jsrepository-v5.json` de Retire.js (Apache-2.0), téléchargé en entier chaque jour par le helper, validé et réduit. Elle voyage dans les lots signés et suit la fraîcheur obligatoire (G16, 14 jours). Aucune requête ne cite une bibliothèque vue chez nous.
- **Reconnaissance** : adresse, nom de fichier, contenu et empreinte, comme Retire.js 6. Vérifiée à la livraison sur 236 fichiers de dix bibliothèques publiques : mêmes bibliothèques, versions et failles que l'outil d'origine. Les règles de Retire.js qui exécutent le script ou analysent son code ne sont pas reprises. La comparaison d'un script est interrompue après 20 secondes ; il est alors « lu en partie ».
- **Scripts d'un tiers** : comptés par site, jamais demandés. Leur version n'est connue que si leur adresse la dit, et l'écran le précise.
- **Résultats** : `web-scripts/<bibliothèque>`, un par version en ligne, `medium` au plus : rien ne prouve que la fonction vulnérable est utilisée. La gravité de chaque faille est montrée sur la page de l'application.

![Scripts envoyés aux utilisateurs](captures/applications-en-ligne/scripts.webp)

Un script dont l'adresse annonce une action (« delete », « logout ») n'est jamais demandé : il est compté comme non lu. Un relevé arrêté par la limite de temps, de pages ou de scripts est affiché comme incomplet.

Limites, rappelées sur l'écran : un script chargé par un autre script pendant l'exécution, ou écrit directement dans la page, n'est pas vu. Une bibliothèque fondue dans un fichier construit peut perdre son en-tête et rester « non reconnue ». Une page derrière la connexion n'est pas visitée.

## 10. T6 : sessions et droits par rôle

- **Second compte** : réglé par un administrateur dans l'onglet « Réglages », avec un autre identifiant que le premier et ses droits par rapport à lui (moins de droits, ou les mêmes sur d'autres données). Migration 060, routes `/api/applications/:id/second-account`. Seul le module `roles-check` le reçoit ; retirer le premier compte retire le second.
- **Connexion** : le navigateur confiné connecte chaque compte dans un conteneur neuf (T3), puis rend la session, les attributs des cookies et les adresses que l'application a demandées. Le module ne reçoit aucun identifiant. Si l'un des deux comptes ne peut pas se connecter, le module est non concluant et dit lequel.
- **Droits** : l'application est visitée avec chaque compte (50 pages en production, 150 en recette). Une page que seul le premier voit liée est demandée sans session, puis avec celle du second. Elle est dite « ouverte » seulement si au moins 80 % des mots propres à cette page (cinq au moins, absents du cadre et de ce que le second compte a vu) lui sont rendus. Un code 200 ne suffit jamais. Avec « les mêmes droits », la comparaison se fait dans les deux sens.

| État | Sens |
|---|---|
| ouverte à l'autre compte | même contenu rendu : résultat `open-to-other-role`, gravité moyenne |
| ouverte sans connexion | même contenu sans session ; résultat (gravité basse) seulement si l'adresse paraît réservée |
| contenu différent | une page est rendue, mais pas ce contenu |
| à vérifier | page trop courte, erreur, ou session du second compte perdue |
| refusée | 401, 403, 404, renvoi ou page de connexion |

- **Session** : les cookies sont retirés un à un, et seuls ceux sans lesquels la session ne tient plus sont jugés. La durée est celle du cookie ou du jeton JWT ; au-delà de 30 jours, elle est signalée.
- **Déconnexion** : en recette seulement, le second compte est déconnecté par le lien ou le formulaire de l'application, puis son ancienne session est rejouée. C'est la seule requête du module qui agit ; la garde la refuse en production. Sans preuve que la déconnexion a eu lieu, elle est « non vérifiée ».

![Droits entre deux comptes de test](captures/applications-en-ligne/droits.webp)

Limites : une application qui construit ses pages dans le navigateur n'est comparée que sur les adresses demandées à la connexion. Une page d'aide liée pour un seul compte peut être signalée à tort. Seules les lectures sont comparées : une action (création, suppression) ouverte à tort n'est pas testée.

## 11. T5 : tests d'API

- **Module `schemathesis`** (Schemathesis 4, MIT, image construite ; `scan-tools/dast/api_check.py`) : il part de la description OpenAPI ou Swagger que l'application publie à une adresse habituelle, sinon de celle du dépôt à laquelle l'application répond. Sans description, rien n'est testé et l'écran le dit.
- **Description réécrite** : l'outil ne reçoit que les opérations permises, sans serveur déclaré, sans schéma de sécurité et sans référence vers un autre fichier ou une autre adresse. Une opération qui en dépend est dite « non testée ».
- **Lecture seule** : sur une application permanente, toujours ; sur une recette, tant que le mode actif n'est pas confirmé. Seuls les `GET` sont appelés, avec des valeurs conformes. Une lecture dont l'adresse, le nom ou les valeurs proposées (exemples et valeurs par défaut compris) annoncent une action (« /vider », `?action=…`) est écartée.
- **Complet** : recette éphémère et mode actif confirmé. Écritures, valeurs interdites et opérations GraphQL comprises. Une adresse de déconnexion n'est jamais appelée, pour garder la session du compte de test.
- **Cadence** : 150 opérations au plus en production (400 en recette), par lots de vingt, au débit donné par la garde avant chaque lot. Les sondes que l'outil envoie d'habitude hors de la description sont retirées.
- **Compte de test** : la session de T3 est utilisée si elle existe, et passe par un fichier privé du conteneur. Les opérations dites protégées sont aussi demandées sans elle.

| Résultat | Gravité |
|---|---|
| `schemathesis/server-error` : une requête fait échouer le serveur | moyenne |
| `schemathesis/auth-not-enforced` : dite protégée, elle rend des données sans connexion | moyenne |
| `schemathesis/invalid-accepted` : valeur interdite acceptée (mode complet) | basse |
| `schemathesis/response-mismatch` : réponse différente de la description | basse |
| `schemathesis/graphql-introspection` : schéma GraphQL lisible par tous | basse |
| `schemathesis/undocumented-status`, `content-type`, `description-public` | information |

Une opération n'est dite « testée » que si elle a rendu une vraie réponse ou une erreur serveur. « Connexion demandée », « interdit », « introuvable », « valeur refusée » et les renvois sont comptés à part. Une description absente, ou à laquelle l'application ne répond pas, ne rend pas le test non concluant : l'écran dit que l'API n'a pas été testée. L'exemple joint à un résultat ne contient que des valeurs inventées par l'outil : celles qu'il a tirées d'une réponse sont remplacées par le nom du paramètre.

![Tests de l'API d'une application](captures/applications-en-ligne/api.webp)

Limites : la qualité du test suit celle de la description. Un `GET` qui modifie des données sans que son nom le dise reste possible. Une réponse vide, un compteur ou un message rendus sans connexion ne sont pas signalés, car rien ne dit qu'ils devraient être refusés. Une description YAML avec des clés de fusion (`<<`) n'est pas lue. Une API gRPC ou SOAP n'est pas testée.

## 12. T10 : nouvelle faille exploitée

- **Déclenchement** : la veille signale une faille **exploitée** ou dont l'exploit est **outillé** (W13) dans un composant ouvert d'un projet. Dans la minute, chaque application permanente de ce projet reçoit les seuls modèles Nuclei de cette CVE, en lecture seule, sans attendre la plage horaire de la surveillance : quelques requêtes `GET`. Une faille part une fois par application, une vérification à la fois.
- **Ensuite** : chaque test complet, hebdomadaire ou à la demande, repasse ces modèles en premier. Une faille reste suivie 90 jours après sa disparition du code, car l'application en ligne peut encore tourner sur l'ancienne version.
- **À la demande** : un opérateur lance « Vérifier maintenant », qui reprend toutes les failles exploitées ouvertes du projet, celles déjà connues à la mise en service de la veille comprises.
- **Contrôle ciblé** (`scans.dast_cves`) : Nuclei seul. Il ne compte pas comme un test complet : il ne sert ni aux écarts, ni au dernier état, ni au dernier verdict du projet, n'écrit aucun statut dans la forge et ne ferme aucun résultat.
- **Une faille vue le reste** tant qu'un test plus récent n'a pas fait tourner le modèle sur toute l'application sans rien voir.
- **Message** : un seul, et seulement si une faille est visible en ligne.

| État affiché | Ce qu'il veut dire |
|---|---|
| Visible en ligne | un modèle de la CVE a répondu |
| Rien vu | le modèle a tourné sur toute l'application ; ce n'est pas une preuve de correction |
| En partie caché | il a tourné, mais une protection ou une page de connexion a caché une partie de l'application |
| Non vérifiable en lecture seule | le seul modèle connu peut modifier l'application : il n'est pas lancé |
| Non vérifiée | le test n'a pas abouti |
| Aucun test connu | la base de Nuclei n'a pas de modèle pour cette CVE |
| En attente | module absent, surveillance coupée ou départ refusé : la raison est donnée |

![Failles exploitées vérifiées en ligne](captures/applications-en-ligne/failles.webp)

Mesuré sur la version 10.5.4 des modèles : 2 012 des 4 988 modèles de CVE (40 %) peuvent tourner en lecture seule, et 790 des 2 343 modèles marqués « exploitée » (34 %). Les autres écrivent, exécutent un script ou n'emploient pas le HTTP simple : ils ne sont jamais lancés sur une application permanente sans mode actif confirmé, et l'écran le dit.

**Modèles à jour** : la base `nuclei-templates` reste épinglée par empreinte. `catalog/nuclei_templates.py` relève la dernière version amont, télécharge l'archive et recalcule son arbre Git ; le workflow `nuclei-templates.yml` le lance chaque lundi et ouvre un ticket quand l'épinglage est en retard.

Limites : un modèle reconnaît souvent une version ou une réponse, sans exploiter la faille ; il peut se tromper dans les deux sens. Une faille d'une bibliothèque sans effet visible en HTTP n'a en général pas de modèle.

## 13. T9 : version en ligne et version validée

- **Ce qui est relevé**, à chaque test complet, par le module `online-check`, en `GET` : la version ou le commit annoncé (balise `meta` et en-têtes de l'accueil, puis `/version.json`, `/version`, `/version.txt`, `/api/version` et `/actuator/info`), et l'empreinte Git d'au plus 40 fichiers publics. Seule une valeur qui a la forme d'une version ou d'un commit est gardée.
- **À quoi c'est comparé** : aux releases du projet et à leur verdict actuel (section 7 de `CLAUDE.md`). Les fichiers publics d'une release (`public/`, `static/`, `wwwroot/`…) sont relevés par `surface-index` pendant son analyse ; une release analysée avant la 1.6.18 n'en a pas.
- **Jugement refait à chaque lecture** : une release acceptée après le test met aussitôt l'application « plus ancienne ».
- **Réglage facultatif** : un opérateur déclare l'adresse où l'application annonce sa version, et la clé si la réponse est du JSON.
- **Message** : version non validée ou modifiée, ou retour à une version plus ancienne, une fois, quand la situation change. Une release validée qui attend son déploiement n'envoie rien.
- **Aucun effet sur un verdict**, aucun résultat créé.

| État affiché | Ce qu'il veut dire |
|---|---|
| Dernière version validée | annonce appuyée par des fichiers publics identiques, ou fichiers propres à cette seule release |
| Version validée, selon l'application | annonce reconnue, sans fichier public pour la confirmer |
| Compatible avec la version validée | fichiers identiques, mais une autre release a les mêmes n'a pas été relevée, ou le relevé est incomplet |
| Version modifiée | des fichiers, ou le commit annoncé, diffèrent de la release reconnue |
| Version plus ancienne | une release plus récente est validée |
| Version non validée | release refusée par le quality gate, ou au verdict non concluant |
| Version jamais analysée | release connue de la forge, sans analyse terminée |
| Version sans release connue | l'application annonce une version qui n'est aucune release |
| Version inconnue | rien ne permet de conclure ; la raison est donnée |

![Version en ligne et version validée](captures/applications-en-ligne/version.webp)

Limites : une annonce est une déclaration de l'application, pas une preuve de son code. Les fichiers construits au déploiement (noms avec empreinte, minification) ne sont pas dans le dépôt et ne se comparent pas ; les pages HTML non plus, trop souvent réécrites en route.
