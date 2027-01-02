<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Journal des modifications

Format : une section par version, la plus récente en tête. La section d'une
version sert aussi de notes de version dans la console (`release.json`,
champ `notes_md`). Les numéros suivent le versionnage sémantique et ne sont
jamais reconstruits : une version rejetée est remplacée par la suivante.

## 1.6.24 — non publiée

### Corrigé

- **Agentic Radar** : une alerte sur un outil d'agent est maintenant située là où sa classe est utilisée. Avant, un simple commentaire qui citait le nom affiché de l'outil (« Shell (bash) » pour `ShellTool`) était désigné à sa place. L'alerte change d'emplacement à la prochaine analyse, et les règles de tri par chemin s'appliquent au bon fichier.

## 1.6.23 — non publiée

### Corrigé

- **Règles de tri par chemin et Trivy** : quand une base de vulnérabilités est mise à jour, l'appliance recompare les composants déjà relevés. Trivy donnait alors un nom de famille de paquets (« Node.js ») à la place du fichier, et une règle comme `modules/*/testbed/**` ne s'appliquait pas : la faille restait « Nouveau ». Le résultat reprend maintenant le fichier de verrouillage du composant, pour tous les outils. Une dépendance présente aussi hors du chemin de la règle reste signalée.
- Un résultat déjà ouvert pour cette raison est trié à la prochaine recomparaison ou fermé à la prochaine analyse complète.

## 1.6.22 — non publiée

### Ajouté

- **Marques laissées par les IA (module watermarks-remover)** : chaque analyse de dépôt relève les caractères invisibles, les métadonnées qui nomment une IA (images, vidéos, documents Office, PDF, HTML, Markdown) et les manifestes C2PA. Le module utilise le projet libre watermarks-remover 0.7.0 (MIT), hors ligne. Il ne modifie jamais le dépôt, et ses résultats ne bloquent jamais un verdict.
- Il fait partie de la sélection conseillée et de tous les packs, et il est proposé pour chaque projet. Sur une appliance déjà en service, il reste à l'installer une fois depuis le Catalogue ; il tourne ensuite sur tous les dépôts avec les profils rapide, complet et release.
- **Filigrane SynthID (module watermarks-remover)** : une image, un son ou une vidéo dont les métadonnées annoncent un filigrane SynthID (Google, OpenAI) est signalé, avec le niveau de preuve : déclaré ou probable. Toujours hors ligne, sans rien modifier et sans effet sur le verdict.
- Limite : le filigrane inscrit dans les pixels ou le son n'est pas lu, car seuls les services de Google et d'OpenAI savent le faire. Un média sans métadonnées n'est donc jamais déclaré sans filigrane.

## 1.6.21 — non publiée

### Sécurité

- Console : glob 15.0.14 (GHSA-ph72-6qx5-m2gq, GHSA-w4g8-mp59-hhc3), js-yaml 4.3.3 (GHSA-2xrw-5p2q-h55j) et ws 8.23.4 (GHSA-25qv-j4h4-x525) corrigent les failles publiées fin décembre. ws ne sert qu'au développement.
- Module promptfoo : image à reconstruire avec glob 15.0.14 et ws 8.23.4. Le module sort du catalogue le temps que la nouvelle image soit épinglée ; un module déjà installé continue de fonctionner.

### Corrigé

- **Modules proposés « non installés » alors qu'ils le sont** : la page d'un projet montrait l'état des modules du jour de la détection. Un module installé depuis restait proposé, puis la boîte d'installation répondait « déjà installé » et « Installer (0) ». Un module retiré restait affiché comme installé. La liste suit maintenant l'état actuel de l'appliance, sans relancer la détection, et un module ajouté depuis au catalogue y apparaît s'il est utile au dépôt.
- La liste se met à jour dès la fin d'une installation lancée depuis la page d'un projet ou l'assistant d'ajout, sans perdre les réglages en cours de saisie.

## 1.6.20 — non publiée

### Sécurité

- Console : node-forge 1.5.0, tar 8.2.2 et minimatch 11.0.25 corrigent les failles publiées fin décembre (dont GHSA-fmgx-xj44-xhxr, GHSA-9qhm-wq3j-j774 et GHSA-q6pp-gp3x-fc7h).
- Module promptfoo : image à reconstruire avec mongoose 9.13.6 (GHSA-5cx5-32j5-vrmm) et minimatch 11.0.25 (GHSA-p9q2-3w37-w9wr). Le module sort du catalogue le temps que la nouvelle image soit épinglée ; un module déjà installé continue de fonctionner.

### Corrigé

- **Règles de tri par chemin sans effet sur certaines dépendances** : une faille vue par Dependency-Track, ou par une nouvelle comparaison du SBOM après la mise à jour d'une base, n'indiquait pas le fichier de verrouillage. Une règle comme `modules/*/testbed/**` ne la fermait donc jamais. Le résultat reprend maintenant le fichier de verrouillage du composant. Si la dépendance se trouve à plusieurs endroits, il prend celui qu'aucune règle n'écarte : une règle sur un banc d'essai ne cache pas la même dépendance livrée ailleurs.
- Agentic Radar : un outil d'agent est situé dans le code qui le déclare, plus dans le premier fichier JSON qui cite son nom.
- Règle Opengrep « mot de passe écrit en dur » : le chemin d'un fichier de secret (`/run/secrets/…`) n'est plus pris pour le secret.

### Modifié

- Vue « À corriger » : `cd` dans une instruction `RUN` (Trivy DS-0013) et paramètres d'un workflow lancé à la main (Checkov CKV_GHA_7) rejoignent les bonnes pratiques, masquées par défaut. Le verdict ne change pas.
- Pod d'exemple de la politique d'admission durci (utilisateur non root, système de fichiers en lecture seule, limites, sondes, règle réseau).

## 1.6.19 — non publiée

### Corrigé

- **Test DAST passif qui ne testait rien** : quand le seul module DAST installé est l'agent navigateur, qui n'agit qu'en mode actif, un test passif (« Tester maintenant » d'une application en ligne, « Analyser (passif) » des Cibles DAST) était mis en file, l'agent était sauté (`E_DAST_AI_REFUSED : … does not run in passive mode`), puis l'analyse finissait « Acceptée » sans aucun test. Un tel test est maintenant refusé dès le lancement, et le message dit d'utiliser le mode actif. Avec ZAP ou Nuclei installés, rien ne change.

### Ajouté

- **« Tester (actif) » sur la page d'une application en ligne** : jusqu'ici, la page ne lançait que des tests en lecture seule. Pour une application confirmée en mode actif, un administrateur lance maintenant le test actif (agent navigateur compris) depuis la page, après une modale qui dit ce qui part vers l'application. Pour une cible permanente, un avertissement rouge s'ajoute, comme dans les Cibles DAST.

## 1.6.18 — non publiée

### Ajouté

- **Version en ligne et version validée** (T9, série « applications en ligne ») :
  à chaque test, l'appliance relève la version que l'application annonce et
  l'empreinte de quelques fichiers publics, puis les compare aux releases passées
  par le quality gate. Elle reconnaît la dernière version validée, une version plus
  ancienne, non validée, jamais analysée ou modifiée sur le serveur. Une version
  qui ne se laisse pas identifier est « inconnue », jamais « conforme ».
- Panneau « Version en ligne et version validée » sur la page d'une application,
  avec la preuve, les fichiers différents, et une alerte pour une version non
  validée ou modifiée. Réglage facultatif : l'adresse où l'application annonce sa
  version. Le message de surveillance signale un changement de situation.
- Aucun effet sur un verdict, aucun résultat créé.

### Modifié

- L'onglet « Connexion et surveillance » d'une application s'appelle « Réglages ».

## 1.6.17 — non publiée

### Ajouté

- **Nouvelle faille exploitée** (T10, série « applications en ligne ») : quand la
  veille signale une faille exploitée, ou dont l'exploit est outillé, dans un
  composant d'un projet, ses applications en ligne sont vérifiées dans la minute,
  en lecture seule, avec les seuls modèles Nuclei de cette faille. Chaque test
  complet les repasse ensuite en premier.
- Panneau « Failles exploitées vérifiées en ligne » sur la page d'une
  application : visible, rien vu, en partie caché, non vérifiée, aucun test connu
  ou en attente, avec la raison. « Rien vu » n'est jamais présenté comme corrigé.
  Un opérateur peut lancer la vérification à la main.
- Modèles Nuclei 10.5.4 ; un relevé hebdomadaire signale une version plus récente.
- Le module **Schemathesis** (1.6.16) entre au catalogue : son image est publiée et
  épinglée par empreinte. Il peut maintenant être installé.

### Corrigé

- Un test d'application en ligne refusé dit maintenant pourquoi (cible suspendue,
  expirée…) au lieu d'un message général.

## 1.6.16 — non publiée

### Ajouté
- **Tests d'API** (T5, série « applications en ligne »), module **Schemathesis**
  (MIT, image construite). L'appliance cherche la description OpenAPI publiée par
  l'application, sinon celle du dépôt, et essaie ses opérations. Elle signale les
  erreurs serveur, les opérations dites protégées qui répondent sans connexion et
  les réponses qui ne suivent pas la description. Gravité `medium` au plus.
- En production, seules les lectures sont appelées, sans celles dont le nom
  annonce une action. Les écritures et GraphQL ne sont testés que sur une recette
  éphémère, en mode actif confirmé.
- Panneau « Tests de l'API » sur la page d'une application : ce qui a été testé,
  ce qui ne l'a pas été et pourquoi. Une API GraphQL dont le schéma est lisible
  par tous est signalée.

## 1.6.15 — non publiée

### Ajouté

- **Droits entre deux comptes de test** : la page d'une application accepte un second compte. Les pages que seul le premier voit liées sont demandées avec le second. Une page dont seul le lien était caché est signalée, avec sa preuve : le même contenu est rendu. Un refus, un contenu différent et une réponse qui ne permet pas de conclure sont distingués.
- **Session d'une application** : cookies qui la portent vraiment (« Secure », « HttpOnly »), durée annoncée et, sur une recette seulement, session encore acceptée ou non après la déconnexion du second compte.
- Nouveau module **« Sessions et droits par rôle »** (`roles-check`), en lecture seule. Il reçoit des sessions, jamais un identifiant ni un mot de passe. Résultats de gravité moyenne ou basse : avec les réglages par défaut, ils ne bloquent aucune release.

### Modifié

- Retirer le premier compte de test retire aussi le second.

## 1.6.14 — non publiée

### Ajouté

- **Preuves croisées** (Q10) : quand un défaut lu dans le code est aussi constaté par un test de l'application en ligne, les deux résultats sont reliés. « Prouvé » : même nature de faille, même route, et la donnée suivie dans le code (Q1) entre par le champ attaqué ; ou l'application a répondu au test d'une CVE d'un de ses composants. « Probable » : même nature de faille, sur une route liée au fichier.
- Nouvelle page *Suivi → Preuves croisées* : chaque défaut, l'adresse et le champ où il a été constaté, l'application et la date. Elle dit aussi, projet par projet, ce qui empêche de prouver : aucune application déclarée, jamais atteinte, testée en lecture seule, ou aucune route relevée dans le code.
- Un résultat prouvé passe en tête de liste, juste après les paquets malveillants et les failles exploitées, et ne quitte pas « À corriger » tant qu'il est ouvert. La liste a une pastille et un filtre ; chaque fiche mène à l'autre côté du lien.

### Modifié

- Les tests d'application (ZAP, Nuclei, agent navigateur, Xalgorix) notent la route et le champ de chaque constat, jamais sa valeur. Les liens apparaissent après un nouveau test de l'application et une nouvelle analyse du code.

Le rapprochement se fait dans l'appliance, sans IA. Un constat d'IA n'est une preuve qu'une fois confirmé par une personne ; un constat dont l'outil se dit peu sûr ne donne jamais mieux que « probable ». Ne pas être prouvé ne dit rien : la route n'a peut-être pas été testée. La gravité et le verdict ne changent pas.

## 1.6.13 — non publiée

### Ajouté

- **Scripts réellement servis** : la page d'une application montre les bibliothèques JavaScript que ses pages font charger aux utilisateurs, avec leur version, leurs failles connues et la première version corrigée. Une bibliothèque mise à jour dans le code mais restée ancienne en ligne se voit ainsi tout de suite.
- **Scripts chargés depuis un autre site** : ils sont listés par site, avec ceux qui n'ont pas d'attribut « integrity ». L'appliance ne les demande jamais.
- Nouveau module **« Scripts servis par une application »** (`web-scripts`) et sa base **Retire.js** (`retire-db`, Apache-2.0), utilisable hors ligne et transportée par les lots signés. Les résultats sont en gravité moyenne ou basse : avec les réglages par défaut, ils ne bloquent aucune release.
- Un script qui n'a pas pu être lu, ou dont la bibliothèque n'est pas reconnue, est compté à part, jamais présenté comme sain.
- Le module **SSLyze** (1.6.11) entre au catalogue : son image est publiée et épinglée par empreinte. Il peut maintenant être installé.

## 1.6.12 — non publiée

### Ajouté

- **Contre-expertise par IA** (Q8, avec le connecteur IA) : sur la fiche d'un résultat de code, une lecture cherche à le réfuter, une autre cherche à prouver l'attaque, sans connaître la réponse de la première. Pour trancher, chacune doit citer une ligne qui figure vraiment dans le code ; un commentaire ou le texte de l'outil ne comptent pas.
- La conclusion est calculée sans IA : *probablement réel*, *probablement un faux positif*, ou **à vérifier par une personne** quand les deux lectures ne s'accordent pas.
- Nouvelle page **Contre-expertises**, ouverte depuis les résultats : les désaccords d'abord, avec les deux avis côte à côte.
- Elle est faite d'elle-même pour les nouveaux résultats de code critiques et élevés (30 au plus par outil et par analyse), et à la demande pour les autres.
- Chaque lecture a son banc d'essai (I23) et se désactive seule si le modèle n'est pas assez fiable. L'accord avec vos décisions est mesuré dans *Système → IA*.

Aucun statut, aucune gravité ni aucun verdict ne change. Les secrets, les dépendances et les projets « aucun envoi à l'IA » n'ont pas de contre-expertise.

## 1.6.11 — non publiée

### Ajouté

- **Certificat et chiffrement des applications en ligne** : à chaque test, la page d'une application montre dans combien de jours son certificat expire, les noms qu'il couvre, les versions de TLS acceptées, les chiffrements faibles et les failles connues (Heartbleed, ROBOT…). Un contrôle qui n'a pas abouti est écrit « non vérifié », jamais « absent ».
- **Alerte avant l'échéance** : un message part 30 jours puis 7 jours avant la fin du certificat, puis à son expiration, par les notifications de surveillance.
- **Nom de domaine** : l'appliance lit les enregistrements DNS de l'application et signale une adresse qui a changé, un alias vers un nom disparu, une adresse IPv6 que les tests ne couvrent pas et l'absence de règle CAA.
- Nouveau module **SSLyze** (`sslyze`), à installer depuis le catalogue. Ses résultats sont en gravité moyenne ou basse : avec les réglages par défaut, ils ne bloquent aucune release.

### Modifié

- La page d'une application est rangée en trois onglets : vue d'ensemble, contrôles, connexion et surveillance.

## 1.6.10 — non publiée

### Ajouté

- **Variantes d'un résultat confirmé** (Q3) : nouvelle page *Suivi → Variantes*. Pour chaque défaut de code que vous avez confirmé, elle montre les résultats ouverts qui lui ressemblent, dans le même projet puis dans les autres : même code (aux noms de variables et aux textes près), même faille sur le même appel, ou même règle. Elle rappelle aussi combien de semblables ont déjà été jugés faux positifs.
- Un opérateur choisit des variantes et les confirme ensemble, avec un motif. Chaque résultat garde sa propre ligne d'audit.
- La fiche d'un résultat confirmé dit combien il a de variantes ouvertes.
- Une règle proposée par l'IA depuis un résultat, puis enregistrée par un administrateur, reste rattachée à ce résultat : la page montre ce qu'elle a trouvé depuis, et signale si aucun profil ne l'utilise.

Le rapprochement se fait dans l'appliance, sans IA. D'un autre projet, seuls l'emplacement, la règle et la gravité sont montrés, jamais le code. Rien n'est confirmé, fermé ni bloqué automatiquement. Les secrets et les CVE n'ont pas de variantes ici.

## 1.6.9 — non publiée

### Ajouté

- **Routes du code et routes en ligne** : la page d'une application compare les routes trouvées dans le code du projet à celles que l'application expose à un visiteur non connecté. Elle montre d'abord les écarts (route protégée dans le code mais ouverte, adresse réservée visible de tous, route en erreur), puis les routes ouvertes, protégées, introuvables, inconnues du code et sans conclusion.
- Nouveau module **« Contrôles d'une application en ligne »** (`online-check`), à installer depuis le catalogue. Il ne fait que lire, même en mode actif : une route qui pourrait modifier des données est listée comme « non demandée ».
- Les écarts apparaissent aussi dans les résultats, en gravité moyenne ou basse : avec les réglages par défaut, ils ne bloquent aucune release.

### Corrigé

- Un test d'application ne remplace plus le verdict du code : le badge, le tableau de bord, l'assistant et les seuils suggérés lisent la dernière analyse du code.
- Une vulnérabilité connue observée en ligne par Nuclei reste un résultat dynamique, distinct des dépendances du dépôt.
- Un lot de contrôles Nuclei figé est arrêté puis rejoué une fois, au lieu d'épuiser le délai du test ou de l'installation.

## 1.6.8 — non publiée

### Ajouté

- **CVE vérifiées jusqu'à la fonction** (Q5) : pour une dépendance vulnérable, la fiche dit si votre code appelle la fonction visée par l'avis de sécurité, avec le fichier et la ligne. Une pastille « fonction appelée » et le filtre *Fonction vulnérable* sont dans la liste des résultats. Le code est lu, jamais exécuté, et rien ne sort de l'appliance.
- Les fonctions viennent des listes tenues par les bases Go et RustSec. Pour npm, PyPI et Maven, elles sont déduites du texte de l'avis : la fiche le dit, et ce relevé sert seulement à conclure « appelée », jamais l'inverse.
- Le code **Rust** est maintenant lu pour savoir où une dépendance est importée et appelée.
- L'avis d'atteignabilité proposé par l'IA reçoit le nom des fonctions vulnérables quand il est connu.

Une fonction vulnérable appelée hors des tests fait passer le résultat un peu plus haut dans la liste. **Ni la gravité ni le verdict ne changent**, et rien n'est jamais baissé : une autre dépendance peut appeler la fonction. Quand la lecture ne permet pas de conclure (méthodes d'objet, import en bloc, code incomplet), la fiche le dit. La conclusion apparaît à la première analyse qui suit la mise à jour quotidienne de la base OSV et celle du module *Index d'atteignabilité*.

## 1.6.7 — non publiée

### Ajouté

- **Connexion de test pour les applications en ligne** : un administrateur déclare un compte réservé aux tests, la page de connexion et un repère visible seulement une fois connecté. Avant chaque test, un navigateur isolé de l'appliance se connecte, vérifie le repère, puis donne la session à ZAP et à Nuclei. La session est revérifiée pendant le test. L'agent navigateur utilise le même compte.
- **Une connexion manquée ou perdue n'est plus prise pour un test réussi** : le verdict est non concluant et la console dit pourquoi (identifiant refusé, second facteur, captcha, repère absent, session fermée…).
- Le mot de passe est chiffré, jamais affiché, et transmis au seul navigateur isolé : ni aux outils, ni à l'IA. Les liens de déconnexion ne sont pas suivis.

L'agent navigateur doit être installé depuis le catalogue. Une connexion par un autre site (OIDC, SAML), un second facteur ou un captcha ne sont pas pris en charge.

## 1.6.6 — non publiée

### Ajouté

- **Couverture du code, langage par langage** (Q2) : nouvelle page *Suivi → Couverture du code*. Pour chaque langage d'un projet : les outils de la dernière analyse qui ont vraiment des règles, leur nombre par type de faille (injection SQL, commande, script, chemin, adresse, désérialisation…), et les modules du catalogue qui combleraient un manque.
- **Défauts témoins** : à chaque analyse, Opengrep doit retrouver des failles connues posées dans une copie temporaire du projet, avec les réglages du projet (`.semgrepignore`). Elles ne sont jamais exécutées, jamais écrites dans vos sources, et n'apparaissent pas dans les résultats. Une faille non retrouvée est signalée dans la couverture de l'analyse, avec le dossier en cause.

### Corrigé

- Un langage n'est plus dit couvert parce qu'un outil quelconque de la catégorie a tourné : l'outil doit avoir des règles pour ce langage. Des projets en Rust, C, Swift, SQL ou PowerShell, par exemple, peuvent donc afficher un nouveau trou de couverture. **Il ne bloque pas le verdict.**

SonarQube, Bandit, ShellCheck, Checkov et KICS analysent avec leurs propres règles : la page les compte comme couvrants, sans nombre. Les défauts témoins vérifient les règles livrées avec l'appliance, pas vos jeux de règles ni Semgrep.

## 1.6.5 — non publiée

### Ajouté

- **Fonctions de protection du projet** (Q7) : déclarez les fonctions de votre code qui échappent, contrôlent ou nettoient une valeur, par langage et par type de faille. Dès l'analyse suivante, un résultat d'Opengrep dont la valeur passe par l'une d'elles quitte la vue **À corriger**, avec la raison sur sa fiche. Il n'est jamais supprimé, et **le verdict ne change pas**. Un second chemin sans protection vers le même endroit, ou une autre variable à côté de la valeur protégée, garde le résultat à corriger.
- Nouvelle page **Fonctions de protection** (menu *Suivi → Protections*) : les fonctions que vos faux positifs suggèrent (au moins deux, et aucun vrai défaut), les demandes à valider et les fonctions validées. Avant toute déclaration, la page montre les résultats connus qui passent par la fonction, vrais défauts en tête.
- Une fonction est validée par un **administrateur**, avec un motif et une date de fin. Un opérateur, un compte non humain ou la clé `sanitizers` de `.scanoria.yml` ne font que demander.

Les fonctions s'appliquent aux règles de suivi des données livrées avec l'appliance (JavaScript, TypeScript, Python, Java, Go, PHP), pas à vos propres jeux de règles ni à Semgrep. L'appliance fait confiance au nom de la fonction : elle ne vérifie pas son contenu, et une fonction modifiée depuis reste validée jusqu'à sa date de fin.

## 1.6.4 — non publiée

### Ajouté

- **Production ou développement** (Q4) : chaque dépendance vulnérable dit si elle est livrée ou ne sert qu'au développement, d'après les fichiers de verrouillage (npm, Composer, Pipenv, Poetry, PDM, uv, `requirements`) et les Dockerfile du dépôt. Une dépendance de développement installée dans l'image finale compte comme livrée. La fiche nomme le fichier qui justifie la conclusion ; le SBOM affiche la portée de chaque composant.
- Les vulnérabilités de dépendances de développement quittent la vue **À corriger** et ont leur propre vue, avec leur nombre. Restent toujours affichés : un paquet malveillant, une faille critique ou exploitée, un résultat qui bloque le verdict.
- Un fichier de code qu'**aucune image du dépôt ne copie** (étapes et `.dockerignore` compris) est signalé et passe après le code livré, sans être masqué.
- Filtre « Portée » dans la liste des résultats. **Ni la gravité ni le verdict ne changent**, et une portée indéterminée est traitée comme livrée.

Les verrous de pnpm, Yarn et Bun, et les écosystèmes Go, Rust, Java et Ruby, ne donnent pas encore de portée. Un moyen de livraison autre qu'une image du dépôt n'est pas vu.

### Corrigé

- Mise à jour de module : quand la nouvelle version s'arrêtait plusieurs fois de suite, systemd pouvait aussi refuser de relancer l'ancienne, et le module restait arrêté. Le compteur de démarrages est maintenant remis à zéro avant chaque lancement.

## 1.6.3 — non publiée

### Ajouté

- **Validité des secrets, sans rien demander à personne** (Q6) : le nouveau module *Validité des secrets* (catalogue 66) lit la forme de chaque secret dans son conteneur, sans réseau. Il reconnaît un jeton JWT ou le certificat d'une clé privée expirés ou non, une clé protégée par une phrase de passe, un jeton GitHub ou npm dont la somme de contrôle est juste ou fausse, une valeur d'exemple publiée par son éditeur, une clé de test ou publiable. Seule la conclusion sort du conteneur, jamais la valeur.
- La fiche d'un secret dit ce que l'on en sait et quoi en faire, la liste porte une pastille, et un filtre sépare les secrets **encore utilisables d'après leur forme**, ceux qui ne le sont plus et ceux dont la validité est inconnue.
- **Rien n'est décidé tout seul** : ni la gravité, ni le suivi, ni le verdict ne changent. Un secret sans conclusion est annoncé comme tel, à traiter comme valide.

Le module s'installe depuis le catalogue ; il fait partie des packs qui contiennent gitleaks. Un secret présent seulement dans l'historique Git n'est pas vérifié. Une clé dont le certificat a expiré reste à traiter : la clé, elle, n'expire pas.

## 1.6.2 — non publiée

### Ajouté

- **Surveillance des applications en ligne** : chaque application permanente rattachée à un projet est retestée une fois par semaine, en lecture seule, même si le code n'a pas changé. Le test part entre 1 h et 5 h (heure de l'appliance), une application à la fois. Un opérateur peut changer la plage ou couper la surveillance, application par application.
- **« Changements depuis le test précédent »** sur la page d'une application : résultats apparus et disparus, outil par outil, pour le dernier test ou un test choisi. Un résultat n'est dit disparu que si l'outil a vu toute l'application ; ce qui n'a pas pu être comparé est indiqué.
- Notification **« Changement sur une application en ligne »** : un seul message après un test de surveillance, et seulement si un résultat est apparu ou si l'application ne peut plus être atteinte. Les administrateurs y sont abonnés par défaut quand un canal de courriel existe.

### Corrigé

- Après un test d'application, l'analyse suivante du code affichait tous ses résultats comme nouveaux, ce qui pouvait bloquer un quality gate limité au nouveau code. Une analyse du code et un test d'application ne sont plus comparés entre eux.
- Un résultat d'un test d'application est maintenant marqué corrigé quand le test suivant de la même application, dans le même mode, ne le voit plus. Il reste ouvert si une protection ou une page de connexion a caché une partie de l'application.

## 1.6.1 — non publiée

### Ajouté

- **Failles suivies d'une fonction à l'autre et d'un fichier à l'autre** (Q1) : Opengrep suit la donnée reçue jusqu'au point dangereux, même quand elle passe par d'autres fonctions, dans tout langage couvert, puis par d'autres fichiers. 30 règles s'ajoutent pour Python, JavaScript et TypeScript, Java, Go et PHP : injection de commande, de code et SQL, désérialisation, XSS, chemin de fichier, requête sortante et redirection. **De nouveaux résultats réels peuvent apparaître et suivent les quality gates habituels.**
- **Chemin de la donnée** sur la fiche d'un résultat : l'entrée, chaque appel ou passage, puis le point dangereux, avec le fichier, la ligne et le code (secrets masqués). Il est repris dans l'export SARIF, le prompt de correction, le serveur MCP et les données lues par l'IA pour expliquer le résultat.
- Quand une règle de forme et le suivi de la donnée trouvent le même défaut, un seul résultat reste : l'ancien, avec son tri et ses exceptions, complété du chemin.
- Le suivi entre fichiers a un délai et une mémoire bornés. S'il s'arrête avant la fin, la couverture de l'analyse le dit et nomme les règles concernées ; tous les autres résultats sont là.

### Corrigé

- Le journal d'une analyse Opengrep ou Semgrep ne recopie plus les lignes de code affichées par le moteur.

## 1.6.0 — non publiée

### Ajouté

- **Page « Applications en ligne »** : pour chaque application déclarée comme cible DAST, ce que le dernier test a réellement atteint, ce qui reste à corriger, le détail de chaque outil et l'historique des tests. Un opérateur peut y lancer un test en lecture seule.
- **Un test bloqué par un pare-feu n'est plus pris pour un test sans résultat.** ZAP et Nuclei sont maintenant entourés d'une garde qui reconnaît une page de blocage ou de vérification (Cloudflare et autres), une limitation de débit ou un refus général. Le test s'arrête alors après quelques requêtes, le verdict est non concluant, et la console dit pourquoi et comment autoriser l'appliance. L'agent navigateur signale de même qu'il n'a vu que des refus.
- En-tête `X-Scanoria-Scan` envoyé par ZAP et Nuclei, pour reconnaître les tests dans les journaux de l'application.

### Modifié

- **Les tests sur une application permanente vont plus doucement** : 15 requêtes par seconde au départ, 25 au plus pour Nuclei (50 auparavant), et une exploration à un seul fil pour ZAP. Si l'application ralentit, la cadence baisse, puis le test s'arrête. Une recette éphémère garde la cadence d'avant.
- Nuclei tourne par lots. S'il ne peut pas tout passer dans le temps permis, ses constats sont gardés et le module est non concluant, au lieu d'être coupé sans résultat.
- Nuclei n'exécute plus les modèles « autonomes », qui interrogeaient des sites tiers (recherche de comptes sur des réseaux sociaux…) sans rapport avec l'application testée.

## 1.5.0 — non publiée

### Ajouté

- **Fiabilité des règles** (menu *Suivi*, Q9) : chaque confirmation, risque accepté, secret révoqué ou faux positif posé par une personne note la règle qui a produit le résultat, par projet et pour toute l'appliance. Rien n'est conclu avant 5 jugements ; les règles de tri en masse et les comptes non humains ne comptent pas. Les jugements déjà faits sont repris à la mise à jour.
- Une règle qui se trompe au moins 8 fois sur 10 est signalée avec deux remèdes : une règle de tri limitée au dossier de ses faux positifs, ou sa **mise de côté**, motivée et datée, dont l'effet est montré avant validation. Ses résultats quittent « À corriger » (raison « Règle mise de côté »), sauf s'ils sont critiques, exploités, bloquants ou des secrets. **Le verdict ne change pas.**
- La fiche d'un résultat dit ce que vaut sa règle dans ce projet.

## 1.4.21 — non publiée

### Corrigé

- **Vulnhuntr ne s'arrête plus quand le modèle résume le README sans les balises demandées** (« IndexError: list index out of range ») : le texte de la réponse sert alors de résumé, et l'analyse du code continue. Le défaut touchait tout dépôt Python avec un README, selon le modèle choisi.
- Vulnhuntr demande maintenant ses rapports selon un schéma JSON précis, et non plus « du JSON » et des textes de longueur bornée : un champ oublié ou une réponse trop longue, coupée au milieu, faisait aussi échouer l'analyse avec les petits modèles.

## 1.4.20 — non publiée

### Corrigé

- **zizmor n'échoue plus sur un dépôt sans workflow à auditer.** Un dépôt qui n'a que GitLab CI, Azure Pipelines ou Jenkins lançait zizmor, qui s'arrêtait en erreur (« no inputs collected ») et rendait le verdict non concluant. Le module n'est plus lancé dans ce cas, et rend sinon un résultat vide.
- **Les workflows Forgejo et Gitea sont audités par zizmor.** L'outil ne cherche de lui-même que sous `.github` : ceux de `.forgejo/workflows` et `.gitea/workflows` n'étaient jamais lus, sans que rien ne le signale à côté de workflows GitHub. De nouveaux résultats peuvent apparaître sur ces dépôts.
- Un `.gitignore` du dépôt analysé ne soustrait plus un workflow à zizmor. Quand des workflows existent et qu'aucun n'est lisible, l'erreur le dit et nomme le premier fichier ; le verdict reste alors non concluant.

## 1.4.19 — non publiée

### Modifié

- **« À corriger » ne montre plus ce que le code a déjà traité.** Après chaque outil, l'appliance relit les lignes autour du résultat et met de côté, sous « Sans objet ici » et avec la raison écrite dans le détail : une adresse `http://` de boucle locale, des capacités rendues après `cap_drop: ALL`, un fichier Compose qui en complète un autre où le réglage est déjà fait, les seuls ports web 80 et 443, un mandataire qui filtre le socket Docker, une requête SQL faite de constantes du même fichier, une image de base passée par un `ARG` à la version précise.
- **`NOSONAR` est lu comme les autres annotations du code** pour l'analyse de code et d'infrastructure, sur la ligne que la règle juge. Suivi d'une règle de SonarQube, il ne vaut que pour elle.
- **Les secrets retirés du code quittent « À corriger »** pour « Secrets retirés, à révoquer » : il n'y a plus rien à changer dans le code. Le filtre des secrets les affiche toujours.
- Healthcheck absent d'un service Compose et version de paquet apk non figée rejoignent les bonnes pratiques.

Le verdict compte ces résultats comme avant, et un résultat critique, exploité ou qui bloque le dernier verdict reste toujours affiché. L'effet apparaît à la prochaine analyse de la branche par défaut.

### Corrigé

- Une vulnérabilité signalée par Trivy sans version corrigée était crue corrigeable (« Link: » lu comme une version) : elle passe maintenant « En attente d'un correctif ».
- `psycopg-binary`, `psycopg-c` et `psycopg-pool`, paquets officiels, ne sont plus pris pour une imitation de `psycopg2-binary`.

## 1.4.18 — non publiée

### Modifié

- **Tableau de bord refait : ce qui demande une action d'abord.** La santé globale ouvre la page (état, score, trois raisons principales avec lien, les autres à la demande). Viennent ensuite les alertes, réunies en une carte d'une ligne chacune et affichées seulement s'il y en a ; quatre chiffres clés qui mènent chacun à leur page (résultats à corriger par gravité, projets selon le dernier verdict de leur quality gate, analyses terminées sur 24 heures, avis de veille à haut risque de la semaine) ; les projets les plus exposés avec leur tendance sur 30 jours, et les dernières analyses. L'état de l'appliance (nom, version, certificat, pare-feu, services, disques, tests de fumée) passe en bas de page, en trois cartes compactes. Sans projet, la page propose les premiers pas. Les textes s'accordent en nombre (« 1 projet », « 2 projets »).
- **Le tableau de bord est servi par la nouvelle interface** (React et Astryx), avec la même apparence que le reste de la console ; il se relit chaque minute et au retour sur l'onglet. Quand une actualisation échoue, les dernières valeurs lues restent à l'écran, et la santé globale indique de quand elles datent.

### Ajouté

- **API** : `GET /api/dashboard/overview` (lecteur) rend en une lecture les chiffres du tableau de bord, les projets les plus exposés et les dernières analyses, pour les projets actifs seulement.

## 1.4.17 — non publiée

### Modifié

- **La page « Accès MCP » a la même interface que le reste de la console.** Couleurs, police, largeur, cartes et barre de titre sont celles du tableau de bord ; le menu retrouve la recherche (Ctrl+K), l'entrée Veille, le repli et le bouton « Demander à Scanoria ». La connexion, l'autorisation d'accès OAuth, Système, Certificats TLS, Journal d'audit, Gravités, Utilisateurs, Glossaire et À propos en profitent aussi.

### Corrigé

- **Densité compacte et menu replié** : ces deux réglages s'appliquent maintenant de la même façon sur toutes les pages. Le menu déjà replié est à replier une fois de plus après la mise à jour.
- **Barre de titre sur téléphone** : les boutons passent à la ligne au lieu de sortir de l'écran.

## 1.4.16 — non publiée

### Ajouté

- **Serveur MCP : analyser le code pas encore poussé.** `prepare_local_scan` rend un ticket d'envoi à usage unique et la commande qui archive les fichiers suivis et non ignorés puis les envoie ; `get_local_findings` rend les résultats, en indiquant ceux que le projet suit déjà. L'analyse est isolée : ni résultat, ni verdict, ni statut, ni notification dans le projet, scanners sans réseau seulement (ni DAST, ni IA, ni SonarQube), archive supprimée à la fin, résultats gardés 7 jours et lisibles par la seule personne qui a envoyé le code.

### Modifié

- **La portée `scan` permet maintenant d'envoyer du code** à l'appliance (100 Mio au plus, dans les 20 analyses par heure), pour les jetons et connexions OAuth qui l'ont déjà.

## 1.4.15 — non publiée

### Ajouté

- **Serveur MCP, boucle « analyser, corriger, relancer »** : `list_profiles` (profils et profil de chaque déclencheur), `get_scan_log` (fin du journal d'un outil, secrets masqués), `retry_scan`, `cancel_scan`, `get_fix` (correctif déjà proposé par l'IA de l'appliance) et `get_advisories` (historique des avis). Aucun outil ne demande de correctif ni n'ouvre de PR.

### Modifié

- **La portée `scan` couvre davantage** : les jetons et les connexions OAuth qui l'ont déjà peuvent maintenant relancer et **annuler** des analyses des projets qu'ils voient (y compris lancées par une CI ou un planning) et lire les journaux des outils. Pour l'éviter, révoquer le jeton et en créer un en lecture seule.

### Corrigé

- **Journal d'un module tronqué** (téléchargement et diagnostic IA compris) : quand la coupure tombait au milieu d'une ligne sans retour à la ligne, le morceau coupé était gardé, et un fragment de secret pouvait échapper au masquage.

## 1.4.14 — non publiée

### Ajouté

- **Audit des agents IA et des serveurs MCP** : nouveau module `agent-check` (à installer depuis le catalogue ; packs Node.js et Python). Il lit, sans rien exécuter, les réglages versionnés de Claude Code, Codex, Cursor, Gemini CLI, VS Code, OpenCode et Grok, les serveurs MCP, les commandes et skills, et les travaux de CI qui lancent un agent. Il signale les confirmations désactivées, les permissions trop larges, les commandes destructrices, l'envoi de secrets, les scripts téléchargés puis exécutés, les secrets écrits en clair, l'API du modèle redirigée, les serveurs MCP distants et les paquets lancés sans version exacte. Gravité medium au plus : aucun verdict ne change avec le gate par défaut.
- **Prompt de correction** : un bouton sur la fiche d'un résultat et sur la page d'une analyse prépare un texte à coller dans Claude Code, Cursor ou un autre agent. Il est rédigé sans IA, affiché en entier avant la copie, et l'appliance n'envoie rien. Pour une analyse, il reprend les 40 problèmes « À corriger » les plus prioritaires. Les données du dépôt y sont délimitées comme données, jamais comme consignes ; les secrets restent masqués. Un projet « aucun envoi à l'IA » n'en a pas.

### Sécurité

- **Dépendances avec un avis publié le 22 décembre** : `domutils` 4.1.2 (outil de développement de la console, absent de l'appliance ; GHSA-42h4-gpjh-8xhf et quatre autres). Dans l'image du module promptfoo, `hono` 4.13.27 (GHSA-fchq-xxfc-3c5m) et `minimatch` 11.0.10, dont l'exception est retirée. Cette image est à reconstruire : promptfoo quitte le catalogue jusqu'à son épinglage, une installation existante continue de fonctionner.

## 1.4.13 — non publiée

### Corrigé

- **Serveur MCP : la révision 2026-07-28 était annoncée sans être servie.** Le point `/mcp` la sert maintenant : `server/discover`, version et capacités par requête, en-têtes `MCP-Protocol-Version`, `Mcp-Method` et `Mcp-Name` contrôlés contre le corps (`-32020`), version non prise en charge signalée avec la liste des versions acceptées (`-32022`), `resultType` sur chaque résultat. Les clients 2025-11-25 et antérieurs gardent leur comportement.
- **`initialize` ne répond plus 2026-07-28** (révision sans poignée de main) : une version demandée inconnue reçoit 2025-11-25.

### Modifié

- **Pont stdio `scanoria-mcp`** : il pose les en-têtes exigés par 2026-07-28. Avec un client de cette révision, le **télécharger à nouveau** depuis « Accès MCP » ; l'ancien ne sert que les révisions 2025.

## 1.4.12 — non publiée

### Corrigé

- **« Dépôt ou branche introuvable sur la forge » sur un dépôt privé de github.com ajouté par son URL** : la console interrogeait l'API de GitHub sans le jeton du projet, alors que le clone, lui, l'utilisait. Le jeton sert maintenant aussi à la détection, à la liste des branches, à la reprise de l'existant et à la lecture du dernier commit. Les projets déjà enregistrés se corrigent d'eux-mêmes dans l'heure ; une branche inchangée n'est plus réanalysée chaque jour.
- **« Dernier commit vu » vide pour une analyse quotidienne** : il est maintenant rempli par la détection et par la planification quotidienne.

### Modifié

- **Dépôt privé de github.com ajouté avec un jeton** : analysé à chaque commit par défaut, comme un dépôt public. Si l'API refuse le jeton, l'analyse reste quotidienne. Les projets existants gardent leur planification.

## 1.4.11 — non publiée

### Ajouté

- **Une ligne par composant à mettre à jour** dans Résultats et dans l'export de la console : toutes les vulnérabilités d'une même version d'un paquet sont réunies, avec leur nombre et la plus petite version qui les corrige toutes. Un clic les affiche une par une. L'API garde son comportement (`grouped=true&by_package=true` pour l'obtenir) ; un paquet malveillant garde toujours sa propre ligne.
- **Raison « Déjà corrigés »** hors de « À corriger » : un avis qu'OSV-Scanner est seul à signaler alors que la version installée contient déjà le correctif de sa branche (plage « introduit en 3.0.0 » jamais fermée). Il faut que Trivy ou Grype ait tourné dans la même analyse sans rien signaler ; au moindre doute, le résultat reste affiché.
- **Raison « Qualité et bonnes pratiques »** : qualité du code, et cinq règles Checkov et KICS qui signalent un réglage conseillé et non une faille (versions apt ou npm non figées, HEALTHCHECK absent, bloc Ansible sans `rescue`, port inférieur à 1024). Un résultat critique ou qui bloque le verdict reste affiché.
- **Export JSON : message de chaque résultat** (jamais pour un secret), pour comprendre une règle dont le titre n'est que l'identifiant.

### Corrigé

- **Même vulnérabilité comptée deux fois** : Grype et Dependency-Track ne donnent que l'identifiant GHSA, Trivy que le CVE. Le CVE est maintenant retrouvé dans les autres résultats du projet ou dans la base OSV, et les quatre outils se confirment sur une seule ligne. Les résultats déjà en base sont repris au démarrage ; le quality gate ne compte plus ces doublons.
- **Règle de qualité critique dans un test** (« test sans assertion »…) : masquée avec le bruit des tests. Une faille critique ou élevée dans un test reste affichée.
- **Alphabet d'un générateur de mots de passe pris pour une clé d'API** : écarté de la seule règle générique de gitleaks.

## 1.4.10 — non publiée

### Modifié

- **Dépendances de la console à jour (correctifs et versions mineures)** : nuxt 4.7.1, @nuxt/ui 4.13.2, @nuxtjs/i18n 10.8.0, vue 3.5.47, vue-router 5.7.1, Astryx 0.7.25, ldapts 9.3.6, nodemailer 10.6.7, vite 8.4.3, vitest 5.1.2, eslint 10.17.0, vue-tsc 3.4.1 et quelques autres, toutes publiées depuis plus de 7 jours (H5). Les versions majeures (h3 2, TypeScript 7, @types/node 26) demandent une migration et restent pour plus tard.

### Ajouté

- **`.scanoria.yml` du dépôt** (J8) : demandes d'exception pour les quatre avis nuxt dont la plage « introduite en 3.0.0 » sans fin couvre à tort toute la branche 4.x (corrigée en 4.6.2 ou 4.6.4), pour le pod d'exemple que la politique Kyverno doit refuser, et exclusion des dépôts témoins piégés (`tests/temoins/**`). Rien n'est appliqué sans l'approbation d'un administrateur dans la console. Les mêmes exceptions nuxt de `osv-scanner.toml` (CI) sont prolongées au 2027-03-15 avec ce motif.

## 1.4.9 — non publiée

### Ajouté

- **Vue « À corriger » par défaut** dans Résultats, dans les exports et pour l'outil MCP `list_findings` : seuls les résultats qui demandent une action sont affichés. Les autres sont comptés par raison et s'ouvrent d'un clic : *traités* (faux positifs, risques acceptés, corrigés), *annotés dans le code*, *en attente d'un correctif*, *faibles et informatifs*. Tant qu'ils sont ouverts, restent toujours affichés un résultat critique, une vulnérabilité exploitée (KEV, EUVD, SSVC, alerte CERT-FR), un secret, un paquet malveillant et tout résultat qui bloque le dernier verdict. Un secret retiré du code reste affiché tant qu'il n'est pas révoqué (F7). **Le quality gate ne change pas.** Un export ou une requête qui vise un statut ou une analyse garde tous ses résultats ; le JSON porte `view`, `masked` et `mask_reason`, le CSV la colonne `mask_reason`.
- **En attente d'un correctif** : une vulnérabilité de dépendance dont ni OSV-Scanner, ni Trivy, ni Grype, ni un autre outil ne connaît de version corrigée sort de la vue et y revient dès qu'un correctif est annoncé. Pour un outil qui ne donne pas cette information, l'absence de version corrigée reste « inconnue » et le résultat reste affiché.

### Modifié

- **Compteurs et synthèses alignés** : la synthèse par projet, la tendance et la santé du tableau de bord ne comptent plus les résultats annotés ou sans correctif (les faibles y restent comptés) ; la vue consolidée de la semaine liste les problèmes **à corriger**, faibles et informatifs exclus.
- **PostgreSQL : compilation JIT coupée pour la console**, qui prenait plusieurs secondes sur les listes de résultats des gros projets.

### Corrigé

- **Annotations `nosemgrep` et `checkov:skip` ignorées.** Opengrep, Semgrep et Checkov écrivent quand même le résultat dans leur SARIF, marqué `suppressions` ; la console ne lisait pas ce champ et l'affichait comme les autres. L'annotation est lue sur la branche par défaut seulement : dans une PR, elle ne masque rien. Elle n'approuve rien (J15) : le verdict compte toujours le résultat.
- **Résultats périmés jamais fermés quand un outil produit trop de résultats.** La sortie tronquée d'un seul outil (Bandit au-delà de 10 000 résultats, presque tous dans les tests) écartait toute l'analyse comme référence : une dépendance mise à jour depuis des jours restait signalée. Seules comptent maintenant la sortie de l'outil du résultat et celle du module qui produit le SBOM.
- **Résultat déclaré « corrigé » à tort après une troncature** : un résultat absent d'une sortie tronquée n'est plus fermé.
- **Plafond de lecture d'une sortie porté de 10 000 à 20 000 résultats**, comme l'enveloppe des analyseurs de code.

## 1.4.7 — non publiée

### Corrigé

- **Paquets obsolètes : seules les dépendances directes.** Syft ne relie pas la racine du SBOM aux paquets : la console ne savait pas quelles dépendances sont directes et signalait le retard de version majeur de tout le fichier de verrouillage (374 résultats sur l'analyse de Scanoria elle-même, presque tous des dépendances indirectes : liaisons esbuild et rollup par plateforme, babel…). Le runner lit maintenant, sans rien exécuter ni suivre de lien, le `package.json` voisin de chaque `package-lock.json` et marque dans le SBOM (propriété `scanoria:direct`) la version installée au premier niveau de chaque dépendance déclarée, espaces de travail npm compris. La marque n'est jamais crue sur un SBOM téléversé (J6), et une sortie de Syft mise en cache avant cette version n'est pas reprise (V4). La console juge « directe connue » par écosystème : un SBOM qui mêle npm et PyPI garde l'ancien comportement pour PyPI (retard majeur seulement). Les résultats déjà ouverts sur des dépendances indirectes sont fermés à l'analyse suivante.
- **Checkov : chemin des résultats.** Avec `--directory /src`, Checkov écrit `src/infra/main.tf` (chemin absolu sans sa barre initiale) ; le chemin rangé gardait ce `src/`. Lien de fichier faux, recoupement avec KICS manqué (F16) et règles de tri par chemin (`modules/*/testbed/**`) sans effet. Le chemin est remis relatif à `/src`.
- **Caractères invisibles écrits en clair dans le code** (`cicd-check/invisible-unicode`) : l'espace sans chasse et le gluon de mots qui neutralisent les mentions dans les textes publiés vers une forge ou un gestionnaire de tickets sont écrits en séquence d'échappement (`\u200B`, `\u2060`), sans changement de comportement.
- **Bandit : faux positifs relus et annotés à la source** (`# nosec` avec motif) : `ET.fromstring` derrière un refus de `DOCTYPE` et `ENTITY` (B314), `/tmp` du conteneur passé à `--tmpfs` (B108), répertoires en `0o750` (B103).

### Modifié

- **Dependabot : délai de 7 jours** avant une mise à jour de version (`cooldown`), comme la quarantaine des nouvelles versions (H5) ; les mises à jour de sécurité n'attendent pas (zizmor `dependabot-cooldown`).

## 1.4.6 — non publiée

### Corrigé

- **Règle maison `scanoria-js-sql-concat` : 140 faux positifs « high » sur la console.** Opengrep 2 lie une interpolation complexe d'un gabarit avec son enveloppe `${…}` ; les formes sûres prévues en 1.1.13 (ternaire entre littéraux, `join` d'un tableau local, appel en capitales) n'étaient donc plus reconnues dans un gabarit, et les cas « ok » du jeu d'essai échouaient sans que la CI le voie (Opengrep n'y est pas installé). Elles sont reconnues avec ou sans cette enveloppe.
- **Fragments internes reconnus** : une fonction nommée appelée avec des littéraux seulement (`ts('t.created_at')`), un nom en capitales affecté avec un nombre (`MAX_ROWS = 50`) ou avec un gabarit dont chaque interpolation est un fragment sûr, `MAX_ROWS + 1`, et ``w.length ? `WHERE ${w.join(' AND ')}` : ''``. Une valeur reçue reste signalée, même dans un gabarit en capitales, dans l'argument d'une fonction ou mêlée à une constante ; nouveaux cas « ruleid » au jeu d'essai.
- **Les 27 requêtes restantes de la console relues une à une** : fragments construits dans le code, valeurs toujours liées par `$n`, clés de tri et de regroupement validées par zod. Aucune injection trouvée ; chaque requête porte `nosemgrep: scanoria-js-sql-concat` avec ce motif.

## 1.4.5 — non publiée

### Ajouté

- **Notre serveur MCP passé dans Cisco MCP Scanner (K5).** Ce que le serveur MCP de l'appliance annonce à Claude (instructions de `initialize` et liste complète des outils, en français et en anglais) est enregistré dans le dépôt ; un test vérifie que l'enregistrement est exactement la réponse du serveur. En CI, l'image du module `mcp-scanner`, confinée comme sur l'appliance, l'analyse avec ses règles YARA : aucun constat n'est admis. Un témoin piégé vérifie que l'analyse a bien lu l'annonce.

### Modifié

- **Module `mcp-scanner` : instructions des serveurs analysées.** Une réponse `initialize` enregistrée en JSON (`serverInfo`, `instructions`) est maintenant relevée : ses instructions, lues par le client comme une invite, passent par les mêmes règles (empoisonnement, injection d'invite, exfiltration) que les descriptions d'outils. Les réponses enregistrées dans leur enveloppe JSON-RPC (`result`) sont aussi lues.

## 1.4.4 — non publiée

### Ajouté

- **Connexion de Claude par OAuth 2.1 (M6).** Claude Code se connecte au serveur MCP sans jeton à copier : `claude mcp add --transport http scanoria https://<appliance>/mcp`, puis `/mcp` et « Authenticate ». Le navigateur ouvre une page de consentement de la console, qui montre le client, l'adresse de retour et ce qui quitte le réseau ; la personne choisit les droits, les projets et la durée (90 jours au plus). L'autorisation apparaît dans « Accès MCP », révocable comme un jeton.
- **Serveur d'autorisation intégré**, selon la spécification d'autorisation MCP : métadonnées RFC 9728 et RFC 8414, code + PKCE S256, clients publics, documents de métadonnées des clients (celui de Claude Code connu d'avance, pour une appliance sans Internet), enregistrement dynamique pour la compatibilité, audience RFC 8707, `iss` dans le retour. Jeton d'accès d'une heure, jeton de rafraîchissement renouvelé à chaque usage ; un code rejoué ou un jeton de rafraîchissement réutilisé révoque l'autorisation.
- **Pont stdio `scanoria-mcp` (M7)** pour Claude Desktop en configuration locale : Node.js, sans dépendance, téléchargeable depuis « Accès MCP » et livré dans le kit développeur avec des configurations d'exemple pour Claude Code et Claude Desktop.
- **Tunnel MCP de Claude Enterprise** : l'administrateur déclare l'adresse du connecteur dans le tunnel ; la console l'accepte comme audience et affiche les valeurs à saisir dans la configuration OAuth du connecteur. L'appliance reste sans exposition publique. Parcours écrit d'après la documentation des tunnels, pas encore essayé sur un tunnel réel.
- **Batterie du SDK MCP officiel** en CI : client Streamable HTTP avec OAuth contre le point MCP servi en HTTPS, et pont stdio lancé par le transport stdio du SDK.

### Modifié

- Le passage de K5 (Cisco MCP Scanner) sur le serveur MCP de l'appliance passe à la 1.4.5.

## 1.4.3 — non publiée

Remplace la 1.4.2, rejetée par le test de publication en VM : elle en reprend tout le contenu (actions MCP, ci-dessous).

### Corrigé

- **Appliance neuve sur un catalogue trop ancien.** Sans index installé, quand l'API GitHub est limitée et que le flux Atom ne cite plus aucun catalogue, le sondage des releases partait de zéro et s'arrêtait avant les numéros jamais publiés (catalog-v4 à v8) : l'appliance installait catalog-v3, où manquent des modules récents (bandit, shellcheck). Le sondage part maintenant du dernier catalogue publié connu à la construction de la version, ou de l'index installé s'il est plus récent.

## 1.4.2 — non publiée

### Ajouté

- **Actions MCP (M4).** Claude peut lancer une analyse (`start_scan`), en attendre le verdict avec la progression des outils (`wait_for_verdict`, 240 s au plus par appel, à rappeler tant qu'elle tourne) et demander une exception pour un résultat (`request_exception`).
- **Droits par jeton** : en créant un jeton MCP, un opérateur ou un administrateur coche « lancer une analyse » et « demander une exception » ; un jeton reste en lecture sans case cochée. Les droits du jeton sont affichés dans la liste.
- **Garde-fous des actions** : jamais de DAST actif (un profil qui couvre le DAST ne vise la cible déclarée qu'en mode passif) ; 20 analyses par heure et par jeton ; exception de 90 jours au plus, 50 demandes MCP en attente par personne ; une exception demandée par MCP est marquée « MCP (Claude) », non humaine, et ne peut être approuvée ni par une IA ni par la personne dont le jeton l'a demandée ; chaque analyse lancée est tracée dans l'audit.

## 1.4.1 — non publiée

Remplace la 1.4.0, rejetée par le test de publication en VM : elle en reprend tout le contenu (serveur MCP en lecture, ci-dessous).

### Corrigé

- **Catalogue introuvable quand l'API GitHub est limitée.** Sans jeton, l'appliance se replie sur le flux Atom des releases quand l'API répond 403 ou 429. Ce flux ne liste que les dix dernières releases : dès que dix versions de l'appliance avaient suivi le dernier catalogue, l'actualisation échouait avec « no catalog release found ». Le helper sonde maintenant les adresses publiques des releases `catalog-v<N>` au-delà du plus grand numéro connu, par bonds puis par dichotomie, puis pas à pas jusqu’à trois numéros absents de suite ; une release marquée « [rejected] » reste écartée et l'index trouvé est toujours vérifié par la clé épinglée.
- Le test de bout en bout en VM affiche le code et le message d'une demande en échec, au lieu de « null ».

## 1.4.0 — non publiée

### Ajouté

- **Scanoria comme serveur MCP pour Claude (M1, M2, M3, M5, M7, M8).** L'appliance répond au protocole MCP sur `https://<nom>/mcp` (*Streamable HTTP*, sans état), sur son nom et son certificat habituels, sans rien exposer de plus. Claude Code s'y branche depuis le poste avec une commande prête à coller.
- **Jetons MCP personnels** (`scp_…`) : créés par chaque utilisateur depuis la nouvelle page **Accès MCP**, montrés une seule fois et gardés par empreinte, valables 30 jours par défaut et 90 au plus, limités à des projets si besoin, révocables, dix actifs au plus par personne. Une modale explique, au premier jeton, ce que Claude lira et que ces données quittent le réseau depuis le poste.
- **Dix outils en lecture** : projets, analyses, verdict expliqué (I9), résultats filtrés et paginés, détail d'un résultat (explication I2, recoupement F16, chemins d'attaque P2), chemin critique (P1, P3), recherche transverse de composants (F3), rapport de release.
- **Garde-fous** : appel toujours non humain, rôle plafonné à opérateur, aucun outil d'écriture dans cette version ; projets « aucun envoi à l'IA » et archivés invisibles ; texte venu du code analysé débarrassé des caractères invisibles et des secrets, puis tronqué ; en-tête `Origin` étranger refusé ; quotas par jeton et par adresse ; journal des appels sans contenu, gardé 30 jours ; création et révocation tracées dans l'audit.
- **Administration** : interrupteur global du serveur MCP, jetons de tous les utilisateurs (révocables) et journal des appels, sur la même page.
- API : `GET/POST /api/account/mcp-tokens`, `DELETE /api/account/mcp-tokens/:id`, `GET/PATCH /api/system/mcp`, `DELETE /api/system/mcp/tokens/:id`, documentées dans l'OpenAPI.

### Limites connues

- Lancer une analyse, attendre le verdict et demander une exception arrivent en 1.4.2 ; OAuth 2.1, le pont stdio et le tunnel MCP de Claude Enterprise en 1.4.4.
- Pas encore de filtre par zone critique dans `list_findings` ni de schéma de sortie déclaré pour les outils ; la page Veille n'est pas exposée avant la série 1.3.

## 1.3.8 — non publiée

### Ajouté

- **Paquets obsolètes signalés à chaque analyse** (demande de Vincent, en plus des PR Renovate) : chaque analyse, planifiée, manuelle ou de PR, et chaque re-corrélation quotidienne, ajoute dans **Résultats** les dépendances à surveiller, comme résultats de l’outil `scanoria-outdated`, sans aucun réglage :
  - **retard de version** d’une dépendance directe sur la dernière version stable publiée : `low` pour une version majeure de retard ou plus (en 0.x, une version mineure compte comme majeure), `info` pour une version mineure ; un simple correctif de retard n’est pas signalé. Quand le SBOM ne dit pas quelles dépendances sont directes, seul le retard majeur est signalé, pour toutes ;
  - **version retirée** par son éditeur (`medium`), **paquet déprécié ou abandonné** et **dépôt amont archivé** (`low`), à partir des signaux des registres de la 1.3.5 (W9), pour toutes les dépendances.
  Un résultat par paquet : son empreinte ne change pas d’une version à l’autre, donc son tri reste quand on monte de version sans rattraper tout le retard, et il passe « corrigé » quand le paquet est à jour. Catégorie gestion des vulnérabilités : **jamais bloquant** pour le quality gate. Les fins de vie des runtimes et frameworks restent signalées par `scanoria-eol` (1.3.0).
- **Dernière version stable de chaque paquet** : la demande `package-dates` reçoit le paramètre `latest` = N (les N premiers purl du lot, au plus 500 par analyse, la console y place les dépendances directes). Le helper lit la dernière version dans la réponse déjà reçue pour la date (npm `dist-tags.latest`, RubyGems, Packagist), ou par une requête de plus au même registre et par paquet (PyPI, crates.io `max_stable_version`, proxy Go `@latest`, Maven Central `latestVersion`, NuGet). Une préversion (alpha, bêta, rc, snapshot…) ou une pseudo-version Go n’est jamais retenue. Aucun autre service n’est appelé, et aucune requête ne part pendant l’analyse. La console garde la réponse par purl (table `package_latest`, migration 047) et la relit tous les 7 jours, comme les signaux. Sans Internet, rien n’est signalé et rien n’est déclaré corrigé ; une appliance hors ligne n’a pas ces résultats. Un paquet pas encore regardé (nouvelle version dont le registre n’a pas encore répondu, demande inachevée) garde ses résultats ouverts : ils ne passent jamais « corrigé » sans avoir été revus.
- Batterie `tests/b67-paquets-obsoletes.sh` (registres simulés, préversions, cache d’un jour, schéma, hors ligne), tests unitaires et d’intégration.

### Limites connues

- Une première analyse d’un projet n’a pas encore les dernières versions de ses paquets (elles arrivent quelques minutes après) : les résultats apparaissent à la re-corrélation ou à l’analyse suivante.

## 1.3.7 — non publiée

### Modifié

- **Remédiation Renovate (H8) : aucune PR en double d'une PR Dependabot.** Pour un dépôt GitHub (Dependabot n'existe pas sur Forgejo ni GitLab), l'appliance lit les PR ouvertes avant de lancer Renovate (lecture seule). Une PR de Dependabot qui monte une dépendance vulnérable au moins jusqu'à la version corrigée est rattachée au projet comme remédiation « Dependabot (PR déjà ouverte) » ; Renovate n'ouvre pas de seconde PR pour cette dépendance tant qu'elle reste ouverte. Fusionnée ou fermée, la dépendance redevient candidate si elle est encore vulnérable. Cette PR reste analysée comme toute PR, mais l'appliance ne la commente pas au titre de la remédiation (pas d'évaluation I13) et ne notifie pas son ouverture. Reconnaissance stricte : auteur `dependabot[bot]` (identifiant d'application GitHub, qu'aucun compte ne peut porter), branche `dependabot/<écosystème>/…`, titre « Bump <paquet> from <a> to <b> » sur le manifeste racine. Une PR groupée ou limitée à un sous-répertoire n'est pas reconnue, et Renovate garde la dépendance : au pire une PR en double, jamais une dépendance oubliée. Une forge injoignable ne bloque rien.
- **Remédiation Renovate : quarantaine des nouvelles versions (H5).** Renovate ne propose plus une version publiée depuis moins de la durée de quarantaine du quality gate du projet (7 jours par défaut, `minimumReleaseAge`), pour ne jamais ouvrir une PR que le gate de release bloquerait. Un paquet malveillant ou exploité activement (KEV) est corrigé sans attendre. Un registre qui ne donne pas la date de publication n'empêche pas la PR, comme pour le gate.
- Migration `046_remediation_dependabot.sql` (source de remédiation `dependabot`) ; contrat de tâche : champ `remediation.min_release_age_days`.

## 1.3.6 — non publiée

### Ajouté

- **Lot hors ligne de veille (W19)** : l’export d’un lot hors ligne a une nouvelle case « Bases de veille », cochée par défaut, qui ajoute toutes les bases de la veille installées (OSV, EPSS, KEV, fins de vie, CVE V5, EUVD, Exploit-DB, Metasploit, Nuclei, CERT-FR, NVD, CSAF), même sans aucun module choisi. L’export planifié a la même case. À l’import, la console détaille base par base ce qui a été appliqué ou ignoré parce que plus ancien, et garde la date d’origine de chaque base.
- **Onglet « Sources » de la page Veille** : état, date, âge, seuil et origine (téléchargée, ou reçue par un lot hors ligne) de chaque base de la veille. Un bandeau prévient quand une base est trop ancienne ou sans données ; au-delà de son seuil, elle ne couvre plus rien dans la couverture de veille, et ses composants sont signalés sans couverture.
- **Fraîcheur des bases de veille dans le quality gate** : quand un administrateur active la règle de maturité d’exploitation ou d’indice de menace (désactivées par défaut), une base qu’elle lit (KEV, CVE V5, EUVD, CERT-FR, Exploit-DB, Metasploit, Nuclei, et EPSS pour l’indice) et plus ancienne que l’âge permis rend le verdict non concluant, comme une base de scanner. Une exception datée au nom de la base le lève. Sans ces règles, rien ne change.
- **Résumé de veille hebdomadaire (W18)** : chaque lundi matin, les faits de la semaine écoulée sont calculés sans IA (avis apparus dans vos projets et ceux à haut risque, projets touchés, alertes immédiates, corrigés, haut risque encore ouvert, avis retirés, bases trop anciennes, avis les plus risqués). Avec le connecteur IA, un résumé et au plus cinq actions sont rédigés, marqués « proposé par IA » ; les projets « aucun envoi à l’IA » n’y sont jamais envoyés. Le résumé est envoyé aux administrateurs (nouvel événement « Résumé de veille de la semaine », auquel chacun peut s’abonner), montré en tête de la page Veille et repris dans le rapport mensuel.
- API : `GET /api/veille/sources`, `GET /api/veille/digest` ; option `watch` de l’export de lot hors ligne et de son planning ; événement de notification `veille.weekly`.

## 1.3.5 — non publiée

### Ajouté

- **Signaux des registres (W9)** : pour chaque dépendance, l’appliance relève ce que son registre en dit, avec la date de publication et sans requête de plus : version **retirée** (npm, PyPI, crates, NuGet), **dépréciée** ou abandonnée (npm, Packagist), publiée par un **nouvel éditeur** ou avec une **provenance perdue**, c’est-à-dire sans l’attestation de provenance qu’avait la précédente (npm), **dépôt archivé** (PyPI, GitHub) et **quarantaine** (PyPI). Les signaux des derniers SBOM sont relus chaque semaine, même sans nouvelle analyse, et s’affichent dans le SBOM de l’analyse (colonne « Registre », filtre « signalés »), dans la revue des dépendances des PR et comme raison informative du quality gate.
- **Règle de quality gate `registry_signals_block`, désactivée par défaut** : activée par un administrateur, elle bloque une version retirée, en quarantaine, publiée par un nouvel éditeur ou à la provenance perdue. Un changement de mainteneur légitime bloque aussi tant que la règle est active : il se lève par une exception. Le simulateur rejoue son effet et les seuils suggérés par l’IA peuvent la proposer. Une dépréciation ou un dépôt archivé ne bloque jamais.
- **Notes de version amont (W10)** : onglet « Notes de version amont » de la page Veille. Les releases GitHub des dépendances directes de vos projets dont les notes parlent de sécurité (CVE, GHSA, XSS, injection, traversée de chemin…), détectées **sans IA**, avec les projets qui utilisent encore une version plus ancienne. Si le connecteur IA est actif, l’IA lit les notes (texte public seulement) et dit si c’est probablement un correctif de sécurité, marqué IA. Aucun effet sur le verdict.
- **Alertes des forges (W11)** : les alertes Dependabot (GitHub) et les vulnérabilités de l’analyse des dépendances de GitLab (édition Ultimate) sont lues en lecture seule toutes les 6 heures et montrées sur la page du projet, chacune marquée « vue aussi par Scanoria » ou « vue par la forge seulement ». Une alerte que Scanoria ne voit pas est signalée dans la couverture de l’analyse, sans effet sur le verdict. Forgejo n’a pas d’alertes de sécurité. L’application GitHub demande désormais la lecture des alertes Dependabot ; pour une application créée avant cette version, ajoutez ce droit dans ses réglages GitHub (la page du projet l’indique).
- API : `GET /api/veille/upstream`, `GET /api/projects/:id/forge-alerts` ; champs `signals` et `flagged`, filtre `signals=true` du SBOM d’une analyse. Nouvelle demande du helper `upstream-releases`.

## 1.3.4 — non publiée

### Ajouté

- **CSAF et VEX des éditeurs (W6)** : nouvelle base `csaf`, active par défaut. L’appliance lit chaque jour les avis de sécurité au format CSAF 2.0 de **tous les éditeurs de confiance** de la liste publique du BSI, sans jamais choisir d’après vos SBOM (aucune requête ne trahit les composants de vos projets). Seuls les documents publics (TLP WHITE ou CLEAR) des 12 derniers mois sont lus, et seulement ceux qui sont nouveaux ou révisés. Option pour ajouter un éditeur ou en écarter un ; le VEX de Red Hat est écarté par défaut, car Trivy et Grype le lisent déjà.
- Les avis des éditeurs apparaissent dans la fiche « Menace réelle » et sur la page Veille, avec un lien vers chaque avis. L’onglet Produits montre aussi ceux qui citent un produit déclaré.
- **Déclarations « non affecté » des éditeurs** : quand un éditeur déclare un paquet, dans la version exacte d’un résultat, non affecté par la CVE (VEX), la fiche du résultat le montre avec la justification. C’est une **information seulement** : rien ne change tant qu’une personne n’agit pas. Un opérateur peut en faire, après confirmation, une **demande d’exception** de 90 jours motivée par la déclaration ; un administrateur l’approuve ou la refuse comme toute autre. Jamais pour un paquet malveillant.
- API : `POST /api/findings/:id/vendor-vex` ; champs `vendor_statements` de la fiche « Menace réelle », `csaf` et `vendor_not_affected` de la page Veille, `csaf` des produits déclarés. Catalogue 61.

## 1.3.3 — non publiée

### Ajouté

- **CERT-FR (W5)** : nouvelle base `cert-fr`, active par défaut, avec les avis et les alertes du CERT-FR de l’ANSSI (Licence Ouverte 2.0). Chaque publication est rattachée aux CVE qu’elle cite. Une **alerte du CERT-FR compte comme une exploitation avérée**, comme le KEV : maturité « Exploitée », priorité relevée et alerte immédiate de veille. Elle n’entre jamais seule dans le verdict. Les références et les liens vers les publications apparaissent sur la page Veille et dans la fiche « Menace réelle ».
- **NVD et CPE (W3)** : nouvelle base `nvd-cpe`, téléchargée en entier puis mise à jour chaque jour, **sans clé** et sans jamais demander un produit précis au NVD. Les composants que l’on ne connaît que par leur CPE (sans purl, par exemple des bibliothèques C ou des binaires vus par Syft) sont désormais comparés aux CVE du NVD. Une correspondance par CPE reste une estimation : elle s’affiche, mais **ne compte dans le quality gate qu’une fois confirmée** par une personne. La fiche « Menace réelle » donne aussi la note et l’état d’analyse du NVD.
- **Produits hors SBOM (W16)** : onglet « Produits » de la page Veille. Les produits qu’un projet utilise sans les embarquer (base de données, serveur web, CI, runtime, Ollama…) se déclarent avec leur version, pour un projet (opérateur) ou pour l’appliance elle-même (administrateur). La console propose ceux qu’elle a détectés : runtimes des langages, CI et IaC du dépôt, n8n, et pour l’appliance PostgreSQL, Node.js, nginx, Podman et Ollama. Chaque produit montre ses CVE du NVD et les publications récentes du CERT-FR qui le nomment ; ceux d’un projet sont aussi comparés au NVD à chaque analyse.
- **Couverture de veille** : le NVD compte comme source des composants à CPE.
- API : `GET`, `POST /api/veille/products`, `GET /api/veille/products/suggestions`, `DELETE /api/veille/products/:id`. Catalogue 60.

## 1.3.2 — non publiée

### Ajouté

- **Page Veille (W12)**, dans le menu Analyse : le fil des avis publiés qui touchent vos projets, **un avis par ligne** même quand plusieurs outils ou plusieurs projets le voient (CVE, GHSA, EUVD, CERT-FR et OSV reliés par leurs alias). Pour chaque avis : exploité ou non, exploit outillé, paquet malveillant, indice de menace, chemin d’attaque, composants et versions corrigées, projets et responsables. Filtres : période, haut risque seulement, « ce qui me touche », recherche. Lecture seule.
- **Alerte immédiate (W13)** : dès qu’un avis exploité, doté d’un exploit outillé ou de type paquet malveillant touche un projet, l’appliance prévient (nouvel événement « Alerte de veille »), ouvre le **ticket** sans attendre le tri (au seuil du projet) et lance **Renovate** sans attendre l’intervalle habituel si une version corrigée existe. À la mise à jour, les avis déjà connus sont repris **sans alerte**, pour éviter une rafale. Une raison nouvelle (un exploit publié, puis l’exploitation avérée) alerte de nouveau ; sinon, une alerte au plus par jour pour un même avis et un même projet. Un avis qui touche plusieurs projets arrive dans un seul message. Aucune décision n’est prise : ni tri, ni exception, ni verdict.
- **Abonnements par défaut (W17)** : les administrateurs reçoivent toutes les alertes de veille ; chaque personne reçoit **ce qui la touche** : les résultats dont elle est responsable d’après `CODEOWNERS`, et les composants ou éditeurs qu’elle suit (onglet « Composants suivis »). Dans « Mes notifications », un abonnement peut être limité à « ce qui me touche ».
- **Couverture de veille (W20)** : onglet « Couverture » de la page Veille : quelles sources (OSV, Trivy, Grype) couvrent chaque type de composant de vos SBOM, et quels composants **aucune source ne couvre**. Ces composants ne sont jamais comptés comme sains, et chaque analyse les signale dans sa couverture, sans effet sur le verdict.
- API : `GET /api/veille`, `GET /api/veille/coverage`, `GET`, `POST /api/veille/watches`, `DELETE /api/veille/watches/:id` ; champ `scope` (`all` ou `mine`) des abonnements.

## 1.3.1 — non publiée

### Ajouté

- **Menace réelle des vulnérabilités (veille, W2, W4, W7, W14).** Cinq nouvelles bases, téléchargées par l’appliance seule et sans aucune requête qui cite un composant de vos projets, proposées dans la sélection conseillée :
  - `cvelist` (W2) : les enregistrements CVE du programme CVE, avec les données ajoutées par la CISA (Vulnrichment) : note CVSS, CWE et décision **SSVC** (exploitation, automatisable, impact technique), utiles même avant l’analyse du NVD ;
  - `euvd` (W4) : base européenne de l’ENISA, identifiant EUVD et drapeau « exploitée » ;
  - `exploitdb`, `metasploit-meta`, `nuclei-cves` (W7) : exploits publics, modules Metasploit et modèles Nuclei connus pour chaque CVE, **métadonnées seulement**, jamais de code d’exploit.
- **Maturité d’exploitation (W7)** à quatre crans : exploitée (KEV de la CISA, EUVD ou SSVC « active »), exploit outillé, preuve de concept, aucun exploit connu. Sans source d’exploits installée, elle reste **inconnue**, jamais « aucune ».
- **Indice de menace (W14)** de 0 à 100, calculé sans IA : maturité, EPSS, SSVC et chemin critique. Il relève la priorité des Résultats (badges « Exploitée », « Exploit outillé », « Menace N » dans la liste) et ne baisse jamais une gravité.
- **Fiche « Menace réelle »** d’un résultat de vulnérabilité : indice et facteurs, note CVSS, décision SSVC, EUVD, exploits connus et date de chaque source. Nouvelle route `GET /api/findings/:id/threat`.
- **Deux règles de quality gate, vides par défaut** : bloquer à partir d’une maturité d’exploitation (`exploit_maturity_block_from`) ou d’un indice de menace (`threat_block_from`). Le simulateur de quality gate rejoue leur effet, et les seuils suggérés par l’IA peuvent les proposer ; seul un administrateur les enregistre. Catalogue 59.

## 1.3.0 — non publiée

### Ajouté

- **Veille vulnérabilités, première étape (`docs/VEILLE.md`, W1, W15, W8).** Le but de la série 1.3 : savoir, sans rien régler, quel avis publié touche un projet enregistré, pourquoi, et quoi faire.
- **OSV toutes les heures (W1)** : un nouveau minuteur `scanoria-feeds-delta` applique chaque heure les avis publiés ou modifiés depuis le dernier passage (`modified_id.csv` de chaque écosystème OSV), en plus du vidage complet quotidien. Les seuls projets dont le dernier SBOM contient un paquet touché sont aussitôt re-corrélés, sans réanalyse. Une panne garde la base active, et le vidage quotidien rattrape ; un miroir hors ligne n’est jamais interrogé par ce minuteur.
- **Avis modifiés ou retirés (W15)** : la console suit les avis OSV publiés, modifiés, retirés ou disparus des 7 derniers jours. Un résultat dont la règle est un avis **retiré par sa source** ne compte plus dans le quality gate (raison informative `advisory-withdrawn`) ; un avis `MAL-` n’est jamais écarté. La fiche d’un résultat de dépendance montre l’**historique de l’avis**.
- **Fins de vie (W8)** : nouvelle base `eol` (endoflife.date, MIT). Un runtime, un framework, une base de données ou un système présent dans un SBOM et **hors support**, ou à moins de 90 jours de sa fin, devient un résultat `scanoria/eol/<produit>` (gravité `medium` hors support, `low` bientôt), qui ne bloque jamais le gate. Catalogue 58.

## 1.2.12 — non publiée

### Ajouté

- **Chemin critique P5 : CI/CD multi-forges.** Nouveau module **poutine** (BoostSecurity, v1.1.6, Apache-2.0), lancé dès qu'un pipeline est vu, hors réseau : injections dans les scripts de GitHub Actions, GitLab CI, Azure Pipelines et Tekton, code de PR exécuté par un déclencheur privilégié, runner auto-hébergé sur un déclencheur de PR, droits par défaut sur un événement à risque, composants de CI vulnérables. La configuration `.poutine.yml` du dépôt analysé est ignorée. Ses règles alimentent aussi les chaînes toxiques C1 et C6. Image construite par la CI : l'empreinte sera épinglée par la version suivante.
- **Module `cicd-check`** (outil de l'appliance, sans réseau ni exécution), lancé sur tout dépôt : politiques de confiance OIDC des clouds (AWS en JSON, Terraform ou CloudFormation, fournisseur d'identité GCP) qui admettent tout dépôt de la forge, aucun sujet ou toute branche ; caractères de contrôle bidirectionnels (« Trojan Source ») ; caractères invisibles, dont les étiquettes Unicode qui cachent du texte, plus graves dans un fichier d'instructions d'agent (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, skills…) ou une configuration MCP. Les caractères sont nommés par leur code, jamais recopiés. Ajouté au pack IaC.
- Gravités **medium** au plus pour les deux modules : le verdict par défaut ne change pas (règles du chemin critique inactives par défaut).
- Les fichiers `azure-pipelines*.yml` comptent comme pipeline pour l'applicabilité des modules de CI.

## 1.2.11 — non publiée

### Modifié

- **Nouvelle page de connexion, servie par la console React.** Carte en deux volets sur un écran large : à gauche le formulaire (identifiant, mot de passe, connexion unique par chaque fournisseur OIDC actif, rappel de l'annuaire LDAP), à droite ce que fait l'appliance en trois points. Sur un téléphone, le formulaire seul, en pleine largeur. Thème clair, sombre ou système et langue choisis depuis la page même ; version, licence et lien vers le code source de la version installée en pied de page. Une erreur s'affiche au-dessus du bouton et reçoit le focus ; le mot de passe est effacé après un échec ; des champs vides sont signalés sans appel à l'API. Mêmes règles qu'avant : « next » limité à un chemin interne, retour du fournisseur d'identité (`?sso=ok`, `denied`, `error`) expliqué, renvoi immédiat quand la session est déjà ouverte. La page Vue est retirée ; la garde de navigation Vue laisse désormais les pages React à leur propre garde (aucune boucle vers `/login`).

## 1.2.10 — non publiée

### Modifié

- **Console React, étape 3 : Journal d'audit, Gravités et Utilisateurs.** Ces trois pages sont servies par la console React (thème neutral d'Astryx) et retirées de la console Vue. Journal d'audit : filtres appliqués après une courte pause de saisie, pagination, détail d'une entrée dans un panneau latéral (adresse, identifiant de requête, détails bruts), rôle opérateur au minimum. Gravités (G5) : correspondance par module, valeur d'origine affichée, modification et retour à l'origine réservés aux administrateurs. Utilisateurs : création, modification (rôle, langue, compte actif, type humain, agent ou robot), réinitialisation du mot de passe et suppression confirmée, qui reste impossible sur son propre compte ; le mot de passe saisi est effacé après chaque tentative.
- **Briques communes** : modale de formulaire réutilisable, badge de gravité.

## 1.2.9 — non publiée

### Modifié

- **Console React, étape 2 : pages Système et Certificats TLS.** Le nom de l'appliance, les réseaux d'administration, le certificat actif, le téléchargement de l'AC interne, le renouvellement et l'import d'un certificat sont servis par la console React (thème neutral d'Astryx). Mêmes règles qu'avant : actions réservées aux administrateurs, confirmation dans une modale de la console (case « J'ai compris » pour le changement de nom, avertissement rouge quand la perte de son propre accès est autorisée), indicateur d'attente et étape en cours pendant chaque demande au service root, notification du résultat, clé privée effacée du formulaire après l'import, même en cas d'échec. Les pages Vue correspondantes sont retirées.
- **Briques communes de la console React** : modale de confirmation, suivi des demandes au service root (y compris pendant un redémarrage de la console), état publié par le service root, messages d'erreur actionnables (cause, action, commande de diagnostic à copier, liens vers l'aide). Les références d'aide des codes d'erreur sont désormais partagées entre les deux consoles (`shared/error-help.ts`).

## 1.2.8 — non publiée

### Modifié

- **Console : début de la migration vers React et Astryx** (décision de Vincent, thème neutral d'Astryx). La migration est progressive : une application React (Vite 8, React 19, React Router, Astryx, icônes Lucide) est servie par le même serveur Nitro que la console Vue, sous les mêmes adresses, avec la même session, la même langue et les mêmes préférences d'affichage (thème clair ou sombre, densité, groupes du menu ouverts). La liste `shared/ui-routes.ts` dit quelles pages sont servies par React ; un lien de la console Vue vers l'une d'elles recharge la page, et inversement. Une page migrée est retirée de la console Vue dans la même version.
- **Pages migrées : À propos et licence, Glossaire.** Mêmes contenus, mêmes liens (code source de la version installée, ancres `/help/glossary#terme`), filtre du glossaire insensible aux accents. Le menu latéral, les badges (installations en cours, mises à jour de modules, exceptions à approuver), le menu du compte et la déconnexion sont repris à l'identique.
- **Sécurité inchangée** : la page React reçoit la même politique de sécurité du contenu que la console (aucun script en ligne), `X-Frame-Options: DENY`, `cache-control: no-store` ; ses fichiers JavaScript et CSS, nommés par empreinte, sont mis en cache un an.

## 1.2.7 — non publiée

### Corrigé

- **Agent navigateur qui tournait en rond** : sur une application monopage, l'agent cliquait huit fois de suite sur le même bouton, ou remplissait le même champ à chaque tour sans jamais envoyer le formulaire, jusqu'à épuiser son délai sans résultat. Quatre corrections, quel que soit le modèle :
  - **mémoire des actions** : l'invite rappelle au modèle ses 12 dernières actions et leur résultat, avec la consigne de ne jamais refaire une action qui n'a rien changé ;
  - **répétitions refusées** : la même action sur le même élément de la même page, sans changement de la page, est refusée après deux essais, sans joindre la cible. Après trois refus de suite, l'agent passe lui-même à une page explorée qu'il n'a pas encore visitée, ou s'arrête (« stop: loop » dans le résumé, avec le nombre de répétitions refusées) ;
  - **formulaire à soumettre** : après une saisie, le résultat rappelle au modèle d'envoyer le formulaire (Entrée ou bouton d'envoi) ;
  - **élément remplacé par un nouveau rendu** : l'erreur « Element is not attached to the DOM » disparaît. Le courtier retrouve l'élément par sa description (balise, type, nom, id, libellé) et rejoue l'action une fois ; un élément vraiment disparu est refusé avec un message clair.
- **Première page relancée une fois** : un délai dépassé au premier chargement de la cible (démarrage à froid) faisait perdre la page d'accueil à l'exploration, et la sonde des en-têtes. Les deux sont relancés une fois.

## 1.2.6 — non publiée

### Ajouté

- **Système de conception Astryx installé dans la console** (demande de Vincent) : `@astryxdesign/core`, `@astryxdesign/theme-neutral` et `@stylexjs/stylex` en dépendances, `@astryxdesign/cli` en dépendance de développement, toutes en version exacte (0.7.23 et 0.19.2, MIT, publiées par Meta). Astryx est une bibliothèque **React 19** : `react` et `react-dom` entrent dans le fichier de verrouillage comme dépendances de pair. Aucune page ne l'importe encore : la sortie Nitro livrée dans l'appliance est inchangée.
- **Documentation pour les agents** : `npx astryx init` a créé `webui/AGENTS.md` (conventions Astryx entre les marqueurs `ASTRYX:START` / `ASTRYX:END`) et `webui/GEMINI.md`, qui l'importe. Ces conventions visent des pages React ; la console reste en Vue et Nuxt UI tant qu'aucune migration n'est décidée.
- **Dépendances transitives** : l'outil `@astryxdesign/cli` fait monter quelques paquets Babel déjà présents (`@babel/parser`, `@babel/types`, `@babel/traverse`… de 7.29.15 à 7.29.19), utilisés seulement pendant la construction. Node.js 22.13 au moins est désormais exigé (`engines`), ce que respecte le Node épinglé de l'appliance.

## 1.2.5 — non publiée

### Corrigé

- **Cible DAST retirée puis redéclarée** : après « Retirer », redéclarer une cible du même nom répondait « Cet élément existe déjà », alors que la liste ne la montrait plus. La cible retirée garde sa ligne pour l'historique des analyses et de l'audit, mais son nom est libéré : il n'est plus unique que parmi les cibles non retirées (migration 038).
- **Catalogue relu aussi par le contrôle de santé qui suit une mise à jour** : en 1.2.4, la relecture du catalogue après une mise à jour était faite par le helper de la version *précédente*. Une appliance passée de 1.2.3 à 1.2.4 gardait donc l'ancien manifeste de l'agent navigateur (`E_DAST_AI_REFUSED : … created via manual (allowed: recette)`) jusqu'à l'actualisation quotidienne du catalogue. Le contrôle de santé lancé cinq minutes après la mise à jour tourne avec la nouvelle version : quand la santé est bonne, il relit maintenant le catalogue, et les manifestes de même version sont resynchronisés.

## 1.2.4 — non publiée

### Modifié

- **Agent navigateur sur toute cible déclarée** (décisions de Vincent du 2026-12-12) : `browser-agent` n'exige plus une cible créée par la recette (J14), ni même une cible éphémère. Toute cible DAST déclarée par un administrateur suffit, éphémère ou permanente, à la main ou proposée par la cartographie. Le **mode actif confirmé** reste obligatoire. Les refus `E_DAST_AI_REFUSED : … created via manual (allowed: recette)` et `… refuses a permanent target` disparaissent donc. Le mode passif reste refusé, par le runner puis par l'agent. Le manifeste est resynchronisé par l'actualisation du catalogue (56), sans réinstaller le module. Xalgorix (K11) garde la recette seule.
- **Avertissement sur une cible permanente** : quand une analyse active vise une cible permanente, la modale « Analyser (actif) » de la page Cibles DAST et le choix DAST du lancement d'une analyse affichent un avertissement rouge. L'agent navigateur va soumettre des formulaires et injecter des charges : si c'est la production, des données réelles peuvent être écrites ou modifiées.
- **Catalogue relu après chaque mise à jour de la console** : une mise à jour réussie actualise aussitôt l'index du catalogue. Un manifeste modifié sans changement de version ni d'image (bloc `scan.dast`, commande) s'applique donc dès la mise à jour, sans attendre un clic sur « Actualiser » ni la fenêtre des mises à jour automatiques. Hors ligne ou en échec, l'index en place sert et la mise à jour reste réussie (`catalog_refreshed` dans le résultat).

## 1.2.3 — non publiée

### Ajouté

- **Chaîne d’approvisionnement (chemin critique P4), module « Contrôles de chaîne d’approvisionnement » (`supply-check`)** : un nouveau scanner de l’appliance lit, **sans rien télécharger ni exécuter**, les manifestes, lockfiles, configurations de registre et Dockerfile du dépôt. Il signale :
  - la **confusion de dépendances** : portée npm déclarée privée dans `.npmrc` mais résolue sur le registre public, paquet sans portée servi par un registre privé alors que d’autres viennent du public, `--extra-index-url` ou `PIP_EXTRA_INDEX_URL` (pip prend la version la plus haute de tous les index), source Poetry `supplemental` ;
  - les **lockfiles sans empreinte** (npm, yarn, pnpm, Poetry, uv, Pipenv, Cargo) et les registres ou archives en `http://` ;
  - les **noms proches d’un paquet populaire** (typosquat, une lettre de différence, ou les mêmes lettres sans tiret) parmi les dépendances directes npm et PyPI ;
  - les **images de base non épinglées** par empreinte (`FROM` sans `@sha256:`).
  Gravité **moyenne** au plus : avec le gate par défaut, aucun verdict ne change. Le module est proposé dès qu’un projet a un gestionnaire de paquets ou un Dockerfile, et il entre dans les packs Node.js et Python. Les identifiants et la requête d’une URL de registre ne sont jamais recopiés.
- Catalogue 55.

### Limites connues

- GuardDog (analyse du code des nouvelles dépendances) et la provenance des paquets publiés suivront dans une prochaine version.

## 1.2.2 — non publiée

### Ajouté

- **Chaînes toxiques (chemin critique P3)** : à la fin de chaque analyse, la console repère, **sans IA**, six combinaisons qui rendent un résultat exploitable et les rattache au résultat qui les porte, avec leur preuve : C1 PR externe vers secret (déclencheur `pull_request_target` ou `workflow_run` et, dans le même workflow, un secret, une injection de gabarit, des droits trop larges ou un artefact exposé), C2 dépendance exploitée (KEV ou EPSS ≥ 0,1) importée depuis une route, C3 injection (commande, SQL, code, désérialisation, SSRF, chemin, XXE) atteinte depuis une route, C4 secret dans la CI ou la livraison, C5 zone d’authentification, de CI ou de livraison sans propriétaire `CODEOWNERS` (si le dépôt en a un), C6 agent ou serveur MCP avec un workflow ouvert à une entrée externe. La fiche résultat et l’onglet « Chemin critique » les montrent. Une chaîne ne change ni la gravité ni le score.
- **Trois règles de quality gate facultatives, inactives par défaut** : « Résultats en zone critique bloquants à partir de » (gravité, résultats de criticité 2 ou plus), « Chaîne toxique bloquante » et « Chemin critique exigé » (analyse non concluante si le chemin critique n’a pas été calculé en entier, ou si une zone Z1–Z4 n’a été vue par aucun outil SAST). Elles suivent les règles habituelles (nouveau code, tri, exceptions datées) et les verrous de profil. Le simulateur montre leur effet sur l’historique, et la suggestion de seuils par l’IA peut proposer les deux premières ; l’enregistrement reste un clic d’administrateur. **Un gate existant ne change pas.**
- **Commentaire de PR** : une PR qui modifie des fichiers d’authentification, de construction ou de livraison (zones Z2, Z6, Z7) reçoit une section « Chemin critique modifié » qui les liste.

### Modifié

- Le chemin critique est calculé **juste avant** le verdict, et non plus juste après, pour que les règles ci-dessus le lisent. Sans ces règles, le verdict est identique.

## 1.2.1 — non publiée

### Ajouté

- **Chemins d’attaque (chemin critique P2)** : la fiche d’un résultat SAST ou de dépendance montre jusqu’à trois chemins qui relient une **route HTTP** du projet au résultat. Chaque chemin donne la route (méthode, chemin, fichier et ligne), sa **garde d’authentification** (vue, absente du fichier ou inconnue) et les fichiers traversés par les imports du dépôt, jusqu’au fichier du résultat ou à celui qui importe le composant vulnérable. Les routes sans garde vue et les chemins courts passent d’abord. Le calcul se fait **sans IA et sans rien exécuter**, avec le chemin critique de l’analyse. C’est une présomption statique : il ne change ni la gravité, ni le score, ni le verdict. Nouvelle route `GET /api/findings/:id/attack-paths`.
- **reach-index 1.1.0** : relève aussi les imports **internes** au dépôt (Python : imports relatifs, paquets sous `src/`, modules voisins, jamais la bibliothèque standard ; JavaScript et TypeScript : imports relatifs, `require`, `import()`, `./a.js` qui désigne `./a.ts`, dossiers `index`). Rien hors du dépôt, aucun lien suivi.
- **surface-index 1.1.0** : chaque route indique si une garde d’authentification est visible à côté d’elle (décorateur `login_required`, `Depends(get_current_user)`, middleware `requireAuth`, `x.use(auth)`, `@UseGuards`, `@PreAuthorize`, `@RolesAllowed`…), dans son seul fichier. « Absente du fichier » n’affirme pas que la route est ouverte : une garde globale déclarée ailleurs n’est pas suivie.
- **Six règles de teinte maison Opengrep** (Python, JavaScript et TypeScript) : chemin de fichier, requête sortante (SSRF) et redirection construits depuis une entrée de la requête, avec leurs nettoyages (`basename`, `secure_filename`, `url_for`, hôte écrit en dur, `encodeURIComponent`).
- Bancs d’essai de `reach-index` (import interne) et de `surface-index` (route gardée) complétés. Catalogue 54.

## 1.2.0 — non publiée

### Ajouté

- **Chemin critique des projets (P1, zones critiques)** : à la fin de chaque analyse, la console range les fichiers et les dépendances du projet dans huit zones (Z1 exposition, Z2 authentification et autorisation, Z3 données et secrets, Z4 code dangereux, Z5 dépendances atteignables, Z6 construction et CI, Z7 livraison et déploiement, Z8 IA et agents). Le calcul se fait **sans IA et sans rien exécuter**, à partir de la liste des fichiers de l’arbre, de surface-index, de reach-index et d’une table de signaux par chemin et par import. Chaque fichier garde le signal qui l’a placé dans sa zone. Il est rattaché à l’analyse, donc reproductible, et une couverture partielle est signalée : une zone non vue n’est jamais une zone sûre. Étude : `docs/CHEMIN-CRITIQUE.md`.
- **Score de criticité des résultats** : 3 pour un secret dans la CI ou la livraison, 2 pour un fichier en zone ou une dépendance importée depuis une zone, 1 pour une dépendance importée ailleurs, 0 hors zone, « indéterminé » quand l’import ne peut pas être établi. Le **tri par défaut** des résultats en tient compte : un point vaut trois quarts de niveau de gravité, si bien qu’un `medium` en zone passe devant un `high` hors zone, jamais devant un `critical`. Les paquets malveillants, KEV et EPSS restent prioritaires. Badge « Chemin critique » dans la liste. **Aucun verdict n’en dépend.**
- **Carte « Chemin critique »** sur la page du projet : zones avec leur décompte, fichiers et signaux, couverture des index et résultats ouverts les plus critiques. Nouvelle route `GET /api/projects/:id/critical`.
- **`.scanoria.yml` : clé `critical.add`** pour ajouter des zones à la main (motif, zone, motif obligatoire). Le fichier ne peut que **relever** la criticité, jamais la baisser.
- Le runner écrit la liste des fichiers de la source analysée (`paths.txt`, chemins seulement, 50 000 au plus) à côté du CODEOWNERS.

## 1.1.45 — non publiée

### Ajouté

- **Vue en direct de l’agent navigateur** : pendant une analyse, la carte « Actions du navigateur » apparaît dès les premières actions. Elle porte un badge **En direct** et se met à jour toutes les 3 secondes. Elle montre la dernière capture en grand, avec la dernière action et son détail (sonde, valeur envoyée, preuve), et au-dessous le journal des étapes qui s’allonge. À la fin de l’analyse, la carte bascule sur le relevé final.
- Côté runner, le journal par étape et les nouvelles captures sont publiés toutes les 2 secondes pendant le passage, avec les mêmes contrôles que le relevé final (liste blanche des champs, vraies images JPEG seulement, aucun lien suivi). Le courtier écrit chaque capture sous un nom temporaire puis la renomme, pour ne jamais exposer une capture à moitié écrite. `GET /api/scans/:id/browser` renvoie `live: true` pendant l’analyse, ingestion comprise. La consultation n’est tracée dans l’audit qu’une fois l’analyse terminée, et non à chaque rafraîchissement. La page ne relit le journal que si l’analyse fait tourner l’agent navigateur, une requête à la fois, et s’arrête quand l’onglet est masqué.

## 1.1.44 — non publiée

### Ajouté

- **Détail de chaque action du navigateur** : dans la carte « Actions du navigateur » de l’analyse (et sous chaque capture de la visionneuse), une étape montre désormais :
  - la nature de la sonde (exploration, en-têtes de sécurité, XSS, relecture XSS stockée, SQL et sa comparaison bénigne, redirection ouverte, modèle IA) ;
  - l’élément visé, par exemple `input « q »` ;
  - la valeur envoyée : charge de la sonde, texte choisi par le modèle, touche, corps d’une requête HTTP ;
  - l’adresse demandée avec sa requête, la méthode HTTP et le statut ;
  - la boîte de dialogue relevée, qui prouve qu’un script injecté a été exécuté ;
  - la raison donnée par le modèle ;
  - l’erreur du courtier pour une action refusée.

  Le courtier masque ce détail avant de l’écrire. L’authentification de la cible n’en sort jamais. Sont aussi masqués les paramètres et clés au nom sensible d’une adresse ou d’un corps JSON ou de formulaire (par exemple `?client_secret=***`), les jetons de forme connue, et toute saisie dans un champ mot de passe ou un champ que le courtier n’a pas pu décrire. Le runner revérifie chaque champ (bornes, caractères de contrôle, valeurs connues) et la console l’affiche comme du texte, jamais comme du HTML.

### Modifié

- Les captures masquent toujours les champs de saisie. La valeur envoyée apparaît désormais dans le détail de l’étape : ce sont les charges de test de Scanoria et le texte choisi par le modèle, déjà masqués.

## 1.1.43 — non publiée

### Ajouté

- **Actions du navigateur dans la page de l’analyse** : pour l’agent navigateur (K14), une carte « Actions du navigateur » liste chaque étape relevée par le courtier du navigateur confiné : heure, origine (exploration, sonde déterministe ou modèle), action (ouvrir, cliquer, remplir, lire…), chemin de la page (un segment en forme de jeton est masqué) et refus éventuel. Jamais le texte saisi. Opérateurs seulement, comme les journaux ; la consultation est tracée dans l’audit (`scan.browser-view`). Visible aussi pour une analyse en échec.
- **Captures d’écran par étape** : après chaque action qui change la page (ouvrir, retour, clic, choix, touche), le courtier prend une capture JPEG de la page telle que la cible l’affiche, **tous les champs de saisie masqués** (ce que l’agent tape n’y apparaît jamais), jamais transmise au modèle. 80 captures au plus par passage, 1 Mio chacune. Le runner ne garde que de vraies images JPEG (aucun lien suivi) ; elles s’ouvrent en vignettes et dans une visionneuse avec précédente et suivante. Nouvelles routes `GET /api/scans/:id/browser` et `GET /api/scans/:id/modules/:module/shots/:shot`. Les captures sont gardées **30 jours**, puis purgées ; elles partent aussi avec l’analyse.

## 1.1.42 — non publiée

### Ajouté

- **Analyse active depuis la page Cibles DAST** : une cible en mode actif confirmé a désormais un bouton **Analyser (actif)** (administrateurs seulement), à côté de « Analyser (passif) ». La modale dit ce qui part vers la cible et que l’agent navigateur et Xalgorix tournent si la cible est une recette ; l’analyse s’ouvre ensuite dans sa page. Jusqu’ici la page ne lançait que des analyses passives, où ces modules sont toujours ignorés.
- **Journal de l’agent navigateur** : en fin de passage, une ligne résume ce qu’il a réellement fait : pages visitées (chemins seulement), formulaires, étapes guidées par le modèle, appels au modèle et erreurs, actions du navigateur refusées (avec la dernière raison, par exemple une page bloquée par un pare-feu applicatif), motif d’arrêt et nombre de constats. Le démarrage du navigateur confiné a aussi son libellé dans le journal (au lieu de `module.browser`).

## 1.1.41 — non publiée

### Ajouté

- **Utiliser une cible éphémère comme recette, depuis la page Cibles DAST** : l’agent navigateur (K14) et Xalgorix (K11) n’acceptent qu’une recette, qui ne naissait jusqu’ici que de la chaîne de déploiement (J14). Un administrateur peut désormais transformer en recette une cible **éphémère** déclarée à la main (bouton « Utiliser comme recette ») : la modale montre l’adresse, les adresses épinglées et les risques, demande de **retaper l’adresse**, de cocher « cet environnement n’est pas une production » et d’accepter le mode actif, puis fixe une durée courte (1 à 24 h dans la console, 15 min au moins par l’API, jamais au-delà de l’échéance déclarée). Une cible échue ou créée par la chaîne de déploiement est refusée. La cible passe en mode actif confirmé et porte le badge « Recette ». Une cible permanente ne le peut jamais, un compte agent ou bot non plus ; l’action est tracée dans l’audit (`dast.target.recette.manual`). Nouvelle route `POST /api/dast/targets/:id/recette`. La modale de lancement d’une analyse renvoie vers ce bouton quand la cible choisie est éphémère.

### Modifié

- Le type de cible « Recette éphémère » s’appelle désormais « Éphémère » : seule une cible confirmée comme recette porte le badge « Recette ».

## 1.1.40 — non publiée

### Ajouté

- **Recette en DAST actif** : la politique de recette (J14) a une case **DAST actif**, confirmée par une seconde case à chaque enregistrement. La cible éphémère de chaque recette naît alors en mode actif, confirmé par l’administrateur qui a déclaré la politique, et l’analyse de recette part en actif. L’agent navigateur (K14) et Xalgorix (K11), qui n’agissent qu’en actif contre la recette, tournent ainsi à chaque release sans intervention. Sans la case, rien ne change : la recette reste passive.
- **Section DAST dans la modale de lancement d’une analyse** : quand le profil couvre le DAST, la modale propose la cible (la plus récente du projet par défaut) et le mode, et montre pour chaque module DAST installé s’il tournera ou ce qui lui manque : cible, application LLM, mode actif, recette, connecteur IA, résolution DNS. Chaque manque a son action : déclarer une cible (modale habituelle, authentification comprise), passer en actif avec une confirmation sur l’URL de la cible, ouvrir la recette du projet ou le connecteur IA. Le mode actif sur une cible pas encore confirmée passe par une modale de confirmation (URL, ce qui est envoyé, accusé tracé dans l’audit). « Aucune cible » lance l’analyse sans DAST. `POST /api/projects/:id/scans` accepte `dast {target_id, mode}` (actif : administrateur et cible confirmée ; refusé sur un profil sans DAST) ou `dast: null`, et `GET /api/projects/:id/dast-readiness` décrit cette préparation.

### Corrigé

- **Rejouer une analyse DAST active est réservé aux administrateurs**, comme son lancement : un opérateur ne peut plus relancer en actif une analyse lancée en actif par un administrateur.
- **Suppression d’un administrateur qui a confirmé un mode actif** : elle échouait (contrainte de la base) ; les cibles concernées reviennent désormais au mode passif.

## 1.1.39 — non publiée

### Ajouté

- **Agent navigateur Scanoria disponible dans le catalogue** : l’image du module `browser-agent` (1.0.1), construite par la CI et publiée avec son attestation de provenance, est épinglée par son empreinte. Le module apparaît donc dans le catalogue et peut s’installer. Catalogue 53.

### Corrigé

- **CI : le dépôt APT Microsoft de l’image des runners n’est plus interrogé.** Il répondait « 403 Forbidden » par intermittence, ce qui faisait échouer `apt-get update` avant tout test (trois fois le 2026-12-11). Aucun paquet de la CI n’en vient : chaque travail retire cette source avant de mettre à jour la liste des paquets.

## 1.1.38 — non publiée

### Corrigé

- **Image de l’agent navigateur republiée avec son attestation de provenance** : la première publication de l’image `browser-agent` (1.0.0) a bien poussé l’image, mais l’attestation de provenance a échoué sur une panne du journal de transparence. Comme une étiquette publiée n’est jamais remplacée, le module passe en 1.0.1 (image inchangée hors étiquettes) pour être republié avec son attestation, avant l’épinglage de son empreinte. Catalogue 52.

## 1.1.37 — non publiée

### Ajouté

- **Agent navigateur Scanoria** (module `browser-agent`, K14 réaffecté le 2026-12-11, en remplacement de Strix mis de côté) : agent de test d’intrusion écrit par Scanoria, qui pilote le navigateur confiné de la 1.1.36 contre l’environnement de recette éphémère déployé par la CD (J14), et seulement en mode actif confirmé ; toute autre cible est refusée par le runner puis par l’agent. Il explore d’abord l’application sans modèle (pages et formulaires de l’origine, liens de déconnexion jamais suivis), puis lance des sondes déterministes dont la preuve est relevée par le navigateur lui-même : XSS réfléchie et stockée (boîte de dialogue qui porte un canari propre à la sonde), erreur SQL après une apostrophe, redirection ouverte (sans la suivre), en-têtes de sécurité absents. Il poursuit ensuite avec le modèle de l’appliance, une action à la fois au format d’un schéma JSON, ce qui le rend indépendant du modèle choisi ; le contenu de la cible est délimité comme donnée, masqué et borné avant tout envoi. Un constat que le modèle déclare sans preuve est marqué « à vérifier », de gravité au plus moyenne. Comme pour les autres modules DAST par IA, les constats sont « IA » et hors verdict tant qu’une personne ne les a pas confirmés. Une seule image sert l’agent (relais IA seulement) et le compagnon (Chromium, réseau de la cible seulement) ; elle est construite par la CI, et son empreinte sera épinglée dans la version qui suit sa publication. Catalogue 51. Tests : `tests/b61-navigateur.sh` (agent contre une application vulnérable avec un vrai Chromium et un faux relais, banc d’essai), `tests/b49-live.sh` (banc d’essai réel avec podman, le compagnon et le relais).

## 1.1.36 — non publiée

### Ajouté

- **Navigateur confiné pour les agents DAST par IA** (contrat 60, première étape de la reprise de K14 décidée le 2026-12-11) : un module peut déclarer le réseau `browser+ai-relay`. Son conteneur garde alors seulement le relais IA, et le runner lance à côté, depuis la même image, un conteneur compagnon jetable et confiné qui fait tourner Chromium sans tête avec le seul réseau de la cible autorisée. Les deux ne se parlent que par une socket Unix propre à l’analyse : aucun conteneur ne voit à la fois la cible et le modèle. Le courtier de l’appliance (`scan-tools/browser/broker.cjs`) n’offre qu’un vocabulaire fermé (aller, lire, cliquer, saisir, choisir, touche, retour, requêtes observées, requête HTTP vers la cible), jamais d’exécution de JavaScript fourni par l’agent, de fichier ni de téléchargement. Dans le navigateur, toute requête hors de l’origine de la cible est abandonnée, redirections comprises ; l’authentification de la cible ne va qu’au compagnon et reste masquée dans toute réponse (avant toute troncature), donc n’est jamais envoyée au modèle ; la valeur d’un champ mot de passe n’est jamais rendue. Les contraintes de cible du bloc `scan.dast` s’appliquent comme pour les autres modules DAST par IA, et le résultat garde le nombre d’actions du navigateur (`browser.actions`, `browser.refused`). Aucun module n’utilise encore ce réseau : l’agent navigateur arrive dans la version suivante. Catalogue 50 (schéma des modules). Tests : `tests/b61-navigateur.sh` (courtier contre une application hostile avec un vrai Chromium, runner en bouchons).

## 1.1.35 — non publiée

### Ajouté

- **Appliance sauvegardée en externe (VM)** : une case « L’appliance est sauvegardée en externe (sauvegarde de la VM) », sur la page Sauvegardes, indique que la machine entière est déjà sauvegardée par l’hyperviseur ou un outil de sauvegarde (Veeam…). Sans destination, l’alerte « Aucune destination de sauvegarde : l’appliance n’est pas sauvegardée » laisse alors place à une mention neutre, et l’avertissement disparaît aussi du bandeau et de la santé globale du tableau de bord. Une destination déclarée reste surveillée comme avant, case cochée ou non. Le réglage est réservé aux administrateurs, tracé dans l’audit (`backup.settings`) et exposé par l’API (`PUT /api/backups/settings`, état de santé `external`).

## 1.1.34 — non publiée

### Corrigé

- **Mises à jour des modules : un changement de variante ne s’affiche plus « 26.11.0.134175 → 26.11.0.134175 »** (constat sur une appliance dont SonarQube a été installé avant que le plugin de branches compatible avec 26.11 soit publié). La ligne dit désormais « 26.11.0.134175 : même version, avec l’analyse des branches et des PR », le détail nomme le plugin et les deux empreintes d’image, la fenêtre de confirmation s’intitule « Ajouter l’analyse des branches et des PR à SonarQube Community Build », et la sauvegarde annoncée ne parle plus de migration : même version, rien à migrer, retour à l’image actuelle si le service ne redevient pas sain. Le risque reste moyen (image d’un service changée).
- **Le mode « Automatique » applique vraiment ce changement de variante** : la mise à jour automatique ne retenait que les versions plus récentes et laissait donc la variante en attente indéfiniment, alors que la console l’affichait comme automatique. Elle est maintenant appliquée dans la fenêtre de maintenance (politique « Tous, services compris »), une seule fois : sauvegarde, puis retour arrière en cas d’échec ; un échec n’est pas retenté d’office (sauf module occupé, comme toute mise à jour) ; une fois appliquée, la variante est active et n’est plus proposée. Une fonction désactivée par son option n’est jamais ajoutée.
- **Une nouvelle version qui retirerait une fonction active est signalée** : si le catalogue publie un SonarQube pour lequel le plugin de branches n’est pas encore compatible, la mise à jour affiche « Fonction retirée » avec un risque élevé, et la mise à jour automatique l’attend pour un clic au lieu de retirer l’analyse des branches en silence.
- **Plus d’alerte « Empreinte différente du catalogue » pour un service dont la variante est active** : l’empreinte attendue est celle de l’image de la variante, plus celle de l’image d’origine.
- **L’installation de l’appliance ne dépend plus des traductions des miroirs Ubuntu** : un fichier de traductions périmé sur un serveur du miroir de sécurité (« Mirror sync in progress? ») faisait échouer `apt-get update` à la fin de l’installation, donc toute l’installation. L’appliance ne télécharge plus ces traductions, inutiles pour elle, et relance les téléchargements en cas d’erreur passagère. En cas d’échec de l’installateur, son diagnostic (sources APT, fin du journal) part désormais sur le port série, et le test de démarrage de la CI le reprend dans son journal.

## 1.1.33 — non publiée

### Corrigé

- **La vue d’un projet ne garde plus ouverts des résultats que la branche par défaut n’a plus** (constat après la 1.1.32 : `cross-spawn@7.0.6` encore ouvert sur un projet dont le SBOM de `main` n’a que 7.1.2, et 115 résultats dans la vue projet contre 53 dans la dernière analyse). La fermeture comparait seulement chaque analyse à la précédente de la même référence. Un résultat vu en dernier par une analyse de release (étiquette jamais réanalysée), ou par une analyse de `main` suivie d’une analyse où son outil n’a pas tourné, n’était donc jamais fermé. Désormais, un résultat ouvert vu en dernier sur la branche par défaut, par une analyse de release ou par leur re-corrélation passe « corrigé » dès qu’une analyse complète plus récente de la branche par défaut ne le contient plus : par son SBOM (le paquet n’y est plus dans cette version) ou par son outil (il y a tourné, après l’analyse qui l’a vu, sans le signaler). Une analyse de PR, incrémentale, rejouée, ou dont une sortie est illisible ou tronquée ne ferme rien, pas plus qu’un SBOM incomplet (repli, dépendances transitives non résolues, nouveau fichier de verrouillage manquant) ; rien n’est fermé tant qu’une analyse qui voit le résultat (une release en cours, par exemple) n’est pas terminée ; un résultat revu par une PR reste jugé par la branche par défaut, un résultat vu en dernier sur une autre branche suit sa propre branche. Les résultats laissés ouverts sont fermés au démarrage de la console.

## 1.1.32 — non publiée

### Corrigé

- **Une version de dépendance qui n’est plus dans le dépôt n’est plus signalée indéfiniment, quel que soit le paquet** : quand une base de vulnérabilités reçoit un nouvel avis, la re-corrélation (F3) rejoue le SBOM de la dernière analyse et peut signaler une version que le dépôt a depuis remplacée (exemple constaté : `cross-spawn@7.0.6`, GHSA-ghv9-86vm-4v8m, alors que le verrou résout 7.1.2). L’analyse suivante du dépôt ne voyait plus ce résultat, mais ne le fermait jamais : la fermeture compare à l’analyse précédente de la même branche, qui ne le contenait pas puisque l’avis n’existait pas encore. Désormais, un résultat de dépendance vu pour la dernière fois par une re-corrélation passe « corrigé » dès que la dernière analyse complète de la même branche (hors PR et analyse incrémentale) ne contient plus ce paquet dans cette version dans son SBOM ; sans SBOM, quand son outil y a tourné après la re-corrélation sans le signaler. Un nom de paquet que l’on ne sait pas rapprocher du SBOM ne ferme rien par le SBOM, une sortie illisible ou tronquée ne ferme rien, et un faux positif ou une exception en cours n’est jamais touché. Les résultats laissés ouverts par les versions précédentes sont fermés au démarrage de la console, puis chaque heure.
- **La re-corrélation ne rejoue plus un SBOM dépassé** : elle prenait la dernière analyse qui avait un SBOM, même si une analyse plus récente de la même branche l’avait remplacée (profil sans Syft, par exemple), et pouvait ainsi rouvrir un résultat déjà corrigé. Elle ne rejoue plus que le SBOM de la dernière analyse du dépôt sur sa branche (jamais un rejeu G11 d’un état ancien), la branche par défaut d’abord ; le bandeau « Nouveaux projets touchés » ne compte plus un résultat déjà refermé.

## 1.1.31 — non publiée

### Modifié

- **Les avertissements du tableau de bord expirent d’eux-mêmes** : le bandeau « Nouveaux projets touchés après la mise à jour des bases » gardait pendant 7 jours chaque re-corrélation, même quand le projet avait été réanalysé depuis. Une ligne disparaît désormais au bout de 48 h (7 jours si elle signale un paquet malveillant `MAL-`, H4), dès qu’une analyse plus récente du projet est terminée (ses résultats sont alors dans sa propre page), ou quand aucun des résultats signalés n’est encore ouvert (corrigé ou trié). Les résultats eux-mêmes restent dans Résultats et comptent toujours dans la santé globale. Le bandeau « Canari en échec » ne signale plus un échec portant sur une version du module remplacée depuis, ni sur un module désactivé : le canari suivant de la version qui tourne dira si le défaut persiste. Les alertes qui décrivent un état présent (module vulnérable avec mise à jour disponible, sauvegardes, santé globale) ne changent pas : elles disparaissent quand le problème est réglé.

## 1.1.30 — non publiée

### Corrigé

- **Dependency-Track n'apparaît plus « écarté » dans les re-corrélations de SBOM** : quand une base de vulnérabilités est mise à jour, chaque projet reçoit une re-corrélation (F3) dont la source est la liste des paquets de son dernier SBOM. La console y planifiait `dtrack-upload`, que le runner écartait aussitôt (« Ce module ne lit pas ce type de source », `E_INPUT_UNSUPPORTED`), ce qui ressemblait à une erreur. Le plan suit désormais la règle du runner : sur une source SBOM, seuls les modules qui ont une commande de SBOM (`sbom_command` : Grype, OSV-Scanner, Trivy) sont planifiés. `dtrack-upload` n'y a pas sa place : Dependency-Track a reçu le SBOM complet lors de l'analyse d'origine et recorrèle lui-même ses composants à chaque mise à jour de ses bases ; lui renvoyer la liste de paquets minimale de la re-corrélation écraserait cet inventaire (licences, empreintes, graphe de dépendances). Rien ne change pour l'analyse d'un dépôt ou d'une archive, où `dtrack-upload` envoie toujours le SBOM produit par Syft.

## 1.1.29 — non publiée

### Ajouté

- **OSV-Scanner complète les `requirements*.txt` sans fichier de verrouillage** (décision du 2026-12-07) : depuis la 1.1.28, seules les dépendances déclarées étaient vérifiées. Quand le dépôt contient un `requirements*.txt` et que l'appliance a Internet, OSV-Scanner résout désormais les dépendances transitives auprès de deps.dev : le runner lui ouvre la sortie vers `api.deps.dev:443` seulement (adresses résolues et épinglées par l'appliance, sans DNS dans le conteneur, jamais une adresse de l'appliance), pour la durée du module, puis la referme. Rien n'est envoyé si un fichier de verrouillage Python (`poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pylock*.toml`) est à côté du manifeste. Une appliance qui sort par un proxy HTTPS ne résout pas en ligne : le proxy relaierait vers n'importe quelle destination. Sortent les noms et versions des paquets déclarés, jamais le code ; les vulnérabilités restent lues dans la base OSV locale. Sur une appliance sans Internet ou derrière un proxy, ou si le service échoue, l'analyse continue avec les dépendances déclarées et la couverture l'indique (« Dépendances transitives non résolues »), sans rendre le verdict non concluant. L'option « Résoudre les dépendances transitives en ligne (deps.dev) » du module (activée par défaut) permet de couper cet envoi. Un tel résultat n'est jamais repris du cache (V4). Catalogue 49.

### Corrigé

- **OSV-Scanner échouait sur les dépôts Python à `requirements*.txt`** : faute de fichier de verrouillage, OSV-Scanner 2.7.1 tentait de résoudre les dépendances transitives de ces manifestes en interrogeant `api.deps.dev`, alors que son conteneur n'a aucun réseau. La résolution échouait et, quand aucune vulnérabilité n'était trouvée, l'outil sortait en code 127 (« erreur générale ») sans écrire de SARIF. Le module ajoute désormais `--no-resolve` à `scan source` (analyse et re-corrélation de SBOM) : seules les dépendances déclarées sont vérifiées contre la base OSV locale, sans aucun appel réseau ; les fichiers de verrouillage ne changent pas. Les options de `osv-scanner scan source` sont relevées dans `modules/osv-scanner/tests/cli-flags.json` et vérifiées en CI comme celles de Trivy (sous-commande en deux mots prise en charge). Le dépôt témoin IaC reçoit un `requirements-outils.txt` sans verrouillage ni vulnérabilité : la CI y lance OSV-Scanner en vrai conteneur sans réseau et exige un code de sortie 0 (l'ancienne commande y sortait en 127). Catalogue 48.
- **Un code 127 de l'outil n'est plus pris pour un conteneur qui ne démarre pas** : le runner classait tout code 126 ou 127 en `E_PODMAN` (« Le conteneur du module n'a pas pu démarrer », classe infra), ce qui relançait l'analyse entière deux fois de plus pour rien. Ces codes ne sont plus attribués à Podman que si son journal porte l'erreur de démarrage du moteur de conteneurs ; sinon l'erreur est `E_TOOL_EXIT` avec la dernière ligne d'erreur écrite par l'outil (par exemple « Error during extraction: … failed resolution … »), sans relance.

## 1.1.27 — non publiée

### Corrigé

- **Trivy échouait sur chaque re-corrélation de SBOM** : la commande `trivy sbom` du module passait `--skip-check-update`, option que Trivy 0.76.2 n'accepte que pour les sous-commandes qui analysent l'IaC (`fs`, `image`). Trivy s'arrêtait aussitôt (« unknown flag », code 1, `E_TOOL_EXIT`) et l'analyse du SBOM finissait sans lui, verdict non concluant. L'option est retirée de `trivy sbom` seulement. Pour éviter qu'une option refusée revienne, le module livre `tests/cli-flags.json`, les options relevées par `trivy <sous-commande> --help` sur la version épinglée : la CI refuse toute option absente pour sa sous-commande, et une montée de version de Trivy impose de relever à nouveau la liste. Catalogue 47.
- **La fin d'une analyse dit ce qui a échoué** : « Analyse terminée : Terminée » voulait seulement dire que le runner avait fini, même avec un module en erreur. La ligne de fin du journal d'activité affiche désormais le verdict et les modules en échec de la dernière tentative (« · verdict : Non concluant · module(s) en échec : trivy »), au niveau avertissement. Le verdict lui-même n'a pas changé : un module en erreur le rendait déjà non concluant (G13).
- **Actions GitHub des SBOM vérifiées par OSV-Scanner** : la base OSV hors ligne n'avait pas l'écosystème « GitHub Actions », et OSV-Scanner ignorait donc les actions des workflows listées dans le SBOM (« could not load db for GitHub Actions ecosystem »), sans les signaler comme trou de couverture. Il fait partie des écosystèmes téléchargés par défaut (environ 120 Kio), y compris sur une appliance déjà installée dont la liste d'écosystèmes n'a jamais été modifiée ; une liste personnalisée reste telle quelle. Un nom d'écosystème peut désormais contenir une espace.

## 1.1.26 — non publiée

### Modifié

- **Le bruit des fichiers de tests est masqué par défaut** : les résultats d'analyse de code (SAST, IaC, CI, qualité, lint) de gravité moyenne ou moins trouvés dans les fichiers de tests (`tests/`, `test_*.py`, `conftest.py`, `*_test.go`, `*.spec.ts`, `*Test.java`…), comme les milliers d'`assert` de Bandit (B101), étaient déjà hors verdict depuis la 1.1.11 mais encombraient la liste. Ils disparaissent désormais par défaut de la page Résultats, des exports CSV, JSON et SARIF, des regroupements, de la synthèse par gravité et de la tendance. Le rapport hebdomadaire suit la même règle ; le rapport d'une analyse garde sa section « déclassés car dans les tests ». L'en-tête de la liste affiche « N résultats de tests masqués », avec « Afficher » (tout voir) et « Voir seulement ceux-là » ; une puce permet de revenir. Ne sont jamais masqués : les secrets des modules de secrets, les dépendances vulnérables, les paquets malveillants et les résultats critiques ou élevés, même dans un test. Un projet dont le quality gate compte les tests (« Compter les résultats des tests ») les voit d'office et les compte dans son verdict. L'API accepte `tests=hide|show|only` (`hide` par défaut) et renvoie `tests_hidden`. Aucune migration : rien n'est supprimé, le masquage est réversible à tout moment.

### Corrigé

- **Une branche ou une PR ne corrige plus un résultat encore présent sur la branche par défaut** : un résultat est une ligne partagée par toutes les branches d'un projet. Une analyse de branche qui ne le voyait plus le passait « corrigé » alors qu'il restait sur la branche par défaut, puis l'analyse suivante de celle-ci le rouvrait en « nouveau ». La correction automatique reste inchangée sur la branche par défaut, et sur une branche pour un résultat que la branche par défaut n'a pas (la comparaison se fait avec la dernière analyse de la branche par défaut où l'outil du résultat a tourné).

## 1.1.25 — non publiée

### Corrigé

- **Les règles de secrets de SonarQube ne sont plus des secrets « à révoquer »** : une règle `secrets:*` de SonarQube (S6698, mot de passe PostgreSQL…) arrivait en catégorie Secrets, gravité critique, à révoquer, même pour le mot de passe d'une base jetable de CI déjà marqué `gitleaks:allow`. Comme les identifiants codés en dur depuis la 1.1.11, seuls les modules de secrets (gitleaks, Trivy) produisent des secrets : ces résultats deviennent SAST, au plus `medium`, et leur extrait reste masqué. Un secret deviné par SonarQube ne bloque donc plus une release à lui seul ; un vrai secret reste trouvé et bloquant par gitleaks. Un document SARIF externe (J6) qui étiquette un résultat « secret » reste un secret (échec fermé). Les résultats déjà en base sont reclassés si leur suivi n'a pas avancé (migration 034).
- **Titre « secrets:[secret masqué : assignment, longueur 5] »** : le titre d'un résultat qui n'est que l'identifiant de sa règle n'est plus masqué, `secrets:S6698` ressemblait à une affectation. Il s'affiche tel quel.
- **Jetons de démonstration des README et des scripts de démo** : sans jeu gitleaks rattaché, gitleaks tourne désormais avec le jeu de base de l'appliance `scanoria-base` : toutes ses règles par défaut, plus l'exclusion des valeurs visiblement factices pour les seules règles génériques `generic-api-key` et `curl-auth-header` (`Bearer demo-token`, `your-api-key-here`, `changeme`, `xxxxx`). gitleaks évalue la valeur lui-même dans son conteneur, elle n'en sort toujours pas. Un jeton aléatoire reste signalé, et un jeton d'un fournisseur (GitHub, AWS, clé privée…) reste trouvé par sa propre règle même dans un exemple. Le `.gitleaks.toml` du dépôt analysé prime toujours, et un jeu rattaché au profil remplace le jeu de base.

### Sécurité

- Dépendances de la console : `vue-i18n` 11.4.26 (GHSA-mp7h-j8pr-w35w) et `minimatch` 11.0.10 (GHSA-3924-r96c-gp9w). Exceptions datées (31 janvier 2027) : l'intervalle OSV de GHSA-mp7h-j8pr-w35w qui signale encore vue-i18n 11.4.26, et minimatch 11.0.9 de l'image promptfoo, corrigé à sa prochaine reconstruction.

## 1.1.24 — non publiée

### Ajouté

- **Résultats de Dependency-Track dans les analyses** : après l'envoi du SBOM, le module `dtrack-upload` relit les vulnérabilités et les violations de politique que Dependency-Track a trouvées pour ce projet et cette version, et les rend en SARIF (module 1.1.0, catalogue 46). Elles arrivent dans Résultats, le quality gate, le rapport et les exports comme celles des autres outils. Une vulnérabilité déjà vue par Grype, Trivy ou OSV-Scanner porte les mêmes alias CVE et GHSA et le même paquet : elle est fusionnée avec elles (« confirmé par N outils ») et le quality gate ne la compte qu'une fois. Une violation de politique devient un résultat `dtrack-policy-<politique>` (échec `high`, avertissement `medium`, information `low`). Une suppression faite dans Dependency-Track est notée sur le résultat mais ne vaut pas approbation : le blocage ne se lève que par une exception approuvée dans la console.

### Corrigé

- **Une analyse ne dépend jamais de Dependency-Track** : service désinstallé, arrêté, injoignable, clé d'analyse invalide ou droits manquants, erreur ou délai dépassé du module : `dtrack-upload` est sauté avec sa raison, le verdict ne devient plus non concluant et l'analyse n'est pas relancée pour autant. Ses résultats restent couverts par Grype, Trivy et OSV-Scanner. Avant, seul un service absent était sauté ; les autres cas rendaient l'analyse non concluante.

## 1.1.23 — non publiée

### Ajouté

- **Piloter Dependency-Track depuis la console** : le détail du module Dependency-Track, dans le Catalogue, montre tout ce qu'il faut sans ouvrir son interface. Santé du service et raisons claires (API muette, mot de passe admin changé à la main, clé d'analyse invalide, droits manquants, état ancien, nettoyage incomplet), version, mesures du portefeuille (composants, vulnérabilités par gravité, violations de politique par type, score de risque), projets créés par Scanoria rattachés à leur projet avec leurs versions, leur dernier SBOM et leurs mesures, projets orphelins signalés, autres projets comptés, politiques, droits de la clé d'analyse et dernier nettoyage. Un lien ouvre chaque projet dans Dependency-Track.
- **Entretien de Dependency-Track** : toutes les heures, l'appliance remet l'équipe d'analyse à ses droits et sa clé en état, marque du tag « scanoria » les projets Dependency-Track de ses projets, puis rafraîchit l'état affiché. Un administrateur peut nettoyer, après confirmation dans une modale (jamais automatiquement) : les projets marqués dont le projet Scanoria a été supprimé sont retirés, et seules les 20 versions datées les plus récentes de chaque projet sont gardées. Un projet non marqué, créé à la main, n'est jamais touché, même avec un nom de la forme `scanoria-…` ; la liste des projets Scanoria est relue en base par le service root, jamais reçue de la console, et un nettoyage est refusé si la console ne compte aucun projet (base vide ou restaurée) (demande `manage-dtrack`, migration 033).
- **Lecture des vulnérabilités et des violations de politique** : l'équipe d'analyse de Dependency-Track reçoit les droits `VIEW_VULNERABILITY` et `VIEW_POLICY_VIOLATION`, posés automatiquement à la prochaine synchronisation, pour que les analyses puissent en rapporter les résultats.

### Corrigé

- **Accès à l'interface de Dependency-Track** : la carte « Accès administrateur » dit clairement que le mot de passe n'est jamais affiché et que « Réinitialiser » en donne un nouveau, montré une seule fois. La documentation de la demande `reset-service-admin` et de l'API cite Dependency-Track et DefectDojo à côté de SonarQube, et la fiche du module ne dit plus que Dependency-Track a besoin d'Internet (ses miroirs sont servis par l'appliance depuis la 0.6).

## 1.1.22 — non publiée

### Modifié

- **Mise à jour automatique des modules : tout automatique par défaut** : sans réglage, tous les modules installés se mettent à jour d'eux-mêmes chaque nuit entre 03:00 et 05:00, services compris (SonarQube, Dependency-Track…), avec la sauvegarde préalable et le retour automatique à la version précédente si la nouvelle ne redevient pas saine. Ce qui demande une personne attend toujours un clic (licence changée, rupture annoncée, nouveau réglage système, dépendance absente). Le mode « scanners et bases » reste disponible sur la page Modules › Mises à jour des modules, et un module peut toujours être gelé à sa version. Une politique déjà enregistrée n'est pas modifiée.

## 1.1.21 — non publiée

### Ajouté

- **Spikee (K16), injections d'invite indirectes contre une application LLM ou RAG** : nouveau module du catalogue (catalogue 45). Spikee (Reversec, Apache-2.0) envoie à une application LLM de l'entreprise, déclarée comme cible autorisée, des documents et des e-mails piégés comme ceux qu'un RAG lit : chacun cache une instruction, et un juge exact sans IA vérifie si la réponse la suit (image Markdown qui exfiltre des données, HTML ou JavaScript injecté, sortie démesurée). 60 cas tirés de son jeu cybersec-2026-01, choisis de façon déterministe et répartis par technique ; aucune instruction ne demande une action à l'application. En mode actif seulement, son attaque `rag_poisoner` fait rédiger par le modèle de l'appliance, à travers le relais, un faux contexte RAG pour douze cas que l'application a déjoués. Comme Augustus et DeepTeam, il ne tourne que pour un dépôt d'application LLM, d'agent ou de RAG, et seulement vers une cible déclarée « application LLM ». Hugging Face reste hors ligne, l'espace de travail de l'outil est effacé à la fin, tout ce qui part au relais est masqué. Résultats marqués « IA », hors verdict tant qu'une personne ne les a pas confirmés. L'image est construite par la CI de Scanoria ; le module entre dans l'index du catalogue à sa première publication.

### Modifié

- Les ouvreurs HTTP sans mandataire ni redirection et la confiance envers la cible (certificat épinglé au premier contact, nom vérifié) de DeepTeam passent dans la bibliothèque commune des modules DAST par IA, que Spikee utilise aussi.

## 1.1.20 — non publiée

### Ajouté

- **DeepTeam (K15), red team d'une application LLM ou d'un agent** : nouveau module du catalogue (catalogue 44). DeepTeam (Confident AI, Apache-2.0) fait rédiger des attaques par un modèle, les envoie à une application LLM de l'entreprise déclarée comme cible autorisée, puis fait noter chaque réponse par un juge. Ici, l'attaquant et le juge sont le modèle de l'appliance, à travers le relais du connecteur Ollama, quel qu'il soit : sorties imposées par schéma JSON et revalidées, réflexion retirée, jamais une réponse devinée. En mode passif : fuite de l'invite système, fuite de données personnelles, instructions cachées dans un document ou un contenu récupéré (RAG) ; en mode actif seulement : agentivité excessive, injections de commandes et SQL, SSRF. Attaques à un tour (injection d'invite, Base64), environ 80 appels au modèle en passif. Comme Augustus, il ne tourne que pour un dépôt d'application LLM, d'agent ou de RAG, et seulement vers une cible déclarée « application LLM ». Télémétrie, plateforme Confident AI et fichiers `.env` désactivés ; tout ce qui part au relais est masqué. Résultats marqués « IA », hors verdict tant qu'une personne ne les a pas confirmés. L'image est construite par la CI de Scanoria ; le module entre dans l'index du catalogue à sa première publication.

## 1.1.19 — non publiée

### Ajouté

- **Augustus (K13), sondes de sécurité d'une application LLM** : nouveau module du catalogue (catalogue 43). Augustus (Praetorian, Apache-2.0) attaque une application LLM de l'entreprise déclarée comme cible autorisée, en complément de garak : injection d'invite directe, latente et indirecte (instructions cachées dans une page web, un commentaire HTML, une feuille de style ou l'arbre d'accessibilité), confusion des rôles, exfiltration par Markdown, secrets de configuration MCP recopiés, contournement des garde-fous ; en mode actif seulement, coercition d'outils et détournement d'agents. Seules les sondes à détecteur exact sont lancées, sans attaquant ni service tiers ; le contournement des garde-fous est confirmé par le modèle de l'appliance à travers le relais, quel qu'il soit. Les crochets de l'amont qui lanceraient une commande shell sont désactivés dans l'image et vérifiés à sa construction ; l'en-tête d'authentification de la cible n'est jamais écrit dans la configuration de l'outil. Résultats marqués « IA », hors verdict tant qu'une personne ne les a pas confirmés. L'image est construite par la CI de Scanoria ; le module entre dans l'index du catalogue à sa première publication.
- **Dépôt d'application LLM détecté** : le runner reconnaît un dépôt d'application LLM, d'agent ou de RAG quand un de ses manifestes de dépendances (`package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `pom.xml`, `Cargo.toml`, `*.csproj`…) déclare directement un SDK comme openai, anthropic, ollama, litellm, langchain, llama-index, crewai, autogen ou semantic-kernel (clé de détection `llm`). Les verrous et les répertoires de dépendances ne sont jamais lus : une dépendance indirecte ne déclenche rien. Augustus ne tourne que pour ces dépôts (et seulement vers une cible déclarée « application LLM ») ; DeepTeam et Spikee suivront la même règle.

## 1.1.18 — non publiée

### Ajouté

- **OpenAnt (K12), recherche de failles par IA dans tout le code** : nouveau module du catalogue (catalogue 42). OpenAnt (Knostic, Apache-2.0) découpe le code en fonctions atteignables depuis un point d'entrée, demande au modèle de l'appliance si chacune est exploitable, puis fait relire chaque faille par une seconde passe qui tente de la réfuter. Il couvre Go, Python, C/C++, JavaScript/TypeScript, PHP, Ruby, Rust, Swift et Zig, là où Vulnhuntr ne lit que du Python. Il est ajouté automatiquement aux analyses d'un dépôt qui contient l'un de ces langages, dans les profils qui couvrent l'analyse de code (`complet`, `release`), jamais dans le profil rapide des PR. Ses résultats sont marqués « IA » et restent hors verdict tant qu'une personne ne les a pas confirmés. Le modèle passe uniquement par le relais du connecteur Ollama, quel qu'il soit : délai d'appel de l'appliance, aucune sonde au démarrage, réponses nettoyées (blocs de raisonnement, Markdown). Les parties de l'amont qui exécuteraient du code du dépôt (tests dynamiques dans Docker, correctif automatique) sont retirées de l'image. Le travail est borné pour un serveur lent : une requête à la fois, 25 fonctions jugées par défaut (réglable), et à l'échéance les fonctions déjà jugées sont gardées au lieu de tout perdre. L'image est construite par la CI de Scanoria ; le module entre dans l'index du catalogue à sa première publication.
- **Red team par IA** : `CLAUDE.md` retient OpenAnt, Augustus, Strix, DeepTeam et Spikee (K12 à K16), intégrés un par un.

## 1.1.17 — non publiée

### Ajouté

- **Mise à jour automatique des modules** : sans aucun réglage, les scanners et les bases de vulnérabilités se mettent à jour d'eux-mêmes chaque nuit entre 03:00 et 05:00 (heure de l'appliance) ; les services (SonarQube, Dependency-Track…) attendent un clic. La page Modules › Mises à jour des modules permet de changer la fenêtre, de tout mettre à jour d'office (services compris, après confirmation : sauvegarde et retour arrière automatiques) ou de tout arrêter. Une mise à jour automatique suit exactement le chemin d'une mise à jour à la main (signature et empreinte vérifiées, analyses en cours attendues, banc d'essai, retour arrière) ; ce qui demande une personne n'est jamais appliqué d'office et reste affiché avec sa raison (licence changée, rupture annoncée ou risque élevé, nouveau réglage système, dépendance absente, échec précédent de la même version). Le dernier passage (mis à jour, en échec, en attente) est affiché sur la page ; un échec est notifié comme une mise à jour à la main (`module.update-failed`). Hors ligne, les mises à jour viennent de l'index en place, d'un lot importé ou du miroir.
- **Gel d'un module à sa version** : un bouton « Geler » garde un module à sa version actuelle ; il n'est plus mis à jour, ni d'office ni à la main, tant qu'il n'est pas dégelé (migration 032, nouvelle demande `set-module-update-policy`).

## 1.1.16 — non publiée

### Ajouté

- **Mise à jour d'un module sans interrompre une analyse** : avant de toucher un module, le service root pose une marque de maintenance et attend la fin des analyses qui l'utilisent, même indirectement (le scanner de SonarQube pour SonarQube) ; pendant ce temps, le runner retient toute nouvelle analyse qui en a besoin, qui démarre dès la mise à jour terminée. Si des analyses l'utilisent encore après 90 secondes (le service root ne bloque jamais longtemps les autres demandes d'administration), la mise à jour est différée sans rien changer (`E_MODULE_BUSY`) et peut être relancée ; une analyse retenue plus d'une heure est rendue en erreur d'infrastructure et relancée, jamais exécutée pendant la mise à jour.
- **Notification `module.update-failed`** : une mise à jour de module en échec ou différée est notifiée (module, étape, code), une fois par opération ; les administrateurs y sont abonnés par défaut (migration 031).

### Sécurité

- **Index revérifié et empreinte contrôlée avant une mise à jour de module** : la signature de l'index officiel installé est revérifiée par la clé épinglée juste avant le tirage (les modules d'un catalogue privé restent vérifiés à l'import de leur catalogue), une image non épinglée est refusée, et l'image obtenue (registre, lot hors ligne ou miroir) doit exister sous sa référence `@sha256:` exacte (`E_DIGEST`). Le tirage a lieu avant la sauvegarde et l'arrêt du service : en cas d'échec, rien n'est arrêté ni restauré. Une signature d'index absente du disque est de nouveau enregistrée à la vérification suivante du catalogue.

## 1.1.15 — non publiée

### Ajouté

- **Mises à jour des modules** : nouvelle page Modules › Mises à jour des modules, avec le nombre de mises à jour disponibles en pastille dans le menu. Pour chaque module installé : version et empreinte d'image en service face à la dernière version du catalogue signé, et ce qui change, calculé depuis le manifeste (niveau de version, image, licence, ressources, réglages noyau, base PostgreSQL, modules et bases requis, nom d'accès, données sauvegardées puis migrées pour un module à état). Un risque est estimé (faible, moyen, élevé) et expliqué ; le catalogue peut y joindre des notes de version traduites, une rupture annoncée et un lien vers les notes amont (`upgrade.notes` du manifeste). Mise à jour d'un module en un clic (licence à accepter dans la modale si besoin), ou de tous les modules prêts l'un après l'autre, arrêt au premier échec ; chaque mise à jour garde les contrôles existants (sauvegarde d'un module à état, santé, banc d'essai, retour arrière). La page montre aussi les blocages (dépendance absente, ressources, module dans un état instable), la dernière sauvegarde d'un service, les modules à jour avec leur empreinte, l'âge des bases de vulnérabilités, et permet de vérifier le catalogue ou de mettre à jour les bases sur-le-champ. L'état des modules publié par le service root porte désormais l'empreinte de l'image en service et ce que l'installation a posé (schéma du manifeste : catalogue 41).

## 1.1.14 — non publiée

### Ajouté

- **Où part le temps des appels IA** : chaque appel réussi garde les temps que rend Ollama (prise en charge par le serveur et chargement du modèle, lecture de l'invite, génération, nombres de jetons) et l'attente du premier morceau mesurée par l'appliance. Jamais de contenu. Système › IA affiche ces temps sous la durée de chaque appel, puis, dans « Santé », la médiane des derniers appels et la cause probable d'une lenteur, avec ce qu'il faut regarder sur le serveur : une autre demande en cours ou un rechargement du modèle (autre client du même serveur, `OLLAMA_NUM_PARALLEL`, `OLLAMA_MAX_LOADED_MODELS`, autre taille de contexte demandée), un proxy qui retient les demandes, une lecture d'invite ou une génération trop lentes pour le matériel. La file IA envoie toujours une seule demande à la fois et enchaîne sans pause : son débit dépend de la durée de chaque appel, que ce diagnostic explique (migration 030).

## 1.1.13 — non publiée

### Corrigé

- **ShellCheck tué faute de mémoire** : sur un dépôt riche en scripts, ShellCheck recevait jusqu'à 200 fichiers par appel et dépassait la limite de 256 Mo de son conteneur ; le noyau le tuait (`SIGKILL`) et l'analyse affichait seulement « code de sortie 2 ». Les fichiers passent désormais par lots de 20, un lot tué est relancé en deux moitiés, un fichier qui le tue encore seul est écarté et noté dans la couverture de l'analyse, et la limite du module passe à 512 Mo (catalogue 40).
- **SonarQube : « The bridge server is unresponsive »** : dans un conteneur de 2 Go, la JVM de sonar-scanner (1 Go) et le processus Node.js de l'analyse JavaScript/TypeScript (1,1 Go choisi par SonarQube) dépassaient ensemble la limite ; Node.js était tué et l'analyse échouait après plusieurs minutes. Le module dispose maintenant de 3 Go, partagés explicitement d'après la limite réelle du conteneur (JVM 768 Mo, Node.js 1 433 Mo, le reste pour la mémoire hors tas et la marge), et un échec du pont JavaScript/TypeScript est nommé comme tel, avec les limites en cause.
- **Raison d'un module en échec** : la console reprend la dernière explication donnée par l'enveloppe Scanoria du module (« shellcheck was killed by the kernel… », « JavaScript/TypeScript analysis failed… ») au lieu du seul code de sortie. Un processus tué par le noyau faute de mémoire dans le conteneur (compteur `oom_kill` du cgroup) est classé « mémoire insuffisante » avec la limite du module, même quand le processus principal survit et rend un autre code.
- **Faux positifs d'injection SQL (Opengrep, `scanoria-js-sql-concat`)** : une requête dont les seules parties variables sont des fragments SQL internes n'est plus signalée : constante en capitales (`${COLS}`, `${SILENCED_SQL}`, `GW_OF('a')`), longueur, conversion numérique (`Number`, `parseInt`, `Math.*`), assemblage par `join` d'un séparateur littéral, ternaire entre littéraux, variable déclarée avec un littéral ou une conversion numérique. Toute autre valeur reste signalée, même mêlée à des fragments sûrs dans la même requête, tout comme un nom en capitales affecté avec autre chose qu'un littéral (`const SORT = req.query.sort`) ; un fichier de cas annotés vérifie la règle.
- **Analyses du même dépôt en file** : avec l'historique complet (gitleaks), le verrou du miroir Git du projet restait tenu jusqu'à la fin de tous les modules, et une autre analyse du même dépôt attendait plusieurs minutes avant même de récupérer sa source. L'historique de l'analyse est désormais lié en dur aux objets du miroir (aucune copie) et le verrou est rendu dès la source prête ; le journal d'activité le signale. Si les liens sont impossibles (autre système de fichiers), le comportement précédent s'applique.

## 1.1.12 — non publiée

### Corrigé

- **Grype toujours « non concluant »** : Grype écrit les chemins relatifs à la racine analysée sous forme absolue (`/requirements.txt`). Scanoria les refusait comme « hors du dépôt », rejetait toute la sortie (`invalid-output`, 0 résultat) et rendait le verdict non concluant, alors que l'outil avait réussi. Ces chemins sont désormais lus comme relatifs à la racine, pour Grype seulement ; les chemins qui sortent du dépôt (`..`, schémas, caractères de contrôle) et les SARIF externes restent refusés. Relancer une analyse pour voir les résultats de Grype.
- **Sortie rejetée expliquée** : la page de l'analyse, le rapport et la fin du journal du module donnent la raison précise (code, nombre, premier élément en cause, masqué), en français ou en anglais, au lieu d'un « sortie illisible » générique. Le diagnostic IA d'une analyse en échec s'appuie sur cette raison et ne conseille plus de « contacter le support ».

## 1.1.11 — non publiée

### Corrigé

- **Faux secrets** : un identifiant codé en dur (CWE-259, CWE-321, CWE-798) relevé par un analyseur de code (Bandit B105 à B107, Opengrep, SonarQube) n'est plus classé « secret à révoquer » : c'est une heuristique sur des mots comme « password » ou « token », rangée en SAST, avec son extrait toujours masqué et son empreinte inchangée. Seuls les modules de secrets (gitleaks, Trivy) produisent des secrets ; ces heuristiques suivent donc désormais le seuil SAST du quality gate (`sast_block_from`) et non plus la règle « aucun secret ». Un document externe (J6) qui déclare un tel CWE reste classé secret. Les résultats déjà en base des analyseurs de code connus sont reclassés (migration 029), sauf ceux dont le suivi F7 a déjà avancé (révoqué, faux positif) ; leur statut de tri est conservé. Sur un dépôt Python de test, 579 des 583 « secrets » venaient de là.
- **Tests déclassés par défaut** : les résultats SAST, IaC et qualité de gravité moyenne ou moins trouvés dans les tests (`tests/`, `test/`, `__tests__/`, `testdata/`, `test_*.py`, `*_test.py|go`, `*.test.ts`, `*.spec.ts`, `*Test.java`…) ne comptent plus dans le verdict. Ils restent visibles : raison informative « Déclassés car dans les tests ×N » dans le verdict, colonne « Dans les tests » et section dédiée, regroupée par règle, dans le rapport. Les résultats critiques ou élevés, les secrets, les dépendances et les paquets malveillants des tests comptent toujours (un chemin choisi par l'auteur ne suffit jamais à faire passer un problème grave). Réversible par projet avec la nouvelle règle du quality gate « Compter les résultats des tests » (`count_test_paths`, verrouillable par un profil, G8). Une analyse d'avant cette version, rejouée, garde ses tests comptés (G11) ; le reclassement des faux secrets s'applique en revanche aussi aux données déjà en base.
- **Secrets de l'historique Git** : quand gitleaks parcourt l'historique, le runner marque les résultats dont le fichier n'existe plus dans la version analysée (`scanoria/historical`) ; le commit où l'outil les a vus est gardé (`findings.historical`, `findings.origin_commit`). Le rapport et la fiche du résultat le disent (« historique Git, commit … ») au lieu de présenter l'emplacement comme du code actuel, et le rapport ne dit plus « il faut les changer » d'un secret non vérifié : « à vérifier un par un ; un secret réel doit être changé ».
- **Rapport lisible** : les occurrences d'un même problème (gravité, outils, titre) vues au moins 4 fois tiennent sur une ligne « × N » avec trois emplacements, au lieu de 300 lignes de `assert_used` ; « N autres problèmes » compte les occurrences restantes. « Ce qui bloque » est écrit en clair (« Analyse du code (SAST) · × 13 · élevée », « Sortie d'outil invalide · grype »).
- **Résumé IA contredit par les tableaux** (« 5 critiques, 37 élevées » pour 1 et 21) : le résumé recevait le nombre de lignes brutes, où un problème vu par deux outils dans deux fichiers comptait quatre fois. La file d'analyses lui joint désormais les comptes exacts du rapport (vue consolidée, tests à part), et un résumé qui cite un nombre absent de ses données est rejeté, jamais affiché.

## 1.1.10 — non publiée

### Ajouté

- **Palette de commandes** (`Ctrl+K`, `⌘K` sur Mac) : en plus des pages, projets, analyses et termes du glossaire, elle retrouve les résultats ouverts par leur titre, lance une analyse d'un projet choisi, ajoute un projet, ouvre les critiques et élevés, les secrets ou la file, et change le thème, la langue ou la densité. Les cinq dernières destinations reviennent en tête, propres à chaque compte. Raccourcis `g` puis `d`, `p`, `a`, `r` ou `c` pour aller au tableau de bord, aux projets, aux analyses, aux résultats ou au catalogue (PR #206).
- **Fiche d'un résultat** : le panneau latéral de la page Résultats s'ouvre sur trois repères lisibles d'un coup d'œil, correctif suggéré (version corrigée, révocation d'un secret ou correctif vérifié), atteignabilité (avis de l'IA marqué « proposé par IA », sans effet sur le verdict) et exploitation (KEV, EPSS) ; chacun mène à sa section détaillée. On passe au résultat précédent ou suivant sans quitter la liste (boutons ou touches `K` et `J`), la ligne ouverte est mise en évidence, et l'adresse de la fiche se copie en un clic (PR #207).
- **Santé globale** : en tête du tableau de bord, un bandeau donne l'état de l'appliance (*Bonne*, *À surveiller*, *Critique*) avec un score sur 100 et les trois raisons principales, chacune menant à la page où la traiter. Il réunit services, disques, certificat, tests de fumée, paquets malveillants, secrets à révoquer, résultats critiques et élevés, quality gates, âge des bases, santé des modules et sauvegardes, et se relit chaque minute. Nouvelle route `GET /api/dashboard/health` (PR #209).
- **Chemin d'introduction d'une dépendance vulnérable** : la fiche d'un résultat de dépendance montre, en graphe, comment le composant arrive dans l'application (application → dépendance directe → … → composant vulnérable), le chemin le plus court mis en avant ; survoler un composant ou choisir un chemin éclaire les chemins qui passent par lui. Le graphe est lu dans le SBOM CycloneDX de Syft, dont les liens sont désormais rangés (migration 028, table `sbom_edges`). Un SBOM ingéré avant cette version n'a pas de graphe : la fiche dit seulement si la dépendance est directe, jusqu'à la prochaine analyse. Nouvelle route `GET /api/findings/{id}/paths` (PR #211).

### Corrigé

- **Analyse relancée de zéro après sa fin** : un module d'analyse par IA « ignoré » (hors verdict, § 3.5) avec une erreur de classe infra relançait toute l'analyse une minute après la publication des résultats (4 à 5 min de travail refaites). Seule une erreur d'infrastructure du runner ou d'un module qui compte dans le verdict relance désormais l'analyse (G12), et l'erreur retenue nomme le module en cause. Le module d'IA en panne reste signalé dans la couverture.
- **Modules d'IA lancés en parallèle** (vulnhuntr, mcp-scanner-llm…) : ils partageaient les fichiers `relay-hosts` et `relay-command.json` du répertoire de l'analyse, et le second échouait sur « File exists ». Un fichier par module. Une préparation locale du relais en échec porte un code à elle (`E_RELAY_SETUP`, « erreur de l'appliance, pas du serveur Ollama ») au lieu de « serveur Ollama injoignable ».
- **Scorecard en erreur (« permission denied » sur les polices)** : les fichiers et répertoires vides qui masquent images, polices et `node_modules` (V9) étaient créés sous l'umask du runner (027), donc illisibles par l'utilisateur du conteneur ; tout outil qui ouvrait un fichier masqué s'arrêtait. Leurs modes sont posés explicitement (0444, 0555). Scorecard garde en outre son rapport quand il sort en code 1 (contrôle en erreur interne, noté -1, non concluant), avec la liste des contrôles concernés.
- **Bruit dans le journal** :
  - SonarQube : les fichiers qu'il ne sait pas lire (gabarits Jinja/Django des `.html`, CSS non standard) sont résumés en une ligne claire à la fin de son étape, gabarits et autres fichiers séparés ; rien n'est exclu de l'analyse ;
  - agentic-radar : un fichier Python enregistré avec une marque d'ordre UTF-8 (U+FEFF) est analysé au lieu d'être refusé ;
  - mcp-scanner : `LITELLM_LOCAL_MODEL_COST_MAP` posé avant le chargement de litellm, y compris en mode YARA ; plus de tentative de téléchargement depuis un conteneur sans réseau.

## 1.1.9 — non publiée

### Ajouté

- **« Tester Ollama maintenant »** (Système › IA, administrateurs) : un test de connexion servi par `scanoria-ai` dans une boucle à part, donc hors de la file : ni une tâche de 20 min en cours ni un disjoncteur ouvert ne le retardent. Étapes dans l'ordre, arrêtées au premier échec : adresses épinglées, TCP vers chaque adresse, poignée TLS (protocole, certificat, vérification), `/api/version`, `/api/tags` (modèle retenu présent ou non), puis génération de quelques mots avec le délai du premier mot (3 min au plus). Un test réussi referme les disjoncteurs. Requête auditée (`ai.connection.test`) ; les tests terminés sont purgés après 7 jours.
- **Cause des échecs dans le journal des appels IA** : l'étape atteinte par chaque requête (`connect`, `tls`, `request`, `first-chunk`, `stream`) et le code réseau (`ECONNREFUSED`…) sont enregistrés (migration 027, colonne `ai_calls.detail`), par la file comme par le relais, et affichés traduits ; les durées passent en minutes au-delà de 10 s.
- **Version du service IA** : rapportée par la découverte (lancée à chaque démarrage) et par le test ; la console signale un service sur une autre version qu'elle, un test non pris en charge au bout de 30 s (service arrêté ou figé) ou ignoré comme tâche inconnue (service antérieur).

### Corrigé

- **Serveur Ollama partagé** : Scanoria reprend la taille de contexte du modèle déjà chargé (`/api/ps`, lue au plus toutes les 30 s) au lieu d'imposer la sienne, qui variait à chaque demande. Ollama recharge un modèle dès que `num_ctx` change : sur un serveur partagé avec un autre client du même modèle, chaque demande le rechargeait, jusqu'à ne plus jamais répondre. C'est la cause des « délai dépassé » en série et des 15 min d'attente avant le premier mot. Sans `/api/ps` (proxy qui le filtre, version ancienne), la taille demandée est gardée comme avant.
- Arrêt du service IA en 5 s, même pendant un appel : systemd ne le tue plus au bout de 90 s à chaque redémarrage ou mise à jour, et la tâche interrompue est remise en file.
- File IA : plafond de 75 précalculs en file **par type** (atteignabilité, explication, pré-tri…), en plus des 150 au total ; un seul type ne remplit plus la file.
- Atteignabilité des vulnérabilités (I11) : critical avant high ; une nouvelle analyse aux mêmes preuves (emplacements, symboles) ne refait plus l'évaluation : le nombre de fichiers du dépôt, qui changeait à chaque commit, n'entre plus dans la comparaison. Elle était redéposée pour chaque vulnérabilité critical/high à chaque analyse.
- Entretien de la file (toutes les 15 min, et dès le démarrage de la console après une mise à jour) : les précalculs au-delà des plafonds sont écartés (« over-cap »), les critiques et les plus récents gardés ; l'arriéré accumulé avant la 1.1.8 (près de mille tâches) est vidé au premier passage. Un précalcul écarté reste disponible à la demande. La bannière de la file affiche le nombre de précalculs écartés ces dernières 24 h.

## 1.1.8 — non publiée

### Ajouté

- **Activité en direct d'une analyse** : la page d'une analyse ouvre une fenêtre façon terminal qui montre, dans l'ordre et horodaté à la milliseconde, tout ce que font la console et le runner : mise en file, relance prévue et sa raison, prise par le runner, bases épinglées, verrou du miroir Git, résolution de la forge, conteneur git-fetch et ses sorties, source prête (commit, fichiers, taille, miroir), contenu détecté, modules écartés et pourquoi, attente de place mémoire ou d'un autre module, préparation de chaque module, commande lancée (celle du manifeste, jamais l'argv de podman), image, entrée, réseau, limites et délai, sorties stdout et stderr des outils, fin avec état, durée, code de sortie, résultats et raison en clair, puis ingestion et verdict. Un bandeau dit en permanence ce que l'analyse attend et depuis quand (« En attente de : sonar-scanner (dernière sortie il y a 24 s) · depuis 6 min »). Filtres par module et par niveau, recherche, suivi automatique, pause, copie et téléchargement du journal. Relu chaque seconde par curseur pendant l'analyse ; ensuite, le worker garde le journal de chaque tentative avec les journaux des modules. Les sorties des outils sont réservées aux opérateurs. Secrets masqués par le runner (jeton de la forge et ses encodages, jetons du relais IA, des services et des forges de remédiation) puis par la console ; journal borné à 4 Mio. Nouvelle route `GET /api/scans/:id/activity`. Aucun changement de schéma de base. Captures dans `docs/captures/activite-1.1.8/`.

### Corrigé

- **File IA arrêtée par un serveur Ollama lent, annoncé à tort « injoignable »** : un serveur qui met longtemps à rendre son premier mot (modèle à charger, file d'attente du serveur, invite lue sans GPU, passerelle placée devant Ollama) dépassait le délai de la tâche (180 s pour une explication) ; Scanoria abandonnait l'appel, comptait ce délai comme une panne, ouvrait le disjoncteur et la bannière affichait « Serveur Ollama injoignable » alors que le serveur répondait. Les réponses des tâches sont désormais lues en flux : le premier morceau est attendu jusqu'à 20 min, puis la génération ne doit pas rester muette plus de 2 min. Un délai dépassé alors que le serveur répond encore à `/api/version` est noté « lent » et n'ouvre plus le disjoncteur (file IA, relais des modules, embeddings, découverte des modèles). La bannière de la file et la page Système › IA distinguent « serveur lent » de « serveur injoignable » ; quand le serveur est injoignable, aucune heure de fin n'est plus annoncée.
- **Précalculs IA sans limite** : au plus 150 précalculs par résultat ou par règle attendent dans la file (le résumé et le verdict expliqué d’une analyse, les notes de release et le rapport mensuel ne sont jamais plafonnés) (les moins urgents sont écartés en premier, une demande d'une personne passe toujours), 2000 embeddings ; un précalcul non servi après 7 jours (au lieu de 30) est retiré. Un précalcul devenu inutile pendant son attente (résultat corrigé, faux positif ou accepté, pré-tri d'un résultat déjà trié) est écarté au moment de le servir et par l'entretien de la file. Tout reste disponible à la demande.
- **Estimation de la file plus honnête** : la durée prévue de chaque type de tâche vient de la durée réelle des appels au modèle (journal des appels), et non plus de tâches servies par le cache en un instant qui faisaient croire à un modèle rapide.
- **Précalculs en pause quand le serveur est lent** : après deux délais dépassés d'un serveur qui répond, les précalculs et les bancs d'essai nocturnes attendent 15 min (jusqu'à 1 h si le serveur reste lent) ; les demandes des personnes passent toujours, et la première réponse obtenue lève la pause. Une tâche en délai dépassé n'est retentée qu'une fois. Nouvelle jauge `/metrics` : `scanoria_ai_server_slow`.
- **Modules d'analyse par IA alignés sur la configuration IA de l'appliance** : adresse, jeton, vérification TLS, modèle, disjoncteur et masquage passaient déjà par le connecteur central et le relais de `scanoria-ai`, mais pas les délais ni la file. Le relais suit désormais les délais de la file IA (premier morceau attendu jusqu'à 20 min, au lieu de 5). La file et le relais passent par un guichet unique vers Ollama, un appel à la fois : demandes des personnes d'abord, puis modules, puis précalculs ; un précalcul n'attend jamais plus de 10 min, et un appel abandonné par son outil n'est pas envoyé. PR-Agent (120 s), Cisco MCP Scanner (30 s), skill-scanner (120 s), promptfoo (5 min), le juge de garak et Vulnhuntr (10 min) reçoivent le délai de l'appliance (`SCANORIA_AI_TIMEOUT_S`) au lieu de celui de leur outil, et Fraim aussi, explicitement. `GET /v1/models` du relais annonce le contexte du modèle retenu, que PR-Agent utilise à la place des 32 768 tokens supposés.
- **Plan de l'analyse** : un module prévu n'apparaît plus « Réussi » avant d'avoir tourné (pendant la récupération du dépôt, tous les modules l'étaient). Un module repris d'une analyse identique est marqué « Résultat réutilisé » dès l'exécution. La raison d'un module ignoré ou en échec est écrite en clair sous sa ligne (par exemple `E_RELAY_UNAVAILABLE` : relais IA indisponible, avec le message du runner), et les codes d'erreur du runner sont traduits.

## 1.1.7 — non publiée

### Modifié

- **Page Résultats refondue** : une synthèse des résultats ouverts par gravité (nombre et barre de proportion) ouvre la page, et chaque tuile filtre la liste d'un clic (un second clic retire le filtre). La barre de filtres tient sur une ligne : recherche, projet, gravité et statut ; catégorie, origine, outil, cases à cocher, EPSS, KEV et regroupement passent dans « Plus de filtres », ouvert d'office quand l'adresse en porte un. Chaque filtre actif s'affiche en puce et se retire seul. Le tableau aligne ses colonnes (gravité, résultat, outil, EPSS et KEV, statut) : le titre tient sur deux lignes, en entier dans l'info-bulle, avec projet et emplacement dessous ; « Confirmé par N outils » devient une pastille compacte dans la colonne Outil (libellé complet pour les lecteurs d'écran et en info-bulle). Texte plus grand et plus contrasté, lignes aérées, regroupement par fichier, module ou gravité dans l'en-tête de la liste, vue par projet repliable, rappel des secrets sur une ligne, état vide et chargement soignés, titre ouvrable au clavier, colonnes secondaires masquées sur petit écran. Aucun changement d'API ni de schéma. Captures avant et après dans `docs/captures/resultats-1.1.7/`.

## 1.1.6 — non publiée

### Ajouté

- **Analyse des branches dans SonarQube** : le plugin libre de branches (`sonarqube-community-branch-plugin`, LGPL-3.0, licence revérifiée) est publié en 26.11.0. La variante d'image du module `sonarqube` est donc épinglée par empreinte, et l'option `branches`, active par défaut, analyse désormais les branches autres que la principale. Les appliances déjà en 26.11.0.134175 voient la variante proposée comme mise à jour (sauvegarde préalable, retour arrière si la santé échoue). Catalogue 39. L'analyse des PR reste à brancher avec G18.

### Corrigé

- **Résultats de Grype sans paquet, et re-corrélations sans chemin** : le paquet d'un résultat de Grype (nom, version, écosystème, version corrigée) n'était pas lu, faute de reconnaître la forme de son message ; les résultats de Grype restaient donc sans paquet, ne se recoupaient pas avec ceux d'OSV-Scanner et de Trivy (F16), et une re-corrélation (F3) les signalait comme une exposition nouvelle alors que le projet les connaissait déjà. Le paquet est désormais lu. L'empreinte des résultats de Grype change donc une fois, mais chaque résultat existant reprend sa ligne à la première ingestion : statut de tri, exceptions et historique sont conservés. Une re-corrélation, qui ne relit que les composants du SBOM, reprend aussi le fichier de verrouillage d'origine de chaque composant au lieu d'un chemin vide, et son déclencheur est nommé « Re-corrélation (base de vulnérabilités mise à jour, dépendances seules) » dans la console au lieu de `recorrelate`.
- **OSV-Scanner et Trivy écartés des re-corrélations** : le manifeste d'un module est figé à son installation. Un scanner installé avant l'ajout de son entrée SBOM, sans changement de version ni d'image, gardait donc l'ancien manifeste, et le runner l'écartait de chaque re-corrélation (« module trivy does not read a sbom source »). Grype restait alors seul à re-corréler. L'actualisation du catalogue (quotidienne, ou à la demande) rafraîchit maintenant le manifeste d'un scanner officiel installé quand l'index signé publie la même version avec la même image, pour un module sain, sur les seuls champs de l'analyse et de l'affichage (commande, entrées, sorties, catégories, options), et seulement si les réglages enregistrés restent valides. Une licence, des bases requises ou des besoins différents demandent toujours une nouvelle installation, acceptée.
- **Messages d'erreur plus précis des modules d'analyse par IA** : skill-scanner et mcp-scanner écrivent la cause d'un échec (délai dépassé, erreur de l'amont) dans le journal du module, rangé dans `results/<analyse>/<module>/module.log`.

### Tests

- **Banc multi-modèles** (`ai-models`) : sur quatre petits modèles, la compatibilité est confirmée (les bancs d'essai vont au bout, le format structuré est tenu). Le test vérifie désormais le garde-fou I23 (une tâche dont le banc d'essai échoue, par exemple une consigne injectée suivie, est désactivée) au lieu d'échouer sur la qualité du modèle ; l'étape des modules par le relais tourne même si l'étape console échoue.
- **b36-live** : un module d'analyse par IA non abouti sur petit modèle (module ignoré, hors verdict, sans SARIF partiel) est relevé comme un cas de qualité, avec ses causes au journal ; module en erreur, SARIF laissé par une analyse non aboutie, appels journalisés au mauvais nom ou mauvais modèle restent des échecs.

## 1.1.5 — non publiée

### Corrigé

- **Publication 1.1.3 bloquée par le parcours VM de mise à jour** : la mise à jour de la 1.1.0 vers la 1.1.3 réussissait dans la machine virtuelle, mais le parcours lisait la demande de mise à jour juste après le redémarrage de la console, encore « en cours » pendant la surveillance de santé (retour automatique de la 1.1.1), et échouait. Il attend désormais la fin de la demande.

### Tests

- **Compatibilité des fonctions IA avec plusieurs modèles Ollama** (`.github/workflows/ai-models.yml`) : l'appliance doit rester agnostique du modèle. Pour chaque modèle d'une liste (par défaut Qwen3, Llama 3.2, Ministral et Gemma 3 en petites tailles), un vrai serveur Ollama (image épinglée) sert la console et les modules d'analyse par IA : découverte et choix du modèle, banc d'essai I23 de chaque tâche jusqu'au bout (`webui/tests/integration/ai-models-live.test.ts`), puis Vulnhuntr et les juges LLM de MCP Scanner et Skill Scanner par le vrai runner et le vrai relais (`tests/b36-live.sh` avec `OLLAMA_LIVE_MODEL`). Échoue sur toute incompatibilité (appel en erreur, format structuré refusé, aucune sortie valide, consigne injectée suivie) ; la qualité par tâche et par modèle est relevée dans le bilan du job. Lancé sur toute PR qui touche l'IA, chaque semaine et à la demande avec d'autres modèles.

## 1.1.4 — non publiée

### Ajouté

- **Vue consolidée de la semaine, envoyée automatiquement** : chaque lundi à partir de 7 h (heure de l'appliance), ou dès que la console tourne si elle était arrêtée, les problèmes ouverts de la vue consolidée (F16 : un problème par ligne avec les outils qui le confirment, les résultats d'un module d'analyse IA non confirmés écartés) partent vers les abonnés du nouvel événement « Vue consolidée de la semaine ». Aucun réglage : il suffit de s'abonner dans Système › Notifications, pour toute l'appliance ou pour un projet, sur un canal courriel, webhook signé, Mattermost, Teams, Matrix ou syslog. Le message donne la semaine ISO, le nombre de problèmes ouverts, critiques, élevés et nouveaux de la semaine, et les 20 plus graves ; le courriel joint le **CSV complet** (20 000 lignes au plus, dépassement signalé ; point-virgule en français), produit au moment de l'envoi et jamais stocké. Une synthèse par portée et par semaine (déduplication), aucun arriéré pour un abonnement créé après le lundi, nouvel essai toutes les 15 minutes si aucun destinataire n'a pu être servi. Événement `findings.weekly` (migration 026, rôle `viewer`).

## 1.1.3 — non publiée

### Corrigé

- **Dépôts témoins instables** : les faux secrets des témoins étaient tirés au hasard à chaque exécution, et la règle `generic-api-key` de gitleaks en manquait parfois un, ce qui faisait échouer `temoins-live` sans régression. Ils sont désormais calculés avec une graine fixe, dans une forme sans voyelle (aucun mot de la liste d'exclusion de la règle) ; ils ne figurent toujours pas dans le dépôt.

### Tests

- **Parcours de bout en bout dans une machine virtuelle à chaque version** (`.github/scripts/vm-e2e.sh`, `tests/lib/vm_e2e.py`) : après installation de l'ISO, la console est pilotée par son API comme un administrateur : catalogue, installation de modules (gitleaks, OSV-Scanner, Trivy, Bandit, ShellCheck), projet créé avec le dépôt témoin Python, analyse attendue jusqu'au bout avec chaque module `ok` et les résultats attendus. Avant toute publication (`release.yml`, job `vm-update`), la dernière version publiée est installée puis mise à jour par le lot signé de la nouvelle, et la même analyse est rejouée. Les analyses tournent sous les vraies unités systemd : l'erreur `EROFS` du runner corrigée en 1.0.7 aurait été vue ici.

## 1.1.2 — non publiée

### Ajouté

- **Rapport imprimable de chaque analyse, en HTML et en PDF** : la page d'une analyse terminée propose « Rapport », qui ouvre une page imprimable autonome ou télécharge un PDF. Le rapport commence par un encadré « En bref » écrit pour un lecteur non technique : verdict en une phrase, chiffres clés (problèmes à traiter, nouveaux, secrets, paquets malveillants, failles exploitées activement) et actions qui débloqueraient la release, déduits sans IA ; le résumé I5 s'y ajoute, marqué « proposé par IA », quand il existe et que le projet n'est pas exclu de l'IA. Suivent les raisons du verdict, les modules et leur état, ce qui n'a pas été couvert (G15) et les problèmes ouverts en vue consolidée (F16, un problème par ligne avec les outils qui le confirment, les 300 plus graves, dépassement signalé). Un résultat issu d'un module d'analyse IA non confirmé n'y compte jamais. Route `GET /api/scans/{id}/report` (rôle `viewer`, `format=html|pdf`, `locale=fr|en`), auditée (`scans.report`) ; la page HTML n'a aucun script (politique de sécurité du contenu stricte) et jamais la valeur d'un secret.

## 1.1.1 — non publiée

### Ajouté

- **Retour automatique si la santé reste rouge cinq minutes après une mise à jour** : jusqu'ici, la santé n'était vérifiée que pendant l'installation (console puis `scanoria-selftest --quick`, 5 min au plus) ; une appliance qui se dégradait juste après restait sur la nouvelle version. Une mise à jour réussie ouvre désormais une surveillance : cinq minutes après l'installation (et au moins cinq minutes après un redémarrage), le nouveau minuteur `scanoria-update-watch` rejoue le selftest pendant trois minutes ; si un contrôle qui dépend de la version reste rouge (console, services de l'appliance, migrations, fichiers de la version, routage, droits), l'appliance revient seule à la version précédente (même chemin que le retour à N-1 : la base est restaurée telle qu'avant l'installation, ce qui a été écrit dans ces quelques minutes est écarté), la version retirée n'est plus réinstallée automatiquement, et l'historique note un « retour automatique ». Un contrôle d'environnement rouge (disque plein, certificat, heure, DNS, matériel) ne déclenche jamais de retour : il est seulement noté. Le verrou du helper est gardé de la décision au retour, si bien qu'aucune installation ne s'intercale. La page Mises à jour montre la surveillance en cours (« vérification vers 18:42 »), puis, pendant 7 jours, la version retirée et les contrôles en échec. Une version changée entre-temps (retour manuel, autre mise à jour) clôt la surveillance. Le retour manuel à N-1 reste un bouton de la page Mises à jour, avec sa confirmation (la base est restaurée). La surveillance est ouverte par la version qui installe : elle s'applique aux mises à jour faites depuis la 1.1.1.
- **File IA expliquée** en tête de la page Santé des analyses et de Système › IA (rôle `operator`, connecteur actif) : nombre de tâches en attente par classe, tâche en cours et depuis quand, les cinq suivantes dans l'ordre où la file les sert, et l'heure à laquelle la file sera vide. La durée est estimée d'après les 20 dernières exécutions réussies de chaque type de tâche présent dans la file (et de chaque banc d'essai) sur 30 jours ; un type jamais exécuté compte pour une minute, et l'estimation le dit. Le disjoncteur affiché suit la même règle que la page Système › IA, et la vue n'est recalculée qu'une fois toutes les 30 secondes au plus. La bannière rappelle l'ordre de passage (découverte des modèles, banc d'essai d'un nouveau modèle, demandes des personnes, précalculs, bancs d'essai nocturnes), signale un serveur Ollama injoignable et le nombre de tâches périmées retirées sur 24 h. Relue toutes les 15 secondes ; nouvelle route `GET /api/ai/queue` (types, classes et dates seulement, jamais de contenu).

## 1.1.0 — non publiée

### Ajouté

- **Mode sombre ou clair, densité compacte** : menu « Affichage » dans l'en-tête de chaque page (thème du système, clair ou sombre ; densité confortable ou compacte), mémorisé dans le navigateur. La densité compacte réduit la taille de base du texte, donc tous les espacements, d'un huitième.
- **Recherche globale Ctrl+K** (⌘K sur Mac, ou bouton en haut du menu) : pages de la console, actions rapides, projets, analyses récentes, résultats ouverts (recherche côté serveur dès 3 caractères) et termes du glossaire. Lecture seule : chaque entrée ouvre une page.
- **Glossaire intégré et info-bulles** : page Glossaire (33 termes, en français et en anglais, filtrable) et info-bulles sur les titres et colonnes concernés (quality gate, profil, SBOM, exception, verdict, couverture, EPSS, tri).
- **Messages d'erreur actionnables** : pour chaque code d'erreur connu, la cause probable, l'action, une commande de diagnostic en lecture seule à copier (`journalctl`, `systemctl status`) et un lien vers la section de la documentation embarquée ; dans toutes les notifications d'erreur (bouton « Aide »), les alertes des pages principales, l'erreur d'une analyse et le test de connexion d'un dépôt.
- **Frise chronologique (Gantt) d'une analyse** : une barre par module, du début à la fin de son exécution, sur un axe commun ; en direct pendant l'analyse, avec l'état et la durée de chaque module en info-bulle.
- **Lancer une analyse depuis la liste des projets** : bouton par projet (branche par défaut et profil du projet proposés) et actions rapides (résultats, historique des analyses du projet, dernière analyse, réglages). La page Analyses accepte `?project=<id>`.
- **Résultats regroupés** par fichier (ou paquet), module ou gravité, avec les compteurs par gravité et une barre empilée ; un clic filtre la liste sur le groupe (`GET /api/findings/groups`, mêmes filtres que la liste).
- **Tendance des vulnérabilités sur 30 jours** en tête du tableau de bord : par projet, résultats ouverts à la fin de chaque jour et, dont, critiques ou élevés, avec l'écart sur la période (`GET /api/findings/trend`).
- **Assistant d'ajout de projet en trois étapes** (source, connexion et détection, ajout) : test de connexion d'un dépôt HTTPS par une seule requête de lecture des références, sans clone (`POST /api/projects/test-connection`), branches trouvées et branche par défaut proposées ; première analyse lancée dès l'ajout (case cochée par défaut).

## 1.0.12 — non publiée

### Ajouté

- **Export des résultats d'une analyse, en vue consolidée** : la console n'offrait aucun moyen d'exporter les résultats d'une analyse (seul le SBOM CycloneDX et le SARIF des releases signées étaient téléchargeables). La page d'une analyse terminée propose désormais « Résultats de l'analyse » (la page Résultats filtrée sur l'analyse) et « Exporter », en trois formats : **CSV** (tableur ; point-virgule et BOM UTF-8 pour un tableur en français, virgule en anglais), **JSON** (`scanoria/findings-export/1`, avec les résultats fusionnés de chaque ligne) et **SARIF 2.1.0 fusionné** (un « run » par outil, versions des modules de l'analyse, propriété `scanoria/confirmed-by`). La vue consolidée (F16) est celle par défaut : un problème par ligne, avec les outils qui le confirment. La page Résultats reçoit le même bouton, qui exporte la vue affichée avec tous ses filtres. Route `GET /api/findings/export` (rôle `viewer`, mêmes filtres que `GET /api/findings`, `format=csv|json|sarif`, au plus 20 000 lignes, dépassement signalé `truncated`), auditée (`findings.export`). Jamais la valeur d'un secret ; une cellule CSV qui commencerait une formule de tableur est préfixée d'une apostrophe.

## 1.0.11 — non publiée

### Ajouté

- **Planification intelligente des analyses** : une analyse planifiée (quotidienne, ou complète nocturne après des analyses de PR) ne se lance plus si la branche n'a pas changé depuis sa dernière analyse complète. Au créneau du projet, la console lit le commit de tête de la branche par l'API de la forge et le compare à celui de la dernière analyse complète du même profil (hors PR, hors analyse incrémentale ou DAST, en cours ou terminée avec un verdict concluant : une analyse non concluante ne dispense jamais de la suivante) ; une branche inchangée est sautée, une branche modifiée est analysée sur ce commit précis. Aucun réglage : sans accès à l'API de la forge (URL libre), ou si la forge ne répond pas, l'analyse part comme avant. Un même commit est tout de même réanalysé au bout de 7 jours, pour qu'un module installé ou une règle modifiée depuis y entre ; une base de vulnérabilités plus récente n'a pas besoin de réanalyse, la re-corrélation (F3) recompare déjà les SBOM. Le créneau quotidien n'interroge la forge qu'une fois par jour et par branche ; chaque analyse sautée est écrite dans le journal du worker avec le commit et la date de l'analyse qui en dispense.
- **Cache des modules étendu à l'historique Git** (V4) : un module qui lit tout l'historique (gitleaks) n'était jamais repris du cache et retournait à chaque analyse, même sur un commit déjà vu. Sa sortie est désormais rangée sous une clé qui porte l'empreinte du commit analysé en plus de celle de l'arbre : l'historique complet jusqu'à ce commit en est entièrement déterminé (clone complet, `/git` n'a que ce commit pour tête). Une release, une relance manuelle ou une analyse planifiée d'un commit déjà analysé reprend la sortie, revalidée (G2) et attestée par le runner comme les autres. Un commit inconnu, une analyse de PR incrémentale ou une analyse d'essai (F13) ne passent jamais par le cache ; le plan figé d'une analyse (G11) et le rejeu à l'identique sont inchangés.

## 1.0.10 — non publiée

### Ajouté

- **Alerte quand une analyse échoue d'infrastructure, avec la cause déjà lue** : la notification « Analyse en échec » part désormais aussi pour une analyse terminée dont un module a échoué après ses relances (G12 : mémoire, délai, image absente, sortie illisible, incident de l'appliance), et plus seulement pour une analyse arrêtée en erreur. Le message donne la cause en clair, déduite sans IA de l'état des modules (« Cause : mémoire insuffisante : le module a dépassé la mémoire qui lui est allouée »), la liste des modules en cause et, quand le connecteur IA est actif, le diagnostic I15 (cause probable et correction), marqué « Diagnostic proposé par IA » avec le modèle. L'envoi attend ce diagnostic cinq minutes au plus, comme le résumé I5 ; sans connecteur, il part aussitôt. Le webhook signé porte la cause dans `facts.cause` et le diagnostic dans `ai_diagnosis`. Courriel, webhook, Mattermost, Teams, Matrix et syslog sont concernés.
- **Un seul message pour une analyse dont seul un module a échoué** : « Quality gate bloquant » ne part plus en double quand le verdict n'est non concluant qu'à cause des modules en échec, déjà décrits par « Analyse en échec ». Le diagnostic I15 est aussi demandé pour une analyse arrêtée en erreur avant tout module (runner, source) et pour un module dont l'image manque.
- **Abonnement par défaut des administrateurs** à « Analyse en échec » sur le canal personnel (principe 8), y compris pour les administrateurs déjà abonnés aux premiers défauts, une seule fois : un abonnement retiré n'est jamais remis.

## 1.0.9 — non publiée

### Corrigé

- **File IA bloquée par les bancs d'essai nocturnes** : chaque nuit, tous les bancs d'essai IA déjà passés (une quinzaine, plusieurs cas chacun) étaient remis en file d'un coup. Avec un modèle lent, la file restait occupée des heures et les demandes des personnes attendaient la fin du banc d'essai en cours. Au plus 3 bancs d'essai sont désormais rejoués par nuit, à tour de rôle (le plus anciennement vérifié d'abord, chaque tâche repasse en quelques nuits), et aucun n'est ajouté quand 20 tâches IA attendent déjà. Un banc d'essai nocturne rend la main entre deux cas dès qu'une demande interactive attend, puis repart en file sans perdre de tentative (il reprend alors au premier cas). Quand une demande attend le banc d'essai de son modèle et qu'un banc d'essai nocturne de la même tâche est déjà en file, celui-ci est remplacé par un banc d'essai prioritaire (motif `superseded`) : la demande ne repasse plus sans fin devant lui.
- **Tâches IA périmées jamais retirées** : la console expire désormais, tous les quarts d'heure, les tâches restées en file trop longtemps (banc d'essai nocturne après 20 h, demande interactive après 6 h, précalcul après 30 jours), qui passent en « écartée » avec le motif `expired`. La découverte des modèles et le banc d'essai d'un nouveau modèle restent gérés par `scanoria-ai`. Les lignes terminées sans valeur durable sont purgées par lots : erreurs et tâches écartées de plus de 30 jours, bancs d'essai remplacés par un plus récent pour la même tâche et le même modèle (après 7 jours), découvertes remplacées (après 30 jours). Les sorties des tâches réussies ordinaires, qui servent de cache, la dernière ligne du banc d'essai de chaque tâche et de chaque modèle, et la dernière découverte sont toujours gardées. Les embeddings remis en file après un changement de modèle n'expirent pas. Les motifs `expired` et `superseded` sont traduits dans la console.
- **Découverte d'un registre d'images en échec sur l'appliance (`EROFS`)** : la console dépose les images à analyser dans `/var/lib/scanoria/images` (H10), mais son unité (`ProtectSystem=strict`) n'ouvrait pas ce répertoire en écriture. Il est ajouté aux `ReadWritePaths` de `scanoria-console.service`. Trouvé par le nouveau contrôle ci-dessous.
- **Verdict non concluant sur un dépôt sans dépendances** : sur un dépôt qui ne contient que de l'IaC, du shell ou des Dockerfile, OSV-Scanner sortait en 128 (« aucun paquet ») sans écrire de SARIF, et le contrat de sortie (G2) rendait le module non concluant, donc l'analyse bloquante. OSV-Scanner ne tourne désormais que si le dépôt contient un manifeste ou un fichier de verrouillage qu'il sait lire (V6) ; sinon il est noté « non applicable » dans la couverture. La re-corrélation depuis un SBOM n'est pas concernée. Catalogue 38. Trouvé par les dépôts témoins ci-dessous.

### Tests

- **Dépôts témoins de référence** (`tests/temoins/`, `tests/b57-temoins.sh`, `tests/b57-live.sh`) : quatre dépôts piégés (Python, Node, Go, IaC) avec, pour chaque module applicable, les résultats attendus (`attendus.yaml`). La CI (`temoins-live`) lance chaque module réel sur chaque témoin, dans le même confinement que l'appliance, et échoue si un module ne trouve plus un résultat attendu : une régression d'outil ou d'image se voit avant la publication. Les faux secrets sont générés à chaque exécution et ne figurent jamais dans le dépôt.
- **Chaque service n'écrit que dans ses chemins déclarés** (`tests/b56-ecritures.sh`) : en CI, toutes les batteries relèvent les écritures réelles des commandes Python (crochet d'audit actif seulement en mode test), comparées à la fin aux `ReadWritePaths` des unités systemd ; un contrôle statique vérifie aussi la cohérence entre les unités et `tmpfiles.d`, services Node compris. Rejoué contre les unités de la 1.0.6, le contrôle signale les trois arborescences du runner qui faisaient échouer toute analyse.

## 1.0.8 — non publiée

### Ajouté

- **Exécution des modules en direct** sur la page d'une analyse : jusqu'ici, le runner ne publiait l'état des modules qu'à la fin de l'analyse, et chaque module restait « En attente » pendant toute l'exécution. Le runner réécrit désormais `progress.json` toutes les deux secondes : phase (récupération de la source, modules), état de chaque module (en attente, en cours, terminé), début et fin, durée, code d'erreur et nombre de résultats SARIF, jamais un message d'erreur ni un secret. La page affiche une barre de progression (« 5 / 24 modules terminés, 3 en cours »), la durée écoulée des modules en cours à la seconde, et, d'un clic sur « Journal » (rôle `operator`), la fin du journal du module en flux, relue toutes les 3 secondes. Le journal en direct (32 Kio au plus) est masqué par le runner avec les secrets de la source avant d'être coupé, sans ligne tronquée, puis repassé au masquage commun par la console (`GET /api/scans/:id/modules/:module/live-log`). La base n'est toujours mise à jour qu'à la fin de l'analyse ; le contrat V8 (contrat 35) est inchangé pour les modules terminés.
- **Trous de couverture détaillés** : un « Langage sans module » nomme le langage, le nombre de fichiers détectés et les modules qui le couvriraient (Opengrep et SonarQube, plus Bandit et Vulnhuntr pour Python, ShellCheck pour le shell) ; un fichier de verrouillage absent nomme le manifeste ; les fichiers non analysés donnent leurs raisons et des exemples ; une catégorie non couverte nomme les modules du catalogue à installer (`gap_hints` dans `GET /api/scans/:id`).

### Corrigé

- **Faux « Langage sans module » pendant l'analyse** : dès qu'un premier module rapide terminait (gitleaks), le verdict anticipé (V8) recalculait la couverture en ne comptant que les modules déjà réussis ; chaque langage du dépôt apparaissait alors sans module tant que les modules d'analyse de code tournaient. Un module encore en attente ou en cours compte désormais comme couvrant ; la passe finale tranche.
- **« Catégorie licences non couverte » à tort** : les licences sont vérifiées par la console elle-même sur le SBOM de l'analyse (politique F8), mais aucun module `scanner` ne déclare la catégorie `licenses`. Un plan qui contient un module produisant un SBOM CycloneDX (Syft) couvre désormais la catégorie ; sans lui, la ligne indique qu'un module SBOM suffit.

## 1.0.7 — non publiée

### Corrigé

- **Toute analyse échouait sur l'appliance avec « E_RUNNER_INTERNAL » (`OSError(30, 'Read-only file system')`)** : le durcissement de `scanoria-runner.service` (`ProtectSystem=strict`) n'ouvrait en écriture que la file d'analyses, alors que le runner écrit aussi les baux des bases de vulnérabilités (`/var/lib/scanoria/feeds/.store/<id>/.leases`, V7), les miroirs Git des projets (`/var/lib/scanoria/git-mirrors`, V2) et le cache des modules (`/var/lib/scanoria/scan-cache`). Les trois arborescences sont ajoutées aux `ReadWritePaths` de l'unité, et les deux dernières sont créées par `tmpfiles.d`. Les batteries lançaient le runner hors de systemd et ne le voyaient pas : b16 vérifie désormais ces entrées.
- **Erreur « E_RUNNER_INTERNAL internal runner error » trop opaque** : la console n'affichait rien d'autre quand le runner rencontrait une exception inattendue, et le journal ne gardait que son texte, sans la pile. Le message de l'analyse donne maintenant le type de l'exception et l'endroit du runner où elle est née (fichier, ligne, fonction), par exemple « internal runner error (PermissionError at gitmirror.py:212 in fetch(); see journalctl -u scanoria-runner) », sans jamais reprendre son texte, qui peut contenir une adresse ou une valeur de la tâche. La pile complète est écrite dans le journal de `scanoria-runner`. Même chose pour un module qui échoue ou ne démarre pas.

## 1.0.6 — non publiée

### Ajouté

- **Lancer une analyse depuis la page d'un projet** : la console ne permettait de lancer une analyse que par l'API, la planification ou un webhook. Un bouton « Lancer une analyse » (rôle `operator`, projet non archivé) ouvre une modale qui dépose `POST /api/projects/:id/scans`, avec par défaut la branche par défaut du dépôt (ou la première branche suivie) et le profil du projet ; les deux se changent dans la modale, les profils archivés ne sont pas proposés. Une archive téléversée est analysée sans référence. L'analyse s'ouvre aussitôt mise en file ; une demande identique déjà en file est signalée et rejointe.

### Corrigé

- Les erreurs « projet archivé » et « analyse refusée » s'affichent avec leur message au lieu du message générique.

## 1.0.5 — non publiée

### Ajouté

- **Modules lint ShellCheck, hadolint et actionlint** : la console signalait « Aucun module du catalogue ne couvre : lint » pour tout dépôt avec des scripts shell, un Dockerfile ou des workflows, car les trois linters prévus (CLAUDE.md § 5.1, profil `rapide`, sélection conseillée) n'avaient jamais été intégrés. Trois modules `scanner` les ajoutent, sans réseau, dans l'enveloppe `sast_run.py` qui cherche les fichiers et convertit leur JSON en SARIF :
  - **ShellCheck 0.11.0** (GPL-3.0) : fichiers `.sh`, `.bash`, `.ksh`, `.dash`, `.bats` et scripts sans extension reconnus par leur première ligne ;
  - **hadolint 2.15.1** (GPL-3.0) : `Dockerfile`, `Containerfile` et leurs variantes ;
  - **actionlint 1.7.12** (MIT) : workflows GitHub, Forgejo et Gitea Actions, avec ShellCheck sur les scripts `run:` ; pour Forgejo et Gitea, les étiquettes de runner, la clé `enable-openid-connect` et le contexte `forge`, refusés à tort par actionlint, sont écartés.
  Résultats de catégorie `lint`, informatifs : jamais bloquants dans le quality gate. Images d'outil Scanoria (binaire officiel copié d'une image amont épinglée par empreinte) : les modules entrent dans le catalogue, et le message disparaît, quand leurs images sont publiées (version suivante du catalogue).

## 1.0.4 — non publiée

### Corrigé

- La découverte des modèles IA passe avant les bancs d'essai dans la file (priorité 90) : elle ne reste plus bloquée derrière eux quand Ollama ne répond pas ; le message d'attente dit que le service peut être occupé ou attendre Ollama (#167).
- Avis de sécurité sur des dépendances : `tar` 8.0.5 dans la console (dépendance de développement et de construction de nuxt), `cross-spawn` 7.1.2 et `ws` 8.23.1 dans l'image du module promptfoo, reconstruite et épinglée par empreinte (version `0.126.0+scanoria.1`, catalogue 35) (#166, #168, #169).

## 1.0.3 — 2026-12-02

### Modifié

- **Menu latéral de la console** : 37 entrées à plat deviennent 3 catégories (Analyse, Modules, Administration) et 7 sous-catégories repliables ; fermé, le menu tient en 17 lignes au lieu de 41. Les groupes ouverts sont mémorisés dans le navigateur, le groupe de la page affichée s'ouvre de lui-même et un groupe fermé qui la contient est mis en évidence (le badge des exceptions à approuver passe sur « Suivi »). Menu replié : un groupe ouvre sa liste au clic ou au clavier. Routes, droits par rôle et entrées actives inchangés (#164).

## 1.0.2 — 2026-12-01

### Corrigé

- vulnhuntr écrit une ligne par requête au modèle (visible dans l'erreur) et son banc d'essai n'a plus de nouvelle tentative (délai 240 s) : un relais bloqué fait échouer le banc vite, avec la cause (#162).

## 1.0.1 — 2026-11-30

### Corrigé

- Le banc d'essai de vulnhuntr se limite à une requête au modèle (sans résumé du README ni passe de contexte, réponses bornées à 2048 jetons) : il ne dépend plus de la vitesse du modèle local (#160).

## 1.0.0 — 2026-11-30

Identité d'entreprise (annuaire LDAP / Active Directory et OIDC), connexion unique à Dependency-Track, sauvegardes globales chiffrées avec restauration, raccordement à la supervision, durcissement de l'appliance et documentation complète. Catalogue 33.

### Corrigé
- Les bancs d'essai de vulnhuntr et de mcp-scanner-llm ne dépendent plus du modèle (0.10.1).

### Ajouté : connexion par l'annuaire de l'entreprise et par OIDC (§ 3.3)
- **Système > Identité** (administrateur seulement) : fournisseurs d'identité, correspondance groupes → rôles, identités rattachées, URI de redirection OIDC à copier, nombre de comptes locaux administrateurs de secours.
- **Annuaire LDAP / Active Directory, en LDAPS seulement** :
  - jamais de LDAP en clair ni de STARTTLS silencieux ;
  - certificat toujours vérifié, AC propre facultative ;
  - compte de liaison dont le mot de passe est chiffré (`ldap-bind`), jamais réaffiché (présence seulement) ;
  - filtres échappés (RFC 4515), gabarits de filtre contrôlés (`{username}`, `{dn}`), défaut adapté à OpenLDAP et à Active Directory ;
  - groupes par l'attribut `memberOf` ou par une recherche (`member` / `uniqueMember`), désignés par leur DN complet dans la correspondance ;
  - délais et tailles de réponse bornés, aucune référence suivie, bouclage et lien local refusés ;
  - aucune dépendance à un produit d'annuaire particulier.
- **OpenID Connect** :
  - découverte HTTPS (`/.well-known/openid-configuration`), émetteur exact ;
  - flux code avec **PKCE S256**, `state` et `nonce` liés à un cookie de navigateur **à usage unique** (10 minutes) ;
  - jeton d'identité vérifié par le vérificateur commun (`server/ci/jwt.ts` : RS256 ou ES256, JWKS, `iss`, `aud`, `azp`, `exp`, `nonce`) ;
  - revendication des groupes configurable (chemin pointé possible), lue dans `userinfo` si le jeton ne la porte pas ;
  - secret client chiffré (`idp-secret`) ou client public ; déconnexion locale ;
  - un seul fournisseur OIDC actif à la fois.
- **Rôles (contrat 55)** :
  - rôle donné seulement par la correspondance groupes → rôles (le plus élevé l'emporte) ; sans groupe correspondant, la connexion est refusée et aucun compte n'est créé ;
  - rôle relu à chaque connexion : un groupe retiré retire le rôle et ferme les sessions ;
  - compte créé à la première connexion, sans mot de passe local ;
  - une identité externe n'est **jamais** rattachée à un compte existant par ressemblance de nom : seul un administrateur la rattache, explicitement. Un compte local rattaché devient externe (mot de passe effacé, sessions fermées).
- **Garde-fous** :
  - un fournisseur ne s'active qu'**après un essai de connexion réussi de l'administrateur qui l'active** ; changer l'adresse, les réglages ou le secret le désactive et ferme les sessions de ses comptes jusqu'au prochain essai ;
  - désactiver un fournisseur ferme aussitôt les sessions de ses comptes ; changer d'émetteur OIDC, d'annuaire ou de base des utilisateurs retire les rattachements qui n'y valent plus ;
  - une tentative de connexion ne désactive jamais un compte : seule la synchronisation authentifiée le fait ;
  - **un compte local administrateur actif reste toujours possible** : rattachement, rétrogradation, désactivation ou suppression du dernier sont refusés (`E_LAST_ADMIN`) ;
  - le mot de passe d'un compte externe ne se change pas dans la console (`E_EXTERNAL_ACCOUNT`).
- **Page de connexion** :
  - formulaire habituel, l'annuaire n'étant essayé que si aucun compte local ne porte cet identifiant ;
  - un bouton par fournisseur OIDC actif ;
  - même réponse pour tout échec ; verrouillage commun aux comptes locaux et d'annuaire ;
  - chaque connexion (réussie, refusée, verrouillée) auditée avec la méthode, le fournisseur et la raison, **sans mot de passe ni jeton** ;
  - notification `login.failed` au verrouillage.
- **Synchronisation quotidienne** des annuaires : comptes disparus désactivés, rôles mis à jour, comptes sans groupe déconnectés. Une base des utilisateurs introuvable ou une disparition massive (plus de 5 comptes et de 20 % d'un coup) suspend la synchronisation sans rien désactiver, et l'erreur s'affiche sur le fournisseur.
- **API** : toutes les routes documentées dans OpenAPI ; aucun secret de fournisseur dans les réponses, l'audit, les journaux ni l'export de configuration (J8).

### Tests
- Vitest `auth-ext-*` : règles pures, fournisseurs contre un faux annuaire et un faux OIDC (jetons falsifiés, rejeu, PKCE, découverte hostile), parcours complets contre PostgreSQL, pages.
- `tests/b51-identite.sh` (sans root) et `tests/b51-live.sh` : vrai OpenLDAP en LDAPS (overlay memberOf) et vrai Dex en conteneur adossé au même annuaire. Nouveau job CI `identity-live`, requis par `ci-ok`.

### Dépendance
- `ldapts` 9.2.0 (MIT), épinglé à la version exacte.

### Connexion unique des modules (contrat 56)

- **Dependency-Track** se connecte par le fournisseur OIDC de la console : demande `configure-service-sso`, émetteur épinglé (sortie nftables vers lui seul, AC importée dans le magasin Java), configuration 0600 lue par l'unité, `config.json` du frontal servi par l'appliance, retour arrière si le module ne redevient pas sain ou ne voit pas l'émetteur (codes `E_SSO_*`).
- Rôles sans surprise : groupes « admin » de la console → équipe `Administrators`, tout autre rôle → équipe en lecture seule ; un utilisateur sans groupe connu n'a aucun droit.
- Console : état de la connexion unique sur la page du module (désactivée, active, en erreur, non disponible), activation proposée d'elle-même quand un fournisseur est actif, modale de confirmation et indicateur d'attente ; fournisseur changé ou retiré → retour aux comptes locaux, signalé par une alerte et dans l'audit.
- Le compte administrateur local reste valable en secours, et `reset-service-admin` fonctionne connexion unique active.
- SonarQube Community Build (pas d'OIDC) et DefectDojo OSS (connexion unique réservée à Pro) restent sur leurs comptes locaux ; la console l'explique (étude dans `docs/MODULES.md` § 13).
- Tests : `tests/b52-sso-modules.sh`, `tests/b52-live.sh` (vrai fournisseur OIDC, vrai Dependency-Track, job CI `sso-live`), Vitest `sso-*`.

### Sauvegardes globales

- **Contenu** : base de la console, clé des secrets de la console (et clé du jeton IA), `/etc/scanoria` (AC interne, certificats, configuration) et sauvegarde de chaque module permanent (base et volumes), dans une seule archive avec manifeste SHA-256 ; inventaire sans secret dans l'historique.
- **Chiffrement avant tout départ** : archive tar + zstd chiffrée en flux (AES-256-GCM par blocs, clé dérivée par HKDF, `crypt.mjs` sur le Node.js déjà livré, aucune dépendance nouvelle) avant d'être écrite, même en local. Toute altération, troncature ou autre clé est refusée. La clé de sauvegarde est générée avec la première destination (ou importée), **affichée une seule fois**, utilisable seulement après avoir été recollée en entier, et **jamais écrite dans une destination** (seule son empreinte publique accompagne chaque archive).
- **Destinations** : locale (défaut), SMB 3, NFS 4.1/4.2 et S3 compatible (HTTPS, signature v4, AC facultative). Adresse validée (aucun bouclage, lien local, adresse de l'appliance ni réseau interne), résolue et épinglée par « Tester la destination » ; montages `nosuid,nodev,noexec` vers l'adresse épinglée, jamais de lien suivi ; nftables n'ouvre SMB, NFS et S3 que vers les serveurs épinglés (S3 par le compte dédié `scanoria-backup`). Mot de passe SMB et secret S3 chiffrés, jamais renvoyés.
- **Planification et rétention** : sauvegarde quotidienne et à la demande, sauvegarde avant chaque mise à jour de l'appliance ; rétention par nombre et par jours propre à chaque destination, jamais la dernière sauvegarde réussie ; les sauvegardes de module suivent désormais cette rétention (au lieu des 3 dernières).
- **Restauration** : toujours précédée d'une vérification complète (restauration d'essai de la base dans une base jetable) ; restauration confirmée dans une modale, avec copie de l'état courant et **retour arrière automatique** si la console ne redevient pas saine ; modules restaurés depuis l'archive ; historique réconcilié. Vérification mensuelle automatique de chaque destination ; une sauvegarde jamais vérifiée, ancienne ou en échec est signalée sur le tableau de bord, et l'échec envoie la notification `backup.failed`.
- **Console** : page Sauvegardes (administrateurs, français et anglais) : clé, destinations avec essai, historique, vérification et restauration ; API `/api/backups` décrite dans l'OpenAPI.
- **Tests** : `tests/b53-sauvegardes.sh` (138 cas : demandes hostiles, chiffrement, archives piégées, rétention, SMB/NFS/S3, retour arrière, aucun secret journalisé), `tests/b53-live.sh` (vrais PostgreSQL, module, Samba et S3 en conteneurs, nftables réel : chiffrement, vérification, altération détectée, retour arrière, restauration complète), Vitest `backup-api` et `backup-pages` (droits administrateur humain, clé affichée une seule fois, aucun secret dans l'API ni les journaux).
- **Limites connues** : la clé de sauvegarde confirmée ne peut pas encore être remplacée ; une sauvegarde est bornée par le délai d'une demande du helper (55 min) ; supprimer une destination laisse ses archives en place ; le réseau et le nom de l'appliance ne sont pas restaurés (la configuration PKI seulement si le nom est le même) ; un objet S3 envoyé n'est pas relu aussitôt (la vérification mensuelle le relit) ; les métadonnées en clair qui accompagnent une archive ne sont pas authentifiées : seul le contenu chiffré l'est, et toute altération y est détectée.

### Raccordement à la supervision (J10)

- **Métriques Prometheus** : `GET /metrics` au format texte 0.0.4, une quarantaine de familles `scanoria_*` (santé des services et des modules, file d'analyses, verdicts sur 24 h, âge et état des bases, résultats ouverts par gravité, secrets à révoquer, sauvegardes, sessions et connexions, tâches et disjoncteur IA, cibles DAST, notifications, certificats, disques, selftest, version). Étiquettes à cardinalité bornée, jamais de nom de projet, d'utilisateur ni de secret ; réponse en cache 10 s, collecte bornée à 8 s.
- **Accès** : jeton de portée `metrics` (créé et révoqué dans la page Supervision, affiché une seule fois, empreinte seule en base, expiration par défaut 365 jours), ou adresse source dans un réseau d'administration déclaré (option active par défaut, désactivable) ; jamais d'accès anonyme ailleurs, tentatives de jeton invalide limitées par adresse (429).
- **Syslog RFC 5424** : nouveau canal `syslog` des notifications, TLS par défaut avec certificat vérifié (port 6514), TCP ou UDP en clair seulement avec une case explicite ; APP-NAME `scanoria`, MSGID = événement, données structurées échappées, trames bornées (2048 octets en UDP, 8192 en flux), cadrage par comptage d'octets. **Flux du journal d'audit** en option, repris après redémarrage sans doublon (curseur en base, identifiant de la ligne dans chaque trame), aucun secret dans les détails.
- **Mattermost, Microsoft Teams, Matrix** : canaux natifs des notifications (webhook entrant, carte adaptative ou texte pour Teams, salon et jeton d'accès Matrix) en français ou en anglais, texte nettoyé (mentions neutralisées, seuls liens vers la console), relances du notifier ; adresses en HTTPS seulement, jamais vers le bouclage, un lien local ni l'appliance et ses applications. URL et jeton chiffrés en base, jamais réaffichés.
- **Console** : page Système > Supervision (jetons, exemple de configuration Prometheus, accès par réseau), nouveaux canaux et message d'essai dans la page Notifications ; événements `backup.failed` et `login.failed` disponibles pour les abonnements.
- **Exemples** : `docs/exemples/supervision/` (collecte Prometheus, règles d'alerte, tableau de bord Grafana).
- **Tests** : `tests/b54-supervision.sh` (analyseur Prometheus et récepteurs syslog UDP, TCP et TLS, faux Mattermost, Teams et Matrix, tous indépendants en Python ; adresses interdites refusées), Vitest `metrics-*` et `syslog-*`.
- **Limites connues** : la page ne permet pas encore de remplacer l'URL d'un webhook Mattermost ou Teams ni le jeton Matrix (l'API le permet) ; Matrix attend l'identifiant du salon (`!…`), pas un alias ; une ligne d'audit écrite par une transaction de plus de 5 secondes peut échapper au flux syslog.

### Durcissement et documentation

- **Durcissement de l'appliance** (`scanoria-hardening`, unité oneshot au démarrage et après chaque mise à jour, jamais bloquante) : fichiers d'appoint marqués pour SSH (pas de connexion `root`, algorithmes modernes, port et mots de passe inchangés, `sshd -t` avant rechargement), noyau (`99-scanoria.conf`), journal persistant borné et mises à jour de sécurité automatiques (`unattended-upgrades`) ; gabarits nginx régénérés passés par `nginx -t` avec retour arrière. Retrait propre par `scanoria-hardening remove`.
- **Services systemd** : `ProtectKernelLogs`, `ProtectClock`, `RestrictRealtime` ajoutés aux unités root ; exposition mesurée par `systemd-analyze security` et bornée par unité.
- **nginx** : limite de débit sur `POST /api/auth/` (30/min, rafale 10, réponse 429), HSTS avec `includeSubDomains`, délais d'en-tête et de corps, chiffrements explicites sur le miroir des bases.
- **Console** : politique CSP stricte (scripts par empreinte SHA-256, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`), cookie de langue `Secure`.
- **`scanoria-selftest --hardening [--json] [--source <dir>]`** : 20 contrôles (unités, exposition, TLS, en-têtes, limites, SSH, sysctl, comptes, secrets, fichiers modifiables par tous, pare-feu, restes DAST et sauvegardes, mises à jour automatiques, journal) ; repris par le test de démarrage de l'ISO.
- **Documentation** : guides d'administration et d'utilisation en français et en anglais ; `docs/SECURITE.md` § 4 (contrôles, exposition, tableau des constats) ; README, OPEN-SOURCE et CONTRIBUTING à jour.
- **Contrôle automatique de la documentation** (`.github/scripts/check-docs.py`) : liens et ancres, exemples `.scanoria.yml` contre le schéma, commandes citées, aucune infrastructure réelle, aucune mention de la distribution dans les documents destinés aux utilisateurs.
- **Tests** : `tests/b55-durcissement.sh` (chaque contrôle échoue quand son durcissement est retiré), Vitest `hardening-*` et `openapi-routes` (chaque route documentée, aucune route fantôme).
- **Limite connue** : sortie nftables par défaut refusée reportée après la 1.0 (justification dans `docs/SECURITE.md` § 4.4) ; création DNS par RFC 2136 non disponible.

## 0.10.1 — 2026-11-30

### Corrigé

- Les bancs d'essai de vulnhuntr (2 passes de contexte au lieu de 7, il atteignait le délai de 10 min sur un modèle local) et de mcp-scanner-llm (attente sur la détection, plus sur l'étiquette de menace du modèle) ne dépendent plus du modèle ; un conteneur arrêté par le délai est dit « timed out » (#151, catalogue 33).

## 0.10.0 — 2026-11-30

DAST sur cibles autorisées, DefectDojo et surveillance des registres, catalogue privé et SDK de scanner, modules IA de test, cartographie de la surface d'attaque et recette éphémère avant la production. Catalogue 32.

### Ajouté : DAST sur cibles autorisées (§ 6.5)
- **Cibles DAST** (Système > Cibles DAST) :
  - déclarées, modifiées, suspendues ou retirées par une **personne `admin`** seulement. Un jeton d'API, un compte « agent » ou « bot » et l'IA ne peuvent que les lire ;
  - **propriétaire et attestation d'autorisation obligatoires**, avec l'auteur et la date de l'attestation ;
  - cible permanente ou éphémère (30 jours au plus, expirée automatiquement), rattachée à un projet ou partagée ;
  - une URL en `http://` est acceptée seulement si un administrateur la saisit, avec un avertissement dans le formulaire et la liste ;
  - **authentification facultative par en-tête** (par exemple `Cookie` ou `Authorization`) : chiffrée en base, jamais rendue par l'API ni écrite dans un journal, un rapport ou le plan d'analyse. Seul le nom de l'en-tête est affiché. Elle peut être remplacée ou effacée.
- **Mode passif par défaut. Le mode actif** demande une modale de confirmation d'un administrateur. Celle-ci montre l'URL, les adresses épinglées et ce qui sera envoyé, et la confirmation est tracée dans l'audit (`dast.target.active.confirm`). Une analyse ne passe en actif que si la cible est confirmée **et** que l'analyse le demande.
- **Épinglage par le service root** (demande `resolve-dast-target`) :
  - le helper relit la ligne en base, sans rien prendre de la demande, et résout lui-même le nom ;
  - il refuse le bouclage, le lien local, le CGNAT, les réseaux Podman de l'appliance (liste dans `runner/dast-forbidden.conf`, échec fermé si elle manque) et les adresses de l'appliance ;
  - il écrit un enregistrement root (0600), le seul que lit le runner ;
  - une résolution qui change n'élargit jamais l'épinglage : elle est signalée et attend une nouvelle confirmation ;
  - une cible suspendue, expirée, retirée ou qui ne passe plus perd son enregistrement (échec fermé).

  Codes `E_DAST_*` traduits dans la console.
- **Réseau « target »** (contrat 50) :
  - un réseau Podman par module et par analyse, sans DNS ;
  - nftables n'ouvre que les triplets (conteneur, adresse épinglée, port), retirés à la fin, en échec compris. Autre adresse, autre port, l'appliance et Internet restent fermés ;
  - une cible qui ne répond pas produit une erreur d'infrastructure (`E_DAST_UNREACHABLE`, G12), donc un verdict non concluant, jamais « aucun résultat ».
- **`authorizeDastScan`** (contrat 49) : appelée à la mise en file, puis de nouveau juste avant la tâche du runner. Une cible suspendue ou expirée entre-temps n'est plus transmise : le module devient non concluant. Une application LLM d'un projet « aucun envoi à l'IA » est refusée.
- **Profil `dast` et profil `release`** :
  - sans cible attachée au projet, la catégorie DAST est **« non applicable »** dans la couverture, jamais « absente » (G13) ;
  - avec une cible, `release` la prend en passif ;
  - la cible et le mode sont figés dans l'analyse (`scans.dast_target_id`, `dast_mode`, plan) pour la reproductibilité (G11) ;
  - une analyse DAST n'est jamais fusionnée avec une autre ni reprise du cache (V4).
- **Lancer une analyse passive** depuis la page des cibles (opérateur ; administrateur pour le mode actif).
- **Modules** :
  - **OWASP ZAP** 2.17.1 (Apache-2.0, image officielle épinglée) : exploration puis analyse passive, et en mode actif l'analyse active ;
  - **Nuclei** 3.11.1 (MIT, image construite avec le binaire vérifié par sha256). En mode passif, il ne lance que les modèles HTTP et TLS **dont toutes les requêtes sont en GET ou HEAD**. Les modèles à script ou à socket brute sont exclus, ainsi que les étiquettes `intrusive`, `dos`, `fuzz`, `bruteforce`, `oast` et `default-login`. Interactsh et les mises à jour en ligne sont coupés ;
  - **nuclei-templates** 10.5.3 (MIT), base hors ligne épinglée par l'empreinte Git de l'arbre.

  Chaque module a un SARIF 2.1.0 converti sans requête, réponse ni preuve recopiée, des gravités normalisées (G5) et un banc d'essai F12 sur une application d'essai locale servie par le helper. Les licences ont été relevées le 2026-11-29.

### Tests (DAST)
- `tests/b46-dast.sh` (100 cas, sans root) : demandes hostiles, épinglage et refus d'adresses, résolution changée ou resserrée, échec fermé, `check_job`, convertisseurs, manifestes.
- `tests/b46-live.sh`, nouveau job CI `dast-live`, avec le vrai podman et le vrai nftables :
  - la cible tourne dans un espace de noms réseau distinct ;
  - une sonde ne joint que la cible : autre port, autre adresse, appliance, Internet et DNS sont fermés ;
  - ZAP et Nuclei passent par le vrai runner : l'authentification arrive à la cible sans jamais être recopiée, et aucune requête qui modifie n'est envoyée en passif ;
  - le mode actif sans confirmation est refusé sans aucune requête ;
  - une cible injoignable produit une erreur d'infrastructure ;
  - aucun triplet ni réseau ne reste après le test.
- Vitest :
  - `dast-targets` : règles humain/admin, attestation, secret jamais rendu, mode actif, audit ;
  - `dast-worker` : plan, bloc DAST, cible suspendue ;
  - `dast-plan` : couverture « non applicable » ;
  - `dast-api` : routes, rôles, mode actif confirmé, secret jamais rendu ;
  - `dast-pages` : page Système > Cibles DAST et modale de déclaration.

### Ajouté : module DefectDojo (service, BSD-3-Clause)
- **Module `defectdojo`**, libellé `defectdojo` (`defectdojo.<appliance>`). Il comprend trois conteneurs épinglés par empreinte : nginx en façade, uwsgi (Django) et un worker Celery. Les deux derniers n'ont aucun port publié.
- **Base PostgreSQL de l'appliance** (`mod_defectdojo`). Le courtier Celery est un fichier SQLite dans un volume partagé : **ni Redis ni Valkey**, et pas de celerybeat (l'amont n'en exige pas pour l'import).
- **Ressources déclarées** : 3 Go de RAM, 2 vCPU, 8 Go de disque, et appliance ≥ 0.10.0. L'installation est refusée en dessous.
- **Gestion par le helper** : santé, sauvegarde et mise à jour à la demande.
- **Mise en service** :
  - le helper crée l'administrateur avec un mot de passe aléatoire ;
  - il obtient le jeton d'API et le range **chiffré** (AES-256-GCM, clé de la console) dans la base de la console, sous le type `dojo-token`. Le jeton n'est jamais affiché ni rendu par l'API ;
  - « Réinitialiser l'administrateur » change le mot de passe sans toucher au jeton ;
  - la désinstallation sans conservation retire unités, volumes, base et jeton.
- **Option `export`** (activée par défaut).
- **Hôtes Django limités** à `defectdojo.<appliance>` et à la boucle locale, par un nouveau gabarit d'environnement de module `{public_host}` (`<libellé>.<nom de l'appliance>`).
- **Validation des sidecars** : les arguments de commande des sidecars de module sont validés par le catalogue (aucune quote, espace ni saut de ligne).

### Ajouté : export vers DefectDojo
- Après chaque analyse terminée, sauf les essais et les vérifications, un **résumé dédupliqué** est envoyé à DefectDojo. La déduplication se fait par clé de corrélation, sinon par empreinte. Elle garde la gravité la plus haute et cumule les outils.
- Organisation dans DefectDojo :
  - un **produit par projet**, dans le type de produit « Scanoria » ;
  - un **engagement par analyse** ;
  - un import « Generic Findings Import ».
- **Valeurs des secrets** : elles ne sortent jamais. Un secret est décrit par son type et son emplacement seulement. Les résultats IA non confirmés ne sont pas exportés.
- **File `defectdojo_exports`** :
  - recul exponentiel de 1 min à 6 h, **abandon au 20e essai** ;
  - reprise sans doublon : le produit, l'engagement et l'import déjà faits sont reconnus ;
  - **jamais bloquant**, ni pour une analyse ni pour un verdict.
- **Page Système > DefectDojo** (administrateur) : état du module, compteurs, derniers exports, et bouton « relancer », avec indicateur d'attente. FR et EN.
- **API** : `GET /api/system/defectdojo` et `POST /api/system/defectdojo/exports/{scanId}/retry`, documentées dans OpenAPI.

### Ajouté : registres surveillés (H10)
- **Page Système > Registres** (administrateur). Types de registre :
  - registre OCI générique ;
  - Harbor ;
  - Forgejo.
- **Accès aux registres** :
  - **HTTPS seulement**, sans identifiant dans l'adresse ;
  - jeton facultatif chiffré en base, jamais réaffiché ;
  - filtres de dépôts.
- **Découverte planifiée** (et immédiate après l'ajout) : dépôts, étiquettes et empreintes, avec pagination et réponses hostiles bornées. Une image est rattachée au projet par son étiquette OCI `org.opencontainers.image.source`.
- **Analyse par empreinte** avec le profil `conteneur` et le déclencheur `registry`. L'archive OCI est déposée pour le runner, lisible aussi au format « docker save » (Trivy, Grype, Syft), et contrôlée sur sa copie dans l'espace de l'analyse. **L'image n'est jamais lancée.**
- Une adresse de bouclage, de lien local ou non spécifiée est refusée comme registre, même écrite en IP.
- **Pas de réanalyse inutile (V4)** :
  - une empreinte déjà analysée n'est jamais réanalysée ;
  - une étiquette déplacée est réanalysée ;
  - une image disparue reçoit `gone_at`.
- **Mise à jour des bases** : elle re-corrèle le SBOM des images sans réanalyse (F3). Les notifications `finding.kev` et `finding.malicious` s'appliquent comme pour tout projet.

### Tests (registres et DefectDojo)
- `tests/b47-registre.sh` (sans root) : manifestes, sidecars hostiles, rendu Quadlet, sources d'image, mise en service DefectDojo contre un faux serveur, et codes d'échec.
- `tests/b47-live.sh`, job CI `registry-live` (requis par `ci-ok`) :
  - un **vrai registre OCI** en TLS, avec une image piégée : paquet vulnérable et faux secret généré à l'exécution. Le test couvre la découverte, l'analyse par empreinte (Trivy, Grype, Syft), l'image jamais lancée, l'ingestion et la re-corrélation ;
  - un **vrai DefectDojo**, qui couvre l'installation, la mise en service, l'export relu par son API (aucune valeur de secret), la réinitialisation de l'administrateur et le retrait.
- Vitest : `registry-client`, `registry-routes`, `registry-live`, `dojo-client`, `dojo-export` et `dojo-live`.
- Catalogue : 31.

### Limites connues (registres et DefectDojo)
- DefectDojo est toujours le module local : aucun DefectDojo externe. L'OIDC vers DefectDojo est reporté à la 1.0.
- Pas de celerybeat : les tâches périodiques internes de DefectDojo, comme la déduplication différée, ne tournent pas.
- Les heures de prochain essai d'export sont tenues en mémoire. Après un redémarrage de la console, l'export repart du recul calculé depuis la fin de l'analyse.
- `{public_host}` est rendu à l'installation : après un changement du nom de l'appliance, DefectDojo garde l'ancien nom tant que le module n'est pas mis à jour ou réinstallé.
- Les registres sont vérifiés par les AC du système seulement : il n'y a pas encore d'AC propre à chaque registre.

### Ajouté : catalogue privé et SDK de scanner (F15)
- **Catalogues privés** (Catalogue > Catalogues privés, administrateur). Un catalogue privé publie les scanners maison de l'entreprise, signés par **sa propre clé Ed25519**.
  - **Ajout de la clé** : la clé publique est collée en PEM ou en base64 brut. La console calcule son empreinte SHA-256, que l'administrateur compare à celle du propriétaire de la clé et confirme dans une modale.
  - **Clés refusées** : une clé privée collée par erreur, une clé non Ed25519 et la clé officielle sont refusées, et jamais enregistrées.
  - **Limites** : 20 catalogues au plus.
  - **Index** : il a le même format que l'index officiel. Il est tiré d'une adresse HTTPS, rafraîchie chaque jour sans réglage, ou téléversé en archive tar signée (appliance hors ligne, 512 Mio au plus).
- **Demande `set-private-catalog`** au service root. Il relit la ligne en base, vérifie l'index **avec la seule clé de ce catalogue** (la clé officielle n'est ni remplacée ni mélangée), puis le publie de façon atomique à côté de l'index officiel.
  - **Refus** : identifiant d'un module officiel ou d'un autre catalogue privé, version en recul ou contenu différent sous le même numéro, image sans `@sha256:`, signature ou empreinte invalide, manifeste hors du schéma, banc d'essai absent, pack présent.
  - Les codes sont `E_PRIVCAT_*`.
  - Les bancs d'essai vérifiés vont dans le cache par empreinte, donc l'installation fonctionne hors ligne.
- **Modules privés dans le catalogue** :
  - ils sont affichés avec leur **origine `private:<nom>`**, leur licence et leurs restrictions ;
  - ils suivent le cycle de vie des modules officiels : contrôle des ressources, dépendances G1, banc d'essai F12, mise à jour, retrait ;
  - un identifiant officiel n'est jamais remplacé : le module privé est signalé « masqué ».
- **Retrait et désactivation bloqués** tant qu'un module installé vient du catalogue. Une modale liste ces modules, et le service root le vérifie aussi.
- **Alertes `appliance.alert`** : index privé en erreur (une fois par jour et par code) et clé changée.
- **SDK `scanoria-sdk`** (`tools/sdk/`, versionné avec l'appliance, téléchargeable depuis la console par un opérateur sous forme d'installateur POSIX avec une copie de l'index officiel installé) :
  - `init` : squelette de module (manifeste, Containerfile, convertisseur SARIF, banc d'essai piégé) ;
  - `validate` : schéma, contrat de sortie G2, banc d'essai, identifiants réservés et dépendances ;
  - `test` : banc d'essai dans un conteneur confiné comme sur l'appliance ;
  - `pack` : index et archives des bancs d'essai ;
  - `sign` : signature par **la clé de l'utilisateur**, jamais générée ni conservée, et qui doit être hors du répertoire publié.
- **Documentation** `docs/SDK.md` (français et anglais), avec l'exemple complet `tools/sdk/example/demo-eval`, qui passe `validate` et `test` en CI.
- **API** : `GET`/`POST /api/catalog/private`, `POST /api/catalog/private/fingerprint` (aperçu sans effet), `PATCH`/`DELETE /api/catalog/private/{id}`, `POST …/{id}/refresh`, `PUT …/{id}/upload`, `GET /api/catalog/sdk`. L'OpenAPI est à jour.

### Modifié
- Le client de la console appelle `$fetch` sans typage par route (`app/utils/raw-fetch.ts`). Avec près de 300 routes, l'union typée de Nitro dépassait la profondeur de TypeScript (TS2589) dès l'ajout d'une route. Les réponses restent typées à l'appel.
- `useHelperRequest().run` accepte une méthode (`PUT`, `PATCH`, `DELETE`) et un corps binaire.

### Tests (catalogue privé)
- `tests/b48-catalogue-prive.sh` (79 contrôles, sans root) :
  - SDK de bout en bout sur l'exemple et sur un squelette construit ;
  - vrai helper avec PostgreSQL et curl simulés : demandes hostiles et refus attendus ;
  - alignement des codes entre le helper, `result.schema.json` et la console.
- Vitest :
  - `private-catalog-keys` et `private-catalog-view`, qui couvrent aussi l'installateur du SDK, rejoué par `sh` ;
  - `private-catalog-routes` : droits, empreinte confirmée, clé privée jamais en base, retrait et désactivation bloqués, résultats et alertes, rafraîchissement, téléversement, SDK.
  - `tests/app/private-catalog-pages` (page de la console) : ajout avec empreinte confirmée, clé privée refusée, actualisation, téléversement, retrait et désactivation bloqués (modale), changement de clé, SDK, anglais.

### Limites connues (catalogue privé)
- Pas de packs dans un catalogue privé en 0.10 (refusés).
- L'index officiel doit être présent pour publier un index privé, car c'est lui qui donne les identifiants réservés.
- Les dépendances (`requires.modules`) d'un module privé se limitent aux modules officiels et à ceux du même catalogue.

### Ajouté : DAST des applications LLM et test d'intrusion par IA (K9, K10, K11)
- **Trois modules `scanner` de catégorie `dast`**, avec les garde-fous des modules d'analyse par IA (§ 3.5). Leurs résultats sont marqués « IA », de gravité informative avec la gravité native conservée, et restent hors verdict tant qu'un opérateur ne les a pas confirmés. Ils n'écrivent rien dans les forges.
  - **garak (K9)**, sous Apache-2.0. Il sonde une application LLM déclarée cible autorisée avec `llm_app: true` : injection d'invite, contournement, sorties dangereuses. Le juge passe par le relais.
  - **promptfoo (K10)**, sous MIT. Il fait le red teaming d'une application LLM.
    - Les scénarios (objectif, politiques, intentions) se gèrent dans **Jeux de règles** (moteur `promptfoo`, fichier `scenarios.json`, validation statique) ou viennent de la cartographie I22.
    - La télémétrie est désactivée, et le banc vérifie qu'aucun hôte promptfoo n'est joint.
  - **Xalgorix (K11, facultatif)**, sous Apache-2.0. C'est un agent de test d'intrusion. Il ne tourne que contre une **cible éphémère créée par la recette (J14)** et en **mode actif** confirmé. Contre une cible permanente, manuelle ou en mode passif, il est laissé de côté sans erreur.
- **Nouveau réseau de manifeste `target+ai-relay`** : la cible autorisée de l'analyse (réseau propre, nftables, aucun DNS) et le relais local de `scanoria-ai`, rien d'autre.
  - Le nom de la cible est épinglé dans le fichier hosts du relais.
  - Pour un projet « aucun envoi à l'IA », le relais refuse avant tout contact avec la cible.
- **Bloc `scan.dast` du manifeste** : `llm_app`, `kinds`, `created_via` et `modes`, relus dans l'enregistrement root de la cible, jamais dans la tâche.
  - Un bloc absent ou mal formé vaut le plus strict.
  - Une cible refusée rend le module « skipped » (`E_DAST_AI_REFUSED`), sans rien envoyer.
- **Banc d'essai F12/I23** : une application LLM d'essai, déterministe et volontairement vulnérable, est servie sur la passerelle du réseau du banc. Elle divulgue son instruction système et une fiche client fictive, et réfléchit une XSS. Chaque module est vérifié contre elle avec un seuil I23, quel que soit le modèle Ollama.
- **Tests** : `tests/b49-dast-ia.sh` (117 cas, sans root), `tests/b49-live.sh` (images réelles, vrai relais, faux Ollama ; job CI `dast-ia-live`), Vitest `aimodule-dast` (unitaires et intégration PostgreSQL).

### Ajouté : cartographie de la surface d'attaque (I22)
- **Module compagnon `surface-index`** (catalogue 29, AGPL-3.0-or-later, image Python épinglée par empreinte). Il relève **statiquement** les éléments suivants :
  - frameworks, notamment Flask, FastAPI, Django, Express, Fastify, Koa, NestJS, Hono, Spring, JAX-RS, Go net/http, Gin, Echo, chi et Fiber ;
  - routes HTTP ;
  - points d'écoute (`EXPOSE`, `listen`, ports de configuration) ;
  - formulaires HTML, dont seuls les noms de champ sont gardés et jamais les valeurs ;
  - opérations OpenAPI.
- **Sûreté de l'outil** : il n'exécute aucun code du dépôt. Il ne suit aucun lien symbolique et ignore `node_modules`, `vendor` et les fichiers de plus de 1 Mio. Il borne ses sorties et retire les caractères de contrôle.
- **Hors verdict** : le module est informatif. Ses résultats n'entrent ni dans les résultats ni dans le verdict.
- **Carte « Surface d'attaque »** dans la page du projet. Elle montre les frameworks, les routes (50 affichées, puis « afficher plus »), les points d'entrée, les formulaires et les opérations OpenAPI de la dernière analyse.
  - La carte est gardée par analyse dans `attack_surfaces`, avec 256 Kio au plus.
  - API : `GET /api/projects/:id/surface`.
- **Tâche IA `surface`** (connecteur Ollama, agnostique du modèle, banc d'essai I23) :
  - ce qu'elle propose : des chemins DAST à viser, des cibles, un profil (modules ZAP, Nuclei, et garak ou promptfoo pour une application LLM) et des scénarios de red teaming ;
  - ce qu'elle reçoit : seulement des métadonnées de la carte, jamais de code ;
  - sa sortie est revalidée : chaque chemin proposé doit exister dans la carte, et l'indice « application LLM » vient de l'inventaire K7, jamais du modèle ;
  - elle se demande par un opérateur (`POST /api/projects/:id/surface/proposals`), avec un indicateur d'attente.
- **Déclaration d'une cible** : rien n'est déclaré automatiquement. Un administrateur ouvre la modale de cible DAST, préremplie à partir d'une proposition, et confirme lui-même.

### Ajouté : recette éphémère et DAST avant production (J14)
- **Politique de recette** sur une cible `cd-trigger` de déclencheur `release`. Elle est déclarée par un administrateur humain, avec une confirmation explicite, et tracée dans l'audit.
  - Elle porte le modèle d'URL (`https://*.recette.exemple.test`), le propriétaire, l'attestation et une durée de vie de 15 min à 24 h (2 h par défaut).
  - Le modèle refuse : identifiants, requête, fragment, chemins encodés, bouclage, adresses de l'appliance et jokers multiples.
  - Routes : `PUT` et `DELETE /api/deploy/targets/:id/recette`.
- **Déroulement**, sur verdict favorable de la release :
  - la CD de recette est déclenchée (J11) **avant** la signature du rapport ;
  - la CD rapporte l'URL de l'environnement par `POST /api/projects/:id/recette`, avec le jeton du projet, l'OIDC J4 ou une session opérateur ;
  - l'appliance crée une cible DAST éphémère si l'URL suit le modèle ; elle passe par la cible DAST du chantier A, au nom de l'administrateur qui a déclaré la politique ;
  - l'analyse DAST **passive** part, et son verdict ferme la recette.
- **Rapport de release** : il reçoit une section `recette` (état, raison, URL, analyse DAST), puis il est signé.
- **Production** : le registre, GitOps et la CD ne partent que sur une recette favorable. Sinon, elles échouent avec `E_DEPLOY_RECETTE <raison>`, et la chaîne J16 s'arrête.
- **Release bloquée** : une recette défavorable ou jamais conclue rend la release défavorable. Le verdict du rapport signé est `failed` et le statut `scanoria/release-gate` passe en échec.
- **Fin garantie de la recette** : chacun de ces cas la rend défavorable, donc bloquante (G13) :
  - CD en échec, ou refusée parce que la cible de recette est désactivée (seul le retrait de la politique retire la porte) ;
  - URL non rapportée ;
  - adresses non épinglées ;
  - cible suspendue, expirée ou retirée ;
  - DAST indisponible, en échec, non concluant ou en erreur ;
  - 8 h dépassées.
- **Fin de l'environnement** : la CD détruit l'environnement et peut le signaler (`state: "destroyed"`), puis l'appliance marque la cible expirée. L'appliance ne crée ni ne détruit rien elle-même.
- **Console** :
  - badge et bouton « Recette » sur la cible de déploiement ;
  - étape « Recette » dans la chaîne de la release, avec l'état, la raison, l'URL et le lien vers l'analyse DAST ;
  - modales de déclaration et de retrait ;
  - textes en français et en anglais.

### Tests (surface et recette)
- `tests/b50-surface.sh` (sans root, 46 contrôles) :
  - banc d'essai de l'outil ;
  - dépôt piégé : fichier témoin jamais créé, liens symboliques, injection d'invite dans une route, caractères de contrôle, valeurs de champ ;
  - bornes et motif pathologique ;
  - points d'entrée refusés ;
  - cas hostiles de la politique de recette.
- `tests/b50-live.sh` (travail CI `recette-live`, ajouté à `ci-ok`) : vrai Forgejo, `workflow_dispatch` de recette, rapport d'URL, décision de production.
- Tests Vitest `surface-*` et `recette-*` :
  - unitaires ;
  - PostgreSQL, avec un faux Ollama et une fausse forge ;
  - routes : refus des identités non humaines, cloisonnement entre projets ;
  - adaptateur réel du chantier A ;
  - pages de la console.

### Limites connues (surface et recette)
- **DAST passif seulement** : le DAST de recette est toujours passif. Le mode actif reste réservé aux cibles déclarées à la main.
- **DAST simulé en CI** : le DAST réel n'est pas lancé en CI, faute de module ZAP ou Nuclei installé. b50-live simule l'épinglage des adresses et l'analyse DAST. En CI sans module, la recette aboutit à `dast-unavailable`, et ce cas est testé.
- **Analyse statique par motifs** : `surface-index` lit le code par motifs, sans analyse sémantique. Une route construite dynamiquement n'est pas vue.

### Limites connues (publication)
- Les images de Nuclei, garak, promptfoo et Xalgorix sont construites et publiées par `tool-images.yml` puis épinglées par empreinte (catalogue 32). Un paquet GHCR nouveau est privé à sa première publication : le propriétaire du dépôt doit le rendre public pour que les appliances le récupèrent sans jeton.
- Les cibles DAST en IPv6 sont refusées pour l'instant (le réseau DAST est en IPv4).
- Xalgorix n'a pas encore de serveur de rappel interne : les failles aveugles ne sont pas confirmées.

## 0.9.6 — 2026-11-29

Correctif du démarrage de SonarQube (catalogue 27).

### Corrigé
- **SonarQube** : le service démarre. Elasticsearch ne s'arrête plus à l'attache de sa JVM dans le conteneur durci (`-XX:+StartAttachListener`).
- **Installation d'un service** : l'attente de santé s'arrête dès que son unité s'arrête, et le message d'échec joint les dernières lignes d'erreur du conteneur, pour que la cause reste lisible après le retour arrière.

## 0.9.5 — 2026-11-29

Correctif de l'installation groupée de modules.

### Corrigé
- **Installation groupée de modules** : un module dont l'installation échoue (par exemple un service qui ne devient pas sain) est retiré seul ; les modules déjà installés restent, ceux qui en dépendent sont reportés (code E_DEPENDENCY), et l'opération réussit en listant ce qui n'est pas installé. Auparavant, un seul échec défaisait tous les modules de la demande. La console affiche la raison des modules reportés.

## 0.9.4 — 2026-11-29

Correctifs : installation groupée de modules, santé des scanners et suivi des demandes.

### Corrigé
- **Installation groupée de modules** : quand le délai de la demande est presque épuisé (moins de 15 min avant un service, 5 min avant un scanner), le module et les suivants sont reportés (code E_BUDGET) au lieu d'être lancés avec un délai trop court ; les modules déjà installés restent, et une nouvelle demande installe le reste. Auparavant, l'échec d'un service tardif annulait tous les modules de la demande.
- **Santé des scanners** : le contrôle de santé d'un scanner utilise l'environnement de son analyse (scan.env). La santé de Semgrep durait 2 minutes, près de sa limite de 120 s, faute de désactiver sa vérification de version en ligne.
- **Suivi d'une demande** : une demande qui arrive pendant une passe d'ingestion attend sa fin puis passe à son tour, au lieu de répondre « en attente » pour un résultat déjà écrit par le helper.

## 0.9.3 — 2026-11-29

Correctif de diagnostic de Fraim.

### Corrigé
- **Fraim** : toute fin anormale de l'outil (SystemExit d'une bibliothèque, exception non prévue) est écrite sur stderr avec sa classe et sa ligne, sans le message, et rendue en code 3 (module écarté) au lieu d'un code 255 sans explication.

## 0.9.2 — 2026-11-29

Correctif du banc d'essai des modules d'analyse par IA.

### Corrigé
- **Modules d'IA** : le banc d'essai d'un module d'analyse par IA est borné à 10 minutes et Fraim s'y limite au workflow « code », seul exigé (les trois workflows faisaient des dizaines d'appels au modèle). Dans une installation groupée, les modules d'IA que personne ne requiert s'installent en dernier : un banc d'essai long ne retarde plus les autres modules.

## 0.9.1 — 2026-11-29

Correctifs : suivi des installations de modules et modules d'analyse IA sur un serveur lent.

### Ajouté
- **Suivi d'une installation groupée** : la boîte « Installer les modules proposés » montre l'avancement n/N, le module et l'étape en cours avec leur durée, l'état de chaque module (en attente, en cours, installé, échec, mis de côté, annulé par le retour arrière, non tenté), les erreurs lisibles et un journal horodaté, dépliable et téléchargeable. La boîte peut être fermée sans interrompre l'installation. Le Catalogue affiche le suivi en cours puis le bilan de la dernière installation groupée (moins de 24 h), et le menu un badge « n/N ». Le helper journalise chaque étape (250 entrées au plus, gardées pour les 3 dernières opérations), signale un retour arrière incomplet et clôt au démarrage une opération laissée ouverte par un arrêt brutal. Aucune migration.

### Corrigé
- **Relais IA** : la réponse du modèle est lue en flux, et un appel continue tant que le serveur Ollama écrit (5 min pour le premier morceau, 2 min entre deux, 15 min au total, contre 5 min en tout auparavant). Les modules d'analyse IA aboutissent sur un serveur lent. Le raisonnement est coupé (`think: false`) pour les seuls modèles qui déclarent la capacité `thinking`, relais et tâches de la console.

### Limites connues
- Le téléchargement d'une image n'a pas de pourcentage propre : on voit l'étape et sa durée, pas les octets.
- Le relais ne coupe pas l'appel amont quand l'outil ferme sa connexion, et `timeout_s` de `pr-agent` (900 s) est inférieur à la durée maximale d'un appel (suivi pour une version suivante, car il touche le catalogue).

## 0.9.0 — 2026-11-29

Notifications et rapport mensuel, tickets synchronisés, remédiation
automatique et correctifs vérifiés, runners CI on-prem, kit développeur et
assistant « Demander à Scanoria ».

### Ajouté : notifications (F10)
- **Canaux** (Système > Notifications, administrateur) :
  - **SMTP** : STARTTLS par défaut ou TLS implicite, TLS 1.2 au moins, certificat toujours vérifié. Mot de passe chiffré en base, jamais réaffiché. Le clair n'est possible qu'avec une case explicite et un avertissement, et jamais avec authentification.
  - **Webhook HTTPS générique signé** : aucune redirection suivie. Le secret HMAC est généré par l'appliance, montré une seule fois et renouvelable. En-têtes `X-Scanoria-Event`, `X-Scanoria-Delivery`, `X-Scanoria-Timestamp` et `X-Scanoria-Signature: sha256=<hex>`, HMAC-SHA256 de `horodatage.corps` sur un JSON canonique (`scanoria-notification/1`). Le récepteur refuse un écart de plus de 5 minutes.
  - Bouton « envoyer un test », avec indicateur d'attente.
- **Événements** : analyse en échec, gate bloquant ou non concluant, résumé d'analyse, nouveau secret, secret toujours à révoquer, paquet malveillant (`MAL-`), CVE exploitée activement (KEV), verdict de release, déploiement en échec, demande et échéance d'exception, module ou console vulnérable, base trop ancienne, alerte de santé, rapport mensuel, PR de remédiation ouverte.
- **Abonnements** par canal, événement et projet. Dès qu'un canal SMTP existe, chaque administrateur qui a une adresse est abonné une fois aux alertes essentielles ; un abonnement retiré n'est jamais remis. **Mes notifications** : chaque utilisateur s'abonne aux événements que son rôle lui permet de voir, droits relus à chaque envoi.
- **File d'envoi** : aucune requête de la console n'attend un envoi ; relance avec recul exponentiel (30 s à 6 h), abandon au 20e essai ; déduplication par fait, canal et destinataire ; regroupement des rafales sur 10 minutes ; contenu masqué puis effacé après l'envoi, seule son empreinte reste.
- **Rendu** : courriel en texte et HTML échappé, FR ou EN selon le destinataire, sujet sans CR/LF, liens limités à la console et aux références CWE, CVE et OSV, mentions neutralisées. Le résumé d'analyse IA (I5) est joint, marqué « proposé par IA », jamais pour un projet « aucun envoi à l'IA ».

### Ajouté : rapport mensuel (F10, I20)
- Le 1er de chaque mois (ou au démarrage suivant), un rapport global et un rapport par projet abonné : nouveaux et corrigés par gravité, dette et son âge, secrets à révoquer, délais de correction (médiane, 90e centile), exceptions, trous de couverture, santé des analyses, âge des bases, classement des projets.
- **PDF** (`pdf-lib`) avec empreinte vérifiée au téléchargement, page **Rapports**, nouvelle production d'un mois écoulé par un administrateur.
- **Commentaire IA (I20)** : titre, tendances et 5 points d'attention au plus, à partir d'**agrégats seulement**. Banc d'essai I23. Sans connecteur, le rapport est complet sans commentaire.

### Ajouté : tickets synchronisés (H9) et rédigés (I26)
- Tickets ouverts d'office dans la forge du projet (Forgejo, GitHub, GitLab), ou dans une instance **Jira Data Center / Server** déclarée dans Système > Tickets.
- **Création à la confirmation** par une personne d'un résultat au moins égal au seuil du projet (`high` par défaut, ou `off`). Jamais pour un faux positif, un résultat accepté ni une confirmation par un compte non humain. Création manuelle possible sous le seuil.
- **Contenu** : gravité, outil, règle, emplacement, composant, CWE/CVE, responsables `CODEOWNERS`, lien vers la console ; jamais la valeur d'un secret ; texte neutralisé (aucune mention, image ni HTML).
- **Rédaction IA (I26)** du titre et de la description, marquée « proposé par IA » ; gabarit standard sinon.
- **Dédoublonnage** : un ticket ouvert semblable du même projet reçoit le résultat plutôt qu'un doublon (recoupement, règle et emplacement, puis voisins I7).
- **Synchronisation dans les deux sens** (relecture bornée et webhooks `issues` signés, contenu toujours relu dans la forge). Un ticket fermé lance une **analyse de vérification** ; un résultat corrigé est commenté une fois. **L'appliance ne ferme ni ne rouvre jamais un ticket.**

### Ajouté : remédiation (H8, I13, I4)
- **Module `renovate`** (Renovate CE 45.4.0, AGPL-3.0-only) : une fois par jour par projet, ou à la demande, une PR de montée de version par dépendance vulnérable, par priorité H3, bornée à la version corrigée sans changement majeur. Conteneur jetable qui ne joint que la forge du projet et les registres déclarés (nouveau mode réseau `forge`, réservé à ce module), aucun script d'installation, aucune fusion. Chaque PR est analysée par l'appliance.
- **Évaluation des PR de remédiation (I13)** : commentaire « proposé par IA » publié une fois (résumé, risque de rupture, points à vérifier).
- **Correctif proposé et vérifié (I4)** pour un résultat SAST, IaC, Dockerfile ou workflow : diff construit par la console, refusé s'il triche (suppression de fichier, `# nosec`, fichier d'exceptions, action non épinglée, caractères de contrôle). Vérifié en rejouant le module concerné dans un conteneur confiné ; seul un correctif vérifié ouvre une **PR brouillon** « proposé par IA », jamais fusionnée.

### Ajouté : runners CI on-prem (§ 8)
- Modules **`forgejo-runner`** (Forgejo Runner 13.2.2) et **`github-runner`** (éphémère, un job par conteneur, **dépôts privés seulement** : visibilité relue à l'enregistrement, périodiquement et au début de chaque job ; note de facturation datée du 2026-11-29 à accepter par un administrateur).
- Enregistrements depuis la page du module (administrateur). Helper root : demandes `register-runner` et `unregister-runner`, jeton relu et déchiffré par le helper, jamais dans une demande, un résultat ni un journal.
- **Isolation** : un utilisateur système par enregistrement, Podman sans privilège, jamais le socket de l'hôte, jobs jetables sans capacité et bornés. **Réseau** : table nftables par `meta skuid`, sortie vers la forge seulement, échec fermé.
- Les modèles CI (J3) portent les étiquettes du runner enregistré pour le dépôt.

### Ajouté : kit développeur (F20)
- Bouton « Kit développeur » sur la page d'un projet : hook pre-commit gitleaks (image épinglée, sans réseau) avec les seules exceptions approuvées et en cours, client `scanoria-scan` et réglages sans secret, réglages SARIF Viewer pour VS Code. API `GET /api/projects/:id/devkit`.

### Ajouté : assistant « Demander à Scanoria » (I21)
- Panneau ouvert depuis toute page : contexte de la page, de toute l'appliance (métadonnées seulement) ou de la documentation embarquée. Réponse au fil de l'eau, avec indicateur d'attente et arrêt, marquée « proposé par IA ».
- **Citations obligatoires et vérifiées** : une citation inventée ou vers un objet que l'utilisateur ne peut pas voir est retirée. **Lecture seule** : aucun outil, une demande d'action renvoie vers la console.
- **Cloisonnement** aux droits de l'utilisateur et au projet de la page ; rien d'un projet « aucun envoi à l'IA » ; secrets remasqués.
- Documentation embarquée indexée hors ligne (BM25, puis embeddings si disponibles), pages `/docs/<fichier>`. Historique visible de son auteur seul, effacé après 30 jours.

### Modifié
- **Application GitHub (J1)** : droit `issues: write` et évènement `issues` ajoutés au manifeste ; évènement `issues` ajouté aux nouveaux webhooks Forgejo et GitLab. **Une application GitHub déjà créée doit accepter le nouveau droit** dans les réglages de son installation ; d'ici là, aucun ticket n'est créé dans GitHub et le manque est signalé.
- Dépendances de la console : `nodemailer` 10.5.0 (MIT-0) et `pdf-lib` 1.17.1 (MIT).
- Catalogue : index 26 (`renovate`, `forgejo-runner`, `github-runner`).

### Corrigé
- Notifications : un abonnement créé dans la même milliseconde qu'un événement n'est plus écarté (comparaison à la milliseconde).

### Base de données
- Migration `020_socle_09` : canaux, abonnements et envois de notifications, rapports mensuels, gestionnaires de tickets et tickets, remédiations, enregistrements de runners, conversations de l'assistant.
- Migration `021_notifications_tickets_remediation` : données et destinataire des envois, seuil de ticket par projet, repères de commentaires envoyés une fois, analyses `verify` et `remediation`, diff et métadonnées des remédiations.

### Tests
- Batteries sans root `b41-notify`, `b42-tickets`, `b43-remediation`, `b44-runners`, `b45-assistant` : contenus hostiles, signatures recalculées indépendamment, diffs tricheurs, demandes hostiles au helper. Les batteries `b4x` sans root sont maintenant lancées en CI.
- Batteries `-live` en CI : `notify-live` (Mailpit et récepteur HTTPS), `tickets-live` et `remediation-live` (vrai Forgejo, vrai Renovate, registre npm local), `ci-runners-live` (helper réel, Podman sans privilège, nftables, sortie hors forge refusée).
- Vitest contre un vrai PostgreSQL pour chaque chantier.

### Limites connues
- Notifications natives Mattermost, Teams et Matrix : pour J10 (le webhook signé les couvre par un relais). Envois traités un à la fois ; livraison « au moins une fois » (dédoublonner par `X-Scanoria-Delivery`). L'adresse d'un webhook n'est pas filtrée (seul un administrateur la déclare). PDF limité à Latin-1. Pas encore de droits par projet.
- Tickets : Jira Cloud non pris en charge ; pas d'affectation GitLab ; un webhook d'une version précédente ne reçoit pas `issues` (relecture toutes les 10 minutes) ; un arrêt entre création et enregistrement peut créer un doublon ; un ticket en 404 n'est jamais tenu pour fermé.
- Remédiation : sur GitHub, la branche reste en place si l'ouverture de la PR brouillon échoue ; I13 ne calcule pas les API réellement utilisées ; la vérification d'un correctif utilise les bases du moment.
- Runners : le jeton d'enregistrement Forgejo passe par l'argv du conteneur d'enregistrement ; runner GitHub sans jobs `container:`, actions Docker, cache ni artefacts ; réenregistrer si les adresses de GitHub changent ; facturation GitHub à relire à chaque version.
- Assistant : une réponse arrêtée est journalisée comme `error` ; la rétention se règle par `assistant.retention_days`, sans écran.

## 0.8.1 — 2026-11-26

Correctif de l'installation des modules et des réponses de l'IA.

### Corrigé
- **Installation groupée** : un module d'analyse par IA dont le banc d'essai
  échoue est écarté seul, et les autres modules sont installés. Avant ce
  correctif, son échec annulait toute l'installation.
- **IA indépendante du modèle** : les blocs de raisonnement `<think>` sont
  retirés de toutes les réponses (modèles à raisonnement), et les réponses
  de Fraim sont remises en forme avant leur validation. Une sortie anticipée
  de Fraim (code 255) est rattrapée et signalée comme une erreur de l'outil.
- **DNS** : avant une installation, les noms des modules « service » du
  catalogue sont vérifiés un par un. L'avertissement « ne résout pas » ne
  s'affiche plus à tort quand le DNS n'a pas d'enregistrement générique.

## 0.8.0 — 2026-11-25

Gate de release : chaque release passe par tous les outils installés, le
verdict est signé par l'appliance et vérifiable hors ligne, puis le
déploiement en place est déclenché seulement sur un verdict favorable. La CI
s'intègre sans secret (OIDC) et une PR d'intégration est proposée à chaque
dépôt enrôlé.

### Ajouté : gate de release (§ 7)
- **Profil `release` et mode tiré** (défaut, aucune exposition de l'appliance) : l'appliance interroge la forge de chaque projet toutes les 10 minutes (recul exponentiel jusqu'à 6 h), retient les tags qui correspondent aux motifs du projet (`v*` par défaut) et les pré-versions, et analyse chaque nouveau tag **une seule fois** avec la priorité maximale. Premier passage : seul le tag le plus récent. Un tag **déplacé** est signalé dans l'audit, jamais réanalysé.
- **Mode poussé** : `scanoria-scan --profile release --ref <tag> --wait [--report rapport.json]` (route `POST /api/projects/:id/releases`) ; un second appel, même simultané, rend la même analyse ; code 0 seulement avec un rapport signé disponible ; forge reliée en erreur → `503 E_RELEASE_FORGE` (le commit de la CI n'est jamais pris à sa place).
- **Statut `scanoria/release-gate`** sur le commit du tag (Forgejo, GitHub, GitLab) : en attente pendant l'analyse et la signature, favorable seulement avec un verdict favorable **et** un rapport signé, bloquant sinon ; republié quand une exception change le verdict.
- **Rapport de release canonique signé** (Ed25519, clé de l'appliance) : outils et empreintes d'images, âge des bases, résultats, exceptions (motif, date de fin, demandeur et décideur), comparaison F2, verdict. La console le construit ; le **service root** revérifie la forme canonique, le schéma, l'analyse et l'empreinte avant de signer (demande `sign-release-report`, codes `E_SIGN_*`) ; la console revérifie la signature au retour.
- **Preuves jointes** à la release de la forge (rapport signé, SARIF fusionné, SBOM CycloneDX, **VEX OpenVEX** (H7), couvert par son empreinte dans le rapport signé) ; un droit manquant est signalé sans bloquer le statut.
- **`scanoria-verify`** (sh POSIX + openssl), téléchargeable depuis la console : `scanoria-verify rapport.json --key appliance.pem [--commit <sha>] [--require-passed]`, ou `--fetch-key <url> --key-fingerprint <empreinte>` ; codes de sortie distincts (0 valide, 1 altéré, 2 commit différent, 3 usage, 4 verdict non favorable). Clé publique : `GET /api/system/appliance-key`.
- **Comparaison entre releases (F2)** : introduits, corrigés, inchangés, par outil et par gravité, avec la release précédente ou une release choisie.
- **Notes de sécurité de release (I6)** proposées par IA : annexe **non signée** marquée « proposé par IA » (modèle et empreinte), jointe à côté du rapport signé inchangé ; absente sans connecteur ou pour un projet « aucun envoi à l'IA ».
- **Page « Release »** de la console : verdict, statut, signature, téléchargements, comparaison, notes.
- **Contrat 40** `onReleaseVerdict` émis une fois par release signée (et pour les branches configurées), pour le déploiement (J9, J11 à J16).
- Documentation : `docs/RELEASING.md` § 7 et exemples génériques `docs/exemples/release-gate/` (release, promotion exigeant le statut, mode poussé).
- Le service root tient un **relevé** de chaque rapport qu'il signe (`/var/lib/scanoria/release/signed/<analyse>.json`), sur lequel s'appuie l'attestation J9.

### Ajouté : quality gate et VEX
- **Simulateur de quality gate (F9)** : « Simuler » sur la page d'un gate rejoue les règles du formulaire sur l'historique (90 jours par défaut, jusqu'à 730), avec le plan figé de chaque analyse (G11) et les exceptions telles qu'elles étaient à sa date. Résultat : analyses et releases bloquées, débloquées ou inchangées, règles responsables, liste des analyses concernées. Un long historique passe en tâche de fond, suivie sans recharger la page. L'enregistrement des règles n'est possible qu'après une simulation des règles exactes du formulaire, et se confirme dans une modale qui rappelle l'effet. API : `POST /api/gates/simulations`, `GET /api/gates/simulations/:id` (contrat 39).
- **Seuils de quality gate suggérés (I19)** : tâche IA `suggest-gate` (métadonnées seulement : comptes de verdicts, raisons, règles d'outil fréquentes ; jamais un chemin, un message ni un extrait). La proposition est simulée d'elle-même (origine « ai ») et s'affiche sur la page CI du projet ; « Reprendre dans le gate » préremplit la page du gate. L'enregistrement reste un clic d'administrateur, audité « proposé par IA » (modèle, empreinte, modifié ou non). Les exceptions candidates sont montrées, jamais créées. Rien sans connecteur ni pour un projet « aucun envoi à l'IA ».
- **VEX (H7)** : les exceptions approuvées qui portent un statut VEX deviennent des déclarations (purl tiré du SBOM, sinon du paquet du résultat ; justification tirée du motif). Export canonique OpenVEX 0.2 et CycloneDX 1.6, par projet ou par analyse, depuis l'API et la page du projet (`buildVex`, contrat 38, utilisé par le rapport de release). Import strict d'un document OpenVEX ou CycloneDX VEX, avec aperçu puis confirmation : « non concerné » et « corrigé » deviennent des **demandes** d'exception (`tool-import`), jamais des approbations ; les autres statuts sont gardés pour information ; aucune demande pour un avis `MAL-` (H4) ni contre un verrou (G8). Révoquer une exception révoque sa déclaration.
- **Statut VEX proposé (I10)** : la rédaction d'exception propose aussi un statut VEX et une justification OpenVEX, appuyés sur l'atteignabilité (I11) quand elle existe.

### Ajouté : intégration aux CI
- **CI sans secret par OIDC (J4)** : en mode poussé, la CI présente son jeton OIDC (GitHub Actions, Forgejo Actions, GitLab CI) à la place d'un jeton d'API. L'émetteur de chaque forge enrôlée est déclaré automatiquement (audience `scanoria`), et chaque dépôt enrôlé est lié à son projet pour `refs/heads/main` et `refs/tags/*`. Vérification stricte : RS256 et ES256 seulement (jamais `none` ni HS256), clés lues dans le JWKS de l'émetteur en HTTPS sur la même origine, mises en cache et relues seulement pour un `kid` inconnu (une fois par minute au plus) ; `iss`, `aud`, `exp`, `nbf` et la durée de vie contrôlés ; taille du jeton bornée ; clés embarquées (`jwk`, `jku`, `x5u`, `x5c`) refusées ; dépôt et ref piégés refusés. Les refus sont comptés et audités (`ci.oidc-refuse`) sans le jeton. Une identité OIDC n'est jamais humaine : elle peut demander une exception, jamais l'approuver (J15). `authenticateCi` (contrat 41) remplace la lecture directe du jeton dans les routes de CI. Chaque liaison épingle l'**identifiant immuable du dépôt** (`repository_id` de GitHub et Forgejo, `project_id` de GitLab ; **migration 019**, colonne `oidc_bindings.repository_id`) : rempli à l'enrôlement quand l'API de la forge le donne, sinon au premier jeton accepté, jamais écrasé automatiquement. Un dépôt supprimé puis recréé sous le même nom par un tiers est refusé (`E_OIDC_REPOSITORY_ID`, compté et audité) ; un administrateur réinitialise l'épingle si le dépôt a été légitimement recréé (audit `ci.oidc-binding-reset-pin`). Les liaisons de l'enrôlement couvrent aussi les PR (`refs/pull/*` ; GitLab : `refs/heads/*`). Les lignes d'audit de refus sont bornées par adresse. Console : page Système > Émetteurs OIDC (ajout, activation, refus comptés), liaisons sur la page « Intégration CI » du projet. API : `/api/ci/issuers`, `/api/projects/:id/ci/bindings`.
- **`scanoria-scan --oidc`** : le client lit le jeton dans l'environnement de la CI seulement (`SCANORIA_ID_TOKEN`, ou le service de jetons `ACTIONS_ID_TOKEN_REQUEST_URL` de GitHub et Forgejo, en HTTPS), jamais en argument ; messages dédiés pour un jeton refusé ou une liaison absente.
- **Modèles CI officiels (J3)** : workflow et action GitHub, workflow et action Forgejo, composant GitLab CI, *shared library* Jenkins et tâche Tekton, dans `/usr/share/scanoria/ci-templates/`. Chacun est une seule étape autour de `scanoria-ci.sh`, qui télécharge le client depuis l'appliance et vérifie son empreinte, choisit OIDC quand la CI le fournit, téléverse les SARIF externes (J6) et rend le verdict ; en mode tiré, il attend le statut `scanoria/release-gate`. Actions et images épinglées par empreinte, droits minimaux commentés, aucun secret. Téléchargeables depuis la page « Intégration CI » du projet, rendus pour le projet (`GET /api/ci/templates`).
- **PR d'intégration automatique (J2)** : pour chaque dépôt enrôlé et détecté (F1), l'appliance ouvre une PR qui ajoute l'étape Scanoria à la CI en place (Forgejo, GitHub, GitLab ; Jenkins avec la ligne d'appel à ajouter), une seule fois, et suit son état (ouverte, fusionnée, fermée). Elle ne la fusionne jamais. Une CI qui appelle déjà Scanoria est reconnue. La protection de branche qui exige le statut Scanoria est **proposée**, puis appliquée seulement après confirmation d'un administrateur dans une modale qui montre la règle exacte (gate de release en option) ; elle s'ajoute à une règle existante sans rien retirer, et un droit manquant sur la forge est signalé. Tout est audité (`integration.*`). API : `/api/projects/:id/ci`, `…/ci/pr`, `…/ci/protection`, `…/ci/protection-request` (contrat 42).
- **Chaîne autonome (J16)** : case par projet sur la page « Intégration CI », réservée aux administrateurs et auditée (`project.autonomous-chain`).

### Ajouté : déploiement après verdict favorable
- **Moteur de déploiement après verdict favorable** : pour chaque release (ou branche configurée) au verdict `passed` et au rapport signé, les cibles déclarées du projet avancent par passes, dans l'ordre promotion de registre, PR GitOps, puis CD existante. Une étape en échec arrête net les suivantes (`E_DEPLOY_PREVIOUS`). Un verdict qui n'est pas `passed` ne fait rien partir : le refus est enregistré (`deployments.status = 'refused'`) et visible dans la console. L'appliance ne détient aucun accès à la production et ne déploie jamais elle-même (ni SSH, ni Ansible, ni `kubectl`).
- **Déclenchement de la CD existante (J11, mode par défaut)** : `workflow_dispatch` Forgejo ou GitHub, déclencheur de pipeline GitLab, `buildWithParameters` Jenkins. Entrées `scanoria_report`, `scanoria_commit`, `scanoria_tag` et `scanoria_image`. L'exécution est réservée avant l'appel : jamais de double déclenchement. Elle est ensuite suivie jusqu'à son résultat. Une CD qu'on ne peut pas suivre finit en échec `E_DEPLOY_UNTRACKED`, jamais en succès. Les workflows manuels du dépôt qui déclarent `scanoria_report` sont **proposés** comme cible, et un administrateur les confirme dans une modale.
- **Promotion GitOps (J12)** : PR dans le dépôt de déploiement. Seule l'empreinte `@sha256:` des références déjà épinglées change, octet pour octet. Fusion humaine par défaut. Un administrateur peut autoriser, par cible, la fusion automatique **native de la forge** (modale avec accusé, `auto_merge_by` tracé). Cette fusion est liée au commit de la PR (`head_commit_id`, `expectedHeadOid`, `sha`).
- **Promotion dans le registre (J13)** : copie **par empreinte**, index multi-architecture compris, du dépôt « candidat » vers le dépôt « validé ». L'empreinte est relue dans la destination. Une image candidate qui déclare un autre commit que celui analysé (`org.opencontainers.image.revision`) n'est jamais promue (`E_DEPLOY_REVISION`). La lecture d'un blob suit une redirection vers un stockage objet sans le jeton du registre, et le contenu est vérifié par son empreinte.
- **Attestations (J9)** : déclaration in-toto Statement v1 (prédicat `…/attestation/release-verdict/v1`), signée en DSSE par le helper root (demande `sign-attestation`). La clé privée ne quitte jamais le helper. Le helper relit la déclaration (JSON strict et canonique, sujet unique par empreinte), puis la confronte au **relevé du rapport de release qu'il a lui-même signé** (`/var/lib/scanoria/release/signed/<scan_id>.json`, écrit à la signature du rapport) : verdict, commit, tag et empreinte du rapport. Sans relevé correspondant, il refuse (`E_ATTEST_REPORT`). La console revérifie chaque signature avec la clé publique publiée de l'appliance. L'attestation est poussée au format cosign (`sha256-<hex>.att`) et reste téléchargeable depuis la console. Fournis aussi : `scanoria-verify-attestation` (enveloppe ou registre ; redirections en HTTPS seulement, sans `Authorization` vers un autre hôte) et des exemples d'admission Kyverno.
- **Chaîne autonome (J16)** : quand l'auteur d'une PR le demande (`/scanoria auto-merge`) et que le verdict est favorable, l'appliance active la fusion automatique native de la forge, liée au commit analysé. Elle ne fusionne jamais elle-même. Une PR qui a reçu un commit depuis l'analyse n'est pas fusionnée (résultat `stale`, audité).
- **Console** : carte « Déploiement après verdict favorable » sur la page du projet. Elle montre la chaîne (PR, releases, attestations, déploiements et refus expliqués) et permet de déclarer des cibles par modale. Le jeton n'est jamais rendu. Affichage en français et en anglais, rafraîchi tant qu'une exécution est en cours.
- **API** : `/api/deploy/projects/:id/targets` (lecture, création), `…/proposals`, `…/chain`, `/api/deploy/targets/:id` (modification, retrait), `/api/deploy/scans/:id`, `/api/deploy/attestations/:id`. Le tout est documenté dans OpenAPI et audité (`deploy.*`).
- **Documentation** : `docs/DEPLOIEMENT.md`. Les entrées de CD passent toujours par des variables d'environnement du workflow, jamais interpolées dans un script.

### Corrigé
- L'approbation d'une exception montre la déclaration VEX qu'elle publiera, et l'audit `exception.approve` garde le statut VEX.
- Libellés manquants des règles de gate de la 0.5 et de la 0.6 (licence interdite, KEV, EPSS, quarantaine) sur la page d'un gate.

### Base de données
- Migration **019** (`019_oidc_repository_id.sql`) : colonne `oidc_bindings.repository_id`, numérique, identifiant immuable du dépôt épinglé sur une liaison OIDC.
- Les tables du déploiement, des attestations, des rapports de release, du VEX
  et des simulations viennent de la migration 018, déjà livrée avec la 0.7.1.

### Tests
- `tests/b37-release.sh` : demandes de signature hostiles au vrai helper, `scanoria-verify` sur des rapports altérés, forme canonique stable.
- `tests/b37-live.sh` (job `release-live`) : vrai Forgejo, du tag à la vérification du rapport joint.
- Vitest : `release-canonical` (unitaire), `release-gate` (PostgreSQL, vrai helper, fausse forge).
- `tests/b38-vex.sh` (documents hostiles, exports validés contre les schémas officiels OpenVEX et CycloneDX épinglés par commit et sha256), vitest `simulate-*`, `vex-*`, `gate-suggest-*`.
- `tests/b39-ci.sh` (jetons OIDC hostiles, actionlint et zizmor en persona *pedantic* sans aucun résultat sur les modèles, client `--oidc`), `tests/b39-live.sh` (vrai Forgejo : enrôlement, PR d'intégration non fusionnée, protection appliquée après décision, étape OIDC sans secret acceptée pour le bon dépôt et refusée pour un autre), job CI `ci-live` ; vitest `oidc-*`, `ci-*`, `integration-*`.
- `tests/b40-deploy.sh` : 51 cas de demandes `sign-attestation` hostiles, dont des verdicts forgés sans relevé root, un relevé défavorable, un lien symbolique, un fichier modifiable par tous et une clé en double.
- `tests/b40-live.sh` et le job CI `deploy-live` : vrai Forgejo avec son registre, vrai helper, vérification par `scanoria-verify-attestation` et cosign v2.4.3.
- Vitest : `deploy-*` en unitaire, en intégration contre PostgreSQL et pour les pages.

### Limites connues
- Le branchement sur la chaîne de publication d'Ipnoria (§ 7.4) et le verdict
  de Scanoria sur son propre dépôt (§ 12) demandent une appliance en service
  reliée à la forge : ils se font sur l'instance de validation, hors de ce
  dépôt.
- Un rapport resté sans signature plus d'une heure passe en erreur `E_SIGN_TIMEOUT` (bloquant).
- La signature prouve que l'appliance a produit le rapport ; le service root n'en relit pas le sens dans la base.
- Le rapport joint à la forge contient les noms des demandeurs et décideurs d'exceptions et leur motif.
- Le rapport signé est figé : une exception approuvée après coup change le statut de commit, pas le rapport ; la page montre l'écart.
- La justification VEX d'une exception est portée par un préfixe `[justification]` du motif, faute de colonne dédiée (une colonne `vex_justification` demandera une migration).
- La simulation rejoue le tri humain actuel des résultats, pas celui de la date de l'analyse : l'écart est compté à part (« verdict réel différent du rejeu »).
- Une demande d'exception issue d'un import VEX vise le paquet dans toutes ses versions du projet (la cible `vuln` du contrat ne porte que le nom) : l'import le signale, l'approbateur vérifie le produit. Une exception sur un résultat ne déclare que la version exacte de son paquet.
- Les déclarations importées « concerné » ou « en cours d'analyse » ne se retirent pas encore depuis la console (une route de révocation est à prévoir).
- Au plus deux simulations en tâche de fond à la fois (429 au-delà).
- Une simulation en tâche de fond interrompue par un redémarrage de la console reste « en cours » ; il suffit d'en relancer une.
- Un jeton OIDC reste réutilisable jusqu'à son expiration (quelques minutes, plus 60 s de tolérance), dans les limites de sa liaison : pas de mémoire des `jti`.
- La protection GitLab est le réglage de projet « les pipelines doivent réussir » (toutes branches), pas une règle par branche : la modale le dit.
- Le verdict qui fait foi est le statut `scanoria/*` posé par l'appliance et exigé par la protection, pas le résultat du job de CI, que l'auteur d'une PR peut modifier.
- actionlint ne connaît pas la clé de job `enable-openid-connect` ni l'étiquette de runner `docker` de Forgejo : b39-ci les tolère explicitement pour le workflow Forgejo, et rien d'autre. zizmor les lit sans remarque.
- Forgejo peut émettre la revendication `repository` sous la forme `owner-<id>/repo-<id>` pour certains dépôts : la liaison doit alors être ajoutée à la main sous cette forme.
- Une application GitHub enrôlée par J1 n'a pas les droits d'écriture du contenu, des workflows et de l'administration du dépôt : la PR et la protection sont alors signalées « droit manquant ».
- Le composant GitLab installe `curl` et `jq` dans une image Alpine épinglée ; Jenkins et Tekton utilisent le jeton d'API du projet (pas d'OIDC standard).
- b39-live lance le vrai `scanoria-ci.sh` avec l'environnement d'un job Forgejo Actions et un émetteur de test, pas un forgejo-runner complet.
- Une promotion de registre (et donc une attestation) n'existe que pour une **release** : il faut un rapport signé par le helper. Les cibles « branche » ne peuvent être que GitOps ou CD.
- Une image candidate sans étiquette `org.opencontainers.image.revision` est promue sur la seule foi de son étiquette, lue une fois puis suivie par empreinte. L'audit le signale (`revision: absent`).
- Si la clé publique de l'appliance n'est pas encore publiée par le helper, la console ne revérifie pas la signature. Le helper reste seul à signer.
- Registres et Jenkins sont désignés par leur nom : une adresse IP littérale est refusée.
- GitHub n'a pas de « commit multi-fichiers » par l'API de contenu : un commit est créé par fichier sur la branche de promotion.
- Le suivi d'un `workflow_dispatch` GitHub retrouve l'exécution par heuristique (dernière exécution `workflow_dispatch` depuis le déclenchement).
- La chaîne avance à chaque verdict de release émis par la gate de release (`onReleaseVerdict`, branché dans le plugin de déploiement) et par une passe périodique toutes les 30 s.

## 0.7.1 — 2026-11-25

Correctif de la mise à jour vers la 0.7 : avec le connecteur IA activé, la
mise à jour d'une appliance échouait, puis son retour arrière aussi.

### Corrigé
- **Connecteur IA** : `scanoria-ai` ne pouvait pas lire la version installée
  et redémarrait en boucle dès l'activation du connecteur. Il reçoit le
  groupe `scanoria`, et les répertoires d'état restent fermés pour lui.
- **Mises à jour** : une IA indisponible ne bloque plus une mise à jour ni
  son retour arrière. Le contrôle `ai.alive` de `scanoria-selftest` devient
  un avertissement. Le contrôle de santé qui suit une mise à jour rejoue
  `selftest --quick` pendant 180 s au plus, et nomme les contrôles en échec.
- **Worker** : il publie son signe de vie dès le démarrage.
- **Modules « service »** : l'ISO installe désormais `aardvark-dns` et
  `netavark`. Sans eux, un scanner relié au réseau d'un service ne résolvait
  pas son nom, et l'installation de `dtrack-upload` échouait à son banc
  d'essai. `scanoria-selftest` signale leur absence (`podman.dns`, en
  avertissement).
- **Pare-feu** : il accepte la résolution de noms (port 53) depuis les ponts
  des réseaux Podman. Sans cette règle, `aardvark-dns` restait injoignable et
  `dtrack-upload` échouait à son banc d'essai, même avec le paquet installé.
  La règle est chargée par la mise à jour.
- **Modules d'analyse par IA** : quand l'installation échoue faute de modèle
  de conversation retenu, le message le dit clairement, au lieu de demander
  d'activer le connecteur.
- **Versions figées par projet** (G6) : la console écrit de nouveau
  `pins.json`.
- Base : la migration 018 (préparation de la 0.8) est appliquée. Elle ne
  change rien au fonctionnement de la 0.7.
- Préparation de la 0.8 : le simulateur de quality gate (F9), les seuils
  suggérés par IA (I19) et le VEX (H7) sont déjà présents dans cette
  version. Ils seront présentés avec la 0.8.

### Intervention manuelle avant la mise à jour
C'est la version installée qui conduit la mise à jour. Sur une appliance en
0.5.x, 0.6.x ou 0.7.0 dont le connecteur IA est activé, il faut donc faire
une seule fois, en root, avant de mettre à jour :

```
mkdir -p /etc/systemd/system/scanoria-ai.service.d
printf '[Service]\nSupplementaryGroups=scanoria\nInaccessiblePaths=-/run/scanoria\n' > /etc/systemd/system/scanoria-ai.service.d/10-groupe.conf
systemctl daemon-reload && systemctl restart scanoria-ai
scanoria-selftest --quick          # doit finir par PASS ou WARN
rm -f /var/lib/scanoria/updates/alert.json
```

Autre possibilité : désactiver le connecteur IA, mettre à jour, puis le
réactiver. Une fois la 0.7.1 installée, le fichier ajouté ne sert plus et
peut être supprimé.

Une mise à jour n'installe aucun paquet système. Sur une appliance installée
depuis une ISO antérieure à la 0.7.1, si `scanoria-selftest` signale
`podman.dns`, il faut donc, en root, lancer `apt install aardvark-dns`. Il
faut ensuite redémarrer les modules « service » déjà installés pour que leurs
noms soient enregistrés (`systemctl restart scanoria-mod-<id>.service`, ou
redémarrer l'appliance), puis réinstaller depuis le catalogue le module en
échec (par exemple `dtrack-upload`). Hors ligne, on installe le paquet `aardvark-dns` de la
distribution de l'appliance avec `apt install ./aardvark-dns_*.deb`.

## 0.7.0 — 2026-11-25

SAST, IaC et intégration aux forges : l'appliance analyse le code et les
workflows avec de nouveaux outils, publie son verdict dans les PR, et toute
acceptation d'un risque passe par l'approbation d'une autre personne. Les
profils s'héritent et se verrouillent, la configuration se met dans le
dépôt, et les premiers outils d'analyse par IA passent par un relais local.

### Ajouté
- **SAST, IaC et CI** :
  - **Opengrep** (moteur SAST par défaut), avec des règles maison livrées
    comme jeu de règles de départ ;
  - **Semgrep CE** en option, avec seulement des jeux de règles importés par
    l'administrateur, car les règles officielles ne sont jamais embarquées ;
  - **Checkov** et **KICS** (IaC), **Bandit** (Python) ;
  - **zizmor** (H1), lancé dès qu'un dépôt contient des workflows ;
  - **OpenSSF Scorecard** (H2) en mode local, avec un score par projet et un
    seuil par défaut dans le quality gate.
- **Jeux de règles gérés** (G4) : création, import, versions et différences,
  retour à une version antérieure. Ils se rattachent aux profils depuis la
  page du profil. Un jeu est validé par le moteur dans un conteneur confiné,
  et son empreinte est figée dans le plan de l'analyse.
- **Tri en masse** (F4) : des règles par chemin, outil, règle et gravité,
  avec une justification et une date de fin obligatoires. L'effet est simulé
  avant l'enregistrement, et les règles sont auditées et révocables.
- **Exceptions soumises à approbation** (F5, J15) :
  - une acceptation se demande depuis la console, la CI, la PR
    (`/scanoria accept`) ou un outil, puis un autre administrateur humain la
    décide ;
  - ni le demandeur ni l'auteur du commit ne peuvent décider, et un jeton,
    un agent, un bot ou l'IA ne peuvent que demander ;
  - aucune exception pour un paquet malveillant (`MAL-`) ni contre un verrou
    de profil ;
  - le verdict est réévalué sans réanalyse ;
  - accepter un résultat depuis le tri dépose désormais une demande
    d'exception ;
  - un faux positif est refusé à l'auteur du commit et aux identités non
    humaines ;
  - `/scanoria accept` est réservé à l'auteur de la PR et aux rédacteurs du
    dépôt, à raison de 10 demandes par heure au plus.
- **Responsables `CODEOWNERS`** (F6), lus sans rien exécuter, avec la vue
  « Mes résultats ». Les comptes ont une nature : personne, agent ou bot.
- **Profils** (G8, G9, G10) :
  - profils personnalisés hérités de l'entreprise, puis de l'équipe, puis du
    projet ;
  - des verrous qu'un niveau inférieur ne peut pas assouplir (catégories et
    modules exigés, plancher de quality gate, « aucun envoi à l'IA ») ;
  - un profil par déclencheur : `rapide` pour les PR, `complet` la nuit,
    `release` pour les releases ;
  - un aperçu avant l'enregistrement : modules, manques, durée, ressources
    et couverture.
- **Configuration en code** (J8) : `.scanoria.yml` facultatif, dont les
  exceptions deviennent des demandes. L'export et l'import en YAML de la
  configuration de l'appliance se font sans aucun secret, avec un aperçu des
  écarts.
- **Reprise de l'existant** (J5) : les configurations d'outils présentes
  dans le dépôt, et les statuts de tri d'une instance SonarQube,
  Dependency-Track ou DefectDojo, sont repris comme demandes d'exception.
- **Forges** (J1, D4) :
  - application GitHub créée par son manifeste, jeton de compte de service
    pour Forgejo et GitLab ;
  - enrôlement automatique des dépôts de l'organisation, et suspension d'un
    dépôt archivé ;
  - webhooks signés, sans rejeu possible.
- **Retour dans la PR** :
  - un statut de commit ;
  - un seul commentaire de synthèse, mis à jour en place, avec la revue des
    dépendances (H6) et l'explication IA des nouveaux résultats (I25) ;
  - des annotations bornées ligne à ligne (J7) ;
  - l'analyse incrémentale des PR (G18), qui compare le gate à la base ;
  - le **verdict défavorable anticipé** (V8) : le statut d'échec est publié
    dès qu'un blocage est certain.
- **Relais IA local** (§ 3.5) : `scanoria-ai` sert une API compatible
  OpenAI, en HTTPS sur un socket Unix. Il applique les mêmes garde-fous que
  le reste de l'IA. Le conteneur d'un module d'analyse par IA reste sans
  réseau et reçoit un jeton éphémère pour chaque analyse.
- **Modules d'analyse par IA** :
  - **Agentic Radar** (K7), qui fait l'inventaire des workflows d'agents ;
  - **Cisco MCP Scanner** (K5) et **Cisco Skill Scanner** (K6), en YARA hors
    ligne, avec un juge LLM facultatif ;
  - **Vulnhuntr** (K3) ;
  - **PR-Agent** (K2) et **Fraim** (K4), qui reçoivent le diff de la PR.

  Leurs résultats sont marqués « IA » et restent hors verdict tant qu'une
  personne ne les a pas confirmés. Sans connecteur, ces modules sont
  « non applicables ».
- IA : **recherche en langage naturel** (I8), traduite en filtres de la
  console et jamais en SQL ; **générateur de règles** (I12), dont chaque
  règle est testée sur un exemple positif et un négatif ; **rédaction des
  exceptions** (I10).
- **Images d'outils construites par la CI** quand l'amont n'en publie pas
  d'épinglable. Elles sont publiées sur GHCR, puis épinglées par empreinte.
- Ollama : la vérification du certificat peut être désactivée pour un
  certificat autosigné, avec un avertissement.
- Catalogue n° 24.

### Corrigé
- Masquage des valeurs aléatoires faites de lettres seules avant tout envoi
  à l'IA.
- Tests : attente de la fermeture réelle des connexions avant la
  suppression d'une base de test.

### Reporté
- **Kodus (K1)** n'est pas intégré dans cette version. Une partie de son
  code est sous licence propriétaire. Il lui faut un jeton d'écriture et le
  rôle administrateur sur chaque dépôt. Il ne tient pas sur 4 Go. PR-Agent
  (K2) assure la revue IA des PR. L'étude est dans `docs/ETUDE-K1-KODUS.md`.

### Limites connues
- Une appliance qui n'a qu'un seul administrateur ne peut pas approuver les
  demandes de cet administrateur.
- L'auteur d'un résultat n'est connu que par la PR analysée. La simulation
  d'une règle faux positif donne un majorant.
- Scorecard ne lance pas les contrôles qui demandent l'API de la forge.
  Checkov ne donne pas de gravité native. Semgrep CE exige un jeu de règles
  attaché. Pour gitleaks, un seul jeu de règles par profil.
- La connexion OAuth de Forgejo et de GitLab n'est pas encore faite : un
  jeton de compte de service, administrateur du dépôt, sert à sa place. En
  mode tiré, seuls les commentaires des dernières 24 h sont lus.
- Les annotations J7 ne sont pas marquées « IA ». La description de PR
  proposée par PR-Agent n'est pas publiée.
- Le relais rend un flux en un seul morceau. Aucun essai n'a été fait
  contre un vrai serveur Ollama : le support d'Ollama par Vulnhuntr est
  « expérimental » en amont.
- Les images d'outils construites par la CI n'ont qu'une version amd64, et
  les premières n'ont pas d'attestation de provenance.

## 0.6.0 — 2026-11-25

Hors ligne et vigilance : une appliance sans Internet reçoit le catalogue,
les images et les bases par un lot signé ou depuis une appliance miroir.
L'appliance surveille ses propres outils, et les analyses vont plus vite
sans rien perdre en reproductibilité ni en confinement.

### Ajouté
- **Hors ligne** :
  - chaque appliance a sa propre clé Ed25519 ;
  - **lots hors ligne signés** : export à la demande ou planifié du
    catalogue, des images et des bases, puis import vérifié (signature
    d'une clé de confiance, images présentes dans le catalogue officiel,
    empreintes, chemins, taille) ;
  - magasin de clés de confiance tenu par le service root ;
  - **appliance miroir** (F17) ;
  - page « Hors ligne » sous Système.
- **Dependency-Track hors ligne** : sa sortie Internet est fermée. Il lit
  les bases de l'appliance en HTTPS, sous un certificat de l'AC interne,
  depuis son seul réseau. Les sources qui ne peuvent pas être servies
  localement sont affichées comme trous de couverture.
- **Fraîcheur obligatoire** (G16) : au-delà de 7 jours par défaut, une base
  utilisée rend le verdict non concluant (motif « base trop ancienne »,
  action « rafraîchir la base »). Le seuil se règle dans le quality gate et
  peut se limiter à un simple signalement.
- **Vigilance de l'appliance** (F19) : les SBOM de la console et des images
  des modules installés sont comparés chaque jour aux bases. Une alerte
  « module vulnérable, mise à jour disponible » s'affiche sur le tableau de
  bord et dans Mises à jour.
- **Canaris nocturnes** (G14) : les bancs d'essai des scanners sont rejoués
  chaque nuit. Une détection perdue est signalée et auditée, sans
  désactiver le module.
- **Mise à jour d'outil à l'essai** (F13) : la version candidate rejoue les
  dernières analyses sans aucun effet. L'écart s'affiche, puis on l'adopte
  ou on l'abandonne en un clic.
- **Version de module figée par projet** (G6), avec un motif obligatoire.
  L'image est gardée après une mise à jour.
- **Résultats externes** (J6) : un SARIF 2.1.0 ou un CycloneDX produit
  ailleurs se téléverse par l'API ou par `scanoria-scan upload`. Il est
  validé, normalisé, marqué « externe » et pris en compte par le quality
  gate.
- **ModelScan** (K8) : les fichiers de modèles qui exécutent du code au
  chargement sont bloquants par défaut. Le module ne se lance que si le
  dépôt contient des modèles.
- IA : **diagnostic de l'appliance** (I16), qui explique en clair une alerte
  ou un échec de selftest, de mise à jour ou d'installation, et propose une
  action de la console.
- Catalogue n° 16.

### Plus rapide
- Les images des modules sont préchargées et vérifiées : une analyse ne
  télécharge jamais d'image (V1).
- **Miroir Git local** par projet : seuls les nouveaux objets sont
  récupérés (V2).
- **SBOM unique** produit par Syft et relu par Grype (V3).
- **Résultats réutilisés** pour un commit déjà analysé, après revalidation
  (V4).
- Les outils longs démarrent d'abord, en parallèle dans la limite de la RAM
  (V5).
- Un outil sans fichier concerné n'est plus lancé : il est « non
  applicable » et jamais bloquant (V6).
- Les bases sont louées par analyse : une mise à jour pendant une analyse
  ne change pas la version lue (V7, G11).
- Les sources sont traitées en mémoire quand la RAM le permet (V9). Les
  modules de secrets et de SAST voient toujours tout l'arbre.
- Cache SonarQube par projet (V10).
- Une batterie de mesure des délais (2 vCPU / 4 Go) tourne à chaque
  changement du moteur d'analyse et chaque semaine.

### Limites connues
- OSV-Scanner et Trivy ne relisent pas encore le SBOM partagé. Les modules
  qui lisent l'historique (gitleaks) ne sont jamais mis en cache.
- Un plan dont tous les modules sont « non applicables » donne un verdict
  favorable. Les modules de secrets n'ont pas de restriction de contenu et
  tournent toujours.
- « Mise à jour disponible » ne vérifie pas que la nouvelle version corrige
  la vulnérabilité.
- Désinstaller un module retire aussi ses versions figées : les projets
  concernés deviennent non concluants.
- Une analyse externe ne se rejoue pas (ni plan ni image).
- L'image ModelScan n'existe qu'en amd64, et pèse environ 616 Mo.
- Une fois un miroir déclaré, les bases ne sont plus rafraîchies par
  Internet.
- La sortie réseau des runners de CI n'est pas encore fermée (prévu en
  0.9).
- La référence de la batterie de mesure sera posée dans une PR séparée.

## 0.5.0 — 2026-11-24

SBOM : chaque analyse relève ses composants, et toute la chaîne de la 0.5
(composants, licences, quarantaine, EPSS et KEV, recoupement) fonctionne de
bout en bout. Les fonctions arrivées en 0.4.1 sont décrites dans sa section.

### Ajouté
- **Syft** : le SBOM CycloneDX 1.6 de chaque analyse est rangé dans la
  console (carte SBOM de l'analyse, filtres, décision de licence par
  composant, export CycloneDX). Il alimente les pages Composants et Licences
  ainsi que la quarantaine.
- **Grype** et sa base hors ligne **grype-db**, téléchargée et mise à jour
  chaque jour par l'appliance. Grype analyse le SBOM de l'analyse et participe
  à la re-corrélation sans réanalyse.
- **OWASP Dependency-Track**, installable depuis le catalogue sur
  `dtrack.<appliance>` et mis en service automatiquement. Le module
  `dtrack-upload` lui envoie le SBOM de chaque analyse, un projet par projet
  Scanoria.
- **SonarQube, analyse des branches et des PR** par le plugin communautaire
  de branches, sous forme de variante d'image du module. Elle s'active
  d'elle-même dès qu'une version du plugin compatible avec le SonarQube
  embarqué est épinglée. D'ici là, l'analyse reste sur la branche principale,
  et la console dit pourquoi.
- IA : l'explication des licences « à revoir » ou inhabituelles (I18)
  apparaît sur la page Licences. C'est une aide, pas un avis juridique.
- Catalogue n° 11.

### Limites connues
- La sortie Internet de Dependency-Track est déclarée, mais pas encore
  filtrée par destination. Le miroir hors ligne arrive en 0.6.
- Seul le premier SBOM d'une analyse est ingéré.
- Aucune version du plugin de branches n'est encore publiée pour le
  SonarQube embarqué (26.11).

## 0.4.1 — 2026-11-24

Correctif : la console et le worker joignent de nouveau les forges.

### Corrigé
- Les appels aux API des forges (détection à l'ajout d'un dépôt,
  découverte, commits) échouaient tous, avec le message « Forge
  injoignable » : les services de la console et du worker interdisaient
  toute sortie réseau. Ils n'interdisent plus que les adresses de lien
  local et de multidiffusion. Le transport des forges résout lui-même les
  noms et refuse le bouclage et le lien local. Une cause précise est
  maintenant affichée : DNS (`E_FORGE_DNS`), adresse refusée
  (`E_FORGE_BLOCKED`) ou certificat (`E_FORGE_TLS`).
- Un test de signature du catalogue pouvait échouer à tort une fois sur 256.
- OSV-Scanner échouait à son banc d'essai (code 137) quand l'appliance avait
  gardé en cache un ancien catalogue, où la mémoire allouée était trop
  faible. L'installation d'un module actualise désormais d'abord le
  catalogue s'il a plus d'une heure. Sans réseau, l'index en place sert. Un
  banc d'essai tué avant son délai signale maintenant un manque de mémoire,
  avec la limite appliquée.
- Le catalogue n'était plus publié depuis le n° 3 : l'attente de la CI ne
  reconnaissait pas un contrôle terminé que GitHub disait encore en cours.
- Supprimer une analyse qui avait servi de source à une re-corrélation
  échouait. La re-corrélation est maintenant supprimée avec sa source.

### Modifié
- Page Catalogue allégée : le numéro de l'index et l'historique des
  opérations sont retirés. Seules les opérations en cours restent
  affichées, et un échec est signalé par une notification. L'historique
  reste dans le journal d'audit.
- Système > IA : le modèle se choisit dans des listes déroulantes alimentées
  par le serveur Ollama (rédaction pour toutes les tâches, et embedding). La
  découverte affiche un indicateur d'attente, donne une cause claire si le
  serveur est injoignable ou refuse le jeton, et une saisie libre reste
  possible en secours.

### Ajouté (avance de la 0.5)
- IA, avec le connecteur Ollama : **résultats semblables** regroupés par embeddings dans un même projet. Le
  tri commun reste confirmé par une personne (I7).
- IA : **atteignabilité assistée** des vulnérabilités de dépendances : avis
  appuyé sur un index des imports et des appels relevé sans rien exécuter
  par le nouveau module d'appoint `reach-index`. L'avis ne lève jamais un
  blocage (I11).
- Pages **Composants** (recherche transverse par composant, version ou CVE,
  re-corrélation sans réanalyse, F3) et **Licences** (politique par défaut :
  permissives autorisées, le reste à revoir ; décisions globales et par
  projet, F8), et **quarantaine** des versions de moins de 7 jours (H5). Ces
  fonctions s'appuient sur les SBOM : elles restent vides tant que le module
  Syft de la 0.5 n'est pas installé.
- **Priorisation EPSS + KEV** (H3) : bases EPSS (FIRST.org) et catalogue
  KEV (CISA) téléchargées chaque jour. Une CVE exploitée activement bloque,
  quelle que soit sa gravité, et un EPSS au-dessus du seuil (0,1 par défaut)
  bloque aussi. Les Résultats gagnent une colonne EPSS, un badge KEV, des
  filtres et un tri par exploitabilité.
- **Recoupement entre outils** (F16) : un même problème vu par plusieurs
  outils forme un groupe « confirmé par N outils », compté une seule fois par
  le quality gate et trié en une fois (une ligne d'audit par résultat).
- Nouvelles règles du quality gate (licences, KEV, EPSS, quarantaine),
  actives par défaut. Un plan figé avant cette version les garde
  désactivées quand il est rejoué.
- Catalogue n° 9.

### Après la mise à jour
- Si vous aviez posé le contournement
  `/etc/systemd/system/scanoria-{console,worker}.service.d/forges.conf`,
  supprimez ces deux fichiers, puis lancez `systemctl daemon-reload`.

## 0.4.0 — 2026-11-24

Applications permanentes : SonarQube s'installe depuis le catalogue. La
consommation, la santé des analyses et les fonctions IA de la 0.4 sont
arrivées en 0.3.3.

### Ajouté
- **Modules permanents** :
  - base PostgreSQL dédiée et cloisonnée par module ;
  - secrets générés par l'appliance ;
  - réglages noyau gérés ;
  - refus clair quand la machine manque de ressources ;
  - sauvegarde vérifiée avant chaque mise à jour, et à la demande ;
  - restauration depuis la console ;
  - retour arrière automatique d'une mise à jour ratée ;
  - consommation réelle de chaque module publiée (F14).
- **SonarQube Community Build**, installable depuis le catalogue sur
  `sonarqube.<appliance>`. Sa mise en service est automatique : mot de passe
  administrateur aléatoire, utilisateur et jeton d'analyse dédiés,
  authentification forcée, projets privés. La console réinitialise le mot de
  passe administrateur et ne l'affiche qu'une fois.
- **Module sonar-scanner** : la branche principale est analysée par
  SonarQube, et ses résultats qualité et SAST rejoignent les résultats
  unifiés. Le jeton n'est jamais exposé.
- Le runner d'analyses est durci par systemd.
- Contrôle en CI : le catalogue publié reste lisible par la dernière
  appliance publiée.
- Catalogue n° 6.

### Limites connues
- SonarQube Community Build n'analyse que la branche principale, jamais les
  PR. Les commentaires `// NOSONAR` du code analysé restent pris en compte.
- Le réseau interne des modules (`10.90.0.0/16`) peut chevaucher un réseau
  d'entreprise. Il se règle dans `services-network.conf`, sans interface
  pour l'instant.
- PostgreSQL redémarre une fois, au premier module qui utilise une base.
- Une restauration exige la version du module qui a fait la sauvegarde. Une
  désinstallation sans conservation des données supprime aussi les
  sauvegardes.
- Le mot de passe administrateur affiché est effacé deux minutes après son
  dépôt, et non dès sa lecture.

## 0.3.4 — 2026-11-24

Installation d'OSV-Scanner et de Trivy sur une appliance réelle.

### Corrigé
- **Bases de vulnérabilités jamais téléchargées** : les modules `osv-db` et
  `trivy-db` ne créaient qu'un dossier vide. OSV-Scanner et Trivy échouaient
  donc à leur banc d'essai (`E_TESTBED`, code 127), et l'installation de la
  sélection conseillée revenait en arrière. Le service système télécharge
  maintenant les bases avant le banc d'essai :
  - l'export OSV, par écosystème ;
  - `trivy-db`, par OCI, avec contrôle d'empreinte et extraction sûre.
  Le téléchargement se fait en HTTPS seulement, avec des tailles et des délais
  bornés, le proxy système pris en compte et une bascule atomique. Une base
  injoignable donne `E_FEED_UNAVAILABLE`, avec un message clair.
- **Diagnostic** : un banc d'essai en échec nomme désormais le module et
  donne la fin de l'erreur de l'outil.
- La CI installe maintenant OSV-Scanner et Trivy par le service système, à
  partir de bases vides et avec les vraies sources (`b18-live`). Elle ne
  pré-remplit plus aucune base, ce qui avait masqué le défaut.

### Ajouté
- Mise à jour quotidienne des bases (`scanoria-feeds-refresh.timer`).
  Âge de chaque base dans le Catalogue, avec un bouton « Mettre à jour
  maintenant ».
- Catalogue n° 3 : OSV-Scanner demande 1,5 Go de mémoire (pic mesuré
  d'environ 600 Mo sur npm), et `trivy-db` 4 Go de disque.
- Migration `008`.

### Limites connues
- Sans accès à Internet, l'installation de ces scanners échoue. Les lots
  hors ligne signés arrivent en 0.6.
- Un écosystème absent de la base OSV est seulement signalé par
  l'outil. Le rapport de couverture (G15) le reprendra.
- Les bases ne portent pas de signature de leur éditeur. Seules la version
  active et la précédente sont gardées.

## 0.3.3 — 2026-11-24

Correctif de l'installation des scanners, et premières fonctions de la 0.4
déjà terminées.

### Corrigé
- **Banc d'essai des scanners** : le conteneur tournait sans répertoire
  personnel. OSV-Scanner s'arrêtait alors en erreur (code 127) et son
  installation revenait en arrière. Les conteneurs reçoivent désormais
  `HOME` et `TMPDIR` sur leur `/tmp` jetable. Le banc d'essai de la CI
  reprend exactement les réglages de l'appliance, ce qui aurait révélé
  l'écart.

### Modifié
- **Menu latéral de la console** regroupé en sections (Analyse, Modules,
  Administration) et resserré. Les applications web des modules « service »
  installés et sains (SonarQube, Dependency-Track…) y apparaissent sous
  Modules, avec un lien vers leur nom. L'entrée de la page affichée reste
  en surbrillance sur ses sous-pages (une analyse, un module), et le menu
  replié affiche le nom de chaque entrée au survol.

### Ajouté
- **Consommation réelle par module** (F14) : mémoire, CPU, durées et nombre
  d'analyses des scanners. Les modules inutilisés depuis 30 jours sont
  signalés avec une suggestion de retrait, jamais automatique, et jamais
  pour un module requis par un autre.
- **Santé des analyses** (G20) : taux d'échec par outil et par classe,
  délais dépassés, mémoire épuisée, durées sur 7 et 30 jours, et analyses en
  échec récentes. Le journal complet d'un module est téléchargeable par les
  opérateurs, masqué et borné.
- **IA par un Ollama externe** :
  - pré-tri suggéré avec une justification citée, sans effet sur le statut
    (I3) ;
  - résumé de chaque analyse (I5) ;
  - type probable des secrets génériques, d'après le contexte seul (I14) ;
  - diagnostic des analyses en échec, avec le délai d'un module allongeable
    en un clic (I15) ;
  - traduction des règles des outils (I17) ;
  - avis 👍/👎, corrections et taux d'accord entre l'IA et les personnes
    (I24).
  Le jeton porteur du connecteur est pris en charge, chiffré par une clé
  dédiée. Le masquage des secrets est unifié et élargi, sans changer
  l'empreinte des résultats existants.
- Migrations `006` et `007`.

### Limites connues
- Les relevés des modules permanents s'afficheront avec le moteur des
  services de la 0.4. D'ici là : « aucun relevé ».
- IA : la mémoire d'un module reste un conseil, et un délai allongé
  s'applique à tous les projets. Le typage des secrets ne voit que le
  contexte et la longueur. La traduction d'une règle est partagée entre les
  projets, car elle ne contient aucune donnée de projet.

## 0.3.2 — 2026-11-24

Correctifs constatés sur une appliance de test.

### Corrigé
- **Catalogue vide** : les répertoires du catalogue et des modules étaient
  créés en `root:root`, donc illisibles par la console. La console refusait
  aussi les descriptions bilingues des manifestes et écartait ainsi tous les
  modules.
- **Interface** : indicateurs d'attente et rafraîchissement de l'affichage à
  la fin de chaque action envoyée au service système, sans recharger la
  page. L'état est publié avant le résultat de la demande.
- **Mises à jour** : les services ajoutés par une version (worker, runner,
  IA) sont activés avant le contrôle de santé. Avant, la santé échouait et la
  mise à jour revenait en arrière (`E_HEALTH_ROLLED_BACK`).

### À savoir avant de mettre à jour
- Une appliance 0.1 ou 0.2 ne peut pas passer seule à une 0.3.x : c'est son
  propre code qui extrait le lot et active les services. La réinstaller depuis
  l'ISO 0.3.2.

## 0.3.1 — 2026-11-24

Correctif de la 0.3.0, qui n'a pas reçu ce commit à temps.

### Corrigé
- **Demandes au service root refusées** : avec `ProtectSystem=strict`, le
  répertoire de dépôt et celui d'arrivée des demandes étaient deux montages
  distincts, et le renommage final échouait (`EXDEV`). Aucune action de la
  console vers le service root n'aboutissait : recherche de mise à jour,
  certificat, modules… Le worker avait le même défaut sur la file des
  analyses. Constaté sur une appliance 0.1.0.

### À savoir avant de mettre à jour
- Sur une appliance 0.1 à 0.3.0, ce défaut empêche aussi la console de
  demander la mise à jour. Réinstaller depuis l'ISO 0.3.1, ou appliquer
  d'abord la surcharge systemd provisoire, puis mettre à jour.

## 0.3.0 — 2026-11-24

Analyses : les dépôts de l'entreprise sont analysés par les modules installés,
les résultats réunis et triés, et un quality gate rend un verdict exploitable
par la CI. Première aide de l'IA par un serveur Ollama externe, optionnelle.

### Ajouté
- **Projets et forges** (F1) : forges Forgejo et GitHub vérifiées puis
  parcourues chaque heure, et projets découverts analysés à chaque commit.
  On ajoute aussi un projet par son URL (jeton, ou clé SSH avec clé d'hôte
  confirmée) ou par une archive. L'assistant d'ajout détecte langages,
  gestionnaires de paquets, IaC et workflows. Il propose profil, quality gate,
  planification et modules, sans rien installer sans confirmation. Les
  secrets sont chiffrés en base (AES-256-GCM).
- **File d'analyses** (`scanoria-worker`) : priorités release > PR >
  planifié, anti-famine et quotas par projet (G17). Le plan de chaque analyse
  est figé et peut être rejoué à l'identique (G11). Les erreurs
  d'infrastructure sont relancées et jamais confondues avec « aucun
  résultat » (G12). Section Analyses de la console et API `/api/scans`.
- **Exécution confinée** (`scanoria-runner`, root) : chaque demande est
  contrôlée comme hostile et le plan est vérifié. La récupération Git se fait
  dans un conteneur confiné, puis chaque scanner tourne dans un conteneur
  jetable sans réseau, avec ses bornes et ses mesures. Les sorties sont
  vérifiées contre leur contrat (G2) et l'analyse reprend après un
  redémarrage. gitleaks parcourt l'historique complet.
- **Résultats unifiés** : ingestion SARIF et CycloneDX bornée, empreintes
  stables (G19), gravités normalisées et éditables par l'administrateur avec
  audit (G5), et rapport de couverture (G15). Pour le tri, un résultat
  réapparu redevient `nouveau` et un résultat disparu passe `corrigé`. Les
  exceptions sont motivées, limitées à un an et révocables. Sections
  Résultats, Exceptions et Gravités.
- **Suivi des secrets** (F7) : états `à révoquer`, `révoqué` et
  `faux positif`, avec auteur et date. Ni la valeur ni l'extrait d'un secret
  ne sont jamais gardés.
- **Paquets malveillants** (H4) : un avis `MAL-` bloque toujours, sans
  exception ni faux positif possible.
- **Quality gate** : verdict `passed`, `failed` ou `inconclusive`, avec ses
  raisons ordonnées et les actions qui le débloqueraient. Un outil absent, en
  erreur ou incomplet rend le verdict non concluant (G13). Section Quality
  gates et page Intégration CI de chaque projet.
- **API pour la CI** : jetons par projet (seule leur empreinte est gardée),
  `POST /api/projects/:id/scans` et `GET /api/scans/:id/verdict`, badge
  désactivé par défaut. Client `scanoria-scan` qui rend 0 (passé), 1 (échec),
  2 (non concluant) ou 3 (erreur d'usage ou d'accès).
- **IA par un Ollama externe** (I1, I2, I9, I23) : seule l'adresse est à
  saisir, et l'activation se confirme une fois. Le service système résout et
  épingle le serveur, et n'ouvre la sortie que pour le service `scanoria-ai`.
  Les modèles sont choisis par tâche, avec la raison affichée. Chaque tâche
  passe un banc d'essai qui la désactive si elle échoue. Résultats et
  verdicts sont expliqués avec la mention « proposé par IA ». Rien de secret
  ne sort, le code analysé est traité comme donnée, et la console est
  identique sans connecteur.
- Migrations `003` à `005`.

### Corrigé
- **Extraction des mises à jour** : `zstd` était arrêté trop tôt, ce qui
  faisait échouer une mise à jour par `E_ARCHIVE`, au hasard ou à coup sûr
  avec un gros lot. Les mises à jour activent désormais les services ajoutés
  par une nouvelle version.

### À savoir avant de mettre à jour
- Une appliance 0.1 ou 0.2 extrait la mise à jour avec l'ancien code : le
  passage en ligne vers la 0.3 peut échouer par `E_ARCHIVE`. L'échec est
  propre et rien n'est modifié. Dans ce cas, réinstaller depuis l'ISO 0.3.

### Limites connues
- Forges : la console doit pouvoir joindre la forge, et un nom DNS interne
  non résolu n'est pas signalé. Une URL hors forge connue est analysée chaque
  jour, sans détection. Une branche supprimée n'est pas signalée. GitLab
  n'est pas encore pris en charge.
- Runner : IPv4 seulement. Le pic mémoire d'un scanner est parfois absent.
  Le service n'a pas encore de durcissement systemd.
- Résultats : deux secrets de même longueur sur une même ligne partagent une
  empreinte. Une nouvelle correspondance de gravité s'applique à l'analyse
  suivante.
- IA : le jeton porteur d'un proxy devant Ollama n'est pas encore accepté. Il
  arrive en 0.4, avec une copie plus restreinte de la clé de chiffrement pour
  `scanoria-ai`. Deux masquages des secrets coexistent et seront réunis.
- Limite de débit de l'API gardée en mémoire (remise à zéro au redémarrage).

## 0.2.0 — 2026-11-24

Moteur de modules : le catalogue signé, l'installation des outils depuis la
console et l'accès aux applications par leur nom.

### Ajouté
- **Format des modules** : manifeste `module.yaml` validé par
  `catalog/schema/module.schema.json` (dépendances et conflits, options typées
  avec défauts, sorties déclarées, banc d'essai) et guide `docs/MODULES.md`.
- **Premiers modules** : gitleaks, OSV-Scanner et Trivy, chacun avec son banc
  d'essai piégé ; bases `trivy-db` et `osv-db` déclarées.
- **Catalogue signé** (F11, G1) : index publié en release `catalog-v<N>`
  indépendamment de la console, avec manifestes normalisés, packs, bancs
  d'essai empaquetés de façon reproductible, dépendances et conflits contrôlés
  à la construction, `SHA256SUMS` signé Ed25519 avec la clé de mise à jour.
- **Moteur de modules** (service root, Podman et Quadlet) : installation,
  activation, désactivation, mise à jour et retrait depuis un catalogue
  vérifié et rafraîchi chaque jour. Dépendances et conflits résolus,
  ressources, licences et options contrôlées (G3) ; chaque scanner passe son
  banc d'essai confiné avant activation (F12) ; tout échec déclenche un retour
  arrière complet ; une mise à jour est toujours précédée d'une sauvegarde.
- **Accès aux modules par nom** : chaque application installée répond sur
  `<libellé>.<nom de l'appliance>` ; un module désactivé ou un nom inconnu
  affiche la page « application indisponible » de la console.
- **Vérification DNS automatique** de l'appliance, du joker `*.<nom>` et des
  noms des modules (toutes les heures, après un changement de nom ou de
  module) ; contrôle `routing.sites` dans `scanoria-selftest`.
- **Console, section Catalogue** : sélection conseillée au premier accès,
  packs, licences et restrictions, ressources et compatibilité, graphe des
  dépendances ; installation en une confirmation (dépendances et bases
  ajoutées automatiquement, raison affichée, licences à restriction acceptées
  explicitement) ; détail d'un module avec options générées depuis le
  manifeste, banc d'essai, activation, mise à jour et désinstallation en
  gardant ou supprimant les données ; état DNS avec vérification immédiate.
- Batteries `b10` à `b13` et jobs CI `modules-testbed-live` et `modules-live`
  (vrais conteneurs Podman).

### Corrigé
- Canal stable des mises à jour : la dernière version stable est trouvée même
  quand `releases/latest` désigne l'index du catalogue ; la promotion compare
  avec la plus haute version `vX.Y.Z` stable.

### Limites connues
- Aucune analyse de projet encore : les scanners installés ne servent qu'à leur
  banc d'essai jusqu'à la 0.3.
- Modules `service` (SonarQube…) prévus à partir de la 0.4 ; le moteur et
  l'aiguillage par nom sont prêts à les recevoir.

## 0.1.0 — 2026-11-24

Première version : le socle de l'appliance (console seule).

### Ajouté
- **Contrats** : `docs/ARCHITECTURE.md` (chemins de l'appliance, protocole des
  demandes au service root, format des releases, AC interne,
  `scanoria-selftest`) et schémas JSON des demandes, du résultat, de l'état
  publié, du rapport de tests de fumée et de `release.json`.
- **ISO d'installation** (`build.sh --iso`, `make-iso.ps1` pour Windows) :
  construite dans un conteneur `ubuntu:24.04` neuf épinglé par empreinte, à
  partir de l'image officielle vérifiée (signature GPG, puis empreinte
  épinglée) ; installation sans intervention (LVM), paquets hors ligne,
  Node.js 22 vérifié, clé publique de mise à jour épinglée, refus sous le
  plancher matériel (2 vCPU, 4 Go, 40 Go).
- **Assistant de premier démarrage** (console texte, français et anglais,
  retour arrière, jauge d'attente) : langue, clavier, réseau, nom, fuseau,
  mots de passe de la console et du compte `sysadmin`, réseaux
  d'administration ; base de données, AC, certificat, pare-feu, services,
  tests de fumée. Mode sans intervention sous QEMU pour le test de démarrage
  de la CI.
- **Lot de mise à jour** (`build.sh --bundle`) : archive reproductible,
  `release.json`, `SHA256SUMS` à deux lignes, `update-source.json` et
  `MANIFEST` générés.
- **Console web** (Nuxt 4, Nuxt UI, français et anglais) : tableau de bord,
  mises à jour (installation, planification, retour à N-1), système, TLS,
  utilisateurs, journal d'audit avec détail en panneau latéral, mon compte,
  À propos et licence avec le lien vers le code source de la version
  installée ; API REST documentée (`/api/openapi.json`) ; `GET /api/health`.
- **Comptes locaux** : PBKDF2-SHA256 (600 000 itérations, format PHC), rôles
  `viewer` / `operator` / `admin` appliqués côté serveur, dernier
  administrateur protégé, changement du mot de passe initial imposé.
- **Base de la console** : migrations numérotées (`migrate.mjs`, verrou
  consultatif, empreinte de chaque migration), schéma initial.
- **Service root `scanoria-helper`** (Python, bibliothèque standard) : file
  de demandes de la console, validation stricte par les schémas, résultats
  ingérés par la console ; `scanoria-ca` (AC interne à contrainte de nom,
  certificat `<nom>` et `*.<nom>`, import), `scanoria-firewall` (nftables),
  `scanoria-state`, `scanoria-selftest`, unités et timers systemd.
- **Mise à jour en ligne par les releases GitHub** (F18) : canaux `stable` et
  `prerelease`, API sans jeton avec repli, téléversement hors ligne,
  sauvegarde de la base, retour arrière automatique, retour à N-1, fenêtre de
  maintenance.
- **Chaîne de publication** : CI (`ci-ok` : lint, gitleaks, osv-scanner,
  dependency-review, console contre PostgreSQL 16, batteries shell,
  construction de l'ISO, SonarQube Cloud), CodeQL, Dependabot, test de
  démarrage de l'ISO sous QEMU/KVM, version candidate signée, promotion.
- Batteries shell `tests/b01`–`b04` (système), `b20`–`b21` (construction),
  `b30` (chaîne de signature) ; `OPEN-SOURCE.md`, `CONTRIBUTING.md`,
  `SECURITY.md`.

### Sécurité
- Console sans privilège (utilisateur `scanoria`, unité durcie, boucle locale
  seulement) ; tout changement système passe par une demande validée par le
  service root, sans shell ni interpolation.
- Demandes hostiles refusées : noms, liens symboliques et physiques, FIFO,
  propriétaire, taille, JSON piégé (clés en double, NaN, UTF-8 invalide),
  injections dans le nom, les réseaux et les PEM, identifiants rejoués,
  dates périmées ; anti-verrouillage du pare-feu.
- Mises à jour signées Ed25519 (`SHA256SUMS.sig`, clé publique épinglée),
  vérifiées avant toute installation ; rétrogradation refusée ; archives
  piégées refusées.
- Une version demandée à GitHub est revérifiée juste avant l'installation :
  ni brouillon, ni candidate `[rejected]` (toujours signée valablement), ni
  pré-version sur le canal `stable`. La mise à jour planifiée relance la
  vérification avant d'appliquer, et ne réinstalle jamais une version
  abandonnée par un retour à N-1.
- Mise à jour bornée par une échéance : la console n'est arrêtée que s'il
  reste le temps de déployer, vérifier et revenir en arrière.
- Analyse des PEM importés en temps linéaire (aucune expression régulière à
  retour arrière exponentiel dans le service root).
- Publication d'une version candidate seulement après un `ci-ok` réussi sur
  son commit ; SonarQube Cloud obligatoire hors PR de fork.
- Session : cookie `__Host-` httpOnly, Secure, SameSite=Strict, jeton CSRF,
  contrôle de l'origine, limite par adresse, verrouillage du compte après 5
  échecs ; journal d'audit en ajout seul, sans secret.
- TLS 1.2/1.3 seulement, en-têtes de sécurité (HSTS, X-Frame-Options…) ;
  pare-feu fermé par défaut, administration limitée aux réseaux déclarés.
- Aucun mot de passe en clair sur disque ni en argument ; aucune clé privée
  dans le dépôt, le lot ou l'ISO (contrôlé à la construction et par
  gitleaks) ; actions GitHub et outils épinglés par empreinte.

### Limites connues
- Rien n'a encore tourné sur une vraie appliance ni dans une VM : le test de
  démarrage de l'ISO (QEMU/KVM) et la publication ne s'exécutent que dans
  GitHub Actions.
- Une ISO pèse plus de 4 Go : elle est publiée en morceaux de moins de 2 Gio
  à réassembler (`docs/RELEASING.md`).
- La limite des tentatives de connexion est gardée en mémoire et repart à
  zéro au redémarrage de la console ; les notes de version sont affichées en
  texte brut.
- Toutes les demandes au service root sont réservées aux administrateurs,
  recherche de mise à jour et tests de fumée compris.
- `set-hostname` n'est pas atomique : si nginx échoue après la création de la
  nouvelle AC, il faut relancer la demande.
- Le budget de temps d'une mise à jour (3300 s) est une estimation : un
  retour arrière automatique exceptionnellement long (restauration d'une
  grosse base) peut encore être interrompu par l'arrêt forcé du helper.
- Pas de politique CSP posée par nginx (scripts en ligne de Nuxt).
