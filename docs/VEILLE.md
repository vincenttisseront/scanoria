# Veille vulnérabilités des projets (W1–W20)

> Étude du 2026-12-12, retenue le même jour (`CLAUDE.md`, sections 13 à 15, fonctionnalités W1–W20).
> Base : Scanoria 1.1.44. Licences et conditions d'usage des sources **à revérifier** à l'intégration (section 5 de `CLAUDE.md`).

## 1. Le besoin

Savoir, sans rien configurer, **quelle alerte de sécurité publiée dans le monde touche un de nos projets**, pourquoi, et quoi faire. Aujourd'hui Scanoria sait très bien répondre à « ce projet est-il vulnérable au moment de l'analyse ? ». Il répond moins bien à « qu'est-ce qui est sorti depuis hier qui nous concerne ? », surtout pour ce qui n'est pas un paquet (produits, binaires, images, fins de vie) et pour l'exploitation réelle.

## 2. Ce qui existe déjà (inventaire du dépôt, 1.1.44)

| Source | Où | Ce qu'elle apporte |
|---|---|---|
| **OSV.dev** (vidage quotidien par écosystème) | feed `osv-db`, OSV-Scanner, Dependency-Track (miroir local) | GHSA, PyPA, RustSec, Go, distributions, **avis `MAL-`** (OpenSSF malicious-packages) |
| **trivy-db**, **grype-db** | feeds quotidiens | NVD, GHSA, distributions (Debian, Ubuntu, Alpine, RHEL…) pour SCA et images |
| **EPSS** (FIRST) et **CISA KEV** | feeds `epss`, `kev` → `vuln_intel` | probabilité d'exploitation, exploitation avérée (H3) |
| **nuclei-templates** | feed hebdomadaire | modèles DAST, dont beaucoup par CVE |
| **Registres de paquets** | `pkgdates.py` (8 écosystèmes) | date de publication des versions (quarantaine H5) |
| **deps.dev** | résolution transitive (1.1.29) | graphe de dépendances, pas encore les avis |
| **Scorecard** | module `scorecard` | posture des dépôts (H2) |
| Mécanismes | F3 re-corrélation sans réanalyse, F17 lot signé, F19 alertes sur l'appliance, H10 registre interne, G16 fraîcheur | |

Points forts : tout passe par le helper root (seul à sortir), en bases locales, re-corrélées sans réanalyse, transportables hors ligne. On garde ce schéma pour tout ce qui suit.

## 3. Sources manquantes retenues

Chaque source = **un module `feed`** (manifeste, licence, hôtes de sortie déclarés, `max_age_days`, lot hors ligne). Aucune n'est appelée par la console ni par un scanner.

| Source | Format | Ce qu'elle ajoute | Licence / conditions (à revérifier) |
|---|---|---|---|
| **CVE List V5** (CVE.org, dépôt `CVEProject/cvelistV5`) + **Vulnrichment** (CISA, ADP) | JSON, deltas horaires | enregistrement CVE brut dès publication, **SSVC** (exploitation, automatisable, impact), CVSS et CWE ajoutés par la CISA quand le NVD est en retard | conditions CVE ; Vulnrichment CC0 |
| **NVD API 2.0** + dictionnaire **CPE** | JSON incrémental (`lastModStartDate`) | correspondance par CPE pour ce qui n'a pas de purl (produits, binaires, logiciels embarqués) | domaine public, mention NVD demandée ; clé gratuite facultative (débit) |
| **EUVD** (ENISA) | API JSON | identifiants EUVD, drapeau « exploitée », éditeurs et CNA européens, cadre NIS2 / CRA | conditions ENISA |
| **CERT-FR** (ANSSI) : avis, alertes, actualités | RSS + page JSON par avis | alertes en français, produits touchés, priorité nationale ; une « alerte » CERT-FR est un signal fort | Licence Ouverte Etalab (à confirmer) |
| **Avis CSAF 2.0 des éditeurs** (Red Hat, SUSE, Ubuntu, Cisco, Siemens, Microsoft…) | `provider-metadata.json`, ROLIE | avis officiels **et VEX éditeur** (« not affected » sur une image Red Hat…) : moins de faux positifs | propre à chaque éditeur |
| **Exploit-DB**, métadonnées **Metasploit** | CSV / JSON depuis leurs dépôts | maturité d'exploitation : PoC public, module d'attaque prêt à l'emploi | GPL-2.0 / BSD-3-Clause (métadonnées seulement, aucun code d'exploit stocké) |
| **endoflife.date** | API JSON | fin de support des runtimes, frameworks, bases, OS présents dans les SBOM | MIT |
| **Signaux des registres** (npm, PyPI, crates.io, Maven, NuGet, RubyGems, Packagist, Go) | API publiques déjà jointes par `pkgdates.py` | version retirée (*yanked*), paquet **déprécié**, changement de mainteneur, dépôt archivé, provenance (npm provenance, attestations PyPI) | conditions des registres |
| **Notes de version amont** (Atom des releases GitHub, Forgejo, GitLab des dépendances directes) | Atom | correctifs de sécurité « silencieux », publiés avant tout CVE | contenu public des projets |
| **Alertes des forges sur nos dépôts** (Dependabot, GitLab, Forgejo) | API, lecture seule via l'application J1 | ce que la forge voit et pas Scanoria (et l'inverse) | aucune donnée tierce |

**Écartées** : VulnCheck KEV/NVD++ (compte obligatoire), Snyk / Socket / Sonatype OSS Index (compte ou jeton, conditions commerciales), dépôts de PoC GitHub agrégés (contenu non vérifié, licences incertaines), réseaux sociaux. Listes de diffusion (oss-security) : intéressantes mais bruitées, à reconsidérer plus tard.

## 4. Les 20 nouveautés

Effort : **S** (≤ 1 PR simple), **M** (une PR conséquente), **L** (plusieurs PR). Toutes **actives par défaut** (principe 8), aucune n'entre seule dans le verdict : les règles de gate éventuelles sont **vides par défaut**, simulées (F9) et suggérées (I19), comme pour P3.

### Sources (W1–W11)
| # | Nouveauté | Valeur | Effort | Dépend de |
|---|---|---|---|---|
| W1 | **OSV toutes les heures** : en plus du vidage quotidien, deltas `modified_id.csv` appliqués chaque heure, re-corrélation F3 immédiate | une alerte arrive en une heure au lieu d'un jour | S | osv-db, F3 |
| W2 | **Feed `cvelist` + Vulnrichment** : CVE brute et SSVC de la CISA rattachées à chaque résultat | priorité utile même quand le NVD n'a pas encore noté la CVE | M | H3 (`vuln_intel`) |
| W3 | **Feed `nvd-cpe`** : CVE par CPE pour les composants sans purl (Syft fournit déjà des CPE) | couvre binaires, produits embarqués, logiciels installés dans les images | L | V3 (SBOM unique), F3 |
| W4 | **Feed `euvd`** : identifiants et drapeau d'exploitation ENISA, alias reliés aux CVE | vue européenne, utile NIS2 / CRA, second avis d'exploitation | S | W2 (alias) |
| W5 | **Feed `cert-fr`** : avis et alertes rattachés par CVE et par produit ; une alerte CERT-FR qui touche un projet est traitée comme KEV pour la priorité | veille nationale en français, sans abonnement à lire soi-même | M | W2, W3 (produits sans CVE) |
| W6 | **Feed `csaf`** : agrégateur CSAF 2.0 des éditeurs choisis automatiquement d'après les SBOM ; **VEX éditeur** importé (H7) | avis officiels et baisse des faux positifs sur les images | L | H7, W3 |
| W7 | **Feeds `exploitdb`, `metasploit-meta`, `nuclei-cves`** : maturité d'exploitation (PoC public, module Metasploit, modèle Nuclei, KEV) en un niveau à 4 crans | distingue « théorique » de « s'exploite demain matin » | M | H3 |
| W8 | **Feed `eol`** (endoflife.date) : résultat `scanoria/eol/*` pour tout runtime ou framework hors support ou à moins de 90 jours de la fin | dette de sécurité visible avant qu'elle ne devienne une CVE sans correctif | S | SBOM, F1 |
| W9 | **Signaux des registres** étendus dans `pkgdates.py` : *yanked*, déprécié, mainteneur changé, dépôt archivé, provenance absente | repère les dépendances abandonnées ou reprises par un inconnu | M | H5, P4 |
| W10 | **Notes de version amont** des dépendances directes : mots-clés sécurité détectés sans IA, puis lecture IA facultative (texte public seulement, jamais notre code) qui propose « correctif de sécurité probable, montée conseillée » marqué IA | anticipe les correctifs avant le CVE | M | J1 (lecture forge), H8 Renovate |
| W11 | **Alertes des forges importées** (Dependabot, GitLab, Forgejo) en lecture seule, comparées aux résultats : « vu par la forge seulement » devient un trou de couverture (G15) | contrôle croisé gratuit de nos propres outils | M | J1, J6 |

### Exploitation de la veille dans la console (W12–W20)
| # | Nouveauté | Valeur | Effort | Dépend de |
|---|---|---|---|---|
| W12 | **Page « Veille »** : un fil unique des avis qui touchent nos projets, dédupliqués par alias (CVE, GHSA, EUVD, CERTFR, OSV), avec « pourquoi vous êtes concerné » : composant, version, projets, chemin d'attaque P2 s'il existe | une seule page à lire le matin | M | W1–W5, P2 |
| W13 | **Alerte immédiate** quand un avis à haut risque (KEV, alerte CERT-FR, `MAL-`, exploit prêt W7) touche un projet : notification F10, ticket H9/I26, PR Renovate H8 si un correctif existe | délai de réaction en heures, sans intervention | S | W12, F10, H8, H9 |
| W14 | **Indice de menace unifié** : EPSS, KEV, SSVC, maturité W7, EUVD, CERT-FR et chemin critique P1 réunis en un indice affiché et expliqué ; il **relève la priorité, ne baisse jamais une gravité** | un seul tri compréhensible au lieu de six colonnes | M | H3, W2, W4, W5, W7, P1 |
| W15 | **Suivi des avis modifiés ou retirés** : retrait (*withdrawn*), gravité révisée, nouvelle version corrigée publiée ; réévaluation du verdict sans réanalyse et historique sur la fiche résultat | évite les blocages sur un avis retiré, signale une aggravation | S | F3 |
| W16 | **Produits hors SBOM déclarés** : un projet ou l'appliance déclare les produits qu'il utilise sans les embarquer (PostgreSQL, nginx, Jenkins, Ollama…), proposés automatiquement depuis F1, K7 et les Dockerfile ; surveillés par W3–W6 | la veille couvre aussi l'environnement d'exécution des projets | M | W3, F1 |
| W17 | **Abonnements par défaut** : chaque équipe reçoit ce qui touche ses fichiers (CODEOWNERS F6) ; abonnement facultatif par composant, éditeur ou produit | personne ne règle rien, chacun reçoit sa part | S | F6, F10 |
| W18 | **Résumé de veille hebdomadaire** rédigé par l'IA à partir de données calculées sans IA : nouveaux avis, projets touchés, ce qui a été corrigé, ce qui attend ; marqué IA, intégré au rapport mensuel I20 | lecture en deux minutes pour la direction | S | W12, I20 |
| W19 | **Lot hors ligne « veille »** : toutes les nouvelles bases dans le lot signé F17, avec l'âge de chaque source affiché et soumis à G16 | l'appliance sans Internet profite de la même veille | M | F17, G16 |
| W20 | **Couverture de veille** : pour chaque composant, les sources qui l'ont couvert ; composants qu'**aucune source** ne couvre (écosystème absent, binaire sans CPE, produit inconnu) signalés, jamais comptés comme sains | on sait ce que la veille ne voit pas | S | G15, toutes les sources |

### Ordre de livraison (série 1.3, une version par étape)
1. **1.3.0** : W1, W15, W8 (rapides, gain immédiat)
2. **1.3.1** : W2, W4, W7, W14 (priorité par la menace réelle)
3. **1.3.2** : W12, W13, W17, W20 (la page Veille et les alertes)
4. **1.3.3** : W5, W3, W16 (CERT-FR, CPE, produits hors SBOM)
5. **1.3.4** : W6 (CSAF et VEX éditeurs)
6. **1.3.5** : W9, W10, W11 (registres, notes de version, forges)
7. **1.3.6** : W18, W19 (résumé IA, lot hors ligne complet)

## 5. Contraintes respectées

- **Sortie réseau** : seul le helper root télécharge, vers les hôtes déclarés dans chaque manifeste (`feed.source` + liste d'hôtes) ; la console et les scanners restent sans réseau. Une appliance hors ligne reçoit tout par W19.
- **Rien de nos projets ne sort** : les sources sont lues en entier puis croisées localement. Aucune requête ne contient un nom de composant, un purl ou un CPE de nos projets, sauf les registres (W9, déjà le cas pour H5) et l'API NVD si on choisit l'appel ciblé (décision D2).
- **IA** : seule W10 (texte public des notes de version) et W18 (données agrégées) l'utilisent ; elle propose, ne décide rien, et tout fonctionne sans connecteur.
- **Signature, fraîcheur, licence** : chaque base a son âge, son seuil G16, sa licence affichée dans À propos et `OPEN-SOURCE.md`.
- **Exploits** : seules les **métadonnées** (identifiant, CVE, type, date) sont gardées ; aucun code d'exploit n'est téléchargé ni stocké.

## 6. Décisions prises le 2026-12-12

| # | Question | Décision |
|---|---|---|
| D1 | Retenir la série W1–W20 entière, ou une partie ? | Toute la série, dans l'ordre 1.3.0 → 1.3.6, après la série 1.2 |
| D2 | NVD : téléchargement complet incrémental ou requêtes ciblées par CPE (qui révèlent nos produits au NVD) ? | Téléchargement complet incrémental, sans clé ; clé gratuite facultative pour le débit |
| D3 | CERT-FR et EUVD actifs par défaut ? | Oui, actifs par défaut |
| D4 | La maturité d'exploitation (W7) et l'indice W14 peuvent-ils bloquer une release ? | Seulement par une règle de gate **vide par défaut**, simulée (F9), suggérée (I19) et validée par un administrateur |
| D5 | Droit de lecture des alertes de sécurité pour l'application de forge J1 (W11) ? | Oui, en lecture seule ; demandé à la prochaine reconnexion des applications existantes |
| D6 | Notes de version amont (texte public) envoyées à l'IA (W10) ? | Oui, après une détection par mots-clés sans IA |
| D7 | Sources gratuites avec compte obligatoire (VulnCheck, OSS Index) ? | Écartées : aucun compte tiers requis |

## 7. Réalisation

### 1.3.0 : W1, W15, W8
- **W1** : le minuteur horaire `scanoria-feeds-delta` applique les avis de `modified_id.csv` d'OSV publiés depuis la dernière date connue de chaque écosystème ; le vidage quotidien reste la référence et rattrape toute panne.
- **W15** : index des avis `osv-index.jsonl.gz` tenu par le helper, changements des 7 derniers jours exportés pour la console ; un avis retiré ne compte plus dans le gate (jamais un avis `MAL-`), et la fiche résultat montre l'historique de l'avis.
- **W8** : feed `eol` (endoflife.date), résultats `scanoria/eol/<produit>` de l'outil synthétique `scanoria-eol`, qui ne bloquent jamais.

### 1.3.1 : W2, W4, W7, W14
- **W2** : feed `cvelist`. Le helper télécharge chaque jour l'archive complète publiée en release du dépôt `CVEProject/cvelistV5` (la plus récente des archives `…_all_CVEs_at_midnight`), plutôt que le journal des deltas, plus fragile ; chaque enregistrement est relu (un enregistrement au plus 4 Mo, identifiant vérifié). Gardés par CVE : CVSS (CNA d'abord, 4.0 puis 3.1, 3.0, 2.0 ; sinon la note de la CISA), au plus 5 CWE, décision SSVC de la CISA (Vulnrichment : exploitation, automatisable, impact technique), dates, état rejeté.
- **W4** : feed `euvd`, deux vidages officiels de l'ENISA (`dump/cve-euvd-mapping` et `kev/dump`), sans aucune requête par élément ; un CVE prend le plus petit identifiant EUVD qui le cite, et le drapeau « exploitée » du KEV consolidé de l'ENISA.
- **W7** : trois feeds, chacun avec sa licence : `exploitdb` (`files_exploits.csv`, GPL-2.0), `metasploit-meta` (`modules_metadata_base.json`, BSD-3-Clause) et `nuclei-cves` (`cves.json` de nuclei-templates, MIT). Seuls des comptes et des identifiants sont gardés, jamais de code d'exploit. Maturité : 3 exploitée (KEV de la CISA, EUVD exploitée ou SSVC `active`), 2 exploit outillé (module Metasploit d'exploitation ou modèle Nuclei), 1 preuve de concept (Exploit-DB, module d'audit Metasploit ou SSVC `poc`), 0 aucun connu. Sans aucune source d'exploits importée, la fiche dit « maturité inconnue » (G15).
- **W14** : indice de 0 à 100, calculé sans IA : maturité (15, 30 ou 45 points), EPSS × 30, SSVC automatisable (10), impact technique total (5), chemin critique P1 (5 par cran) ; nul si aucune source ne connaît la vulnérabilité. La priorité des Résultats prend les points d'exploitation, jamais la gravité n'est baissée. Deux règles de gate **vides par défaut** : `exploit_maturity_block_from` (1 à 3) et `threat_block_from` (1 à 100), simulées par F9, suggérées par I19, comptées après KEV et EPSS sans doublon.
- La console garde une colonne `jsonb` par source dans `vuln_intel` ; une valeur absente du nouvel export est effacée, une ligne sans plus aucune donnée est supprimée, un export presque vide est refusé et l'import précédent gardé.

### 1.3.2 : W12, W13, W17, W20
- **W12** : page **Veille** (menu Analyse, `GET /api/veille`). Une ligne par avis, après regroupement des résultats de dépendance ouverts par alias (identifiants du résultat, alias de `vuln_intel`, identifiant EUVD), entre outils et entre projets ; l'identifiant affiché suit l'ordre CVE, GHSA, EUVD, CERT-FR, MAL. Par avis : raisons de risque, KEV, maturité, indice de menace, chemin d'attaque P2, composants et versions corrigées, projets et responsables. Filtres : période (7, 30, 90 ou 365 jours, sur la dernière nouvelle de l'avis), haut risque, « ce qui me touche », projet, recherche sur les identifiants, alias, composant et titre. Lecture seule.
- **W13** : passe d'alerte chaque minute. Un avis est à haut risque s'il est exploité (KEV de la CISA ou de l'ENISA, SSVC « active »), s'il a un exploit outillé (maturité 2) ou s'il s'agit d'un paquet malveillant (`MAL-`) ; un avis retiré ne l'est jamais, sauf `MAL-`. Chaque résultat alerté est enregistré (`veille_alerts`). À la mise en service, les résultats déjà à haut risque sont repris **sans alerte** (pas de rafale à la mise à jour). Une raison nouvelle (exploit outillé, puis exploitation avérée) alerte de nouveau ; un résultat corrigé ou faux positif oublie son alerte. Un `MAL-` seul n'envoie pas d'alerte de veille (H4 le notifie déjà à chaque analyse). Une notification part au plus une fois par jour pour un même avis, un même projet et les mêmes raisons (un résultat rouvert le même jour ne renvoie rien) ; un envoi en échec n'enregistre pas l'alerte, la passe suivante la reprend. Les alertes d'un même avis sur plusieurs projets sont réunies dans une seule rafale de 10 minutes, dont le sujet ne nomme un projet que s'il est seul. L'alerte donne : la notification `veille.alert` ; un ticket H9/I26 **sans attendre le tri**, au seuil du projet ; une PR Renovate H8 **sans attendre l'intervalle de 24 heures** si une version corrigée existe, une fois par alerte (25 projets par passe au plus, le moins récemment remédié d'abord ; un ticket qui échoue n'est retenté qu'une heure plus tard).
- **W17** : abonnements par défaut, sans réglage. Les administrateurs reçoivent toutes les alertes de veille ; chaque personne qui a une adresse reçoit **ce qui la touche** (portée `mine` d'un abonnement) : résultats dont elle est responsable d'après `CODEOWNERS` (alias directs ou table de correspondance F6) et composants ou éditeurs qu'elle suit (onglet « Composants suivis », `/api/veille/watches`, 200 au plus par personne ; un éditeur est un préfixe de nom : groupe Maven, module Go). La portée `mine` n'existe que pour les événements qui portent leur public, aujourd'hui `veille.alert`. Changer la portée d'un abonnement existant (« tout » ou « ce qui me touche ») la remplace.
- **W20** : couverture de veille (onglet « Couverture », `GET /api/veille/coverage`). Une source (OSV, Trivy, Grype) compte quand son scanner est installé, actif et sain et que sa base est à jour ou ancienne ; OSV ne couvre que les écosystèmes téléchargés par `osv-db`, versions de distribution comprises (`Debian:12`). Chaque type de composant des derniers SBOM affiche ses sources ; un composant qu'aucune source ne couvre est listé, jamais compté sain, et chaque analyse avec SBOM reçoit le trou de couverture `watch-uncovered` (G15), sans effet sur le verdict. Dependency-Track n'est pas compté : sa couverture dépend de ses propres analyseurs.


### 1.3.3 : W5, W3, W16
- **W5** : feed `cert-fr`. Le helper lit chaque jour les deux listes de l'API JSON du CERT-FR (avis et alertes), puis le détail de chaque publication nouvelle ou révisée (au plus 1 500 par passage, reprise au suivant ; une publication pas encore relue garde sa version précédente) : référence, titre, dates, CVE citées, produits et éditeurs, clôture d'une alerte. Avis des 365 derniers jours et toutes les alertes. La console rattache chaque publication à ses CVE (colonne `certfr` de `vuln_intel` : 5 références au plus, nombre, alerte la plus récente, ouverte ou close). **Une alerte du CERT-FR compte comme une exploitation avérée** : maturité 3, priorité, alerte immédiate W13 ; jamais directement dans le verdict, sauf par les règles vides par défaut de 1.3.1. Les références CERT-FR sont affichées sur la page Veille et la fiche « menace réelle » avec un lien vers la publication ; elles ne servent pas d'alias pour regrouper les avis (une publication cite souvent des dizaines de CVE sans rapport entre elles). Licence Ouverte 2.0, mention dans la page À propos.
- **W3** : feed `nvd-cpe`. API CVE 2.0 du NVD, **sans clé** (5 requêtes par 30 secondes) : une première synchronisation complète par pages de 1 000 CVE, reprise d'une mise à jour à l'autre si le temps manque (un à deux jours), puis chaque jour les seules CVE modifiées depuis la dernière date connue (fenêtres de 120 jours, marge de 2 heures). **Jamais de requête par CPE** (décision D2). Par CVE, le helper garde l'état d'analyse, la note CVSS du NVD et au plus 500 critères CPE vulnérables (éditeur, produit, version ou plage) ; au-delà, chaque produit dont des critères sont écartés (100 au plus) est gardé sans version, et sa correspondance dit que la version n'a pas pu être vérifiée (inconnu n'est jamais « non touché »). Une CVE rejetée ou sans critère est retirée. Une synchronisation complète reprise relit une page avant la position gardée, car une CVE rejetée entre deux passages décale les suivantes. La console les compare **localement** aux CPE des composants des SBOM qui n'ont pas de purl propre (CPE de Syft, 5 au plus par composant ; un tel composant reçoit le purl `pkg:generic/<nom>@<version>`) et aux produits déclarés (W16). Chaque correspondance devient un résultat de l'outil synthétique `scanoria-nvd` (règle = la CVE, gravité d'après la note du NVD, `medium` sans note) ; au-delà de 2 000 par analyse, les moins graves sont écartés et la couverture de l'analyse le signale (`output-truncated`). Une correspondance CPE est une estimation : tant qu'une personne ne l'a pas confirmée, elle ne compte pas dans le gate et apparaît comme raison informative `cpe-match` ; confirmée, elle compte comme toute vulnérabilité. Les composants qui ont un purl restent couverts par OSV, Trivy et Grype : le NVD ne les double pas. Les CPE ne sont pas recopiés dans le SBOM CycloneDX régénéré (empreinte du rapport de release inchangée). La fiche « menace réelle » montre la note et l'état d'analyse du NVD. Mention « This product uses data from the NVD API but is not endorsed or certified by the NVD. » dans la page À propos.
- **W16** : onglet **Produits** de la page Veille (`/api/veille/products`). Un produit utilisé sans être embarqué (base de données, serveur web, CI, runtime, Ollama…) se déclare pour un projet (opérateur) ou pour l'appliance (administrateur), avec son éditeur et son produit au format CPE et sa version ; 100 produits au plus par projet, chaque ajout et retrait au journal d'audit. Avec une version, un produit de projet est comparé au NVD à chaque analyse du projet (résultats `scanoria-nvd`, corrigés à l'analyse suivante s'il est retiré) ; sans version, la console donne seulement le nombre de CVE connues du produit. Les publications du CERT-FR des 12 derniers mois qui nomment le produit sont rapprochées **par le nom** (mots du produit et du nom affiché, 3 lettres au moins), signalées comme à vérifier. **Propositions** sans réglage : runtimes des langages détectés (F1), CI et outils d'IaC détectés, n8n de l'inventaire d'agents (K7), et pour l'appliance PostgreSQL (version lue sur la base), Node.js, nginx, Podman et Ollama si le connecteur IA est actif. Les images de base des Dockerfile ne sont pas lues : elles sont analysées par Trivy et Grype (profil `conteneur`). Les produits de l'appliance n'entrent dans aucune analyse de projet : ils sont affichés avec leurs CVE et publications.
- **W20** (suite) : la couverture de veille compte le NVD comme source des composants génériques qui ont un CPE et une version (type `generic-cpe`) quand la base `nvd-cpe` est à jour ou ancienne.
