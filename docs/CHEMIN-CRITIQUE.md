# Chemin critique des projets et méthodes de compromission (P1–P7)

> Étude du 2026-12-12, retenue le même jour (`CLAUDE.md`, sections 13 à 15, fonctionnalités P1–P7).
> Base : Scanoria 1.1.43. Licences des outils cités **à revérifier** à l'intégration (section 5 de `CLAUDE.md`).

## 1. Ce que veut dire « chemin critique » ici

Pour un projet, le **chemin critique** est l'ensemble des parties du dépôt et de sa chaîne de livraison par lesquelles une compromission ferait le plus de dégâts. Il a deux faces :

- les **zones critiques** : fichiers, fonctions, dépendances, workflows ou artefacts sensibles par nature (authentification, secrets, déploiement…) ;
- les **chemins d'attaque** : suites d'étapes qui relient une **entrée** contrôlable par un attaquant (route HTTP, formulaire, webhook, PR externe, paquet amont, invite LLM) à un **actif** (base de données, exécution de commande, secret, jeton de déploiement, production).

Un résultat d'analyse **sur** le chemin critique compte plus qu'un résultat ailleurs. Le chemin critique ne remplace pas la gravité : il la **pondère**, et il dit où regarder en premier.

Huit catégories de zones, toutes déduites automatiquement (principe 8) :

| Code | Zone | Exemples de signaux |
|---|---|---|
| Z1 | **Exposition** | routes, formulaires, ports en écoute, `EXPOSE`, services Kubernetes, gestionnaires de webhooks |
| Z2 | **Authentification et autorisation** | middlewares d'auth, sessions, JWT, OIDC, contrôles de rôle, `login`, `permission` |
| Z3 | **Données et secrets** | accès base, chiffrement, gestion de clés, fichiers `.env`, coffres, migrations |
| Z4 | **Puits dangereux** | exécution de commande, `eval`, désérialisation, SQL dynamique, rendu de gabarit, accès fichier par chemin calculé, requêtes sortantes (SSRF) |
| Z5 | **Dépendances atteignables** | paquets directs ou transitifs importés et appelés depuis Z1–Z4 |
| Z6 | **Construction et CI** | workflows, scripts de build, `Dockerfile`, lockfiles, configuration des runners, secrets CI |
| Z7 | **Livraison et déploiement** | manifestes de déploiement, IaC, Helm, Terraform, jetons de CD, politique d'admission |
| Z8 | **IA et agents** | fichiers d'instructions d'agents (`AGENTS.md`, `.cursorrules`…), serveurs MCP, skills, modèles, applications LLM |

## 2. Ce qui existe déjà et qu'on réutilise

Rien de cela n'est à refaire ; il manque seulement le liant.

| Donnée | Où | Apport au chemin critique |
|---|---|---|
| Surface d'attaque (I22) | module `surface-index`, table `attack_surfaces`, `server/surface/parse.ts` | routes, points d'entrée (`expose`, `listen`, `config`), formulaires, opérations → **Z1** |
| Index d'atteignabilité | module `reach-index` (imports et appels, Python, JS, Go, Java), `server/ai/reach.ts` | lien entre code du projet et symboles de dépendances → **Z5** |
| Atteignabilité IA (I11) | `ai_tasks.output` (`probable` / `improbable` / `indeterminate`) | avis argumenté, **jamais utilisé dans le calcul** (l'IA ne décide pas) |
| Graphe de dépendances | table `sbom_edges`, `sbom_components.direct`, `server/sbom/paths.ts` | chemin d'un paquet vulnérable jusqu'à la racine → **Z5** |
| Détection du contenu (F1) | `server/projects/detect.ts` | workflows, Dockerfile, IaC, langages → **Z6, Z7** |
| Inventaire d'agents (K7) | table de la migration 016 | outils, serveurs MCP, graphe d'agents → **Z8** |
| CODEOWNERS (F6) | `server/findings/codeowners.ts`, `findings.owners` | responsables, et chemins que l'équipe a déjà jugés sensibles |
| Priorisation (H3) | `server/findings/triage.ts` (`malicious` > KEV > EPSS·10 + gravité/10 > gravité) | point d'insertion du nouveau terme |
| Quality gate | `server/gates/evaluate.ts`, schéma `GateRules` (`shared/analysis.ts`) | point d'insertion d'une règle facultative |
| Configuration en code (J8) | `server/config/repo-config.ts` (`.scanoria.yml` v1) | ajout ou retrait manuel de zones |
| Posture | modules `scorecard`, `zizmor`, `actionlint` ; J2 (protection de branche) | état des protections autour de Z6 |
| Cibles DAST et recette (J14) | tables `dast_targets`, `deploy_targets` | où vérifier en dynamique les chemins Z1 → Z4 |

Constat : la priorité est recalculée à chaque requête, l'atteignabilité vit dans `ai_tasks`, la surface dans `attack_surfaces`. **Aucun objet ne relie ces données** à un résultat. C'est ce que la proposition ajoute.

## 3. Calcul automatique

### 3.1 Principes
- **Déterministe et sans IA** : le chemin critique peut peser sur la priorité et, en option, sur le verdict ; il doit donc respecter la section 3.5 (l'IA ne décide rien). L'IA n'intervient qu'en aval, pour **expliquer** un chemin ou **proposer** une zone, qu'une personne confirme.
- **Rattaché à l'empreinte de l'arbre Git** (comme la détection F1 et le cache V4) : reproductible (G11), recalculé seulement quand l'arbre change.
- **Sans exécution** : uniquement des index statiques déjà produits dans le conteneur confiné (section 6.4).
- **« Inconnu » n'est pas « non critique »** : un langage sans index ou un index tronqué rend la zone `indéterminée`, affichée comme trou de couverture (G15), jamais comme sûre.

### 3.2 Étapes
1. **Zones par signaux** (aucun nouvel outil) :
   - Z1 depuis `surface-index` ;
   - Z2, Z3, Z4 depuis une **table de signaux par langage** livrée avec la console : noms de fichiers et dossiers (`auth/`, `security/`, `crypto/`, `migrations/`), imports de bibliothèques connues (passport, Spring Security, Django auth, `jsonwebtoken`, `bcrypt`, `pickle`, `child_process`, `subprocess`…), et appels repérés par `reach-index` ;
   - Z6 et Z7 depuis F1 (workflows, `Dockerfile`, Terraform, Helm, Kubernetes, Ansible) ;
   - Z8 depuis K7, K5, K6 et la présence de fichiers d'instructions d'agents.
2. **Dépendances critiques (Z5)** : une dépendance est critique si `reach-index` la voit importée ou appelée depuis un fichier d'une zone Z1–Z4. Le chemin jusqu'à la racine vient de `sbom_edges`.
3. **Chemins d'attaque** : arêtes simples, sans analyse de flux complète au départ :
   - *entrée → fichier* : la route de `surface-index` désigne son gestionnaire (fichier, symbole) ;
   - *fichier → puits* : le même fichier, ou un fichier qu'il importe (graphe d'imports de `reach-index`, profondeur bornée à 3), contient un signal Z2/Z3/Z4 ;
   - *fichier → dépendance* : appel `reach-index` vers un paquet du SBOM ;
   - *PR externe → secret* : workflow déclenché par `pull_request_target` ou `workflow_run` qui lit un secret ou un jeton en écriture (déjà vu par zizmor, ici rattaché à Z6).
   Les règles de **teinte** d'Opengrep (source → puits dans un fichier) viennent compléter quand le module est installé.

   **Livré en P2 (1.2.1)** :
   - `reach-index` 1.1.0 relève les imports **internes** au dépôt (Python : imports relatifs, paquets sous `src/` ou voisins ; JavaScript et TypeScript : imports relatifs, `require`, `import()`, `./a.js` qui désigne `./a.ts`, `index`), sans jamais sortir du dépôt ni suivre de lien ; résultat `reach-index/local` ;
   - `surface-index` 1.1.0 note sur chaque route `auth: seen` quand une garde est visible à côté d'elle (décorateur `login_required`, `Depends(get_current_user)`, middleware `requireAuth`, `x.use(auth)`, `@UseGuards`, `@PreAuthorize`…) et `not-seen` sinon, **dans le fichier de la route seulement** ; rien quand le langage n'est pas lu (Go, Django, Next.js). `not-seen` n'affirme pas qu'une route est ouverte : une garde globale déclarée ailleurs n'est pas suivie ;
   - la console relie chaque fichier de route, par le graphe des imports (8 sauts au plus), au fichier d'un résultat SAST (`sink`) ou à un fichier qui importe le composant d'un résultat de dépendance (`dependency`), et garde au plus 3 chemins par résultat, routes sans garde vue et chemins courts d'abord (table `critical_paths`, migration 036). La fiche résultat les affiche ; ils ne changent ni la gravité, ni le score, ni le verdict ;
   - six règles de teinte maison (`scanoria-*-taint-path`, `-ssrf`, `-redirect`, Python et JavaScript/TypeScript), seulement pour des puits que les règles par motif ne couvrent pas.
4. **Score de criticité** par fichier et par résultat, borné de 0 à 3 :
   - 3 : sur un chemin entrée → puits, ou dans Z6/Z7 avec un secret ou un jeton d'écriture ;
   - 2 : dans une zone Z1–Z8 sans chemin complet démontré ;
   - 1 : dépendance critique transitive sans appel vu ;
   - 0 : hors zone ; `null` : indéterminé.
5. **Ajustements humains** : `.scanoria.yml` reçoit une clé `critical.add` (motif de chemin, zone, motif obligatoire). Le fichier ne peut que **relever** la criticité, car il est écrit par l'auteur du commit ; une exclusion se décidera dans la console, par une personne qui a le rôle requis. Une zone proposée par l'IA (par exemple un gestionnaire d'authentification maison non reconnu) n'entre qu'après un clic d'une personne ayant le rôle `operator`. Un profil verrouillé (G8) peut imposer des zones qu'un projet ne retire pas.

### 3.3 Chaînes toxiques
Certaines combinaisons sont graves alors que chaque élément pris seul est moyen. Elles produisent un résultat de synthèse, règle `scanoria/critical-chain/<id>`, qui cite les résultats d'origine (F16) :

| Chaîne | Éléments |
|---|---|
| C1 « PR externe vers secret » | `pull_request_target` ou `workflow_run` + extraction du code de la PR + secret ou `contents: write` |
| C2 « Entrée vers puits vulnérable » | route exposée (Z1) + appel d'une fonction de dépendance avec CVE KEV ou EPSS élevé |
| C3 « Injection exposée » | route Z1 + résultat SAST d'injection (CWE-78, 89, 94, 502, 918) dans le même chemin |
| C4 « Secret de livraison » | secret trouvé dans Z6/Z7, ou jeton de déploiement dans un workflow lisible par une PR |
| C5 « Zone critique sans revue » | fichier Z2/Z6/Z7 sans propriétaire `CODEOWNERS`, ou branche sans revue obligatoire (Scorecard) |
| C6 « Agent armé » | fichier d'instructions d'agent ou serveur MCP + workflow qui donne à l'agent un jeton d'écriture sur une entrée externe (issue, PR) |

**Livré en P3 (1.2.2)**. Écart assumé avec la proposition : une chaîne n'est **pas** un résultat de synthèse. Un résultat de plus entrerait dans le verdict par les seuils de gravité habituels, alors que les règles du chemin critique sont inactives par défaut, et n'aurait pas de cycle de vie (jamais « corrigé » à part de ses résultats d'origine). Elle est donc une ligne de la table `critical_chains` (migration 037), rattachée au résultat qui la porte dans le calcul de l'analyse, avec sa preuve (route, fichier, CWE, zones…), et remplacée avec ce calcul. Règles appliquées, sans IA :
- C1 : résultat zizmor `dangerous-triggers` dont le workflow contient aussi un secret, une injection de gabarit, des droits trop larges, un artefact exposé, `secrets: inherit` ou un empoisonnement de cache ; une action non épinglée seule ne suffit pas ;
- C2 : dépendance KEV ou EPSS ≥ 0,1 importée sur un chemin d'attaque P2 ; l'appel de la fonction vulnérable n'est pas démontré ;
- C3 : résultat SAST CWE-22, 78, 89, 94, 95, 502, 611 ou 918 atteint par un chemin d'attaque P2 ;
- C4 : secret de score 3 (trouvé en Z6 ou Z7) ;
- C5 : résultat de gravité moyenne ou plus en Z2, Z6 ou Z7 sans propriétaire, **seulement si le dépôt a un fichier CODEOWNERS** (sinon tous les résultats le seraient ; l'absence de revue obligatoire de branche reste du ressort de Scorecard) ;
- C6 : le dépôt a une zone Z8 et zizmor relève un déclencheur dangereux, une injection de gabarit ou des droits trop larges dans un workflow.

La fiche résultat et l'onglet « Chemin critique » montrent les chaînes ; le calcul passe **avant** le verdict, pour que les règles du gate le lisent.

## 4. Modèle de données (migration 035, par l'intégrateur)

```sql
-- Zones critiques calculées pour un arbre Git
critical_zones (
  id bigserial, project_id, tree_sha text,
  zone text check (zone in ('Z1','Z2','Z3','Z4','Z5','Z6','Z7','Z8')),
  path text, symbol text null, purl text null,
  source text check (source in ('auto','config','console','ai-confirmed','policy')),
  signal text,            -- ex. 'surface:route', 'import:jsonwebtoken', 'detect:workflow'
  reason text, created_by text null, created_at timestamptz
)
-- Chemins d'attaque : liste ordonnée d'étapes
critical_paths (
  id bigserial, project_id, tree_sha text,
  kind text,              -- 'entry-sink' | 'entry-dependency' | 'pr-secret' | 'chain:C1'…
  steps jsonb,            -- [{type:'route',ref},{type:'file',path},{type:'call',purl,symbol}…]
  score smallint check (score between 0 and 3)
)
-- Rattachement d'un résultat à son analyse
finding_criticality (
  finding_id, scan_id, score smallint null, zones text[], path_ids bigint[],
  primary key (finding_id, scan_id)
)
-- Décisions humaines (ajout, exclusion), auditées
critical_overrides (
  id, project_id, action text check (action in ('add','exclude')),
  pattern text, reason text not null, expires_on date null,
  requested_by, approved_by null, created_at
)
```

Taille : quelques centaines de lignes par arbre pour un dépôt courant ; les arbres anciens sont purgés avec les analyses (rétention existante).

## 5. Lien avec la priorisation et le verdict

### 5.1 Priorisation (active par défaut)
Ordre proposé dans `triage.ts` :

`malicious` > **chaîne toxique** > KEV > EPSS × 10 + gravité / 10 + **criticité** × 0,075 > gravité.

Un point de criticité vaut trois quarts de niveau de gravité : un `medium` en zone (score 2) passe devant un `high` hors zone, jamais devant un `critical` ; un secret de livraison `high` (score 3) passe devant un `critical` hors zone.

Effet visible : un `medium` d'injection SQL derrière une route publique passe devant un `high` dans un script de test. La fiche résultat affiche le chemin (« route `POST /api/login` → `auth/session.ts` → `pg` »), comme le graphe de dépendances le fait déjà.

### 5.2 Quality gate (règles facultatives)
Trois nouveaux champs de `GateRules`, **vides par défaut** :

| Champ | Effet |
|---|---|
| `critical_block_from` | gravité à partir de laquelle un résultat de score ≥ 2 bloque (ex. `medium`) |
| `critical_chains_block` | une chaîne toxique C1–C6 nouvelle bloque |
| `critical_coverage_required` | une zone Z1–Z4 sans aucun outil SAST applicable rend le verdict non concluant (G13) |

Livré en P3 (1.2.2) : les trois champs valent `null`, `false`, `false`. Ils suivent les règles du verdict (nouveau code, tri humain, exceptions datées, résultats IA non confirmés exclus, paquets malveillants laissés à H4) ; un résultat bloqué par eux n'est plus compté une seconde fois dans les raisons par gravité, sauf un secret, toujours compté contre `max_secrets`. `critical_coverage_required` rend aussi non concluante une analyse de code dont le chemin critique n'a pas été calculé en entier (liste des fichiers absente ou tronquée) ; il ne s'applique ni aux images, ni aux SBOM, ni aux re-corrélations, ni au rejeu d'un plan d'avant la 1.2.2 (G11). Verrous (G8) : gravité plus basse, `true` plus stricts. Le simulateur F9 attribue les raisons `critical-chain`, `critical-score` et `critical-coverage` à leur règle ; I19 peut proposer `critical_block_from` et `critical_chains_block` à partir des seuls comptes de la période (résultats par score, analyses par chaîne), jamais `critical_coverage_required`.

Limites connues : une analyse faite avant la 1.2.2 n'a pas de chaînes calculées, donc le simulateur ne peut pas les y compter ; un résultat recoupé (F16) garde sur son représentant la criticité la plus haute et toutes les chaînes du groupe ; au-delà de 5 000 chaînes par analyse, les moins directes (C6, C5) sont écartées d'abord et, si `critical_chains_block` est actif, l'analyse est non concluante.

Pourquoi vides par défaut alors que le principe 8 demande des défauts actifs : activer d'office bloquerait des releases qui passaient la veille. Proposition : la console lance le **simulateur F9** automatiquement sur l'historique, affiche « N releases auraient été bloquées », et **I19 propose** les valeurs ; l'administrateur valide d'un clic. Les profils `release` d'entreprise peuvent les verrouiller (G8). Décision du 2026-12-12 : ce défaut prudent est retenu.

### 5.3 Autres usages, sans réglage
- **Ordonnancement** (G17, V5, V8) : les outils qui couvrent les zones critiques passent en premier ; un blocage sur chemin critique est publié en avance.
- **DAST** (K14, ZAP, Nuclei) : l'agent navigateur et ZAP visitent d'abord les routes Z1 qui mènent à Z2–Z4.
- **I2, I3, I4** : le contexte envoyé à l'IA cite le chemin (sans changer les garde-fous) ; I3 ne peut pas classer « faux positif probable » un résultat de score 3 sans citation.
- **Remédiation** (H8, I4) : les PR de correctif des dépendances critiques sont ouvertes d'abord.
- **Revue** : une PR qui modifie une zone Z2, Z6 ou Z7 reçoit dans son commentaire la mention « modifie le chemin critique » et la liste des zones touchées (livré en P3 : section « Chemin critique modifié », 20 fichiers au plus, calcul de l'analyse de la PR).

## 6. Méthodes de compromission et corrections

Pour chaque famille : la technique, un cas réel qui l'illustre, ce que Scanoria voit déjà, ce qui manque, et la correction proposée. Référentiels : OWASP Top 10 CI/CD Security Risks, SLSA, OpenSSF S2C2F, MITRE ATT&CK, OWASP Top 10 LLM et Agents.

### 6.1 Chaîne d'approvisionnement
| Technique | Cas réel | Déjà couvert | Manque | Correction |
|---|---|---|---|---|
| Version malveillante après vol d'un compte mainteneur, ver qui se propage | npm « Shai-Hulud » (2025), `nx` « s1ngularity » (2025) | avis `MAL-` bloquants (H4), quarantaine 7 j (H5), re-corrélation F3 | paquet malveillant **sans avis publié** pendant les premières heures | module **GuardDog** (Datadog, Apache-2.0 à revérifier) : heuristiques sur le code des paquets npm, PyPI, Go (scripts d'installation, exfiltration, obfuscation), lancé sur les **nouvelles** dépendances d'une PR (H6) |
| Porte dérobée amont discrète, mainteneur infiltré | `xz-utils` (2024) | Scorecard (mainteneurs, activité) | aucun signal sur les artefacts publiés différents des sources | signal « artefact publié sans provenance » (attestations npm, PyPI, Sigstore) pour les dépendances Z5 ; informatif, priorité relevée |
| Typosquatting, *slopsquatting* (nom inventé par une IA) | paquets aux noms proches de `requests`, `colors` | H5 (nouveauté), H6 | proximité de nom avec un paquet populaire | règle de distance de nom dans H6 (liste des paquets populaires livrée avec les bases hors ligne) |
| Confusion de dépendances (paquet public au nom d'un paquet interne) | recherche Birsan (2021) | aucun | tout | dans `.scanoria.yml` ou les réglages : **espaces de noms internes** ; tout paquet de cet espace résolu depuis un registre public est un résultat `critical` ; lockfile vérifié |
| Lockfile modifié vers une source hors registre | URL `resolved` vers un hôte tiers | aucun | contrôle d'intégrité des lockfiles | vérification `resolved`/`integrity` des lockfiles npm, pnpm, yarn, poetry (déterministe, intégrée au runner) ; ou module **lockfile-lint** (à revérifier) |
| Image de base ou action non épinglée | `tj-actions/changed-files` (2025) : étiquettes réécrites | zizmor (actions non épinglées), hadolint (`latest`) | `FROM` sans `@sha256:` hors `latest`, lien avec Z6/Z7 | règle « image de base non épinglée par empreinte » dans les Dockerfile Z7 ; chaîne C1 si l'action est dans un workflow avec secrets |

**Livré en P4 (1.2.3)**, module `supply-check` (outil de l'appliance, sans réseau ni exécution) : confusion de dépendances, intégrité des lockfiles (npm, yarn, pnpm, Poetry, uv, Pipenv, Cargo), URL en `http://`, distance de nom (une opération près d'un paquet populaire de la liste embarquée) et images de base non épinglées. Écarts assumés avec le tableau ci-dessus :
- les espaces de noms internes sont **déduits** de `.npmrc` (`@portée:registry=` vers un hôte autre que le registre public) et du mélange de registres dans le lockfile, sans réglage (principe 8) ; un miroir privé unique, qui sert aussi les paquets publics, ne donne aucun signal ;
- la confusion est de gravité **medium**, et non `critical` : un `critical` bloquerait le verdict par le seuil `vuln_block_from` par défaut, alors que les règles du chemin critique sont inactives par défaut ;
- la provenance des artefacts publiés (attestations npm, PyPI, Sigstore) demande d'interroger les registres : elle n'est pas dans cette version.

### 6.2 CI/CD et secrets
| Technique | Cas réel | Déjà couvert | Manque | Correction |
|---|---|---|---|---|
| *Pwn request* : `pull_request_target` qui exécute le code de la PR | nombreux dépôts publics (2021-2025) | zizmor `dangerous-triggers` | lien avec les secrets réellement lus | chaîne toxique **C1**, bloquante si `critical_chains_block` |
| Injection d'expression `${{ github.event.* }}` dans `run:` | titres d'issues ou de branches piégés | zizmor `template-injection` | GitLab CI, Azure, Tekton non couverts | module **poutine** (BoostSecurity, Apache-2.0 à revérifier) : GitHub Actions, GitLab CI et autres formats, sans réseau |
| Empoisonnement de cache ou d'artefact entre workflows | `workflow_run` qui télécharge l'artefact d'une PR | partiel (zizmor) | le suivi artefact → étape privilégiée | poutine + rattachement à C1 |
| Jeton de workflow trop large | `permissions: write-all` | Scorecard `Token-Permissions` | rien | ajouter la zone Z6 : un `write-all` dans un workflow de release devient score 3 |
| Confiance OIDC trop large vers le cloud | rôle IAM qui accepte `repo:org/*` | J4 côté Scanoria seulement | les politiques de confiance des dépôts analysés | règles Checkov ou Opengrep maison sur Terraform/CloudFormation : `sub` générique, `aud` absent |
| Workflow ajouté qui exfiltre les secrets | « GhostAction » (2025) | gitleaks ne voit pas l'intention | changement de Z6 non revu | mention « modifie le chemin critique » en PR, chaîne **C5** si aucune revue obligatoire |
| Secret commité, dans l'historique ou dans une couche d'image | fuites courantes | gitleaks, TruffleHog, Trivy, F7 jusqu'à révocation | priorité des secrets selon leur portée | un secret en Z6/Z7 (jeton de déploiement, clé cloud) passe en tête de F7, chaîne C4 |
| Runner auto-hébergé sur dépôt public | exécution de code de PR externes | règle de la section 8 pour l'appliance | non vérifié sur les dépôts analysés | règle « `runs-on: self-hosted` dans un dépôt public » (la visibilité vient de J1) |

**Livré en P5 (1.2.12)** : module **poutine** (v1.1.6, Apache-2.0, hors réseau) pour GitHub Actions, GitLab CI, Azure Pipelines et Tekton, et module `cicd-check` de l'appliance pour les politiques OIDC des clouds (AWS, GCP) et les caractères invisibles ou bidirectionnels. Écarts assumés :
- gravités **medium** au plus, comme en P4 : un `high` bloquerait par `sast_block_from` alors que les règles du chemin critique sont inactives par défaut ;
- le runner auto-hébergé est signalé par poutine quand un déclencheur de PR le vise ; la visibilité du dépôt (public ou privé) n'est connue que de la forge et sera lue avec P6 ;
- les caractères invisibles sont relevés par un module ordinaire et non par le runner, pour profiter du banc d'essai, des canaris et de la couverture ; `medium` dans un fichier d'agent, `low` ailleurs, `medium` pour un contrôle bidirectionnel.

### 6.3 Injection et vulnérabilités applicatives
| Technique | Déjà couvert | Manque | Correction |
|---|---|---|---|
| Injections SQL, commande, gabarit, désérialisation, SSRF, traversée de chemin | Opengrep/Semgrep, Bandit, SonarQube, CodeQL (open source), K3, K12, ZAP, Nuclei, K14 | lien entre le résultat et une **entrée réellement exposée** | chemins entrée → puits (section 3.2), chaîne C3 |
| Contournement d'authentification, route oubliée sans contrôle | aucun en statique | repérer les routes sans middleware d'auth | `surface-index` note pour chaque route si un garde d'authentification connu est présent (décorateur, middleware) ; route Z1 sans garde = résultat informatif « à confirmer », jamais bloquant seul |
| IDOR, élévation horizontale | rien | test à deux identités | K14 : le courtier garde **deux comptes** de recette déclarés (rôles différents) et rejoue les requêtes du premier avec le second ; preuve relevée par le navigateur |
| Cryptographie faible, JWT `none` ou confusion d'algorithme | Opengrep, SonarQube | priorité | zone Z2 → score 2 au moins |
| Dépendance vulnérable réellement appelée | reach-index, I11 (avis IA) | usage déterministe de reach-index dans la priorité | criticité Z5 (section 3.2, étape 2), sans utiliser l'avis IA |

### 6.4 Configuration et infrastructure
| Technique | Déjà couvert | Manque | Correction |
|---|---|---|---|
| Groupe de sécurité ouvert à `0.0.0.0/0`, bucket public, conteneur privilégié, `hostPath`, RBAC large | Checkov, KICS, Trivy config | lien avec ce qui est exposé | un résultat IaC sur la ressource qui porte un service Z1 monte au score 3 |
| Mode débogage, CORS `*`, TLS désactivé en production | Opengrep, SonarQube, ZAP (en-têtes) | distinction recette / production dans les fichiers | zone Z7 pour les fichiers de configuration de production (`prod`, `production` dans le chemin ou la clé) |
| Conteneur root, `ADD` d'une URL, secrets en `ENV` | hadolint, Trivy | rien de notable | priorité Z7 |
| Dérive entre IaC et production réelle | hors périmètre | l'appliance n'accède jamais à la production (J11–J14) | **non retenu** ; la recette J14 reste le seul point dynamique |

### 6.5 Compromission de compte ou de dépôt
| Technique | Déjà couvert | Manque | Correction |
|---|---|---|---|
| Jeton personnel volé, compte sans double authentification | rien | posture de l'organisation | module **Legitify** (Legit Security, Apache-2.0 à revérifier) pour GitHub et GitLab : 2FA imposée, administrateurs inactifs, webhooks sans secret, clés de déploiement en écriture, applications trop larges ; lecture seule par le jeton de J1 ; équivalent maison pour Forgejo (D4) par son API |
| Protection de branche absente ou contournable, force-push | Scorecard, J2 (proposition de protection) | vérification ciblée sur les branches de release | chaîne C5 ; J2 propose d'office la règle sur les branches qui déclenchent la CD |
| Commit direct sur une zone critique par un nouveau contributeur | rien | signal | événement « zone Z2/Z6/Z7 modifiée sans revue approuvée » lu dans la forge (J1), notifié (F10) ; informatif |
| Commits ou tags non signés sur les releases | Scorecard `Signed-Releases` | rien | rattaché au rapport de release (section 7.3) comme information |

### 6.6 IA et agents
| Technique | Cas réel | Déjà couvert | Manque | Correction |
|---|---|---|---|---|
| Injection d'invite directe ou indirecte dans une application LLM | OWASP LLM01 | K9, K10, K13, K15, K16 sur cible autorisée | ciblage | les routes LLM de Z1/Z8 deviennent les cibles proposées par I22 |
| Empoisonnement d'outils MCP, skills malveillants | 2025 | K5, K6 | rien | zone Z8 |
| Fichier d'instructions d'agent piégé, caractères invisibles ou bidirectionnels | « Rules File Backdoor » (2025), *Trojan Source* (CVE-2021-42574) | rien | détection des caractères Unicode invisibles et bidi | petit contrôle déterministe dans le runner, sur tout le dépôt, `high` dans Z8 et dans le code source |
| Agent de CI avec jeton d'écriture déclenché par une issue ou PR externe | actions d'agents de code dans des workflows publics | zizmor partiel | combinaison | chaîne toxique **C6** |
| Modèle qui exécute du code au chargement | pickle | K8 | rien | zone Z8, déjà bloquant par défaut |

### 6.7 Outils d'attaque écartés
- **Gato-X** (outil d'énumération et d'attaque des GitHub Actions) : il agit avec un jeton contre l'API GitHub et peut lancer de vraies attaques (exécution sur runners, extraction de secrets). Contraire aux principes 4 et 5 et à la section 6.5. Ses détections statiques sont couvertes par zizmor et poutine. **Écarté.**
- Les outils de test d'intrusion généralistes restent limités à la recette J14 par K11 et K14, comme aujourd'hui.

## 7. Plan par versions

Série **1.2** (une version = une PR ; le numéro est pris sur `main` au moment du merge). Chaque étape est utile seule.

| Étape | Contenu | Nouvel outil |
|---|---|---|
| P1 | Migration 035, calcul des zones Z1–Z8 par signaux, criticité dans la priorité, onglet « Chemin critique » du projet, clé `critical` de `.scanoria.yml`, couverture (G15) | aucun |
| P2 | Chemins entrée → puits et entrée → dépendance, affichés sur la fiche résultat ; garde d'authentification par route dans `surface-index` | aucun |
| P3 | Chaînes toxiques C1–C6 ; règles de gate facultatives, simulation F9 et suggestion I19 automatiques | aucun |
| P4 | Chaîne d'approvisionnement : GuardDog sur les nouvelles dépendances, espaces de noms internes (confusion), intégrité des lockfiles, distance de nom, images non épinglées | GuardDog |
| P5 | CI/CD multi-forges : poutine ; règles OIDC cloud ; caractères invisibles et bidi | poutine |
| P6 | Posture des comptes et dépôts : Legitify (GitHub, GitLab), contrôles Forgejo maison, zone critique modifiée sans revue | Legitify |
| P7 | DAST guidé par le chemin critique (ordre des routes) et IDOR à deux comptes dans K14 | aucun |

Tests prévus pour chaque étape : jeu d'essai piégé (dépôt avec route exposée vers une injection, workflow `pull_request_target` avec secret, lockfile détourné, fichier d'agent avec caractères invisibles), batterie `tests/bNN-chemin-critique.sh`, et mesure du temps de calcul à 2 vCPU / 4 Go (objectif : moins de 5 s par arbre pour un dépôt de 5 000 fichiers).

## 8. Risques et limites

- **Faux sentiment de sécurité** : un chemin non vu n'est pas un chemin absent. Parade : état `indéterminé` explicite, couverture G15, jamais de baisse de gravité, seulement des hausses de priorité.
- **Bruit** : une table de signaux trop large rend tout critique. Parade : score borné, plafonds par zone, retours I24, mesure du taux de fichiers critiques par projet (alerte au-delà de 30 %).
- **Chemins non classés** : les fichiers de tests et le code vendorisé (`node_modules`, `vendor`, `dist`…) ne reçoivent que les zones Z6 et Z8, ou aucune. Déplacer un fichier sous `tests/` baisse donc sa priorité ; cela n'a aucun effet sur le verdict, et le déclassement des tests par le gate (1.1.26) suit déjà la même règle.
- **Langages** : `reach-index` ne couvre que Python, JavaScript, Go et Java ; ailleurs, seules les zones par nom de fichier et F1 s'appliquent.
- **Verdict** : les règles de gate restent facultatives par défaut (décision du 2026-12-12), pour ne pas bloquer des releases du jour au lendemain.
- **Jetons de forge** : Legitify et le signal « modifié sans revue » lisent des réglages d'organisation ; il faut des droits de lecture supplémentaires dans l'application J1 (affichés, confirmés une fois).
- **Licences** : GuardDog, poutine, Legitify et lockfile-lint sont à revérifier sur leurs dépôts avant intégration.
- **Charge** : calcul incrémental par arbre Git et réutilisation des index existants ; pas de nouvel index lourd avant P4.

## 9. Décisions prises (2026-12-12)

1. Principe et série 1.2 **retenus en entier** (P1 à P7).
2. **Verdict** : règles de gate vides par défaut, simulation F9 et suggestion I19 automatiques, validation d'un clic par un administrateur.
3. **Modules** : GuardDog, poutine et Legitify retenus.
4. **Gato-X écarté.**
