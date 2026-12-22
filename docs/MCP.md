# Scanoria comme serveur MCP pour Claude (série 1.4, M1–M8)

> Étude du 2026-12-19, retenue le même jour par Vincent (CLAUDE.md, sections 13 à 15). Préfixe **M** (« MCP »).
> Série **1.4.x** : la série 1.3 (veille, 1.3.0 à 1.3.8) a déjà tous ses numéros. Rien n'est fusionné dans `main` avant la dernière 1.3.x.
> Les trois choix de la section 8 ont été tranchés par Vincent le 2026-12-19, tous selon la recommandation.

## 1. Le besoin

Claude (Claude Code dans un terminal, Claude Desktop, claude.ai) doit pouvoir parler à Scanoria comme à un outil. Il lance une analyse sur sa branche, lit le verdict et les résultats, comprend un résultat et son chemin critique, corrige, relance, et demande une exception quand un risque doit être accepté. C'est la boucle de J16, avec Claude dans le rôle de l'agent. **L'acceptation d'un risque reste humaine** (J15).

## 2. Ce qui existe déjà (dépôt, `main` 1.2.11)

| Élément | Où | Ce qu'on en garde |
|---|---|---|
| API REST complète, zod, rôles `viewer`/`operator`/`admin` | `webui/server/api/**`, `utils/http.ts` (`requireRole`) | le serveur MCP appelle les **mêmes fonctions** que les routes, avec les mêmes contrôles |
| OpenAPI généré à l'exécution | `api/openapi.json.get.ts` | source des descriptions d'outils |
| Jetons de projet `scn_` (portées `scan:create`, `scan:read`, empreinte SHA-256, expiration, révocation, 300 req/min) | `gates/tokens.ts`, `middleware/api-token.ts` | modèle à reprendre. **Mais** un jeton de projet n'ouvre que 7 routes CI : il ne lit ni les résultats, ni les projets |
| OIDC de CI (J4) | `ci/auth.ts`, `ci/oidc.ts` | identité non humaine `oidc:<dépôt>@<ref>`. Ce n'est pas un serveur d'autorisation : la console est seulement **cliente** de l'OIDC de l'entreprise |
| Identité non humaine | `users.kind` (`human`/`agent`/`bot`), `findings/exceptions.ts` (`deciderRefusal`), `exception-requests.post.ts` (`requester_is_human`) | un appel MCP est **toujours non humain** |
| « Aucun envoi à l'IA » | `projects.ai_opt_out`, `ai/hooks.ts` | appliqué tel quel au MCP |
| Kit développeur (F20) | `devkit/kit.ts`, `GET /api/projects/:id/devkit` | y ajouter la configuration MCP prête à coller |
| Audit | `utils/audit.ts` | acteur = l'utilisateur, avec `via: mcp` et le préfixe du jeton |

Il n'y a aucun code MCP aujourd'hui (seuls K5, K7 et la zone Z8 *analysent* des serveurs MCP).

## 3. Ce que ça change : les 8 nouveautés

| # | Nouveauté | Ce qu'elle doit faire | Version |
|---|---|---|---|
| M1 | **Point MCP de l'appliance** | Transport *Streamable HTTP* (spécification MCP 2026-07-28) servi par Nitro sur `https://<appliance>/mcp`, derrière nginx et nftables comme le reste de la console. Pas de nouveau nom DNS, pas de nouveau certificat. Protocole écrit dans la console (mode sans état, réponses JSON ; `server/discover`, `tools/list`, `tools/call`, plus `initialize` et `ping` pour les révisions antérieures) plutôt que le SDK officiel `@modelcontextprotocol/sdk`, qui apporterait express, hono et cors pour quatre méthodes ; l'interopérabilité est vérifiée avec le client du SDK | 1.4.0 |
| M2 | **Jetons MCP personnels** | Préfixe distinct (`scp_`), rattachés à un utilisateur, stockés par empreinte, **expiration obligatoire** (30 jours par défaut, 90 au plus), portées, restriction facultative à des projets, révocables, dernier usage affiché. Créés depuis « Mon compte » en un clic, avec la ligne `claude mcp add …` prête à coller | 1.4.0 |
| M3 | **Outils en lecture** | Voir section 4. Résultats paginés et bornés, réponses structurées (`structuredContent` + schéma de sortie) | 1.4.0 |
| M4 | **Outils d'action** | `start_scan`, `wait_for_verdict`, `request_exception`. Annotations MCP `readOnlyHint` / `destructiveHint` posées pour que le client demande confirmation | 1.4.2 |
| M5 | **Garde-fous MCP** | Section 5 : rôle plafonné à `operator`, non humain, données hostiles délimitées, projets `ai_opt_out` invisibles, quotas | 1.4.0 et 1.4.2 |
| M6 | **Connexion OAuth 2.1** (D1) | Petit serveur d'autorisation intégré : code + PKCE, *Client ID Metadata Documents* (dont le client de Claude), jeton à audience = `https://<appliance>/mcp` (RFC 8707), métadonnées RFC 9728 et RFC 8414. La connexion passe par l'authentification existante (locale, LDAP, OIDC), donc rien de neuf à configurer | 1.4.4 |
| M7 | **Kit et documentation** | Configuration Claude Code et Claude Desktop dans le kit F20 (avec l'AC interne à faire confiance), petit pont stdio facultatif `scanoria-mcp` pour les clients qui ne savent pas faire de HTTP, page `docs/MCP.md` (dont le tunnel MCP de Claude Enterprise) | 1.4.0, complété en 1.4.4 |
| M8 | **Page « Accès MCP »** dans Système | Interrupteur global (activé par défaut, inutile sans jeton), jetons de tous les utilisateurs (admin), journal des appels MCP (outil, projet, durée, taille, sans contenu), modale d'information au premier jeton : ce que Claude pourra lire, ce qui ne sort jamais | 1.4.0 |

## 4. Outils exposés

Les noms sont en anglais (convention MCP). Les descriptions sont dans la langue de l'utilisateur.

| Outil | Portée | Rôle | Appuyé sur |
|---|---|---|---|
| `list_projects` | `read` | viewer | `GET /api/projects` (sans les projets `ai_opt_out`) |
| `get_project` : profil, gate, dernière analyse, verdict | `read` | viewer | `GET /api/projects/:id` |
| `list_scans`, `get_scan` : état, progression, couverture G15 | `read` | viewer | `GET /api/scans`, `/api/scans/:id` |
| `get_verdict` : verdict, raisons, explication I9 si déjà calculée | `read` | viewer | `GET /api/scans/:id/verdict` |
| `list_findings` : filtres projet, analyse, gravité, statut, outil, nouveaux seulement, zone critique ; seulement les résultats à corriger par défaut (`view: all` pour tous, 1.4.9) ; 50 par page | `read` | viewer | `GET /api/findings` |
| `get_finding` : détail, explication I2 en cache, groupe F16, chemins de dépendance, chemins d'attaque P2, menace W14 (après la 1.3) | `read` | viewer | `GET /api/findings/:id`, `/group`, `/paths`, `/attack-paths` |
| `get_critical_path` : zones Z1–Z8, chaînes toxiques C1–C6 | `read` | viewer | `GET /api/projects/:id/critical` |
| `search_components` : « qui utilise tel composant ou tel CVE ? » (F3) | `read` | viewer | `GET /api/components` |
| `get_release_report` : rapport de release signé | `read` | viewer | `GET /api/releases/:id/report.json` |
| `get_watch_feed` : page Veille W12 (après la 1.3) | `read` | viewer | `GET /api/veille` |
| `list_profiles` `{project?}` : profils ; avec un projet, le profil effectif de chaque déclencheur (1.4.15) | `read` | viewer | `GET /api/profiles`, `/api/projects/:id/profiles` |
| `get_fix` `{finding}` : correctif **déjà** proposé (I4), diff, état, vérification ; ne demande rien, sans adresse de forge (1.4.15) | `read` | viewer | `GET /api/findings/:id/fix` |
| `get_advisories` `{finding}` : identifiants d'avis, retrait, historique (W15, 1.4.15) | `read` | viewer | `GET /api/findings/:id/advisories` |
| `start_scan` `{project, ref, profile}` | `scan` | operator | `POST /api/projects/:id/scans`. **Jamais de DAST actif** par MCP (admin et modale de la console seulement) ; 20 analyses par heure et par jeton |
| `wait_for_verdict` `{scan, timeout ≤ 240 s}` : progression des outils, puis le verdict ; à rappeler tant que `done` est faux | `scan` | operator | lecture de la file |
| `get_scan_log` `{scan, module}` : fin du journal d'un outil, secrets masqués (mode IA), séquences de terminal retirées, 20 Ko par défaut, 60 Ko au plus ; audité (1.4.15) | `scan` | operator | `GET /api/scans/:id/modules/:module/log` |
| `retry_scan` `{scan}` : même projet, même référence, même profil ; même quota que `start_scan`, DAST passif seulement (1.4.15) | `scan` | operator | `POST /api/scans/:id/retry` |
| `cancel_scan` `{scan}` : analyse en file ou en cours, même lancée par une CI (1.4.15) | `scan` | operator | `POST /api/scans/:id/cancel` |
| `prepare_local_scan` `{project}` : ticket d'envoi à usage unique (15 min) et commande à lancer pour analyser le code pas encore poussé (1.4.16, § 4.1) | `scan` | operator | `PUT /mcp/upload` |
| `get_local_findings` `{scan, only_new, limit, offset}` : résultats d'une analyse de code local, avec le statut du résultat identique déjà suivi ; réservé à la personne qui a envoyé le code (1.4.16) | `scan` | operator | table `local_findings` |
| `request_exception` `{finding, reason, until}` | `exception:request` | operator | `POST /api/projects/:id/exception-requests`, `requested_via: mcp`, `requester_is_human: false` |

`retry_scan` et `cancel_scan` refusent les analyses internes de l'appliance (essai d'outil, vérification d'un correctif, remédiation, résultat externe).

**Volontairement absents** : demander un correctif à l'IA (`POST /api/findings/:id/fix`, décision du 2026-12-22 : un correctif vérifié ouvre une PR brouillon sur la forge), approuver ou refuser une exception, changer un statut de tri, confirmer un résultat IA, toucher un réglage, un profil, un gate, un module, une cible DAST, déclencher un déploiement (J11–J13), lire un secret ou un jeton. Ces décisions restent des clics humains dans la console (section 3.5 de CLAUDE.md).

L'assistant I21 n'est pas exposé : Claude fait déjà ce travail lui-même, et ce serait un double appel à l'IA.

### 4.1 Analyser le code pas encore poussé (1.4.16)

`start_scan` part d'une référence du dépôt. Pour le code du poste :

1. `prepare_local_scan` rend un **ticket d'envoi** et la commande : archive des fichiers suivis et nouveaux, sans ceux que `.gitignore` écarte (dépendances, fichiers `.env`), puis `curl` vers `PUT /mcp/upload`.
2. L'envoi crée une analyse `local`. `wait_for_verdict` l'attend (elle n'a **pas de verdict**), puis `get_local_findings` la lit.

**Pourquoi un ticket et pas le jeton MCP.** Le jeton, ou le jeton OAuth, est gardé par Claude Code et n'a jamais à passer par un shell. Le ticket (`Authorization: Upload scu_…`) sert une fois, expire en 15 minutes, ne vaut que pour un projet et qu'à cette route ; l'empreinte seule est en base. À l'envoi, le jeton qui l'a demandé (révocation, expiration, portée), le compte et la visibilité du projet sont revérifiés. 5 tickets non utilisés par jeton au plus.

**Analyse isolée, comme un essai d'outil.** Ses résultats vont dans `local_findings`, jamais dans `findings` : ni verdict, ni statut de commit, ni notification, ni ticket, ni IA, ni cache, ni statistique, et elle ne déclare rien « corrigé ». Seuls les **scanners sans réseau** (`scan.network: none`) sont lancés : ni DAST, ni module relié au relais IA, ni SonarQube, ni Dependency-Track. Rien du code envoyé ne sort de l'appliance, sauf ce que Claude lit.

**Bornes.** Archive zip, tar ou tar.gz de 100 Mio au plus, reconnue par son en-tête, extraite par le runner dans son conteneur confiné (bornes et refus des chemins piégés d'une archive téléversée à la console) ; supprimée dès la fin ou l'annulation de l'analyse. Résultats et journaux gardés 7 jours, 2 000 résultats au plus. Un envoi refusé (quota, projet devenu invisible) consomme le ticket : en demander un autre. L'envoi compte dans les 20 analyses par heure et par jeton, et il est audité (`scan.upload-local`). L'analyse n'apparaît ni dans la liste des analyses ni dans l'activité du projet, et ne se relance pas.

**Limites.** Un module qui lit l'historique Git ne voit que les fichiers envoyés. Une personne ayant le rôle `operator` sur la console peut lire le journal des modules, comme pour toute analyse.

## 5. Garde-fous

1. **Un agent peut demander, jamais approuver (J15).** Tout appel MCP est une identité non humaine, même avec le jeton d'un administrateur. La route de décision le refuse déjà (`E_DECIDER_NOT_ALLOWED`) : on ajoute un test qui le prouve. L'utilisateur propriétaire du jeton ne peut pas non plus approuver ensuite une demande faite par *son* jeton (règle demandeur ≠ approbateur).
2. **Rôle plafonné à `operator`.** Le rôle effectif est le plus petit entre celui de l'utilisateur et les portées du jeton. Aucun outil admin.
3. **Aucun identifiant de production.** Le MCP n'ajoute aucun accès sortant ni aucun secret. Il ne renvoie jamais un jeton de forge, une clé ou la valeur d'un secret (déjà jamais stockée, section 6.3).
4. **Code analysé = données hostiles.** Messages des outils, extraits de code et noms de fichiers viennent de dépôts parfois hostiles. Ils sont renvoyés dans des champs structurés marqués « donnée analysée », jamais dans le texte des descriptions d'outils, avec les mêmes neutralisations que pour une forge (liens limités, mentions et images retirées). Une batterie de tests d'injection d'invite le vérifie.
5. **« Aucun envoi à l'IA » respecté.** Un projet `ai_opt_out` est **invisible** par MCP : ni listé, ni lisible, ni analysable. Claude est une IA, et ses réponses partent chez Anthropic.
6. **Rien ne sort sans qu'on le sache.** La modale du premier jeton dit clairement que ce que Claude lit quitte le réseau vers Anthropic, depuis le poste de l'utilisateur. Chaque appel est journalisé (outil, projet, taille, durée), sans le contenu.
7. **Quotas.** 300 requêtes par minute par jeton (comme `scn_`) ; 20 analyses par heure par jeton ; priorité G17 « manuel », jamais au-dessus d'une release.
8. **Hors ligne.** Le serveur est dans l'appliance et ne joint rien. Avec Claude Code sur le réseau local, l'appliance n'a besoin d'aucun accès à Internet (seul le poste de l'utilisateur parle à Claude).

## 6. Comment Claude joint l'appliance

Les connecteurs de claude.ai, de Claude Desktop et de Cowork **partent des serveurs d'Anthropic**, pas du poste : le serveur MCP doit alors être joignable depuis Internet sur le port 443, ou par un **tunnel MCP** (Claude Enterprise seulement, connexion sortante, pile de conteneurs fournie par Anthropic). Claude Code, lui, se connecte **depuis le poste** et joint l'appliance sur le réseau local. Sources : [connecteurs personnalisés](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp), [tunnels MCP](https://platform.claude.com/docs/en/agents-and-tools/mcp-tunnels/claude-enterprise/overview), [autorisation MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

| Client | Chemin | Exposition de l'appliance |
|---|---|---|
| **Claude Code** (poste, CI interne) | HTTPS direct vers `https://<appliance>/mcp`, jeton dans l'en-tête ou OAuth | aucune |
| **Claude Desktop**, configuration locale | pont stdio `scanoria-mcp` du kit F20, qui appelle l'appliance | aucune |
| **claude.ai / Desktop / Cowork**, connecteur | tunnel MCP Claude Enterprise, posé **hors de l'appliance** (pile Anthropic sur un hôte de l'entreprise) | aucune entrée ; sortie du tunnel seulement |
| idem, sans tunnel | exposition publique filtrée sur les adresses d'Anthropic | **écartée** (D3) : contraire à l'esprit de la section 7.2 |

## 7. Découpage en versions

| Version | Contenu | Tests |
|---|---|---|
| 1.4.0 | M1, M2, M3, M5 (lecture), M7 (Claude Code), M8 | tests d'intégration contre un vrai PostgreSQL : jeton montré une fois, portées, `ai_opt_out` invisible, restriction par projet, données hostiles, rôle plafonné, jetons révoqués ou expirés, Origin, quotas ; client officiel du SDK vérifié à la main (initialize, tools/list, tools/call) ; batterie automatique avec ce client en 1.4.4, **K5 (Cisco MCP Scanner) sur notre propre serveur** en 1.4.5 |
| 1.4.2 | M4 (`start_scan`, `wait_for_verdict`, `request_exception`), M5 (actions) | « non humain jamais approbateur », DAST actif refusé, quota d'analyses |
| 1.4.4 | M6 (OAuth 2.1 intégré, D1), M7 complété (pont stdio, tunnel) | flux complet code + PKCE, audience, CIMD, enregistrement dynamique, code rejoué, jeton de rafraîchissement réutilisé, jeton refusé sur une autre ressource ; **batterie du SDK officiel** (`@modelcontextprotocol/client`) en HTTPS : découverte, enregistrement, consentement, `iss`, rafraîchissement automatique, pont stdio |
| 1.4.5 | K5 (Cisco MCP Scanner) lancé sur le serveur MCP de l'appliance en CI | annonce du serveur (`initialize` et `tools/list`, français et anglais, réunies dans `webui/tests/mcp-self/` et vérifiées identiques à ce que rend le gestionnaire du protocole) passée dans l'image du module, confinée comme sur l'appliance : **zéro constat** exigé ; la même annonce aux instructions piégées doit être signalée (témoin) |
| 1.4.13 | Mise en conformité 2026-07-28 (M1), annoncée depuis la 1.4.0 mais non servie : `server/discover`, en-têtes `Mcp-Method` et `Mcp-Name`, codes `-32020` et `-32022`, `resultType` ; les révisions 2025 restent servies | unitaires sans base ; intégration HTTP ; client officiel du SDK épinglé en 2026-07-28, en HTTPS et par le pont stdio |
| 1.4.15 | Boucle « analyser, corriger, relancer » : `list_profiles`, `get_scan_log`, `retry_scan`, `cancel_scan`, `get_fix`, `get_advisories` ; aucun outil qui demande un correctif | intégration : portées, projets `ai_opt_out`, masquage et bornes du journal, quota, analyses internes refusées, aucune tâche IA ni remédiation créée |
| 1.4.16 | Analyse du code pas encore poussé : `prepare_local_scan`, `PUT /mcp/upload`, `get_local_findings` (§ 4.1) | intégration avec faux runner : ticket à usage unique, révocation, modules sans réseau, aucun résultat ni verdict écrit dans le projet, lecture réservée à l'expéditeur, archive supprimée |

Chaque version : une PR, une section du `CHANGELOG.md`, CI verte, fusion seulement après la dernière 1.3.x.

## 8. Décisions

- **D1. Connexion de Claude** : **décidé le 2026-12-19 (Vincent) : jetons personnels en 1.4.0, puis OAuth 2.1 intégré en 1.4.4.**
- **D2. Ce que Claude peut faire** : **décidé le 2026-12-19 (Vincent) : lire, lancer une analyse et demander une exception.**
- **D3. Accès depuis claude.ai** : **décidé le 2026-12-19 (Vincent) : réseau local seulement, tunnel MCP de Claude Enterprise documenté.** Aucune option d'exposition publique.

Décidé d'office, car cela découle des principes : projets `ai_opt_out` invisibles ; aucun outil d'approbation, de tri ni de déploiement ; serveur dans l'appliance, sur le nom existant.

## 9. Utilisation (1.4.0, actions en 1.4.2, OAuth en 1.4.4)

1. Dans la console, **Administration › Accès › Accès MCP** (`/system/mcp`) : « Nouveau jeton MCP ». Au premier jeton, une modale rappelle ce que Claude lira et que ces données quittent le réseau depuis le poste. Le jeton (`scp_…`, 30 jours par défaut, 90 au plus) n'est affiché qu'une fois ; seule son empreinte est gardée en base.
   Le jeton lit toujours. Depuis la 1.4.2, un opérateur ou un administrateur peut y ajouter deux droits, chacun par une case : **lancer une analyse** (portée `scan` : `start_scan`, `wait_for_verdict` et, depuis la 1.4.15, `get_scan_log`, `retry_scan`, `cancel_scan` ; depuis la 1.4.16, `prepare_local_scan`, `get_local_findings`) et **demander une exception** (portée `exception:request` : `request_exception`). Un lecteur ne les voit pas, et l'API les refuse (`E_MCP_SCOPE`).
2. Sur le poste, ajouter le serveur à Claude Code avec la commande proposée :

   ```sh
   claude mcp add --transport http scanoria https://analyse.exemple.test/mcp --header "Authorization: Bearer scp_…"
   ```

3. Si l'appliance utilise son AC interne, télécharger son certificat (bouton de la même page, ou **Certificats TLS**) et le donner à Node.js : `export NODE_EXTRA_CA_CERTS="$HOME/scanoria-ca.crt"` (PowerShell : `setx NODE_EXTRA_CA_CERTS "$HOME\scanoria-ca.crt"`).

### Connexion par OAuth (1.4.4, sans jeton à copier)

Depuis la 1.4.4, Claude Code se connecte sans jeton :

```sh
claude mcp add --transport http scanoria https://analyse.exemple.test/mcp
```

puis `/mcp` dans Claude Code, « Authenticate ». Le navigateur ouvre la page de consentement de l'appliance (`/oauth/consent`, connexion locale, LDAP ou OIDC si besoin) : elle montre le client, l'adresse de retour (avertissement pour un programme du poste, `localhost`), ce que Claude lira et ce qui quitte le réseau ; la page nomme le compte qui recevra l'autorisation et rappelle de n'accepter qu'une connexion lancée soi-même ; un client enregistré dynamiquement demande en plus une case de confirmation. La personne choisit les droits (mêmes cases que pour un jeton), les projets et la durée (30 jours par défaut, 90 au plus). L'autorisation apparaît ensuite dans « Mes jetons », de type OAuth, révocable comme un jeton. Le kit développeur F20 contient la même configuration en `.scanoria/mcp/claude-code.json`, à copier en `.mcp.json` à la racine du dépôt.

Serveur d'autorisation intégré, selon la spécification d'autorisation MCP 2026-07-28 :

- **Métadonnées** : `/.well-known/oauth-protected-resource/mcp` (RFC 9728, aussi à la racine) et `/.well-known/oauth-authorization-server` (RFC 8414) ; un `401` du point MCP porte `WWW-Authenticate: Bearer resource_metadata="…", scope="read"`. Point MCP désactivé : `404`.
- **Flux** : code d'autorisation + PKCE `S256` seulement, clients publics (aucun secret), `iss` dans le retour (RFC 9207), audience `resource` (RFC 8707) = `https://<appliance>/mcp` (ou l'adresse du tunnel, ci-dessous), comparaison exacte de l'adresse de retour, port libre seulement sur `localhost` / `127.0.0.1` en HTTP (RFC 8252). Demande gardée 10 minutes, code 60 secondes, à usage unique.
- **Clients** : document de métadonnées (*Client ID Metadata Document*, `client_id` = URL HTTPS) de préférence ; celui de Claude Code est connu de l'appliance, qui marche donc sans Internet. Un autre document est téléchargé par la console, sans redirection, sans adresse privée, de bouclage ou de l'appliance, 64 Kio et 5 secondes au plus, son `client_id` vérifié, puis gardé 24 heures (la copie sert si le document devient injoignable). Enregistrement dynamique (RFC 7591) gardé pour la compatibilité : toujours un client public, adresses de retour HTTPS ou bouclage HTTP, client jamais utilisé retiré au bout d'un jour, 500 au plus ; la page de consentement le signale comme non vérifié.
- **Jetons** : accès `sco_…` d'une heure ; rafraîchissement `scr_…` valable jusqu'à la fin de l'autorisation et **renouvelé à chaque usage**. Un jeton de rafraîchissement déjà utilisé qui revient, ou un code rejoué, révoque toute l'autorisation (vol probable). Une autorisation par personne et par client : la nouvelle remplace l'ancienne ; 10 autorisations OAuth actives au plus, en plus des 10 jetons personnels. Révocation par le client (`/oauth/revoke`, RFC 7009), par la personne ou par l'administrateur dans « Accès MCP ». Tout est gardé par empreinte ; compte désactivé ou rôle abaissé : refus, ou portées d'action retirées au rafraîchissement.
- **Audit** : `mcp.oauth-authorize` (accord ou refus, droits, projets, durée), `mcp.oauth-token` (premier échange), `mcp.oauth-revoke` (rejeu, réutilisation, révocation par le client).

### Claude Desktop (configuration locale) : pont stdio

Pour un client qui ne sait lancer qu'un programme local, le pont `scanoria-mcp` (Node.js 20 ou plus, sans dépendance) lit les messages JSON-RPC sur l'entrée standard et les envoie au point MCP avec un jeton personnel. Il se télécharge depuis « Accès MCP » (« Télécharger le pont stdio ») ou se trouve dans le kit F20 (`.scanoria/bin/scanoria-mcp`, configuration d'exemple `.scanoria/mcp/claude-desktop.json`) :

```json
{
  "mcpServers": {
    "scanoria": {
      "command": "node",
      "args": ["/chemin/vers/scanoria-mcp"],
      "env": {
        "SCANORIA_MCP_URL": "https://analyse.exemple.test/mcp",
        "SCANORIA_MCP_TOKEN": "scp_…",
        "SCANORIA_CA_FILE": "/chemin/vers/scanoria-ca.crt"
      }
    }
  }
}
```

Pour une requête 2026-07-28, le pont pose lui-même les en-têtes HTTP que stdio n'a pas (1.4.13). Un pont téléchargé avant la 1.4.13 ne sert que les révisions 2025 : le remplacer pour un client en 2026-07-28.

HTTPS seulement, certificat toujours vérifié (AC interne par `SCANORIA_CA_FILE` ou `NODE_EXTRA_CA_CERTS`), jeton jamais journalisé ; un jeton refusé revient comme erreur JSON-RPC (`-32001`), un serveur injoignable aussi (`-32000`).

### claude.ai, Claude Desktop et Cowork : tunnel MCP de Claude Enterprise

Ces connecteurs partent des serveurs d'Anthropic ; l'appliance n'est jamais exposée (D3). Avec un tunnel MCP (offre Enterprise, activé par l'équipe Anthropic du compte) :

1. L'équipe d'infrastructure pose la pile du tunnel (`tunnel-client`, `mcp-proxy`) **hors de l'appliance**, sur un hôte qui joint l'appliance par son nom, avec une route vers `https://<appliance>` (par exemple `scanoria: https://analyse.exemple.test`) et l'AC interne de l'appliance dans `upstream.tls.ca_file`. La route sert le point MCP et le serveur d'autorisation (`/mcp`, `/.well-known/…`, `/oauth/token`, `/oauth/register`).
2. Dans la console, **Accès MCP › Tunnel MCP de Claude Enterprise** : l'administrateur saisit l'adresse du connecteur dans le tunnel (`https://scanoria.<domaine du tunnel>/mcp`). Elle devient une seconde audience acceptée pour les jetons OAuth, et la ressource annoncée par les métadonnées quand la requête arrive sous ce nom.
3. Dans claude.ai (paramètres de l'organisation, connecteurs), le propriétaire ajoute le connecteur avec la configuration OAuth du tunnel, valeurs affichées par la console : URL du connecteur ; *Issuer* `https://<appliance>` ; *Authorization endpoint* `https://<appliance>/oauth/authorize` (le navigateur de la personne est sur le réseau de l'entreprise et joint l'appliance directement) ; *Token endpoint* et *Registration endpoint* sous le nom du tunnel (`https://scanoria.<domaine du tunnel>/oauth/token`, `/oauth/register`). Adresse de retour de claude.ai enregistrée par l'enregistrement dynamique.

Limites connues : ce parcours est écrit d'après la documentation des tunnels (décembre 2026) et vérifié par les tests avec une adresse de tunnel d'exemple, pas encore sur un tunnel réel. nginx ne répond qu'au nom de l'appliance : si `mcp-proxy` transmettait le nom du tunnel dans l'en-tête `Host`, la requête serait refusée (`444`) ; il faut alors que la route présente le nom de l'appliance.

### Révisions du protocole

Le serveur sert deux époques sur le même point `/mcp`, choisies requête par requête ([versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)) :

| | 2026-07-28 | 2025-11-25, 2025-06-18, 2025-03-26 |
|---|---|---|
| Reconnue à | une version dans `params._meta` | la poignée de main `initialize` |
| Méthodes | `server/discover`, `tools/list`, `tools/call` | `initialize`, `ping`, `tools/list`, `tools/call` |
| En-têtes exigés | `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` (appel d'outil), identiques au corps | `MCP-Protocol-Version` seulement s'il est présent |
| Méthode inconnue | `404`, `-32601` | `200`, `-32601` |

En 2026-07-28, un en-tête absent ou différent du corps rend `400` / `-32020`, un `_meta` incomplet `400` / `-32602`, et une version non prise en charge `400` / `-32022` avec la liste `supported` (aussi pour une version inconnue dans le seul en-tête). `initialize` ne négocie jamais 2026-07-28. Chaque résultat porte `resultType` et `io.modelcontextprotocol/serverInfo` ; `server/discover` et `tools/list` annoncent un cache privé de 5 minutes.

Claude Code 2.1.354 utilise 2026-07-28 (et retombait sur `initialize` face à la 1.4.12). Vérifié avec lui le 2026-12-22 : connexion par jeton personnel et par OAuth, `server/discover` et `tools/list` ; l'appel d'outil n'est vérifié qu'avec le client officiel du SDK.

Ce que fait le serveur à chaque appel :

- **Authentification** : jeton porteur seulement (jeton personnel `scp_…` ou jeton d'accès OAuth `sco_…`), comparé par empreinte ; compte désactivé, verrouillé ou dont le mot de passe doit changer refusé ; `401` avec `WWW-Authenticate: Bearer`. Une requête avec un en-tête `Origin` étranger est refusée (`403`), contre le rebinding DNS.
- **Droits** : rôle de la personne plafonné à `operator` ; outils de lecture marqués `readOnlyHint`, `start_scan` et `request_exception` marqués comme écritures non destructives (`readOnlyHint: false`, `destructiveHint: false`) ; projets `ai_opt_out` et archivés invisibles, comme les projets hors de la restriction du jeton.
- **Données hostiles** : messages, extraits, titres et descriptions débarrassés des caractères de contrôle, directionnels et invisibles, puis des secrets ; texte tronqué à 4 000 caractères, listes à 500 éléments, réponse à 512 Ko.
- **Quotas** : 300 appels par minute et par jeton ; 30 jetons invalides par 10 minutes et par adresse.
- **Analyse lancée par MCP** : déclencheur `manual`, demandeur = la personne du jeton, profil existant seulement ; un profil qui couvre le DAST vise la cible déclarée du projet en mode passif seulement, jamais en actif ; 20 analyses par heure et par jeton (`E_QUOTA`) ; chaque demande tracée dans l'audit (`scan.request`, `via: mcp`). `wait_for_verdict` attend 240 s au plus par appel, sous le délai de 300 s du proxy, et renvoie `done: false` avec la progression quand l'analyse tourne encore.
- **Exception demandée par MCP** : circuit F5 habituel, `requested_via: mcp`, demandeur non humain, date de fin à 90 jours au plus, 50 demandes MCP en attente par personne au plus (`E_QUOTA`) ; un administrateur l'approuve ou la refuse dans la console, et jamais la personne dont le jeton a fait la demande, même administratrice (J15).
- **Journal** : chaque appel (outil, projet, résultat, durée, taille) dans `mcp_calls`, sans contenu, gardé 30 jours ; création et révocation de jeton dans le journal d'audit, avec le préfixe seulement.
- **Interrupteur** : l'administrateur coupe le serveur depuis la même page ; le point `/mcp` refuse alors tout appel (`403 E_MCP_DISABLED`).


Écarts connus par rapport aux sections 4 et 5, repris dans les versions suivantes :

- `list_findings` n'a pas encore de filtre par zone critique.
- `wait_for_verdict` renvoie la progression dans sa réponse, pas en notifications MCP : le serveur est sans état et répond en JSON.
- Les outils renvoient `structuredContent` sans `outputSchema` déclaré.
- `get_watch_feed` n'est pas encore exposé.
- K5 passe sur notre serveur avec ses règles YARA (1.4.5) ; son juge LLM (`mcp-scanner-llm`) n'y est pas lancé en CI, faute de vrai modèle : il s'applique quand Scanoria analyse son propre dépôt avec un connecteur IA.
- Le parcours par le tunnel de Claude Enterprise n'a pas encore été essayé sur un tunnel réel (ci-dessus) ; les métadonnées du serveur d'autorisation gardent l'émetteur de l'appliance, d'où la configuration OAuth saisie dans le connecteur.
- L'audience `resource` est contrôlée à la demande et à l'échange, mais pas enregistrée sur le jeton : les deux audiences admises désignent le même serveur MCP.
- Le rafraîchissement des jetons n'est pas inscrit au journal d'audit (seuls le premier échange et les révocations le sont).
