# Runner GitHub Actions auto-hébergé : facturation et conditions

<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Vincent Tisseront -->

Note **vérifiée le 2026-11-29** (version `2026-11-29`), comme le demande le § 8 de `CLAUDE.md`. Elle est affichée dans la console : tant qu'un administrateur ne l'a pas lue et acceptée, l'enregistrement d'un runner GitHub est refusé (`billing-unverified`). Une nouvelle version de cette note demande une nouvelle acceptation.

## Ce qui est vérifié

| Point | État au 2026-11-29 | Source officielle |
|---|---|---|
| Frais par minute des runners auto-hébergés (0,002 $/min annoncés pour le 1er mars 2026) | **Reportés** le 15 décembre 2025, sans nouvelle date ni annulation | [Pricing changes for GitHub Actions](https://github.com/resources/insights/2026-pricing-changes-for-github-actions) (15 décembre 2025) ; [GitHub Changelog, 16 décembre 2025, mis à jour le 17](https://github.blog/changelog/2025-12-16-coming-soon-simpler-pricing-and-a-better-experience-for-github-actions/) |
| Minutes des runners auto-hébergés en dépôt privé | Gratuites, et **ne consomment pas** les minutes incluses du forfait | [GitHub Actions billing](https://docs.github.com/billing/managing-billing-for-github-actions/about-billing-for-github-actions) : « Self-hosted runners » parmi les usages qui restent gratuits ; [Billing and usage](https://docs.github.com/en/actions/concepts/billing-and-usage) : « free … for self-hosted runners » |
| Différence selon le forfait (Free, Team, Enterprise) | Aucune indiquée pour les runners auto-hébergés | mêmes pages |
| Dépôts publics | Gratuits aussi, mais **interdits par Scanoria** : une PR externe exécuterait du code sur l'appliance | § 8 et § 12 de `CLAUDE.md` |

## Ce qui reste à surveiller

- Le report n'est pas une annulation : GitHub peut fixer une nouvelle date. La FAQ de la page « Pricing changes » décrit encore l'ancien projet (mars 2026), à lire comme dépassée.
- Les conditions d'utilisation de GitHub Actions s'appliquent aux runners auto-hébergés (usage du service, pas de l'appliance).
- Avant d'adopter ce module, comparer avec le **runner Forgejo** (`forgejo-runner`), entièrement on-prem et sans dépendance à une facturation tierce.

## Fonctionnement et garde-fous

- **Dépôts privés seulement.** La portée est un dépôt (`propriétaire/dépôt`) ou une organisation. À l'enregistrement, la console relit la visibilité par l'API, puis tous les quarts d'heure ; avant chaque démarrage du conteneur (donc avant chaque job, le runner étant éphémère), un script exécuté sur l'hôte la relit encore : un dépôt public, ou une organisation qui contient un dépôt public, arrête le runner. Enfin, au début de chaque job, un crochet du runner refuse le job si l'événement ne le déclare pas privé ou si l'API le montre public. La console refuse alors l'enregistrement (`public-repository`) et le retire.
- **Jeton.** Un jeton d'accès à grain fin limité au dépôt (droit « Administration : lecture et écriture » et « Metadata : lecture »), ou à l'organisation (« Self-hosted runners : lecture et écriture »), sert à demander un jeton d'enregistrement neuf avant chaque job. Il est chiffré en base, déchiffré par le helper root, écrit dans un fichier 0600 de l'utilisateur dédié **sur l'hôte**, jamais monté dans le conteneur : le code des jobs ne peut pas le lire. Le conteneur ne reçoit qu'un jeton d'enregistrement éphémère, retiré de l'environnement avant le job. Jamais affiché ni journalisé.
- **Isolation.** Un utilisateur système dédié par enregistrement, Podman sans privilège, un conteneur neuf par job, aucune capacité, aucun socket de moteur de conteneurs ; sortie réseau limitée aux adresses de GitHub épinglées à l'enregistrement (nftables, `meta skuid`), PostgreSQL, la console et les autres modules compris.
- **Limites connues.** Les jobs `container:` et les actions Docker ne sont pas pris en charge. Les adresses de GitHub changent : quand un nom ne répond plus, réenregistrer le runner depuis la console épingle les nouvelles adresses. Les artefacts et le cache, servis par un stockage externe de GitHub, ne sont pas joignables.
