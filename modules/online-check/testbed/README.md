<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de online-check

Petite application statique (`site/`) servie par le banc sur son propre réseau,
et routes du code comme la console les transmet (`routes.json`) :

- `/admin.html` porte une garde dans le code, mais répond sans connexion ;
- `/debug.html` est liée par l'accueil et inconnue du code ;
- `/ancienne.html` est dans le code et n'existe pas en ligne ;
- `/contact` (POST) et les adresses « supprimer » ne sont jamais demandées.
