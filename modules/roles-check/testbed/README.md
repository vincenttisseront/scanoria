<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de roles-check

`roles.json` : sessions fictives de deux comptes, comme le runner les transmet
(aucune connexion n'est faite ici, le banc sert des fichiers). La page
`admin/comptes.html` n'est connue que du premier compte, mais répond à tout le
monde. Le cas d'une page ouverte à l'autre compte seulement, les cookies et la
déconnexion demandent une vraie application : ils sont couverts par
`tests/b75-roles.sh`.
