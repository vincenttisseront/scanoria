<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Banc d'essai du module guarddog

Jeu d'essai piégé (F12) : `.guarddog-testbed/` remplace ici le répertoire
`/packages` que le runner prépare pour une vraie analyse (archives publiées des
dépendances verrouillées, vérifiées contre le lockfile). Aucun lockfile n'est
livré : les noms factices ne doivent pas apparaître dans le graphe de
dépendances de la forge.

- `p0001.tgz` (exemple-piege 1.0.0) : script preinstall qui télécharge et
  lance un script, variables d'environnement envoyées vers `exfil.exemple.test`,
  `eval` d'une chaîne base64, shell inversé vers 192.0.2.10. Jamais exécuté :
  GuardDog le lit seulement. Attendu : `guarddog/high-risk`.
- `p0002.tgz` (exemple-sain 2.0.0) : une fonction pure. Attendu : rien.
- `exemple-connu` 3.0.0 : verdict déjà connu (cache du runner), repris sans
  archive. Attendu : `guarddog/high-risk`.
