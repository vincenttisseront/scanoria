<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Dépôts témoins de référence

Quatre petits dépôts **piégés volontairement** (Python, Node, Go, IaC), avec
les résultats attendus de chaque module dans `attendus.yaml`. Ils servent à
détecter les régressions des modules : une montée de version d'un outil qui
ne trouve plus un problème connu fait échouer `tests/b57-live.sh`.

- Les fichiers portent le suffixe `.temoin`, retiré par
  `tests/lib/temoins.py materialize` : les outils qui analysent le dépôt
  Scanoria lui-même ne les prennent pas pour du code ou des dépendances.
  Un Dockerfile s'appelle `image.temoin` : les scanners reconnaissent aussi
  `Dockerfile.<suffixe>`.
- Les secrets n'y sont que des marqueurs `@@SECRET:<forme>@@`, remplacés à
  la matérialisation par une valeur pseudo-aléatoire de graine fixe. Les noms d'hôtes sont en
  `exemple.test`.
- Rien n'est jamais exécuté : les modules analysent sans construire.

Voir `docs/TESTING.md`, section « Dépôts témoins ».
