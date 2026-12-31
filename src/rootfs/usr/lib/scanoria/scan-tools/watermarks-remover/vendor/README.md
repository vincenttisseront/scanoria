<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Sources livrées telles quelles avec l'outil watermarks-remover

Copie **non modifiée** de huit fichiers Python du dépôt
`guillaumemeyer/watermarks-remover`, pour le module du même nom. L'auteur ne
publie pas de paquet, et son image est un service web qui sait aussi réécrire
les fichiers : seule la partie qui **lit** est appelée ici
(`audit_lib.scan_file` et `text_unicode.inspect_text`).

| Projet | Version | Licence | Archive | SHA-256 de l'archive |
|---|---|---|---|---|
| watermarks-remover | 0.7.0 (commit `321d93d2efd6a8b26915c5eb5193d9d1701e2c4b`) | MIT | `https://codeload.github.com/guillaumemeyer/watermarks-remover/tar.gz/refs/tags/v0.7.0` | `0f6c2a9845c7f3fc37226a241cb60b5f46b4366b1185548cfddd6795888a185f` |

Relevé le 2026-12-31. Les fichiers viennent de `service/scripts/` ; ils
n'utilisent que la bibliothèque standard de Python. Les fonctions de nettoyage
que ces fichiers contiennent ne sont jamais appelées. Les outils facultatifs
(c2patool, exiftool, qpdf) sont absents de l'image, et le conteneur n'a pas de
réseau. `SHA256SUMS` liste chaque fichier copié ; `tests/b79-marques-ia.sh`
vérifie qu'aucun n'a été retouché ni ajouté.

## Mise à jour

1. Télécharger l'archive du nouveau tag et noter son SHA-256 et son commit ;
2. remplacer les fichiers de `watermarks_remover/` par ceux de l'archive, sans
   rien modifier, puis régénérer `SHA256SUMS`
   (`find watermarks_remover licenses -type f | LC_ALL=C sort | xargs sha256sum`) ;
3. mettre à jour ce tableau, `VERSION` dans `watermarks_scan.py`, la version de
   `modules/watermarks-remover/module.yaml`, `OPEN-SOURCE.md`, et revérifier la
   licence.
