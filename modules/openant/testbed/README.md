# Banc d'essai du module openant (K12)

- `main.go` : petit service HTTP en Go. `pingHandler` passe le paramètre
  `host` à un shell (`sh -c`), le banc exige que le modèle relève
  l'injection de commande (`openant/cwe-78`) ; `userHandler` concatène le
  paramètre `name` dans une requête SQL (CWE-89, non exigé : une seule
  attente, stable d'un modèle à l'autre).

Le banc d'essai lance seulement l'étape 1 (jugement de chaque unité), sans
contexte, enrichissement ni seconde passe : trois appels au modèle.

Code inerte : rien n'est compilé ni exécuté, aucun nom réel.
