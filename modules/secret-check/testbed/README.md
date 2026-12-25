# Banc d'essai de secret-check

Faux secrets tirés au hasard : aucun n'a jamais donné accès à quoi que ce soit.
Aucune clé privée ici, même d'essai : `tests/b70-validite-secrets.sh` en tire de
nouvelles à chaque exécution (chiffrée, liée à un certificat, seule).
