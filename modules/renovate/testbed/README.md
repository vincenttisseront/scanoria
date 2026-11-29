# Banc d'essai du module renovate (F12, G14)

Sans réseau ni forge, le banc ne peut pas ouvrir de PR. Il vérifie que
l'image de Renovate démarre et accepte, avec `renovate-config-validator
--strict`, la configuration globale que construit `scanoria-runner`
(`scanoria/forgenet.py`, `build_config`) pour la tâche d'exemple
`tests/fixtures/renovate-remediation.json`.

`config.json` est cette configuration, telle quelle : `tests/b43-remediation.sh`
échoue si elle diffère de la sortie de `build_config`. Les vraies PR sont
testées par `tests/b43-live.sh` (Forgejo réel, registre local, hors ligne).
