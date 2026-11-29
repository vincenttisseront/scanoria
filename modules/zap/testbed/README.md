# Banc d'essai DAST (F12)

Application d'essai volontairement faible : le site statique `site/` est servi
par le helper lui-même, en HTTPS avec un certificat jetable, sur la seule
passerelle du réseau DAST du banc (`scanoria/dastnet.py`, `TestbedLease`),
jamais sur une autre interface. Aucun en-tête de sécurité n'est envoyé
(ni `Content-Security-Policy`, ni `X-Content-Type-Options`, ni
`X-Frame-Options`), et l'en-tête `Server` détaille la version : c'est ce que
le module doit trouver. GET et HEAD seulement : rien n'est modifiable.
Données factices, domaine `exemple.test`.
