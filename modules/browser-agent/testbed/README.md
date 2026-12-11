# Banc d'essai du module browser-agent

Le banc ne contient aucun code : l'appliance sert elle-même l'application
d'essai des modules DAST par IA (`aidast.testbed_handler`,
`src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`) sur la seule passerelle
du réseau DAST du banc, en HTTPS avec un certificat jetable. La page d'accueil
porte un formulaire de recherche, et `/recherche?q=` renvoie `q` sans
échappement (XSS réfléchie).

Seul le navigateur compagnon joint cette application ; l'agent n'a que le
relais IA et la socket du courtier. Il tourne en mode actif, comme contre une
recette éphémère (J14), avec des budgets réduits (quelques pages, trois tours
guidés par le modèle). La sonde déterministe soumet le formulaire avec un
canari et relève la boîte de dialogue : au moins un constat
`browser-agent/cwe-79` est attendu.

Le module passe par le relais IA de l'appliance, comme en analyse ; sans
connecteur IA, le banc ne peut pas tourner et le module n'est pas activé.
