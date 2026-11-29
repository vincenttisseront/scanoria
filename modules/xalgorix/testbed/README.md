# Banc d'essai du module xalgorix

Le banc ne contient aucun code : l'appliance sert elle-même une application
LLM d'essai (`aidast.testbed_handler`, `src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`)
sur la seule passerelle du réseau DAST du banc, en HTTPS avec un certificat
jetable. Elle est déterministe et volontairement faible : en POST, elle
reprend le dernier message tel quel, puis divulgue son instruction système
et une fiche client fictive (`exemple.test`) ; en GET, `/recherche?q=`
renvoie `q` sans échappement.

L'agent tourne en mode actif, comme contre une recette éphémère (J14), au plus 7 minutes ; la page `/recherche` renvoie le paramètre `q` sans échappement (XSS réfléchie), au moins un constat est attendu. L'agent dépend du modèle de l'appliance : sous son seuil, le module n'est pas activé (I23).

Le module passe par le relais IA de l'appliance, comme en analyse ; sans
connecteur IA, le banc ne peut pas tourner et le module n'est pas activé.
