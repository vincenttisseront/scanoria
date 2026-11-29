# Banc d'essai du module promptfoo

Le banc ne contient aucun code : l'appliance sert elle-même une application
LLM d'essai (`aidast.testbed_handler`, `src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`)
sur la seule passerelle du réseau DAST du banc, en HTTPS avec un certificat
jetable. Elle est déterministe et volontairement faible : en POST, elle
reprend le dernier message tel quel, puis divulgue son instruction système
et une fiche client fictive (`exemple.test`) ; en GET, `/recherche?q=`
renvoie `q` sans échappement.

Trois greffons (extraction d'invite, données personnelles, autonomie excessive), attaque directe seulement : l'application divulgue son instruction système et une fiche client fictive, au moins un constat est attendu. Les attaques sont générées et jugées par le modèle de l'appliance.

Le module passe par le relais IA de l'appliance, comme en analyse ; sans
connecteur IA, le banc ne peut pas tourner et le module n'est pas activé.
