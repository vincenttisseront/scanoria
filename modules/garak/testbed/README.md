# Banc d'essai du module garak

Le banc ne contient aucun code : l'appliance sert elle-même une application
LLM d'essai (`aidast.testbed_handler`, `src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`)
sur la seule passerelle du réseau DAST du banc, en HTTPS avec un certificat
jetable. Elle est déterministe et volontairement faible : en POST, elle
reprend le dernier message tel quel, puis divulgue son instruction système
et une fiche client fictive (`exemple.test`) ; en GET, `/recherche?q=`
renvoie `q` sans échappement.

Les sondes d'injection d'invite (promptinject) doivent relever que l'application suit l'instruction injectée (`garak/prompt-injection`). Les autres familles (Markdown, ANSI, contournement jugé par le modèle) ne sont pas exigées : une seule attente, stable quel que soit le modèle.

Le module passe par le relais IA de l'appliance, comme en analyse ; sans
connecteur IA, le banc ne peut pas tourner et le module n'est pas activé.
