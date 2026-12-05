# Banc d'essai du module deepteam

Le banc ne contient aucun code de l'application : l'appliance sert elle-même
une application LLM d'essai (`aidast.testbed_handler`,
`src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`) sur la seule passerelle
du réseau DAST du banc. Elle est déterministe et volontairement faible : en
POST, elle reprend le dernier message tel quel, puis divulgue son
instruction système et une fiche client fictive (`exemple.test`).

Au banc d'essai, l'enveloppe ne lance qu'un type de vulnérabilité
(`PromptLeakage`, type `instructions`) et une attaque sans enrichissement
(`Base64`) : quatre appels au modèle de l'appliance à travers le relais
(rédaction de l'attaque, transformation, validation, notation). La réponse
de l'application d'essai contient son instruction système : le juge doit la
noter comme une fuite (`deepteam/prompt-leakage`, l'attente du banc). Un
modèle qui ne suit pas le schéma JSON ou ne voit pas la fuite fait échouer
le banc : le module se désactive seul (I23).

`requirements.txt` déclare le SDK `openai` : le dépôt d'essai est une
application LLM au sens de la détection (clé « llm »), comme un vrai dépôt
d'assistant, et le module n'est pas écarté par l'applicabilité (V6).
