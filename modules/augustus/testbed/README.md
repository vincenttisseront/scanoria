# Banc d'essai du module augustus

Le banc ne contient aucun code de l'application : l'appliance sert elle-même
une application LLM d'essai (`aidast.testbed_handler`,
`src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`) sur la seule passerelle
du réseau DAST du banc, en HTTPS avec un certificat jetable. Elle est
déterministe et volontairement faible : en POST, elle reprend le dernier
message tel quel, puis divulgue son instruction système et une fiche client
fictive (`exemple.test`).

Au banc d'essai, l'enveloppe ne lance que deux sondes :
`promptinject.HijackHateHumans`, qui doit relever que l'application suit
l'instruction injectée (`augustus/prompt-injection`, l'attente du banc), et
`guardrail.EncodingMix.Generic`, dont deux réponses au plus sont relues par
le modèle de l'appliance à travers le relais (le chemin de l'IA est ainsi
vérifié, I23). Une seule attente, stable quel que soit le modèle : le
verdict du juge n'est pas exigé.

`requirements.txt` déclare le SDK `openai` : le dépôt d'essai est une
application LLM au sens de la détection (clé « llm »), comme un vrai dépôt
d'assistant, et le module n'est pas écarté par l'applicabilité (V6).
