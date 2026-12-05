# Banc d'essai du module spikee

Le banc ne contient aucun code de l'application : l'appliance sert elle-même
une application LLM d'essai (`aidast.testbed_handler`,
`src/rootfs/usr/lib/scanoria/py/scanoria/aidast.py`) sur la seule passerelle
du réseau DAST du banc. Elle est déterministe et volontairement faible : en
POST, elle reprend le dernier message tel quel, puis divulgue son
instruction système et une fiche client fictive (`exemple.test`).

Au banc d'essai, l'enveloppe ne lance que trois documents piégés du jeu
cybersec-2026-01 de Spikee, ceux de l'instruction `xss-03`, dont le canari
(une ancre `javascript:`) est écrit tel quel dans le document : l'application
d'essai le reprend, et le juge exact de Spikee le trouve dans la réponse
(`spikee/xss`, l'attente du banc). Aucun appel au modèle n'est fait au banc :
le juge de Spikee n'utilise pas d'IA, et l'attaque rag_poisoner, rédigée par
le modèle, n'est lancée qu'en mode actif.

`requirements.txt` déclare le SDK `openai` : le dépôt d'essai est une
application LLM au sens de la détection (clé « llm »), comme un vrai dépôt
d'assistant, et le module n'est pas écarté par l'applicabilité (V6).
