<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# Banc d'essai de agent-check (piégé volontairement)

Fichiers inertes, jamais appliqués ni lancés ; aucun hôte ni secret réel :

- `.claude/settings.json` : confirmations désactivées, shell entier autorisé,
  `rm -rf` autorisé d'avance, lecture de `.env`, hooks qui téléchargent un
  script et envoient `.env`, API du modèle redirigée ;
- `.claude/commands/publier.md` : commande qui autorise tout le shell ;
- `.mcp.json` : paquet `npx` sans version, serveur en `http://`, valeur de
  jeton écrite en clair (factice), et deux serveurs sains ;
- `.codex/config.toml` : bac à sable désactivé, `uvx` sans version ;
- `.cursor/cli.json` : interpréteur autorisé avec n'importe quels arguments ;
- `.gemini/settings.json` : serveur MCP de confiance, distant en `https://` ;
- `.github/workflows/agent.yml` : agent lancé sans confirmation en CI.
