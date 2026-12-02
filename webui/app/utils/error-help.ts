// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Messages d'erreur actionnables : pour un code d'erreur connu, la console
// affiche la cause probable et l'action (textes errorHelp.codes.<code>), une
// commande de diagnostic à lancer sur l'appliance et un lien vers la page de
// la documentation embarquée qui en parle. Les commandes et les ancres ne se
// traduisent pas : elles vivent ici, les textes dans i18n.

export interface ErrorHelpRef {
  /** Commande de diagnostic, à lancer sur l'appliance (console texte ou SSH). */
  command?: string
  /** Page de la documentation embarquée : « FICHIER.md#ancre ». */
  doc?: string
  /** Page de la console qui permet de corriger. */
  to?: string
}

const ADMIN = 'GUIDE-ADMINISTRATION.md'
const LOGS = `${ADMIN}#10-2-journaux`
const FREQUENT = `${ADMIN}#10-3-cas-frequents`

export const ERROR_HELP: Record<string, ErrorHelpRef> = {
  network: { command: 'sudo systemctl status scanoria-console nginx', doc: LOGS },
  generic: { command: 'sudo journalctl -u scanoria-console -n 100', doc: LOGS },
  E_UNAVAILABLE: { command: 'sudo systemctl status scanoria-console', doc: LOGS },
  E_INTERNAL: { command: 'sudo journalctl -u scanoria-console -n 100', doc: LOGS },
  E_HELPER_BUSY: { command: 'sudo journalctl -u scanoria-helper -n 50', doc: LOGS },
  E_STATE_UNAVAILABLE: { command: 'sudo systemctl status scanoria-helper', doc: LOGS },
  E_CATALOG_UNAVAILABLE: { command: 'sudo journalctl -u scanoria-helper -n 50', doc: `${ADMIN}#3-1-catalogue-et-modules`, to: '/system/offline' },
  E_PLAN: { doc: `${ADMIN}#1-dimensionnement`, to: '/catalog/dns' },
  E_DEPENDENTS: { doc: `${ADMIN}#3-1-catalogue-et-modules`, to: '/catalog' },
  E_PRECONDITION: { command: 'sudo journalctl -u scanoria-helper -n 50', doc: FREQUENT },
  E_CSRF: {},
  E_UNAUTHENTICATED: { to: '/login' },
  E_FORBIDDEN: { doc: `${ADMIN}#3-2-utilisateurs-et-roles` },
  E_RATE_LIMITED: {},
  E_TOO_LARGE: {},
  E_UPLOAD: {},
  E_IDP: { command: 'sudo journalctl -u scanoria-console -g idp -n 50', doc: `${ADMIN}#4-identite-ldap-ad-et-oidc`, to: '/system/identity' },
  E_SSO_PROVIDER: { doc: `${ADMIN}#5-connexion-unique-aux-modules`, to: '/system/identity' },
  E_REGISTRY: { command: 'sudo journalctl -u scanoria-console -g registry -n 50', to: '/system/registries' },
  E_REMEDIATION_UNAVAILABLE: { to: '/catalog' },
  E_FIX_AI_UNAVAILABLE: { doc: `${ADMIN}#3-6-connecteur-ia-facultatif`, to: '/system/ai' },
  E_SCAN_REFUSED: { command: 'sudo journalctl -u scanoria-worker -n 50', doc: LOGS, to: '/scans/health' },
  E_BACKUP_INVALID: { doc: `${ADMIN}#6-sauvegardes`, to: '/backups' },
  E_NO_FORGE_ACCESS: { to: '/projects/forges' },
  E_FORGE_NOT_FOUND: { to: '/projects/forges' },
  // Accès à un dépôt ou à une forge (test de connexion de l'assistant d'ajout).
  E_FORGE_AUTH: { doc: `${ADMIN}#3-3-forges-et-projets` },
  E_FORGE_UNREACHABLE: { command: 'sudo journalctl -u scanoria-console -n 50', doc: `${ADMIN}#3-4-pare-feu-et-reseaux-d-administration` },
  E_FORGE_DNS: { command: 'sudo systemctl status systemd-resolved', doc: `${ADMIN}#2-4-dns` },
  E_FORGE_TLS: { doc: `${ADMIN}#2-5-certificats` },
  E_FORGE_BLOCKED: { command: 'sudo journalctl -u scanoria-console -n 50', doc: `${ADMIN}#3-4-pare-feu-et-reseaux-d-administration`, to: '/system' },
  E_FORGE_TIMEOUT: { command: 'sudo journalctl -u scanoria-console -n 50', doc: `${ADMIN}#3-4-pare-feu-et-reseaux-d-administration` },
  // Classes d'erreur d'une analyse (G12) : relevées sur la page de l'analyse.
  infra: { command: 'sudo journalctl -u scanoria-worker -n 100', doc: LOGS, to: '/scans/health' },
  tool: { doc: LOGS, to: '/scans/health' },
  input: { doc: `${ADMIN}#3-3-forges-et-projets` },
}

/** Lien de la console vers une page de la documentation embarquée. */
export function docLink(doc: string): string {
  const [file, anchor] = doc.split('#')
  return `/docs/${file}${anchor ? `#${anchor}` : ''}`
}
