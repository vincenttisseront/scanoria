// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Cibles DAST autorisées (0.10, chantier A, CLAUDE.md § 6.5, contrats 49 et
// 50) : constantes communes à la console, à son interface et au helper root
// (dast.py, mêmes règles d'URL).

export const DAST_TARGET_STATES = ['active', 'suspended', 'expired', 'removed'] as const
export type DastTargetState = (typeof DAST_TARGET_STATES)[number]
export const DAST_MODES = ['passive', 'active'] as const
export type DastMode = (typeof DAST_MODES)[number]
export const DAST_TARGET_KINDS = ['permanent', 'ephemeral'] as const
export type DastTargetKind = (typeof DAST_TARGET_KINDS)[number]
export const DAST_CREATED_VIA = ['manual', 'surface', 'recette'] as const
export type DastCreatedVia = (typeof DAST_CREATED_VIA)[number]

/**
 * Déclencheur d'une analyse DAST à la demande (migration 022), hors de
 * SCAN_TRIGGERS comme trial ou verify ; priorité d'une analyse manuelle (G17).
 */
export const DAST_TRIGGER = 'dast' as const
export const DAST_PRIORITY = 50

/** Nom d'une cible (contrainte de la migration 022). */
export const DAST_NAME_RE = /^[a-z0-9][a-z0-9-]{0,39}$/
const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const IPV4_RE = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/

/**
 * URL d'une cible, mêmes règles que le helper (dast.py parse_url) : http ou
 * https, sans identifiants ni espace, nom DNS complet ou IPv4 canonique
 * (IPv6 refusée : le réseau DAST est en IPv4), port facultatif. Rend null si
 * l'URL est refusée.
 */
export function parseDastUrl(url: string): { scheme: 'http' | 'https', host: string, port: number } | null {
  if (typeof url !== 'string' || url.length > DAST_URL_MAX || !/^[!-~]+$/.test(url)) return null
  const sep = url.indexOf('://')
  if (sep < 0) return null
  const scheme = url.slice(0, sep)
  if (scheme !== 'http' && scheme !== 'https') return null
  const tail = url.slice(sep + 3)
  const end = [...'/?#'].map(c => tail.indexOf(c)).filter(i => i >= 0).reduce((a, b) => Math.min(a, b), tail.length)
  const authority = tail.slice(0, end)
  const rest = tail.slice(end)
  if (!authority || (rest && !rest.startsWith('/'))) return null
  if (authority.includes('@') || authority.startsWith('[')) return null
  const colon = authority.lastIndexOf(':')
  const host = (colon >= 0 ? authority.slice(0, colon) : authority).toLowerCase()
  const portText = colon >= 0 ? authority.slice(colon + 1) : ''
  if (colon >= 0 && !/^[0-9]{1,5}$/.test(portText)) return null
  const port = portText ? Number(portText) : (scheme === 'https' ? 443 : 80)
  if (port < 1 || port > 65535) return null
  if (/^[0-9.]+$/.test(host)) return IPV4_RE.test(host) ? { scheme, host, port } : null
  const labels = host.split('.')
  if (labels.length < 2 || host.length > 253 || !labels.every(l => LABEL_RE.test(l))) return null
  return { scheme, host, port }
}
export const DAST_URL_MAX = 512
/** Nom d'en-tête HTTP (jeton RFC 9110) ; la valeur est en ASCII imprimable. */
export const DAST_HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/
export const DAST_HEADER_VALUE_RE = /^[ -~]{1,4000}$/
/** En-têtes que la cible ne reçoit jamais de la console : ils viennent du transport. */
export const DAST_FORBIDDEN_HEADERS = ['host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer', 'proxy-authorization'] as const

/** Refus de authorizeDastScan (contrat 49). */
export const DAST_REFUSALS = [
  'target-missing', 'target-suspended', 'target-expired', 'target-unresolved',
  'target-other-project', 'mode-not-confirmed', 'project-no-send', 'already-running',
] as const
export type DastRefusal = (typeof DAST_REFUSALS)[number]

export interface DastTarget {
  id: string
  name: string
  url: string
  owner: string
  attestation: string
  attested_by: string | null
  attested_at: string
  kind: DastTargetKind
  expires_at: string | null
  project_id: string | null
  project_name: string | null
  deployment_id: string | null
  mode: DastMode
  active_confirmed_by: string | null
  active_confirmed_at: string | null
  addresses: string[]
  /** Authentification de la cible : nom de l'en-tête et indice seulement, jamais la valeur. */
  auth: { header: string, hint: string } | null
  llm_app: boolean
  state: DastTargetState
  created_via: DastCreatedVia
  created_at: string
  /** Dernière demande resolve-dast-target déposée pour la cible. */
  request: { id: string, status: string, code: string | null } | null
}

/** true : l'URL est en clair (http) ; la console affiche un avertissement. */
export function dastUrlInsecure(url: string): boolean {
  return /^http:/i.test(url)
}

/**
 * 1.1.40 : préparation du lancement d'une analyse. Ce que le runner exige d'un
 * module DAST (aidast.py refusal), recalculé par la console pour dire, avant
 * le lancement, ce qui manque à chaque module au lieu de le sauter en silence.
 * Contraintes absentes (modules DAST sans IA : ZAP, Nuclei) : une cible suffit.
 */
export interface DastModuleConstraints {
  llm_app: boolean
  kinds: DastTargetKind[]
  created_via: DastCreatedVia[]
  modes: DastMode[]
}
export interface DastLaunchModule {
  id: string
  name: string
  /** Relié au relais IA (target+ai-relay, browser+ai-relay) : connecteur IA requis. */
  ai: boolean
  constraints: DastModuleConstraints | null
}
export type DastLaunchTarget = Pick<DastTarget, 'id' | 'name' | 'url' | 'kind' | 'created_via' | 'mode' | 'llm_app' | 'state' | 'expires_at'>
  & { active_confirmed: boolean, resolved: boolean }
export const DAST_MODULE_STATUSES = [
  'ready', 'needs-ai', 'no-target', 'target-unresolved', 'project-no-send', 'needs-llm-app', 'needs-recette', 'needs-kind', 'needs-active', 'needs-passive',
] as const
export type DastModuleStatus = (typeof DAST_MODULE_STATUSES)[number]

/** Ce qui manque au module pour cette cible et ce mode ; « ready » s'il tournera. */
export function dastModuleStatus(m: DastLaunchModule, target: DastLaunchTarget | null, mode: DastMode, aiConnector: boolean, projectNoSend = false): DastModuleStatus {
  if (m.ai && !aiConnector) return 'needs-ai'
  // Cible « application LLM » d'un projet « aucun envoi à l'IA » : l'analyse est refusée (authorizeDastScan).
  if (target?.llm_app && projectNoSend) return 'project-no-send'
  if (!target) return m.constraints?.created_via.length === 1 && m.constraints.created_via[0] === 'recette' ? 'needs-recette' : 'no-target'
  const c = m.constraints
  if (c) {
    if (c.llm_app && !target.llm_app) return 'needs-llm-app'
    if (!c.created_via.includes(target.created_via)) return c.created_via.length === 1 && c.created_via[0] === 'recette' ? 'needs-recette' : 'needs-kind'
    if (!c.kinds.includes(target.kind)) return 'needs-kind'
    if (!c.modes.includes(mode)) return mode === 'passive' ? 'needs-active' : 'needs-passive'
  }
  if (!target.resolved) return 'target-unresolved'
  return 'ready'
}
