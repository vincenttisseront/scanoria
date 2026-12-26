// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Applications en ligne (série 1.6). T1 : accès d'un test dynamique à
// l'application, déclaré par la garde des modules DAST de l'appliance
// (scan-tools/dast/guard.py) dans run.properties.scanoria.access. Listes
// fermées : rien de la réponse de l'application n'arrive jusqu'ici.

export const ACCESS_STATES = ['reached', 'filtered', 'auth-required', 'blocked', 'degraded', 'unreachable', 'login-failed'] as const
export type AccessState = (typeof ACCESS_STATES)[number]
export const ACCESS_REASONS = ['challenge', 'throttled', 'refused', 'errors', 'already-failing', 'slow', 'no-response', 'login', 'home-refused', 'redirected',
  // 1.6.7 (T3) : connexion du compte de test.
  'no-form', 'second-factor', 'captcha', 'other-origin', 'marker-public', 'marker-missing', 'login-refused', 'no-session', 'session-unusable', 'session-lost', 'page-error', 'timeout'] as const
export type AccessReason = (typeof ACCESS_REASONS)[number]
export const ACCESS_PACES = ['production', 'recette'] as const

export interface OnlineAccess {
  state: AccessState
  reason: AccessReason | null
  pace: (typeof ACCESS_PACES)[number] | null
  /** Cadence retenue à la fin du test (requêtes par seconde). */
  rate: number | null
  slowdowns: number | null
  probes: number | null
  refused: number | null
  baseline_ms: number | null
  during_ms: number | null
  last_status: number | null
  /** Modèles Nuclei passés et prévus. */
  tested: number | null
  planned: number | null
  /** Compte de test (T3) : session revérifiée pendant le test ou non, et combien de fois ; null sans compte. */
  session: { during: boolean, checks: number } | null
  /** Compte dont la connexion a échoué, quand ce n'est pas le premier (T6). */
  account?: 2 | null
}

/** Le test a-t-il vraiment porté sur l'application ? Sinon le module est non concluant (G13). */
export function accessConclusive(state: AccessState): boolean {
  return state === 'reached' || state === 'filtered' || state === 'auth-required'
}

/** Du plus grave au moins grave : l'état d'une application est le pire de ses modules. */
const WORST: readonly AccessState[] = ['unreachable', 'login-failed', 'blocked', 'degraded', 'auth-required', 'filtered', 'reached']
export function worstAccess(states: readonly AccessState[]): AccessState | null {
  return WORST.find(s => states.includes(s)) ?? null
}

const oneOf = <T extends string>(list: readonly T[], v: unknown): T | null => ((list as readonly unknown[]).includes(v) ? v as T : null)
const count = (v: unknown, max = 1_000_000_000): number | null => (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= max ? v : null)

function parseSession(v: unknown): OnlineAccess['session'] {
  if (!v || typeof v !== 'object') return null
  const s = v as Record<string, unknown>
  return { during: s.during === true, checks: count(s.checks) ?? 0 }
}

/** Lecture tolérante mais fermée : un état inconnu n'est jamais lu comme « atteinte ». */
export function parseAccess(raw: unknown): OnlineAccess | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const r = raw as Record<string, unknown>
  const state = oneOf(ACCESS_STATES, r.state)
  if (!state) return null
  return {
    state,
    reason: oneOf(ACCESS_REASONS, r.reason),
    pace: oneOf(ACCESS_PACES, r.pace),
    rate: count(r.rate, 10_000),
    slowdowns: count(r.slowdowns),
    probes: count(r.probes),
    refused: count(r.refused),
    baseline_ms: count(r.baseline_ms),
    during_ms: count(r.during_ms),
    last_status: count(r.last_status, 599),
    tested: count(r.tested),
    planned: count(r.planned),
    session: parseSession(r.session),
    account: r.account === 2 ? 2 : null,
  }
}

const REASON_TEXT: Record<AccessReason, { fr: string, en: string }> = {
  'challenge': { fr: 'un pare-feu applicatif présente une page de blocage ou de vérification', en: 'a web application firewall shows a blocking or verification page' },
  'throttled': { fr: 'l\'application limite le nombre de requêtes (429)', en: 'the application limits the number of requests (429)' },
  'refused': { fr: 'toutes les requêtes sont refusées (403)', en: 'every request is refused (403)' },
  'errors': { fr: 'erreurs répétées de l\'application pendant le test', en: 'repeated application errors during the test' },
  'already-failing': { fr: 'l\'application était déjà en erreur avant le test', en: 'the application was already failing before the test' },
  'slow': { fr: 'temps de réponse trop dégradé, même à la cadence minimale', en: 'response time too degraded, even at the lowest rate' },
  'no-response': { fr: 'aucune réponse avant le test', en: 'no response before the test' },
  'home-refused': { fr: 'la page d\'accueil est refusée (403), le reste répond', en: 'the home page is refused (403), the rest answers' },
  'redirected': { fr: 'l\'adresse déclarée renvoie vers une autre adresse, à déclarer à sa place', en: 'the declared address redirects to another one, which should be declared instead' },
  'no-form': { fr: 'aucun formulaire de connexion trouvé à l\'adresse indiquée', en: 'no login form found at the given address' },
  'second-factor': { fr: 'un second facteur est demandé au compte de test', en: 'a second factor is asked of the test account' },
  'captcha': { fr: 'un captcha protège la connexion', en: 'a captcha protects the login' },
  'other-origin': { fr: 'la connexion se fait sur une autre adresse que l\'application', en: 'the login happens on another address than the application' },
  'marker-public': { fr: 'le repère est visible sans être connecté, il ne prouve rien', en: 'the marker is visible without being logged in, so it proves nothing' },
  'marker-missing': { fr: 'connexion envoyée, mais le repère n\'apparaît pas', en: 'login sent, but the marker does not appear' },
  'login-refused': { fr: 'identifiant ou mot de passe refusé', en: 'user name or password refused' },
  'no-session': { fr: 'l\'application n\'a ouvert aucune session reconnue', en: 'the application opened no recognised session' },
  'session-unusable': { fr: 'session trop longue ou illisible pour les outils', en: 'session too long or unreadable for the tools' },
  'session-lost': { fr: 'session fermée pendant le test', en: 'session closed during the test' },
  'page-error': { fr: 'la page de connexion est en erreur', en: 'the login page is failing' },
  'timeout': { fr: 'la connexion a pris trop de temps', en: 'the login took too long' },
  'login': { fr: 'l\'application demande une connexion ', en: 'the application asks for a login' },
}

export function accessReasonText(reason: string | null | undefined, locale: 'fr' | 'en'): string {
  const known = oneOf(ACCESS_REASONS, reason)
  return known ? REASON_TEXT[known][locale] : (locale === 'fr' ? 'raison inconnue' : 'unknown reason')
}

/** En-tête envoyé par ZAP et Nuclei, à autoriser dans le pare-feu de l'application. */
export const SCAN_ID_HEADER = 'X-Scanoria-Scan'

/** Accès d'un module au dernier test. */
export interface ModuleAccess extends OnlineAccess {
  module_id: string
}

export interface OnlineScan {
  id: string
  number: number
  status: string
  verdict: 'passed' | 'failed' | 'inconclusive' | null
  mode: 'passive' | 'active' | null
  queued_at: string
  finished_at: string | null
  access: AccessState | null
  modules: ModuleAccess[]
  /** Lancé par la surveillance (T2). */
  monitored: boolean
  /** Contrôle ciblé d'une faille exploitée (T10) : jamais un test complet. */
  targeted: boolean
}

/** Compte de test d'une application (T3) ; le mot de passe n'est jamais rendu. */
export interface TestAccount {
  /** null pour qui n'est pas opérateur. */
  username: string | null
  login_path: string
  marker: string
  updated_at: string
}

/** Second compte (T6) : ses droits par rapport au premier. */
export const ACCOUNT_RIGHTS = ['lower', 'same'] as const
export type AccountRights = (typeof ACCOUNT_RIGHTS)[number]
export interface SecondAccount extends TestAccount {
  rights: AccountRights
}

export interface SeverityCounts { critical: number, high: number, medium: number, low: number, info: number }

/** Une application en ligne : cible DAST déclarée et ce que ses tests en disent. */
export interface OnlineApplication {
  id: string
  name: string
  url: string
  kind: 'permanent' | 'ephemeral'
  mode: 'passive' | 'active'
  state: string
  project_id: string | null
  project_name: string | null
  /** Dernier test terminé ; null : jamais testée. */
  last_scan: OnlineScan | null
  /** Un test est en file ou en cours. */
  running: boolean
  /**
   * Résultats encore ouverts vus par le dernier test concluant ; null tant
   * qu'aucun test n'a atteint l'application (jamais « 0 » dans ce cas).
   */
  findings: SeverityCounts | null
  /** Ce test n'a vu qu'une partie de l'application (filtrée, connexion demandée, outil bloqué ou en échec). */
  findings_partial: boolean
  /** Test dont viennent ces résultats. */
  findings_scan_id: string | null
  findings_at: string | null
}

/** T2 (1.6.2) : surveillance hebdomadaire, en lecture seule. */
export interface MonitoringSettings { enabled: boolean, hour_from: number, hour_to: number }
export const MONITOR_DEFAULTS: MonitoringSettings = { enabled: true, hour_from: 1, hour_to: 5 }

export interface Monitoring extends MonitoringSettings {
  /** Pourquoi l'application n'est pas surveillée ; null : elle l'est. */
  reason: 'ephemeral' | 'no-project' | 'target-inactive' | 'no-send' | 'disabled' | null
  /** Prochain départ au plus tôt. */
  next_at: string | null
}

export interface ChangeItem { id: string, tool: string, rule_id: string, severity: string, title: string, path: string | null }

/** Écarts d'un test avec le précédent, outil par outil. */
export interface OnlineChanges {
  scan_id: string
  introduced: ChangeItem[]
  /** Seulement pour les outils qui ont vu toute l'application. */
  gone: ChangeItem[]
  introduced_total: number
  gone_total: number
  compared: { module_id: string, previous_scan_id: string, complete: boolean }[]
  not_compared: { module_id: string, reason: 'not-reached' | 'first-test' }[]
}
