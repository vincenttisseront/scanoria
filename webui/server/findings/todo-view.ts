// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.9 : vue « À corriger ». Un résultat qui ne demande aucune action est
// masqué de la vue par défaut, compté par raison et affichable d'un clic :
// - closed : faux positif, risque accepté en cours, corrigé ;
// - annotated : annoté dans le code de la branche par défaut (nosemgrep,
//   checkov:skip…), lu dans la sortie de l'outil ;
// - awaiting-fix : vulnérabilité de dépendance sans version corrigée connue ;
//   elle revient d'elle-même dès qu'un outil annonce un correctif ;
// - minor : gravité faible ou informative (liste seulement : jamais quand on
//   filtre sur ces gravités, ni dans les compteurs de la synthèse).
// Un secret retiré du code reste à corriger tant qu'il n'est pas révoqué (F7).
// Jamais masqué tant qu'il est ouvert : un paquet malveillant, un secret, une
// vulnérabilité exploitée, un résultat critique, ni un résultat qui bloque le
// verdict de la dernière analyse qui l'a vu. Affichage seulement : le quality
// gate ne lit rien d'ici.

export const MASK_REASONS = ['closed', 'annotated', 'awaiting-fix', 'minor'] as const
export type MaskReason = typeof MASK_REASONS[number]
export const FINDING_VIEWS = ['todo', 'all', ...MASK_REASONS] as const
export type FindingView = typeof FINDING_VIEWS[number]
export type MaskedCounts = Record<MaskReason, number>

export const noMasked = (): MaskedCounts => ({ 'closed': 0, 'annotated': 0, 'awaiting-fix': 0, 'minor': 0 })

/**
 * Outils dont la sortie donne la version corrigée quand elle existe : pour les
 * autres, une liste vide veut dire « inconnu », pas « aucun correctif » (G15).
 */
const FIX_AWARE_TOOLS = ['osv-scanner', 'trivy', 'grype']

/** 0 pour « critical », 4 pour « info ». */
const severityRank = (col: string) => `array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], ${col})`

const hasFix = (a: string) => `(CASE WHEN jsonb_typeof(${a}.package->'fixed') = 'array' THEN jsonb_array_length(${a}.package->'fixed') ELSE 0 END > 0)`

/** Raisons du gate écrites une par gravité (evaluate.ts) : `severity` y est exacte. */
const PER_SEVERITY_REASONS = ['vuln', 'sast', 'iac', 'other']

/**
 * Résultat qui bloque le verdict de la dernière analyse qui l'a vu. Une raison
 * ne garde que ses 50 premiers résultats : quand elle en compte davantage, tout
 * résultat de cette analyse qui peut en faire partie est tenu pour bloquant. La
 * gravité d'une autre raison est celle du plus grave de ses résultats.
 *
 * Comme pour awaitingFixSql, les sous-requêtes ne dépendent pas de la ligne :
 * PostgreSQL les calcule une fois et les garde en table de hachage. Corrélées,
 * elles coûtaient 15 s sur 20 000 résultats. Le bool_or empêche le planificateur
 * de refaire du IN une jointure par ligne.
 */
function blockingSql(f: string): string {
  const reasons = `scans bs
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(bs.verdict_details->'reasons') = 'array' THEN bs.verdict_details->'reasons' ELSE '[]'::jsonb END) br`
  const where = `bs.verdict = 'failed' AND br->>'blocking' = 'true' AND bs.id IN (SELECT ls.last_scan_id FROM findings ls)`
  const perSeverity = PER_SEVERITY_REASONS.map(c => `'${c}'`).join(', ')
  return `((${f}.last_scan_id, ${f}.id::text) IN (SELECT bs.id, bi FROM ${reasons}
        CROSS JOIN LATERAL jsonb_array_elements_text(br->'finding_ids') bi WHERE ${where})
      OR (${f}.last_scan_id, ${f}.severity) IN (SELECT bs.id, sv FROM ${reasons}
        CROSS JOIN unnest(ARRAY['critical', 'high', 'medium', 'low', 'info']) sv
        WHERE ${where} AND jsonb_array_length(br->'finding_ids') > 0 AND (br->>'count')::int > jsonb_array_length(br->'finding_ids')
          AND CASE WHEN br->>'code' IN (${perSeverity}) THEN br->>'severity' = sv
                   ELSE ${severityRank(`br->>'severity'`)} <= ${severityRank('sv')} END))`
}

/** Aucune version corrigée connue, ni par cet outil ni par un autre pour la même vulnérabilité du même paquet. */
function awaitingFixSql(f: string): string {
  return `(${f}.tool IN (${FIX_AWARE_TOOLS.map(t => `'${t}'`).join(', ')}) AND cardinality(${f}.vuln_ids) > 0
      AND COALESCE(jsonb_typeof(${f}.package) = 'object', false) AND NOT ${hasFix(f)}
      AND NOT COALESCE((SELECT bool_or((${f}.project_id, lower(${f}.package->>'name'), v) IN (
              SELECT fx.project_id, lower(fx.package->>'name'), fv FROM findings fx CROSS JOIN LATERAL unnest(fx.vuln_ids) fv
               WHERE fx.status <> 'fixed' AND ${hasFix('fx')})) FROM unnest(${f}.vuln_ids) v), false))`
}

/**
 * Raison qui masque la ligne, NULL si elle est à corriger. Demande la jointure
 * intelJoin(f) sous l'alias « intel » ; un CASE s'arrête à la première branche
 * vraie : les sous-requêtes ne sont faites que pour les résultats ouverts.
 * minor faux : les gravités faibles et informatives restent à corriger.
 */
export function maskReasonSql(minor = true, f = 'f', intel = 'intel'): string {
  return `(CASE
    WHEN ${f}.status = 'fixed' AND COALESCE(${f}.secret_state = 'to-revoke', false) THEN NULL
    WHEN ${f}.status IN ('false-positive', 'fixed') OR (${f}.status = 'accepted' AND NOT COALESCE(${f}.status_until < current_date, false)) THEN 'closed'
    WHEN ${f}.malicious OR ${f}.secret_type IS NOT NULL OR ${f}.severity = 'critical' OR COALESCE(${intel}.exploited, false) THEN NULL
    WHEN NOT ${f}.suppressed ${minor ? `AND ${f}.severity NOT IN ('low', 'info') ` : ''}AND NOT ${awaitingFixSql(f)} THEN NULL
    WHEN ${blockingSql(f)} THEN NULL
    WHEN ${f}.suppressed THEN 'annotated'
    WHEN ${awaitingFixSql(f)} THEN 'awaiting-fix'
    ${minor ? `ELSE 'minor' ` : ''}END)`
}

/** Un filtre sur une gravité faible ou informative la demande : elle n'est plus masquée. */
export function masksMinor(severity: string[] | undefined): boolean {
  return !severity?.some(s => s === 'low' || s === 'info')
}

/** Clause de filtre d'une vue ; null : tout est gardé. */
export function viewClause(view: FindingView | undefined, severity?: string[]): string | null {
  if (view === undefined || view === 'all') return null
  if (view === 'todo') return `${maskReasonSql(masksMinor(severity))} IS NULL`
  return `${maskReasonSql()} = '${view}'`
}

/**
 * Vue par défaut d'une requête qui n'en demande pas : « À corriger », sauf si
 * elle vise un statut ou une analyse précise (résultats demandés tels quels).
 */
export function defaultView(q: { view?: FindingView, status?: string[], scan_id?: string }): FindingView {
  return q.view ?? (q.status?.length || q.scan_id ? 'all' : 'todo')
}
