// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.4.9 : vue « À corriger ». Un résultat qui ne demande aucune action est
// masqué de la vue par défaut, compté par raison et affichable d'un clic :
// - closed : faux positif, risque accepté en cours, corrigé ;
// - annotated : annoté dans le code de la branche par défaut (nosemgrep,
//   checkov:skip…), lu dans la sortie de l'outil ;
// - not-applicable (1.4.19) : la règle ne s'applique pas à cette ligne, d'après
//   les sources relues par le runner (boucle locale, capacités réduites…) ;
// - awaiting-fix : vulnérabilité de dépendance sans version corrigée connue ;
//   elle revient d'elle-même dès qu'un outil annonce un correctif ;
// - already-fixed (1.4.11) : avis qu'OSV-Scanner est seul à signaler alors que la
//   version installée contient déjà son correctif (plage d'avis mal bornée) ;
// - minor : gravité faible ou informative (liste seulement : jamais quand on
//   filtre sur ces gravités, ni dans les compteurs de la synthèse) ;
// - practice (1.4.11) : qualité du code et bonnes pratiques d'infrastructure sans
//   faille (liste seulement, comme minor ; jamais quand on filtre sur « qualité »).
// - to-revoke (1.4.19) : secret retiré du code, à révoquer (F7) : rien à corriger
//   dans le code ; affiché quand on filtre sur les secrets ;
// - demoted (1.5.0) : règle d'outil mise de côté par une personne parce qu'elle se
//   trompe trop souvent ici (rule-reliability.ts), avec un motif et une date de fin.
// - dev-only (1.6.4) : vulnérabilité d'une dépendance qui ne sert qu'au
//   développement, d'après les verrous et les images du dépôt (scope.ts ; liste
//   seulement : jamais quand on filtre sur la portée).
// Jamais masqué tant qu'il est ouvert : un paquet malveillant, un secret, une
// vulnérabilité exploitée, un résultat critique, un défaut constaté aussi sur
// l'application en ligne (1.6.14, proofs.ts), ni un résultat qui bloque le
// verdict de la dernière analyse qui l'a vu. Affichage seulement : le quality
// gate ne lit rien d'ici.

import { provenSql } from './proofs'

export const MASK_REASONS = ['closed', 'to-revoke', 'annotated', 'not-applicable', 'demoted', 'already-fixed', 'awaiting-fix', 'dev-only', 'minor', 'practice'] as const
export type MaskReason = typeof MASK_REASONS[number]
export const FINDING_VIEWS = ['todo', 'all', ...MASK_REASONS] as const
export type FindingView = typeof FINDING_VIEWS[number]
export type MaskedCounts = Record<MaskReason, number>

export const noMasked = (): MaskedCounts => ({ 'closed': 0, 'to-revoke': 0, 'annotated': 0, 'not-applicable': 0, 'demoted': 0, 'already-fixed': 0, 'awaiting-fix': 0, 'dev-only': 0, 'minor': 0, 'practice': 0 })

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
export function blockingSql(f: string): string {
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
 * 1.4.11 : l'avis donne une version corrigée de la même branche majeure, déjà
 * atteinte par la version installée, et aucune plus récente dans cette branche.
 * OSV-Scanner l'écrit quand une plage de l'avis n'a pas de fin (« introduit en
 * 3.0.0 », jamais fermée). Retenu seulement si Trivy ou Grype a tourné dans la
 * même analyse et qu'aucun autre outil ne signale la faille. Versions
 * numériques simples seulement, jamais la branche 0.x : dans le doute, affiché.
 */
function alreadyFixedSql(f: string): string {
  const num = (v: string) => `(CASE WHEN ${v} ~ '^[1-9][0-9]{0,8}([.][0-9]{1,9}){1,3}$' THEN string_to_array(${v}, '.')::bigint[] END)`
  const installed = num(`(${f}.package->>'version')`)
  return `(${f}.tool = 'osv-scanner' AND ${hasFix(f)}
      AND COALESCE((SELECT bool_and(x.v <= ${installed}) FROM (
            SELECT ${num('e')} AS v, split_part(e, '.', 1) AS major FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(${f}.package->'fixed') = 'array' THEN ${f}.package->'fixed' ELSE '[]'::jsonb END) e) x
          WHERE x.major = split_part(${f}.package->>'version', '.', 1)), false)
      AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(${f}.package->'fixed') = 'array' THEN ${f}.package->'fixed' ELSE '[]'::jsonb END) e WHERE ${num('e')} IS NULL)
      AND COALESCE(${f}.last_scan_id IN (SELECT sm.scan_id FROM scan_modules sm WHERE sm.module_id IN ('trivy', 'grype') AND sm.status = 'ok'), false)
      AND ${f}.correlation_key IS NOT NULL
      AND NOT COALESCE((${f}.project_id, ${f}.correlation_key) IN (
            SELECT fo.project_id, fo.correlation_key FROM findings fo
             WHERE fo.tool <> 'osv-scanner' AND fo.status <> 'fixed' AND fo.correlation_key IS NOT NULL AND cardinality(fo.vuln_ids) > 0), false))`
}

/**
 * 1.4.11 : règles d'infrastructure qui signalent une bonne pratique absente, pas
 * une faille : versions de paquets système ou npm non figées, HEALTHCHECK absent,
 * bloc Ansible sans « rescue », port inférieur à 1024 publié. Liste courte et
 * relue : une règle absente d'ici reste affichée.
 */
export const PRACTICE_RULES: Record<string, readonly string[]> = {
  checkov: ['CKV2_ANSIBLE_3', 'CKV_DOCKER_2',
    // 1.6.20 : lancement manuel d'un workflow avec des paramètres (exigence de provenance, pas une faille).
    'CKV_GHA_7'],
  // 1.6.20 : « cd » au lieu de WORKDIR dans une instruction RUN, question de style.
  trivy: ['DS-0013'],
  kics: ['965a08d7-ef86-4f14-8792-4a3b2098937e', 'e36d8880-3f78-4546-b9a1-12f0745ca0d5', 'bc2908f3-f73c-40a9-8793-c1b7d5544f79',
    // 1.4.19 : healthcheck absent ou désactivé d'un service Compose, version d'un paquet apk non figée.
    '698ed579-b239-4f8f-a388-baa4bcb13ef8', 'd3499f6d-1651-41bb-a9a7-de925fea487b'],
}

/**
 * Règle de qualité d'un module de l'appliance. Un document externe sans catégorie
 * connue est rangé en « qualité » par défaut, et une règle rattachée à un CWE peut
 * décrire une faille : ni l'un ni l'autre n'est écarté.
 */
export function plainQualitySql(f: string): string {
  return `(${f}.category = 'quality' AND ${f}.origin = 'module' AND cardinality(${f}.cwe) = 0)`
}

function practiceSql(f: string): string {
  const rules = Object.entries(PRACTICE_RULES).map(([tool, ids]) => `(${f}.tool = '${tool}' AND ${f}.rule_id IN (${ids.map(r => `'${r}'`).join(', ')}))`)
  return `(${plainQualitySql(f)} OR ${rules.join(' OR ')})`
}

/** Catégories dont l'identifiant de règle est une vulnérabilité, pas une règle (Q9). */
export const PER_TOOL_ONLY = `('sca', 'container', 'sbom')`

/** 1.5.0 (Q9) : règle mise de côté, pour ce projet ou pour toute l'appliance (sous-requêtes non corrélées, voir blockingSql). */
function demotedSql(f: string): string {
  const active = 'd.revoked_at IS NULL AND d.expires_on >= current_date'
  return `(${f}.category NOT IN ${PER_TOOL_ONLY} AND (COALESCE((${f}.tool, ${f}.rule_id) IN (SELECT d.tool, d.rule_id FROM rule_demotions d WHERE d.project_id IS NULL AND ${active}), false)
      OR COALESCE((${f}.project_id, ${f}.tool, ${f}.rule_id) IN (SELECT d.project_id, d.tool, d.rule_id FROM rule_demotions d WHERE d.project_id IS NOT NULL AND ${active}), false)))`
}

interface ViewFilter { severity?: string[], category?: string, secret?: boolean, scope?: string }
/** Raisons propres à la liste, que certains filtres ou la synthèse n'appliquent pas. */
export interface ListReasons { minor: boolean, practice: boolean, toRevoke: boolean, devOnly: boolean }
/** Synthèse, tendance : tout ce qui est ouvert reste compté, sauf annoté, sans objet, déjà corrigé ou sans correctif. */
export const COUNTERS: ListReasons = { minor: false, practice: false, toRevoke: true, devOnly: false }

const LIST_DEFAULTS: ListReasons = { minor: true, practice: true, toRevoke: true, devOnly: true }

/** Résultats ouverts jamais masqués, avec blockingSql. */
export function neverMaskedSql(f = 'f', intel = 'intel'): string {
  return `(${f}.malicious OR ${f}.secret_type IS NOT NULL OR ${f}.severity = 'critical' OR COALESCE(${intel}.exploited, false) OR ${provenSql(f)})`
}

/**
 * Raison qui masque la ligne, NULL si elle est à corriger. Demande la jointure
 * intelJoin(f) sous l'alias « intel » ; un CASE s'arrête à la première branche
 * vraie.
 */
export function maskReasonSql(list: ListReasons = LIST_DEFAULTS, f = 'f', intel = 'intel'): string {
  return `(CASE
    WHEN ${f}.status = 'fixed' AND COALESCE(${f}.secret_state = 'to-revoke', false) THEN ${list.toRevoke ? `'to-revoke'` : 'NULL'}
    WHEN ${f}.status IN ('false-positive', 'fixed') OR (${f}.status = 'accepted' AND NOT COALESCE(${f}.status_until < current_date, false)) THEN 'closed'
    WHEN ${neverMaskedSql(f, intel)} THEN NULL
    WHEN ${blockingSql(f)} THEN NULL
    WHEN ${f}.suppressed THEN 'annotated'
    WHEN ${f}.not_applicable IS NOT NULL THEN 'not-applicable'
    WHEN ${demotedSql(f)} THEN 'demoted'
    WHEN ${alreadyFixedSql(f)} THEN 'already-fixed'
    WHEN ${awaitingFixSql(f)} THEN 'awaiting-fix'
    ${list.devOnly ? `WHEN ${f}.category IN ('sca', 'sbom') AND COALESCE(${f}.scope->>'scope' = 'development', false) THEN 'dev-only' ` : ''}
    ${list.minor ? `WHEN ${f}.severity IN ('low', 'info') THEN 'minor' ` : ''}
    ${list.practice ? `WHEN ${practiceSql(f)} THEN 'practice' ` : ''}END)`
}

/** Un filtre sur une gravité faible ou informative, sur la qualité ou sur les secrets demande ces résultats : ils ne sont plus masqués. */
export function listReasons(filter: ViewFilter): ListReasons {
  const low = !!filter.severity?.some(s => s === 'low' || s === 'info')
  return { minor: !low, practice: !low && filter.category !== 'quality', toRevoke: !filter.secret && filter.category !== 'secrets', devOnly: !filter.scope }
}

/** Clause de filtre d'une vue ; null : tout est gardé. */
export function viewClause(view: FindingView | undefined, filter: ViewFilter = {}): string | null {
  if (view === undefined || view === 'all') return null
  if (view === 'todo') return `${maskReasonSql(listReasons(filter))} IS NULL`
  return `${maskReasonSql()} = '${view}'`
}

/**
 * Vue par défaut d'une requête qui n'en demande pas : « À corriger », sauf si
 * elle vise un statut ou une analyse précise (résultats demandés tels quels).
 */
export function defaultView(q: { view?: FindingView, status?: string[], scan_id?: string }): FindingView {
  return q.view ?? (q.status?.length || q.scan_id ? 'all' : 'todo')
}
