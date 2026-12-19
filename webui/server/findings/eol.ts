// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
/**
 * 1.3.0 (W8) : fins de vie des composants.
 *
 * Chaque composant du SBOM d'une analyse dont le purl de base figure dans la
 * base d'endoflife.date (feed `eol`, table eol_products) est rattaché au cycle
 * le plus précis de sa version. Un cycle hors support, ou qui le sera dans
 * moins de 90 jours, devient un résultat `scanoria/eol/<produit>` de l'outil
 * synthétique `scanoria-eol` : un seul par produit et par cycle, qui cite les
 * composants concernés.
 *
 * Catégorie `vuln-management` : famille « other » du gate, qui ne bloque jamais
 * (une fin de vie n'est pas une faille). Calcul local, sans IA ni réseau.
 */
import { createHash } from 'node:crypto'
import type { Queryable } from '../utils/db'
import { basePurl } from '../sbom/ingest'
import type { ParsedFinding } from './parse'

export const EOL_MODULE = 'scanoria-eol'
export const EOL_MODULE_VERSION = '1'
export const EOL_SOON_DAYS = 90
const MAX_LISTED = 5
const DAY_MS = 86_400_000

export interface EolRelease {
  cycle: string
  label: string
  eol_from: string | null
  is_eol: boolean | null
  is_maintained: boolean | null
  lts: boolean
  latest: string | null
}

export interface EolProduct {
  product: string
  label: string
  purls: string[]
  releases: EolRelease[]
}

export interface EolComponent {
  purl: string
  ecosystem: string
  name: string
  version: string | null
  paths: string[]
}

type SyntheticFinding = ParsedFinding & { severity: string }
type IngestFn = (q: Queryable, scanId: string, findings: SyntheticFinding[]) => Promise<{ count: number, newCount: number }>

/**
 * Cycle d'une version : le plus long qui lui est égal ou la préfixe jusqu'à un
 * séparateur (« 4.2 » pour « 4.2.11 », « 17 » pour « 17.3.0 », jamais « 1 » pour
 * « 10.0 »). Un « v » initial est ignoré, la casse aussi.
 */
export function releaseFor(releases: EolRelease[], version: string | null): EolRelease | null {
  if (!version) return null
  const v = version.trim().replace(/^v(?=\d)/i, '').toLowerCase()
  if (!v) return null
  let best: EolRelease | null = null
  for (const r of releases) {
    const c = r.cycle.trim().replace(/^v(?=\d)/i, '').toLowerCase()
    if (!c) continue
    const match = v === c || (v.startsWith(c) && /^[.+-]/.test(v.slice(c.length)))
    if (match && (!best || c.length > best.cycle.trim().replace(/^v(?=\d)/i, '').length)) best = r
  }
  return best
}

export type EolState = 'eol' | 'soon'

/**
 * État d'un cycle à une date (jour UTC « AAAA-MM-JJ ») : hors support si la
 * source le dit ou si la date de fin est passée, bientôt si elle tombe dans
 * les 90 jours, sinon rien. Une date de fin absente ne vaut jamais « hors support ».
 */
export function eolState(r: EolRelease, today: string): { state: EolState, days: number | null } | null {
  const end = r.eol_from ? Date.parse(`${r.eol_from}T00:00:00Z`) : Number.NaN
  const now = Date.parse(`${today}T00:00:00Z`)
  const days = Number.isFinite(end) && Number.isFinite(now) ? Math.round((end - now) / DAY_MS) : null
  if (r.is_eol === true || (days !== null && days <= 0)) return { state: 'eol', days }
  if (days !== null && days <= EOL_SOON_DAYS) return { state: 'soon', days }
  return null
}

const fingerprintOf = (product: string, cycle: string) =>
  createHash('sha256').update(`scanoria-eol\u0000${product}\u0000${cycle}`).digest('hex')

const clip = (s: string, max: number) => (s.length > max ? `${s.slice(0, max - 1)}…` : s)

/** Résultats de fin de vie pour un SBOM ; pur, testé sans base. */
export function buildEolFindings(products: EolProduct[], components: EolComponent[], today: string): SyntheticFinding[] {
  const byPurl = new Map<string, EolProduct>()
  for (const p of [...products].sort((a, b) => a.product.localeCompare(b.product))) {
    for (const purl of p.purls) if (!byPurl.has(purl)) byPurl.set(purl, p)
  }
  const groups = new Map<string, { product: EolProduct, release: EolRelease, state: EolState, days: number | null, components: EolComponent[] }>()
  for (const c of components) {
    const base = basePurl(c.purl)
    const product = base ? byPurl.get(base) : undefined
    if (!product) continue
    const release = releaseFor(product.releases, c.version)
    if (!release) continue
    const st = eolState(release, today)
    if (!st) continue
    const key = `${product.product}\u0000${release.cycle}`
    const g = groups.get(key)
    if (g) g.components.push(c)
    else groups.set(key, { product, release, ...st, components: [c] })
  }
  const out: SyntheticFinding[] = []
  for (const g of [...groups.values()].sort((a, b) => a.product.product.localeCompare(b.product.product) || a.release.cycle.localeCompare(b.release.cycle))) {
    const comps = g.components.sort((a, b) => a.name.localeCompare(b.name) || (a.version ?? '').localeCompare(b.version ?? '') || a.purl.localeCompare(b.purl))
    const first = comps[0]!
    const label = `${g.product.label} ${g.release.cycle}`
    const when = g.release.eol_from
      ? (g.state === 'eol' ? `reached end of support on ${g.release.eol_from}` : `reaches end of support on ${g.release.eol_from} (in ${g.days} days)`)
      : 'is no longer supported'
    const listed = comps.slice(0, MAX_LISTED).map(c => `${c.name}@${c.version ?? '?'}`).join(', ')
    const more = comps.length > MAX_LISTED ? ` and ${comps.length - MAX_LISTED} more` : ''
    const latest = g.release.latest ? ` Latest release of this cycle: ${g.release.latest}.` : ''
    const path = comps.flatMap(c => c.paths).find(Boolean) ?? null
    out.push({
      fingerprint: fingerprintOf(g.product.product, g.release.cycle),
      tool: EOL_MODULE,
      ruleId: `scanoria/eol/${g.product.product}`,
      category: 'vuln-management',
      nativeSeverity: g.state === 'eol' ? 'end-of-life' : 'end-of-life-soon',
      severity: g.state === 'eol' ? 'medium' : 'low',
      title: clip(g.state === 'eol' ? `End of life: ${label}` : `End of life soon: ${label}`, 500),
      message: clip(`${label} ${when}: no more security fixes from upstream. Used by ${listed}${more}. Move to a supported cycle.${latest} Source: endoflife.date.`, 4000),
      path,
      startLine: null,
      endLine: null,
      snippet: null,
      cwe: ['CWE-1104'],
      vulnIds: [],
      package: { ecosystem: first.ecosystem, name: first.name, version: first.version, fixed: [] },
      malicious: false,
      secretType: null,
      historical: false,
      originCommit: null,
    })
  }
  return out
}

/**
 * Enregistre les fins de vie d'une analyse, avant le calcul de « nouveau » et
 * de « corrigé » (contrat 5). Le module synthétique n'est inscrit dans
 * scan_modules que si la base eol et un SBOM existent : sans eux, rien n'est
 * déclaré corrigé faute d'avoir été regardé.
 */
export async function recordEolFindings(q: Queryable, scanId: string, ingest: IngestFn, now = new Date()): Promise<number | null> {
  const s = await q.query<{ project_id: string, trigger: string, source: string }>(
    `SELECT project_id, trigger, (CASE WHEN trigger = 'recorrelate' THEN sbom_source ELSE id END)::text AS source
       FROM scans WHERE id = $1`, [scanId])
  const scan = s.rows[0]
  if (!scan || scan.trigger === 'trial' || scan.trigger === 'external' || !scan.source) return null
  const comps = await q.query<EolComponent>(
    `SELECT purl, ecosystem, name, version, paths FROM sbom_components
      WHERE scan_id = $1 AND project_id = $2 AND version IS NOT NULL`, [scan.source, scan.project_id])
  if (!comps.rows.length) return null
  const any = await q.query('SELECT 1 FROM eol_products LIMIT 1')
  if (!any.rowCount) return null
  const bases = [...new Set(comps.rows.map(c => basePurl(c.purl)).filter((p): p is string => p !== null))]
  const products = await q.query<EolProduct>(
    'SELECT product, label, purls, releases FROM eol_products WHERE purls && $1::text[]', [bases])
  const findings = buildEolFindings(products.rows, comps.rows, now.toISOString().slice(0, 10))
  const res = await ingest(q, scanId, findings)
  const st = await q.query<{ updated: string | null }>(
    `SELECT COALESCE(value->>'source_updated_at', value->>'imported_at') AS updated
       FROM appliance_settings WHERE key = 'intel.import_eol'`)
  const updated = st.rows[0]?.updated ?? null
  await q.query(
    `INSERT INTO scan_modules (scan_id, module_id, module_version, feeds, status, results_count, attempts, started_at, finished_at, duration_ms)
     VALUES ($1, $2, $3, $4::jsonb, 'ok', $5, 1, $6, $6, 0)
     ON CONFLICT (scan_id, module_id) DO UPDATE SET status = 'ok', results_count = EXCLUDED.results_count,
       feeds = EXCLUDED.feeds, finished_at = EXCLUDED.finished_at`,
    [scanId, EOL_MODULE, EOL_MODULE_VERSION, JSON.stringify(updated ? [{ id: 'eol', version: null, updated_at: updated }] : []), res.count, now])
  return res.count
}
