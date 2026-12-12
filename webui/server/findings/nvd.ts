// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
/**
 * 1.3.3 (W3, W16) : vulnérabilités du NVD par CPE.
 *
 * Les composants « generic » du SBOM (binaires, produits embarqués que Syft
 * reconnaît sans écosystème suivi par OSV, Trivy ou Grype) et les produits
 * déclarés du projet (W16) sont comparés aux critères CPE vulnérables du NVD
 * (feed nvd-cpe, table nvd_cpe_matches) : même éditeur et même produit, puis
 * version exacte ou dans la plage. Chaque correspondance devient un résultat
 * de l'outil synthétique `scanoria-nvd` (règle = la CVE), un par CVE et par
 * composant ; il est recoupé (F16) avec le même avis vu par un autre outil.
 *
 * Une correspondance par CPE reste une supposition (les CPE de Syft sont
 * devinés) : le résultat est informatif dans le verdict tant qu'une personne
 * ne l'a pas confirmé (raison « cpe-match », gates/evaluate.ts). Sans version
 * connue, rien n'est créé. Calcul local, sans IA ni réseau.
 */
import { createHash } from 'node:crypto'
import type { Queryable } from '../utils/db'
import { compareVersions } from '../sbom/versions'
import { cpeKeys } from '../sbom/cpe'
import type { ParsedFinding } from './parse'
import { mergeCoverageGaps } from './coverage'
import { SEVERITY_RANK } from '#shared/analysis'

export const NVD_MODULE = 'scanoria-nvd'
export const NVD_MODULE_VERSION = '1'
/** Résultats au plus par analyse (un composant « generic » très ancien peut cumuler des centaines de CVE). */
export const MAX_NVD_FINDINGS = 2000
export interface CpeMatch {
  vuln_id: string
  vendor: string
  product: string
  version: string | null
  start_incl: string | null
  start_excl: string | null
  end_incl: string | null
  end_excl: string | null
  /** Critères du produit tronqués par le helper : version non vérifiable. */
  unknown?: boolean
  cvss: number | null
}

const norm = (v: string) => v.trim().replace(/^v(?=\d)/i, '').toLowerCase()

/**
 * La version d'un composant satisfait-elle un critère CPE (version exacte,
 * plage, ou toutes versions) ? Un critère « unknown » (liste tronquée) compte :
 * « inconnu » n'est jamais « non touché » (G15), la correspondance le dit.
 */
export function versionMatches(m: Pick<CpeMatch, 'version' | 'start_incl' | 'start_excl' | 'end_incl' | 'end_excl' | 'unknown'>, version: string | null): boolean {
  if (!version) return false
  if (m.unknown) return true
  if (m.version) return norm(version) === norm(m.version)
  if (m.start_incl && compareVersions(version, m.start_incl) < 0) return false
  if (m.start_excl && compareVersions(version, m.start_excl) <= 0) return false
  if (m.end_incl && compareVersions(version, m.end_incl) > 0) return false
  if (m.end_excl && compareVersions(version, m.end_excl) >= 0) return false
  return true
}

/** Gravité d'après la note CVSS du NVD ; inconnue : medium (jamais « aucune »). */
export function severityOf(cvss: number | null): 'critical' | 'high' | 'medium' | 'low' | 'info' {
  if (cvss === null) return 'medium'
  if (cvss >= 9) return 'critical'
  if (cvss >= 7) return 'high'
  if (cvss >= 4) return 'medium'
  return cvss > 0 ? 'low' : 'info'
}

/** Un élément à comparer : composant du SBOM ou produit déclaré. */
export interface NvdSubject {
  kind: 'component' | 'product'
  ecosystem: string
  name: string
  version: string | null
  /** Éditeur et produit au format CPE (minuscules). */
  keys: { vendor: string, product: string }[]
  path: string | null
  label: string
}

type SyntheticFinding = ParsedFinding & { severity: string }
type IngestFn = (q: Queryable, scanId: string, findings: SyntheticFinding[]) => Promise<{ count: number, newCount: number }>

const fingerprintOf = (cve: string, s: NvdSubject) =>
  createHash('sha256').update(`scanoria-nvd\u0000${cve}\u0000${s.kind}\u0000${s.ecosystem}\u0000${s.name.toLowerCase()}\u0000${s.version ?? ''}`).digest('hex')

/** Résultats d'une analyse ; pur, testé sans base. stats.total : correspondances avant la limite. */
export function buildNvdFindings(subjects: NvdSubject[], matches: CpeMatch[], stats?: { total: number }): SyntheticFinding[] {
  const byKey = new Map<string, CpeMatch[]>()
  for (const m of matches) {
    const k = `${m.vendor}\u0000${m.product}`
    const list = byKey.get(k)
    if (list) list.push(m)
    else byKey.set(k, [m])
  }
  const found = new Map<string, { subject: NvdSubject, cve: string, cvss: number | null, cpe: string, unknown: boolean }>()
  for (const s of subjects) {
    for (const k of s.keys) {
      for (const m of byKey.get(`${k.vendor}\u0000${k.product}`) ?? []) {
        if (!versionMatches(m, s.version)) continue
        const id = `${m.vuln_id}\u0000${s.kind}\u0000${s.ecosystem}\u0000${s.name}\u0000${s.version}`
        const prev = found.get(id)
        // Un critère vérifié l'emporte sur un critère tronqué de la même CVE.
        if (!prev || (prev.unknown && !m.unknown)) found.set(id, { subject: s, cve: m.vuln_id, cvss: m.cvss, cpe: `${k.vendor}:${k.product}`, unknown: !!m.unknown })
      }
    }
  }
  if (stats) stats.total = found.size
  const out: SyntheticFinding[] = []
  // Ordre stable (G11), les plus graves d'abord : la limite écarte les moins graves.
  const sorted = [...found.values()].sort((a, b) => SEVERITY_RANK[severityOf(b.cvss)] - SEVERITY_RANK[severityOf(a.cvss)]
    || a.cve.localeCompare(b.cve, 'en') || a.subject.name.localeCompare(b.subject.name, 'en') || a.subject.kind.localeCompare(b.subject.kind, 'en'))
  for (const f of sorted.slice(0, MAX_NVD_FINDINGS)) {
    const s = f.subject
    const what = s.kind === 'product' ? `declared product ${s.label} ${s.version}` : `${s.name}@${s.version}`
    const how = f.unknown
      ? `is named in ${f.cve} in the NVD (CPE ${f.cpe}), whose list of vulnerable versions is too long to be kept: the version could not be checked.`
      : `matches the vulnerable CPE ${f.cpe} of ${f.cve} in the NVD.`
    out.push({
      fingerprint: fingerprintOf(f.cve, s),
      tool: NVD_MODULE,
      ruleId: f.cve,
      category: 'sca',
      nativeSeverity: f.cvss === null ? 'unscored' : `cvss:${f.cvss}`,
      severity: severityOf(f.cvss),
      title: `${f.cve} in ${s.kind === 'product' ? s.label : s.name} ${s.version}`.slice(0, 500),
      message: `${what} ${how} A CPE match is an estimate: confirm it before it counts in the quality gate. Source: NVD.`.slice(0, 4000),
      path: s.path,
      startLine: null,
      endLine: null,
      snippet: null,
      cwe: [],
      vulnIds: [f.cve],
      package: { ecosystem: s.ecosystem, name: s.name, version: s.version, fixed: [] },
      malicious: false,
      secretType: null,
      historical: false,
      originCommit: null,
    })
  }
  return out
}

/**
 * Enregistre les correspondances NVD d'une analyse, avant le calcul de
 * « nouveau » et de « corrigé » (contrat 5), comme les fins de vie (eol.ts).
 * Le module synthétique n'est inscrit dans scan_modules que si la base NVD et
 * quelque chose à comparer existent : sans eux, rien n'est déclaré corrigé.
 */
export async function recordNvdFindings(q: Queryable, scanId: string, ingest: IngestFn, now = new Date()): Promise<number | null> {
  const s = await q.query<{ project_id: string, trigger: string, source: string }>(
    `SELECT project_id, trigger, (CASE WHEN trigger = 'recorrelate' THEN sbom_source ELSE id END)::text AS source
       FROM scans WHERE id = $1`, [scanId])
  const scan = s.rows[0]
  if (!scan || scan.trigger === 'trial' || scan.trigger === 'external' || !scan.source) return null
  const any = await q.query('SELECT 1 FROM nvd_cves LIMIT 1')
  if (!any.rowCount) return null
  const comps = await q.query<{ ecosystem: string, name: string, version: string | null, cpes: string[], paths: string[] }>(
    `SELECT ecosystem, name, version, cpes, paths FROM sbom_components
      WHERE scan_id = $1 AND project_id = $2 AND ecosystem = 'generic' AND cardinality(cpes) > 0 AND version IS NOT NULL`,
    [scan.source, scan.project_id])
  const products = await q.query<{ vendor: string, product: string, version: string, label: string }>(
    `SELECT vendor, product, version, label FROM declared_products
      WHERE project_id = $1 AND version IS NOT NULL ORDER BY vendor, product`, [scan.project_id])
  const subjects: NvdSubject[] = [
    ...comps.rows.map(c => ({ kind: 'component' as const, ecosystem: c.ecosystem, name: c.name, version: c.version, keys: cpeKeys(c.cpes), path: c.paths[0] ?? null, label: c.name })),
    ...products.rows.map(p => ({ kind: 'product' as const, ecosystem: 'product', name: `${p.vendor}/${p.product}`, version: p.version, keys: [{ vendor: p.vendor, product: p.product }], path: null, label: p.label })),
  ].filter(x => x.keys.length)
  if (!subjects.length) return null
  const keys = subjects.flatMap(x => x.keys)
  const matches = await q.query<CpeMatch>(
    `SELECT m.vuln_id, m.vendor, m.product, m.version, m.start_incl, m.start_excl, m.end_incl, m.end_excl, m.unknown,
            round(c.cvss::numeric, 1)::float8 AS cvss
       FROM nvd_cpe_matches m JOIN nvd_cves c ON c.vuln_id = m.vuln_id
       JOIN unnest($1::text[], $2::text[]) AS k(vendor, product) ON k.vendor = m.vendor AND k.product = m.product`,
    [keys.map(k => k.vendor), keys.map(k => k.product)])
  const stats = { total: 0 }
  const findings = buildNvdFindings(subjects, matches.rows, stats)
  const res = await ingest(q, scanId, findings)
  // Limite atteinte : signalée dans la couverture (G15), jamais tue.
  await mergeCoverageGaps(q, scanId, stats.total > MAX_NVD_FINDINGS ? [{ kind: 'output-truncated', module: NVD_MODULE }] : [], ['output-truncated'], NVD_MODULE)
  const st = await q.query<{ updated: string | null }>(
    `SELECT COALESCE(value->>'source_updated_at', value->>'imported_at') AS updated
       FROM appliance_settings WHERE key = 'intel.import_nvd_cpe'`)
  const updated = st.rows[0]?.updated ?? null
  await q.query(
    `INSERT INTO scan_modules (scan_id, module_id, module_version, feeds, status, results_count, attempts, started_at, finished_at, duration_ms)
     VALUES ($1, $2, $3, $4::jsonb, 'ok', $5, 1, $6, $6, 0)
     ON CONFLICT (scan_id, module_id) DO UPDATE SET status = 'ok', results_count = EXCLUDED.results_count,
       feeds = EXCLUDED.feeds, finished_at = EXCLUDED.finished_at`,
    [scanId, NVD_MODULE, NVD_MODULE_VERSION, JSON.stringify(updated ? [{ id: 'nvd-cpe', version: null, updated_at: updated }] : []), res.count, now])
  return res.count
}
