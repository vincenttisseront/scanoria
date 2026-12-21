// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.2 (W12) : page « Veille ». Un fil unique des avis qui touchent nos
// projets, dédupliqués par alias (CVE, GHSA, EUVD, OSV…) : un avis vu par
// Trivy sous son CVE et par OSV-Scanner sous son GHSA n'apparaît qu'une fois,
// avec pour chaque avis « pourquoi vous êtes concerné » : composants et
// versions, projets, chemin d'attaque P2, responsables (CODEOWNERS).
// Lecture seule, calculé sans IA à partir des résultats ouverts.

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { ownerAliases } from '../findings/owners'
import { alertReasons, groupByAliases, type AlertReason } from '#shared/veille'
import { HIGH_RISK_SQL, OPEN_VULN_SQL, findingEcosystem, findingIds, loadWatches, veilleColumns, veilleFrom, watchedBy, type VeilleFindingRow } from './findings'

/** Résultats lus au plus pour un fil (au-delà, le fil est marqué partiel). */
export const MAX_FEED_FINDINGS = 5000
const MAX_COMPONENTS = 10
const MAX_PROJECTS = 20

export const VeilleQuery = z.strictObject({
  days: z.coerce.number().int().refine(d => [7, 30, 90, 365].includes(d)).default(30),
  risk: z.enum(['all', 'high']).default('all'),
  mine: z.enum(['true', 'false']).default('false').transform(v => v === 'true'),
  project_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i).optional(),
  q: z.string().trim().min(2).max(100).optional(),
  sort: z.enum(['recent', 'risk']).default('recent'),
  limit: z.coerce.number().int().min(1).max(500).default(100),
})
export type VeilleQuery = z.infer<typeof VeilleQuery>

export interface VeilleAdvisory {
  /** Nom canonique (CVE d'abord) et tous les alias connus. */
  key: string
  ids: string[]
  title: string
  severity: string
  /** W13 : raisons de haut risque (vide : avis ordinaire). */
  risk: AlertReason[]
  kev: boolean
  maturity: number | null
  epss: number | null
  threat: number | null
  /** Retiré de la base OSV (W15) pour tous ses résultats. */
  withdrawn: boolean
  attack_path: boolean
  /** 1.3.3 (W5) : références CERT-FR (avis AVI, alertes ALE) ; affichage seulement, jamais un alias de regroupement. */
  certfr: string[]
  /** 1.3.4 (W6) : avis CSAF des éditeurs (les plus récents, 5 au plus) ; affichage seulement. */
  csaf: { publisher: string, id: string, url: string }[]
  /** Résultats dont le paquet est déclaré « non affecté » par son éditeur (information, jamais un tri). */
  vendor_not_affected: number
  /** Touche les fichiers de la personne (CODEOWNERS) ou un composant qu'elle suit (W17). */
  mine: boolean
  findings: number
  first_seen_at: string
  activity_at: string
  alerted_at: string | null
  components: { ecosystem: string | null, name: string, version: string | null, fixed: string[] }[]
  projects: { id: string, slug: string, name: string, findings: number, attack_path: boolean, owners: string[] }[]
}

export interface VeilleFeed {
  generated_at: string
  days: number
  total: number
  /** Plus de résultats ouverts que le fil n'en lit : les plus récents sont gardés. */
  truncated: boolean
  items: VeilleAdvisory[]
}

const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')
const maxOf = (vals: (number | null)[]) => vals.reduce<number | null>((a, v) => (v === null ? a : a === null ? v : Math.max(a, v)), null)

/** W12 : fil des avis pour une personne (ses fichiers et ses composants suivis servent au filtre « les miens »). */
export async function veilleFeed(db: Queryable, user: { id: number }, q: VeilleQuery): Promise<VeilleFeed> {
  const aliases = await ownerAliases(db, user.id)
  const watches = await loadWatches(db, user.id)
  const params: unknown[] = [user.id, aliases, q.days]
  const where = [OPEN_VULN_SQL]
  const add = (sql: string, v: unknown) => {
    params.push(v)
    where.push(sql.replace('$X', `$${params.length}`))
  }
  if (q.project_id) add('f.project_id = $X::uuid', q.project_id)
  if (q.risk === 'high') where.push(HIGH_RISK_SQL)
  // Recherche sur les identifiants du résultat et les alias connus de la veille (lien d'une alerte : ?q=<avis>).
  let search = ''
  if (q.q) {
    params.push(`%${q.q.replace(/[\\%_]/g, m => `\\${m}`)}%`)
    const n = `$${params.length}`
    search = ` AND (array_to_string(x.vuln_ids || x.aliases || x.certfr, ' ') ILIKE ${n} OR x.package->>'name' ILIKE ${n} OR x.title ILIKE ${n}
      OR EXISTS (SELECT 1 FROM jsonb_array_elements(x.csaf) AS c WHERE c->>'id' ILIKE ${n} OR c->>'publisher' ILIKE ${n}))`
  }
  // « Ce qui me touche » avant la limite : responsable (CODEOWNERS) ou nom suivi ; l'écosystème d'un suivi est vérifié ensuite.
  let mine = ''
  if (q.mine) {
    params.push(watches.filter(w => w.kind === 'component').map(w => w.name), watches.filter(w => w.kind === 'vendor').map(w => w.name))
    const [names, vendors] = [`$${params.length - 1}`, `$${params.length}`]
    const n = `lower(replace(x.package->>'name', ':', '/'))`
    mine = ` AND (x.owned OR ${n} = ANY (${names}::text[]) OR EXISTS (SELECT 1 FROM unnest(${vendors}::text[]) v WHERE starts_with(${n}, v || '/')))`
  }
  // nosemgrep: scanoria-js-sql-concat -- fragments internes, valeurs liées ($n), revu en 1.4.6
  const r = await db.query<VeilleFindingRow>(
    `SELECT * FROM (SELECT ${veilleColumns()} ${veilleFrom()} WHERE ${where.join(' AND ')}) x
      WHERE x.activity_at >= now() - make_interval(days => $3)${search}${mine}
      ORDER BY x.activity_at DESC, x.id LIMIT ${MAX_FEED_FINDINGS + 1}`, params)
  const truncated = r.rows.length > MAX_FEED_FINDINGS
  let rows = r.rows.slice(0, MAX_FEED_FINDINGS)
  const mineOf = (f: VeilleFindingRow) => f.owned || watchedBy(f, watches)
  if (q.mine) rows = rows.filter(mineOf)
  const alerts = await alertTimes(db, rows.map(f => f.id))
  const groups = groupByAliases(rows, findingIds)
  const items = groups.map(g => advisoryOf(g.key, g.ids, g.items, mineOf, alerts))
  items.sort(q.sort === 'risk'
    ? (a, b) => b.risk.length - a.risk.length || (b.threat ?? -1) - (a.threat ?? -1) || b.activity_at.localeCompare(a.activity_at) || a.key.localeCompare(b.key)
    : (a, b) => b.activity_at.localeCompare(a.activity_at) || a.key.localeCompare(b.key))
  return { generated_at: iso(new Date()), days: q.days, total: items.length, truncated, items: items.slice(0, q.limit) }
}

async function alertTimes(db: Queryable, ids: string[]): Promise<Map<string, Date>> {
  if (!ids.length) return new Map()
  const r = await db.query<{ finding_id: string, alerted_at: Date }>(
    `SELECT finding_id::text, alerted_at FROM veille_alerts WHERE finding_id = ANY ($1::uuid[]) AND NOT baseline`, [ids])
  return new Map(r.rows.map(x => [x.finding_id, x.alerted_at]))
}

/** Publications CERT-FR de toutes les lignes, les plus récemment révisées d'abord (5 au plus). */
function latestCertfr(rows: VeilleFindingRow[]): string[] {
  const at = new Map<string, string>()
  for (const f of rows) {
    (f.certfr ?? []).forEach((ref, i) => {
      const d = f.certfr_dates?.[i] ?? ''
      if ((at.get(ref) ?? '') <= d) at.set(ref, d)
    })
  }
  return [...at].sort((a, b) => b[1].localeCompare(a[1], 'en') || b[0].localeCompare(a[0], 'en')).slice(0, 5).map(([ref]) => ref)
}

/** Avis CSAF de toutes les lignes, les plus récents d'abord, sans doublon (5 au plus). */
function latestCsaf(rows: VeilleFindingRow[]): VeilleAdvisory['csaf'] {
  const at = new Map<string, { publisher: string, id: string, url: string, released: string }>()
  for (const f of rows) for (const c of f.csaf ?? []) if (!at.has(c.url)) at.set(c.url, c)
  return [...at.values()].sort((a, b) => b.released.localeCompare(a.released, 'en') || a.url.localeCompare(b.url, 'en'))
    .slice(0, 5).map(({ publisher, id, url }) => ({ publisher, id, url }))
}

function advisoryOf(key: string, ids: string[], rows: VeilleFindingRow[], mineOf: (f: VeilleFindingRow) => boolean, alerts: Map<string, Date>): VeilleAdvisory {
  const top = [...rows].sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0) || a.id.localeCompare(b.id))[0]!
  const risk = new Set<AlertReason>()
  for (const f of rows) for (const reason of alertReasons(f)) risk.add(reason)
  const components = new Map<string, VeilleAdvisory['components'][number]>()
  for (const f of rows) {
    if (!f.package?.name) continue
    const eco = findingEcosystem(f)
    const k = `${eco ?? ''}\u001f${f.package.name}\u001f${f.package.version ?? ''}`
    const prev = components.get(k)
    const fixed = Array.isArray(f.package.fixed) ? f.package.fixed.filter((v): v is string => typeof v === 'string') : []
    components.set(k, { ecosystem: eco, name: f.package.name, version: f.package.version ?? null, fixed: [...new Set([...(prev?.fixed ?? []), ...fixed])].slice(0, 5) })
  }
  const projects = new Map<string, VeilleAdvisory['projects'][number]>()
  for (const f of rows) {
    const p = projects.get(f.project_id) ?? { id: f.project_id, slug: f.project_slug, name: f.project_name, findings: 0, attack_path: false, owners: [] }
    p.findings++
    p.attack_path ||= f.attack_path
    p.owners = [...new Set([...p.owners, ...(f.owners ?? [])])].slice(0, 10)
    projects.set(f.project_id, p)
  }
  const alerted = rows.map(f => alerts.get(f.id)).filter((d): d is Date => !!d).sort((a, b) => a.getTime() - b.getTime())[0]
  return {
    key,
    ids: ids.slice(0, 20),
    title: top.title,
    severity: top.severity,
    risk: (['malicious', 'exploited', 'weaponized'] as const).filter(x => risk.has(x)),
    kev: rows.some(f => f.kev),
    maturity: maxOf(rows.map(f => f.maturity)),
    epss: maxOf(rows.map(f => f.epss)),
    threat: maxOf(rows.map(f => f.threat)),
    withdrawn: rows.every(f => f.withdrawn),
    attack_path: rows.some(f => f.attack_path),
    certfr: latestCertfr(rows),
    csaf: latestCsaf(rows),
    vendor_not_affected: rows.filter(f => f.vendor_not_affected).length,
    mine: rows.some(mineOf),
    findings: rows.length,
    first_seen_at: iso(new Date(Math.min(...rows.map(f => f.first_seen_at.getTime())))),
    activity_at: iso(new Date(Math.max(...rows.map(f => f.activity_at.getTime())))),
    alerted_at: alerted ? iso(alerted) : null,
    components: [...components.values()].sort((a, b) => a.name.localeCompare(b.name, 'en') || (a.version ?? '').localeCompare(b.version ?? '', 'en')).slice(0, MAX_COMPONENTS),
    projects: [...projects.values()].sort((a, b) => b.findings - a.findings || a.name.localeCompare(b.name, 'en')).slice(0, MAX_PROJECTS),
  }
}
