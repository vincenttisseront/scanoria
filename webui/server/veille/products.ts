// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.3.3 (W16) : produits utilisés sans être embarqués (base de données,
// serveur web, CI, runtime, Ollama…), déclarés par projet ou pour l'appliance
// elle-même. Ils n'apparaissent dans aucun SBOM : la veille les rapproche du
// NVD par CPE (éditeur, produit, version) et des publications du CERT-FR par
// le nom. Propositions tirées de la détection F1, de l'inventaire K7 et de
// l'appliance ; rien n'est déclaré sans un clic (opérateur pour un projet,
// administrateur pour l'appliance), et tout est tracé dans l'audit.

import { z } from 'zod'
import type { Queryable } from '../utils/db'
import { writeAudit, type AuditActor } from '../utils/audit'
import { severityOf, versionMatches, type CpeMatch } from '../findings/nvd'
import type { Detection } from '../projects/detect'
import { aiPaths, loadEndpoint } from '../ai/config'

export const MAX_PRODUCTS = 100
const MAX_NVD_ITEMS = 10
const MAX_CERTFR_ITEMS = 5
const MAX_CSAF_ITEMS = 5
const CERTFR_DAYS = 365

// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/
const CPE_PART = z.string().trim().toLowerCase().regex(/^[a-z0-9][a-z0-9._~!+-]{0,99}$/)
const UUID = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)

export const ProductCreate = z.strictObject({
  project_id: UUID.nullable().default(null),
  vendor: CPE_PART,
  product: CPE_PART,
  version: z.string().trim().regex(/^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$/).nullable().default(null),
  label: z.string().trim().min(1).max(200).refine(s => !CONTROL_RE.test(s)),
  suggested_from: z.string().regex(/^[a-z0-9][a-z0-9:._-]{0,63}$/).nullable().default(null),
})
export type ProductCreate = z.infer<typeof ProductCreate>

export const ProductQuery = z.strictObject({ project_id: UUID.optional() })

export class ProductError extends Error {
  constructor(public readonly code: string, public readonly status = 400) {
    super(code)
  }
}

export interface ProductAdvisory { vuln_id: string, cvss: number | null, severity: string }
export interface ProductPublication { ref: string, kind: 'avis' | 'alerte', title: string, revised_on: string, closed_on: string | null }
/** 1.3.4 (W6) : avis CSAF d'un éditeur dont l'arbre des produits cite le CPE éditeur:produit. */
export interface ProductCsaf { url: string, publisher: string, doc_id: string, title: string, released_on: string }
export interface ProductView {
  id: string
  project_id: string | null
  vendor: string
  product: string
  version: string | null
  label: string
  suggested_from: string | null
  created_at: string
  /** CVE du NVD dont un critère CPE vulnérable couvre la version ; null sans version déclarée. */
  nvd: { matched: number, items: ProductAdvisory[] } | null
  /** CVE connues du NVD pour ce produit, toutes versions (repère quand la version manque). */
  nvd_known: number
  /** Publications du CERT-FR des 12 derniers mois qui nomment le produit (rapprochement par le nom, à vérifier). */
  certfr: ProductPublication[]
  /** Avis CSAF des éditeurs qui citent le produit par son CPE (5 plus récents, rapprochement exact). */
  csaf: ProductCsaf[]
}

export interface ProductSuggestion { vendor: string, product: string, version: string | null, label: string, suggested_from: string }

const iso = `to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

// ---- rapprochement CERT-FR par le nom ------------------------------------------------------

/** Mots d'un nom de produit (minuscules, lettres et chiffres). */
export function nameTokens(s: string): string[] {
  return s.toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '').split(/[^a-z0-9]+/).filter(Boolean)
}

/** Vrai si les mots de `needle` se suivent dans `hay` (« node js » dans « Node.js versions 22.x »). */
export function containsTokens(hay: string[], needle: string[]): boolean {
  if (!needle.length || needle.length > hay.length) return false
  for (let i = 0; i + needle.length <= hay.length; i++) {
    if (needle.every((w, j) => hay[i + j] === w)) return true
  }
  return false
}

/** Noms cherchés pour un produit : son libellé et son nom CPE (« http_server » → « http server »). */
export function productNeedles(p: Pick<ProductView, 'label' | 'product'>): string[][] {
  const out = [nameTokens(p.label), nameTokens(p.product)]
  // Un nom d'un seul mot très court (« go », « git ») ferait trop de faux rapprochements.
  return out.filter(t => t.join('').length >= 3).filter((t, i, all) => all.findIndex(x => x.join(' ') === t.join(' ')) === i)
}

export function certfrMatches(p: Pick<ProductView, 'label' | 'product'>, products: { product: string, vendor?: string }[]): boolean {
  const needles = productNeedles(p)
  return products.some((x) => {
    const hay = nameTokens(`${x.vendor ?? ''} ${x.product}`)
    return needles.some(n => containsTokens(hay, n))
  })
}

// ---- lecture --------------------------------------------------------------------------------

export async function listProducts(db: Queryable, projectId: string | null): Promise<ProductView[]> {
  const r = await db.query<Omit<ProductView, 'nvd' | 'nvd_known' | 'certfr' | 'csaf'>>(
    `SELECT id::text, project_id::text, vendor, product, version, label, suggested_from, ${iso} AS created_at
       FROM declared_products WHERE project_id IS NOT DISTINCT FROM $1::uuid ORDER BY label, vendor, product`, [projectId])
  if (!r.rows.length) return []
  const matches = await db.query<CpeMatch>(
    `SELECT m.vuln_id, m.vendor, m.product, m.version, m.start_incl, m.start_excl, m.end_incl, m.end_excl, m.unknown,
            round(c.cvss::numeric, 1)::float8 AS cvss
       FROM nvd_cpe_matches m JOIN nvd_cves c ON c.vuln_id = m.vuln_id
       JOIN unnest($1::text[], $2::text[]) AS k(vendor, product) ON k.vendor = m.vendor AND k.product = m.product`,
    [r.rows.map(p => p.vendor), r.rows.map(p => p.product)])
  const pubs = await db.query<ProductPublication & { products: { product: string, vendor?: string }[] }>(
    `SELECT ref, kind, title, to_char(revised_on, 'YYYY-MM-DD') AS revised_on, to_char(closed_on, 'YYYY-MM-DD') AS closed_on, products
       FROM certfr_publications WHERE revised_on >= current_date - ${CERTFR_DAYS} ORDER BY revised_on DESC, ref DESC`)
  const csaf = await db.query<ProductCsaf & { pair: string }>(
    `SELECT k.pair, d.url, d.publisher, d.doc_id, d.title, to_char(d.released_on, 'YYYY-MM-DD') AS released_on
       FROM (SELECT DISTINCT unnest($1::text[]) AS pair) k
       CROSS JOIN LATERAL (SELECT * FROM csaf_documents d WHERE d.cpes @> ARRAY[k.pair]
                            ORDER BY d.released_on DESC, d.url LIMIT ${MAX_CSAF_ITEMS}) d
      ORDER BY k.pair, d.released_on DESC, d.url`,
    [r.rows.map(p => `${p.vendor}:${p.product}`)])
  return r.rows.map((p) => {
    const mine = matches.rows.filter(m => m.vendor === p.vendor && m.product === p.product)
    const known = new Set(mine.map(m => m.vuln_id))
    let nvd: ProductView['nvd'] = null
    if (p.version) {
      const hit = new Map<string, number | null>()
      for (const m of mine) if (versionMatches(m, p.version)) hit.set(m.vuln_id, m.cvss)
      const items = [...hit].map(([vuln_id, cvss]) => ({ vuln_id, cvss, severity: severityOf(cvss) }))
        .sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1) || b.vuln_id.localeCompare(a.vuln_id, 'en'))
      nvd = { matched: items.length, items: items.slice(0, MAX_NVD_ITEMS) }
    }
    const certfr = pubs.rows.filter(x => Array.isArray(x.products) && certfrMatches(p, x.products))
      .slice(0, MAX_CERTFR_ITEMS).map(({ products: _products, ...x }) => x)
    const docs = csaf.rows.filter(x => x.pair === `${p.vendor}:${p.product}`).map(({ pair: _pair, ...x }) => x)
    return { ...p, nvd, nvd_known: known.size, certfr, csaf: docs }
  })
}

// ---- propositions ---------------------------------------------------------------------------

/** Première version lisible d'un texte (« 16.4 (Ubuntu 16.4-1) » → « 16.4 »). */
export function leadingVersion(s: string | null | undefined): string | null {
  const m = /^v?(\d+(?:\.\d+){0,3})/.exec((s ?? '').trim())
  return m ? m[1]! : null
}

const LANGUAGE_RUNTIMES: Record<string, Omit<ProductSuggestion, 'version' | 'suggested_from'>> = {
  javascript: { vendor: 'nodejs', product: 'node.js', label: 'Node.js' },
  typescript: { vendor: 'nodejs', product: 'node.js', label: 'Node.js' },
  python: { vendor: 'python', product: 'python', label: 'Python' },
  java: { vendor: 'oracle', product: 'openjdk', label: 'OpenJDK' },
  go: { vendor: 'golang', product: 'go', label: 'Go' },
  ruby: { vendor: 'ruby-lang', product: 'ruby', label: 'Ruby' },
  php: { vendor: 'php', product: 'php', label: 'PHP' },
}
const CI_PRODUCTS: Record<string, Omit<ProductSuggestion, 'version' | 'suggested_from'>> = {
  'jenkins': { vendor: 'jenkins', product: 'jenkins', label: 'Jenkins' },
  'gitlab-ci': { vendor: 'gitlab', product: 'gitlab', label: 'GitLab' },
  'forgejo-actions': { vendor: 'forgejo', product: 'forgejo', label: 'Forgejo' },
}
const IAC_PRODUCTS: Record<string, Omit<ProductSuggestion, 'version' | 'suggested_from'>> = {
  terraform: { vendor: 'hashicorp', product: 'terraform', label: 'Terraform' },
  kubernetes: { vendor: 'kubernetes', product: 'kubernetes', label: 'Kubernetes' },
  helm: { vendor: 'helm', product: 'helm', label: 'Helm' },
  ansible: { vendor: 'redhat', product: 'ansible', label: 'Ansible' },
}
const AGENT_PRODUCTS: Record<string, Omit<ProductSuggestion, 'version' | 'suggested_from'>> = {
  n8n: { vendor: 'n8n', product: 'n8n', label: 'n8n' },
}

/** Propositions pour un projet (détection F1, inventaire K7), sans version : elle reste à saisir. */
export function projectSuggestions(d: Pick<Detection, 'languages' | 'ci' | 'iac'> | null, frameworks: string[]): ProductSuggestion[] {
  const out: ProductSuggestion[] = []
  const add = (s: Omit<ProductSuggestion, 'version' | 'suggested_from'>, from: string) => {
    if (!out.some(x => x.vendor === s.vendor && x.product === s.product)) out.push({ ...s, version: null, suggested_from: from })
  }
  for (const l of d?.languages ?? []) {
    const s = LANGUAGE_RUNTIMES[l.toLowerCase()]
    if (s) add(s, `language:${l.toLowerCase()}`)
  }
  for (const c of d?.ci ?? []) {
    const s = CI_PRODUCTS[c.kind]
    if (s) add(s, `ci:${c.kind}`)
  }
  for (const [k, on] of Object.entries(d?.iac ?? {})) {
    const s = IAC_PRODUCTS[k]
    if (on && s) add(s, `iac:${k}`)
  }
  for (const f of frameworks) {
    const s = AGENT_PRODUCTS[f]
    if (s) add(s, `agents:${f}`)
  }
  return out
}

/** Propositions pour l'appliance : ses propres composants système, avec leur version quand elle est connue. */
export function applianceSuggestions(v: { postgres: string | null, node: string | null, ai: boolean }): ProductSuggestion[] {
  return [
    { vendor: 'postgresql', product: 'postgresql', version: leadingVersion(v.postgres), label: 'PostgreSQL', suggested_from: 'appliance:postgresql' },
    { vendor: 'nodejs', product: 'node.js', version: leadingVersion(v.node), label: 'Node.js', suggested_from: 'appliance:nodejs' },
    { vendor: 'f5', product: 'nginx', version: null, label: 'nginx', suggested_from: 'appliance:nginx' },
    { vendor: 'podman_project', product: 'podman', version: null, label: 'Podman', suggested_from: 'appliance:podman' },
    ...(v.ai ? [{ vendor: 'ollama', product: 'ollama', version: null, label: 'Ollama', suggested_from: 'appliance:ollama' }] : []),
  ]
}

/** Propositions encore non déclarées, pour un projet ou pour l'appliance (project_id null). */
export async function productSuggestions(db: Queryable, projectId: string | null, opts: { aiEnabled?: boolean } = {}): Promise<ProductSuggestion[]> {
  let list: ProductSuggestion[]
  if (projectId) {
    const p = await db.query<{ detection: Detection | null }>('SELECT detection FROM projects WHERE id = $1', [projectId])
    if (!p.rows[0]) throw new ProductError('E_NOT_FOUND', 404)
    const k7 = await db.query<{ frameworks: string[] }>(
      'SELECT frameworks FROM agent_inventories WHERE project_id = $1 ORDER BY created_at DESC LIMIT 1', [projectId])
    list = projectSuggestions(p.rows[0].detection, k7.rows[0]?.frameworks ?? [])
  }
  else {
    const pg = await db.query<{ v: string }>(`SELECT current_setting('server_version') AS v`)
    const ai = opts.aiEnabled ?? (await loadEndpoint(aiPaths().endpointFile)).enabled
    list = applianceSuggestions({ postgres: pg.rows[0]?.v ?? null, node: process.versions.node, ai })
  }
  const have = await db.query<{ vendor: string, product: string }>(
    'SELECT vendor, product FROM declared_products WHERE project_id IS NOT DISTINCT FROM $1::uuid', [projectId])
  return list.filter(s => !have.rows.some(h => h.vendor === s.vendor && h.product === s.product))
}

// ---- écriture -------------------------------------------------------------------------------

/** Déclare un produit (déjà déclaré : version et libellé mis à jour). À appeler dans une transaction : le verrou rend la limite exacte. */
export async function addProduct(db: Queryable, input: ProductCreate, actor: AuditActor): Promise<ProductView> {
  await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['scanoria.veille.products'])
  if (input.project_id) {
    const p = await db.query('SELECT 1 FROM projects WHERE id = $1', [input.project_id])
    if (!p.rowCount) throw new ProductError('E_NOT_FOUND', 404)
  }
  const n = (await db.query<{ n: number }>(
    'SELECT count(*)::int AS n FROM declared_products WHERE project_id IS NOT DISTINCT FROM $1::uuid', [input.project_id])).rows[0]!.n
  const exists = await db.query('SELECT 1 FROM declared_products WHERE project_id IS NOT DISTINCT FROM $1::uuid AND vendor = $2 AND product = $3',
    [input.project_id, input.vendor, input.product])
  if (!exists.rowCount && n >= MAX_PRODUCTS) throw new ProductError('E_TOO_MANY_PRODUCTS', 409)
  const r = await db.query<{ id: string }>(
    `INSERT INTO declared_products (project_id, vendor, product, version, label, suggested_from, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     ON CONFLICT (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid), vendor, product)
       DO UPDATE SET version = EXCLUDED.version, label = EXCLUDED.label, updated_at = now()
     RETURNING id::text`,
    [input.project_id, input.vendor, input.product, input.version, input.label, input.suggested_from, actor.userId ?? null])
  const id = r.rows[0]!.id
  await writeAudit(db, {
    actor, action: 'veille.product', outcome: 'success', targetType: 'declared-product', targetId: id,
    details: { project_id: input.project_id, vendor: input.vendor, product: input.product, version: input.version, suggested_from: input.suggested_from },
  })
  return (await listProducts(db, input.project_id)).find(p => p.id === id)!
}

/** Rôle requis pour gérer les produits d'une portée : opérateur pour un projet, administrateur pour l'appliance. */
export async function productScope(db: Queryable, id: string): Promise<{ project_id: string | null } | null> {
  if (!UUID.safeParse(id).success) return null
  const r = await db.query<{ project_id: string | null }>('SELECT project_id::text FROM declared_products WHERE id = $1', [id])
  return r.rows[0] ?? null
}

export async function removeProduct(db: Queryable, id: string, actor: AuditActor): Promise<void> {
  const r = await db.query<{ project_id: string | null, vendor: string, product: string }>(
    'DELETE FROM declared_products WHERE id = $1 RETURNING project_id::text, vendor, product', [id])
  if (!r.rows[0]) throw new ProductError('E_NOT_FOUND', 404)
  await writeAudit(db, { actor, action: 'veille.product.remove', outcome: 'success', targetType: 'declared-product', targetId: id, details: r.rows[0] })
}
