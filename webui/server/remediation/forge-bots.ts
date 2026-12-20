// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H8 : aucune PR Renovate en double d'une PR Dependabot déjà ouverte.
// Avant de mettre Renovate en file, les PR ouvertes du dépôt sont lues (lecture
// seule, client de forge du contrat 30). Une PR de Dependabot qui monte une
// dépendance vulnérable au moins jusqu'à la version corrigée devient une
// remédiation « dependabot » (état « open ») ; la dépendance sort alors de la
// tâche Renovate tant que cette PR reste ouverte. Fusionnée ou fermée (relue
// par syncPrs), la dépendance redevient candidate si elle est encore vulnérable.
// Reconnaissance stricte, GitHub seulement (Dependabot n'existe pas sur Forgejo
// ni GitLab) : auteur « dependabot[bot] » (identifiant d'application que nul
// compte ne peut porter), branche « dependabot/<écosystème>/… », titre
// « Bump <paquet> from <a> to <b> » pour le manifeste racine. Une PR groupée
// (« Bump the … group ») ou limitée à un sous-répertoire (« … in /docs ») n'est
// pas reconnue : Renovate garde la dépendance (au pire une PR en double, jamais
// une dépendance oubliée dans un autre manifeste).
// Une forge muette ne bloque rien : Renovate part avec toutes les dépendances.
// L'appliance ne commente pas ces PR au titre de la remédiation (ni I13, ni
// notification) ; elles restent analysées comme toute PR (G9, H6, I25).

import type { Queryable } from '../utils/db'
import { compareVersions } from '../utils/catalog'
import type { PullRequestRef } from '../forges/pr-types'
import type { ForgeAccess } from '../forges/types'
import type { VulnerablePackage } from './renovate'

export const DEPENDABOT_SOURCE = 'dependabot'
/** PR ouvertes lues au plus par projet et par passe. */
export const MAX_OPEN_PRS = 100

type Datasource = VulnerablePackage['datasource']

/** Segment d'écosystème des branches Dependabot → source de données Renovate. */
export const DEPENDABOT_ECOSYSTEMS: Record<string, Datasource> = {
  npm_and_yarn: 'npm', bun: 'npm', pip: 'pypi', uv: 'pypi', go_modules: 'go', maven: 'maven', gradle: 'maven',
  cargo: 'crate', nuget: 'nuget', composer: 'packagist',
}

// Longueur totale bornée à 200 (contrainte remediations.branch).
const BRANCH_RE = /^dependabot\/([a-z_]{1,30})\/[A-Za-z0-9._/-]{1,160}$/
const AUTHOR = 'dependabot[bot]'
// « Bump x from 1 to 2 » (manifeste racine), préfixe de commit facultatif (« fix(deps): bump … »).
const TITLE_RE = /^(?:[a-z]{1,20}(?:\([A-Za-z0-9._-]{1,40}\))?!?: )?bump (\S{1,214}) from (\S{1,64}) to (\S{1,64})$/i
const NAME_RE = /^[A-Za-z0-9@][A-Za-z0-9@._/:+-]*$/
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9.+_-]*$/

export interface DependabotUpdate {
  number: number
  branch: string
  datasource: Datasource
  name: string
  from: string | null
  to: string
}

const bare = (v: string) => (/^v\d/.test(v) ? v.slice(1) : v)

/** PR Dependabot à une seule dépendance, ou null. */
export function dependabotUpdate(kind: ForgeAccess['kind'], pr: Pick<PullRequestRef, 'number' | 'head_ref' | 'author' | 'title'>): DependabotUpdate | null {
  if (kind !== 'github' || pr.author !== AUTHOR || pr.head_ref.length > 200) return null
  const b = BRANCH_RE.exec(pr.head_ref)
  const datasource = b && Object.hasOwn(DEPENDABOT_ECOSYSTEMS, b[1]!) ? DEPENDABOT_ECOSYSTEMS[b[1]!] : undefined
  if (!datasource) return null
  const t = TITLE_RE.exec((pr.title ?? '').trim())
  if (!t) return null
  const [, name, from, to] = t as unknown as [string, string, string, string]
  const toV = bare(to)
  if (!NAME_RE.test(name) || !VERSION_RE.test(toV)) return null
  const fromV = bare(from)
  return { number: pr.number, branch: pr.head_ref, datasource, name, from: VERSION_RE.test(fromV) ? fromV : null, to: toV }
}

/** Même paquet : PyPI ignore la casse et confond « - », « _ » et « . » (PEP 503). */
export function samePackage(datasource: Datasource, a: string, b: string): boolean {
  if (datasource !== 'pypi') return a === b
  const n = (s: string) => s.toLowerCase().replace(/[-_.]+/g, '-')
  return n(a) === n(b)
}

/** La PR monte-t-elle le paquet au moins jusqu'à la version corrigée ? */
export function covers(up: Pick<DependabotUpdate, 'datasource' | 'name' | 'to'>, p: Pick<VulnerablePackage, 'datasource' | 'name' | 'fixed'>): boolean {
  return up.datasource === p.datasource && samePackage(p.datasource, up.name, p.name) && compareVersions(bare(up.to), bare(p.fixed)) >= 0
}

/**
 * Lit les PR ouvertes du dépôt et rattache chaque PR Dependabot qui corrige
 * une dépendance vulnérable. Renvoie le nombre de PR rattachées.
 */
export async function recordDependabotPrs(db: Queryable, projectId: string, packages: VulnerablePackage[], forge: { kind: ForgeAccess['kind'], prs: PullRequestRef[] }, log: (m: string) => void = () => {}): Promise<number> {
  let n = 0
  for (const pr of forge.prs.slice(0, MAX_OPEN_PRS)) {
    const up = dependabotUpdate(forge.kind, pr)
    const vp = up ? packages.find(p => covers(up, p)) : undefined
    if (!up || !vp) continue
    const pkg = {
      ecosystem: vp.ecosystem, name: vp.name, from: up.from, to: up.to,
      vuln_ids: vp.vuln_ids, kev: vp.kev, epss: vp.epss, priority: vp.priority,
    }
    // Une ligne refusée (contrainte) n'arrête ni les autres PR ni la remédiation du projet.
    const r = await db.query(
      `INSERT INTO remediations (project_id, source, state, package, branch, pr_external_id)
       VALUES ($1, 'dependabot', 'open', $2, $3, $4)
       ON CONFLICT (project_id, pr_external_id) WHERE pr_external_id IS NOT NULL
       DO UPDATE SET package = EXCLUDED.package, updated_at = now()
        WHERE remediations.source = 'dependabot' AND remediations.state = 'open'`,
      [projectId, JSON.stringify(pkg), up.branch, String(up.number)])
      .catch((e: unknown) => {
        log(`dependabot PR ${up.number}: ${(e as Error).message}`)
        return { rowCount: 0 }
      })
    n += r.rowCount ?? 0
  }
  return n
}

/** Dépendances déjà prises en charge par une PR Dependabot ouverte, retirées de la tâche Renovate. */
export async function withoutDependabotPrs(db: Queryable, projectId: string, packages: VulnerablePackage[]): Promise<VulnerablePackage[]> {
  if (!packages.length) return packages
  const r = await db.query<{ ecosystem: string | null, name: string | null, to: string | null }>(
    `SELECT package->>'ecosystem' AS ecosystem, package->>'name' AS name, package->>'to' AS to FROM remediations
      WHERE project_id = $1 AND source = 'dependabot' AND state = 'open' LIMIT 500`, [projectId])
  const open = r.rows.filter(x => x.ecosystem && x.name && x.to && VERSION_RE.test(x.to))
  return packages.filter(p => !open.some(o => o.ecosystem === p.ecosystem
    && covers({ datasource: p.datasource, name: o.name!, to: o.to! }, p)))
}
