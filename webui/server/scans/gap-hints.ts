// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Trous de couverture expliqués (1.0.8, G15) : pour chaque catégorie du
// profil qu'aucun module installé et actif ne couvre, les modules du
// catalogue qui la couvriraient, à installer depuis le Catalogue. Les
// licences sont vérifiées par la console sur le SBOM (F8) : un module qui
// produit du CycloneDX (Syft) suffit.

import { getConfig } from '../utils/config'
import { readPlanCatalog } from './plan'

interface GapLike { kind?: unknown, category?: unknown, reason?: unknown }
interface ScanLike {
  plan?: unknown
  coverage?: unknown
}

const NOT_SUGGESTED_TYPES = new Set(['feed'])
const NOT_SUGGESTED_CATEGORIES = new Set(['system'])

function gapsOf(scan: ScanLike): GapLike[] {
  const cov = scan.coverage as { gaps?: unknown } | null | undefined
  const plan = scan.plan as { gaps?: unknown } | null | undefined
  const gaps = Array.isArray(cov?.gaps) ? cov.gaps : Array.isArray(plan?.gaps) ? plan.gaps : []
  return gaps.filter((g): g is GapLike => !!g && typeof g === 'object').slice(0, 200)
}

/** Catégorie non couverte → identifiants des modules du catalogue qui la couvriraient (au plus 8). */
export async function categoryModules(scan: ScanLike, file = getConfig().catalogIndexFile): Promise<Record<string, string[]>> {
  const wanted = new Set(gapsOf(scan)
    .filter(g => (g.kind === 'profile-category' || (!g.kind && g.category)) && typeof g.category === 'string')
    .map(g => g.category as string))
  if (!wanted.size) return {}
  const catalog = await readPlanCatalog(file)
  const out: Record<string, string[]> = {}
  for (const c of wanted) {
    const ids = new Set<string>()
    for (const e of catalog.values()) {
      if (NOT_SUGGESTED_TYPES.has(e.type) || e.categories.some(x => NOT_SUGGESTED_CATEGORIES.has(x))) continue
      if (e.categories.includes(c) || (c === 'licenses' && e.type === 'scanner' && e.categories.includes('sbom') && e.outputs.includes('cyclonedx') && !e.scan?.inputs.includes('sbom'))) ids.add(e.id)
    }
    out[c] = [...ids].sort((a, b) => a.localeCompare(b)).slice(0, 8)
  }
  return out
}
