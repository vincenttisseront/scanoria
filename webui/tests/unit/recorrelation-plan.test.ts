// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.1.30 : plan d'une re-corrélation (source SBOM, contrat 16). Comme le
// runner, seuls les modules qui ont un sbom_command la lisent : dtrack-upload,
// qui lit le SBOM produit par l'analyse (requires_sbom), n'y est plus planifié
// puis écarté avec E_INPUT_UNSUPPORTED. Dependency-Track recorrèle déjà
// lui-même le SBOM complet reçu lors de l'analyse d'origine : lui renvoyer la
// liste de purl de la re-corrélation écraserait cet inventaire.

import { describe, expect, it } from 'vitest'
import { recorrelationPlan } from '../../server/scans/recorrelate'
import { resolveProfile, type PlanCatalogEntry, type ScanSpec } from '../../server/scans/plan'
import type { InstalledModule } from '../../server/utils/catalog'

const installed = (id: string): InstalledModule => ({
  id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {}, testbed: null, route: null, last_error: null,
})
const entry = (id: string, categories: string[], scan: Partial<ScanSpec>): PlanCatalogEntry => ({
  id, version: '1.0.0', type: 'scanner', categories, image: `ghcr.io/exemple/${id}@sha256:${'a'.repeat(64)}`,
  restrictions: 'none', feeds: [], outputs: ['sarif'], options: null, scan: { inputs: ['repo', 'archive', 'sbom'], timeout_s: 600, ...scan },
})
const catalog = new Map<string, PlanCatalogEntry>([
  entry('grype', ['sbom', 'sca'], { prefers_sbom: true, sbom_command: ['grype', 'sbom:/src/sbom.cdx.json'] }),
  entry('osv-scanner', ['sca'], { sbom_command: ['osv-scanner', '-L', '/src/sbom.cdx.json'] }),
  entry('dtrack-upload', ['sbom', 'sca'], { requires_sbom: true }),
  entry('gitleaks', ['secrets'], { inputs: ['repo', 'archive'] }),
].map(e => [`${e.id}@1.0.0`, e]))
const all = ['dtrack-upload', 'gitleaks', 'grype', 'osv-scanner'].map(installed)

describe('re-corrélation : modules planifiés', () => {
  it('seuls les modules SCA qui ont un sbom_command, sans dtrack-upload ni trou de couverture', () => {
    const r = recorrelationPlan({ installed: all, catalog })
    expect(r.modules.map(m => m.id)).toEqual(['grype', 'osv-scanner'])
    expect(r.gaps).toEqual([])
  })

  it('dtrack-upload inclus explicitement sur une source SBOM : signalé « input », jamais lancé', () => {
    const r = resolveProfile({
      profile: { id: 'p', slug: 'perso', categories: ['sca'], include_modules: ['dtrack-upload'], exclude_modules: [] },
      sourceKind: 'sbom', projectLicense: null, installed: all, catalog,
    })
    expect(r.modules.map(m => m.id)).toEqual(['grype', 'osv-scanner'])
    expect(r.gaps).toContainEqual({ kind: 'profile-module', category: null, module: 'dtrack-upload', reason: 'input' })
  })

  it('analyse d’un dépôt : dtrack-upload reste planifié (il lit le SBOM de Syft)', () => {
    const r = resolveProfile({
      profile: { id: 'p', slug: 'complet', categories: ['sca'], include_modules: [], exclude_modules: [] },
      sourceKind: 'git', projectLicense: null, installed: all, catalog,
    })
    expect(r.modules.map(m => m.id)).toEqual(['dtrack-upload', 'grype', 'osv-scanner'])
  })

  it('module d’appoint sans sbom_command sur une source SBOM : omis, sans trou', () => {
    const cat = new Map(catalog)
    cat.set('reach@1.0.0', entry('reach', ['sast'], { companion: 'sca' }))
    const r = recorrelationPlan({ installed: [...all, installed('reach')], catalog: cat })
    expect(r.modules.map(m => m.id)).toEqual(['grype', 'osv-scanner'])
    expect(r.gaps).toEqual([])
  })
})
