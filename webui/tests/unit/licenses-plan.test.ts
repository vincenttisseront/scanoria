// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.0.8 : la catégorie licenses est couverte par la console (F8) sur le SBOM
// de l'analyse ; seul un module qui produit le SBOM (pas un module qui le
// relit, comme dtrack-upload) la couvre.

import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { resolveProfile, type PlanCatalogEntry } from '../../server/scans/plan'
import type { InstalledModule } from '../../server/utils/catalog'

const installed = (id: string): InstalledModule => ({
  id, version: '1.0.0', type: 'scanner', status: 'healthy', enabled: true, installed_at: null, options: {}, testbed: null, route: null, last_error: null,
})
const entry = (id: string, categories: string[], outputs: string[], inputs: string[]): PlanCatalogEntry => ({
  id, version: '1.0.0', type: 'scanner', categories, image: `ghcr.io/exemple/${id}@sha256:${'a'.repeat(64)}`,
  restrictions: 'none', feeds: [], outputs, options: null, scan: { inputs, timeout_s: 600 },
} as PlanCatalogEntry)
const catalog = new Map([
  entry('gitleaks', ['secrets'], ['sarif'], ['repo']),
  entry('syft', ['sbom'], ['cyclonedx'], ['repo']),
  entry('dtrack-upload', ['sbom'], ['cyclonedx'], ['repo', 'sbom']),
].map(e => [`${e.id}@1.0.0`, e]))
const input = (ids: string[]) => ({
  profile: { id: randomUUID(), slug: 'complet', categories: ['secrets', 'sbom', 'licenses'], include_modules: [], exclude_modules: [] },
  sourceKind: 'git' as const, projectLicense: null, installed: ids.map(installed), catalog,
})
const licenseGap = (ids: string[]) => resolveProfile(input(ids)).gaps.some(g => g.category === 'licenses')

describe('plan : catégorie licences', () => {
  it('couverte quand un module produit le SBOM', () => {
    expect(licenseGap(['gitleaks', 'syft'])).toBe(false)
  })
  it('non couverte sans producteur de SBOM, même avec un module qui le relit', () => {
    expect(licenseGap(['gitleaks'])).toBe(true)
    expect(licenseGap(['gitleaks', 'dtrack-upload'])).toBe(true)
  })
})
