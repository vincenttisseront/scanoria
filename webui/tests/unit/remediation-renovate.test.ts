// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H8 (0.9, C) : choix des dépendances et priorités H3, bloc « remediation »
// de la tâche du runner, lecture du rapport de Renovate.

import { describe, expect, it } from 'vitest'
import { buildRemediationJob, fixedVersion, groupPackages, parseRegistries, platformEndpoint, remediationPriority, renovatePrs } from '../../server/remediation/renovate'
import { remediationJob } from '../../server/scans/contract'

const row = (name: string, o: Partial<{ eco: string, version: string, fixed: string[], severity: string, kev: boolean, epss: number | null, malicious: boolean, vulns: string[] }> = {}) => ({
  package: { ecosystem: o.eco ?? 'npm', name, version: o.version ?? '1.0.0', fixed: o.fixed ?? ['1.0.1'] },
  vuln_ids: o.vulns ?? ['CVE-2026-0001'], severity: o.severity ?? 'medium', malicious: o.malicious ?? false, kev: o.kev ?? false, epss: o.epss ?? null,
})

describe('priorités H3', () => {
  it('malveillant > KEV > EPSS > gravité', () => {
    expect(remediationPriority({ malicious: true, kev: false, epss: null, severity: 'low' })).toBe(100)
    expect(remediationPriority({ malicious: false, kev: true, epss: null, severity: 'low' })).toBe(90)
    const epss = remediationPriority({ malicious: false, kev: false, epss: 0.5, severity: 'low' })
    expect(epss).toBeGreaterThan(70)
    expect(epss).toBeLessThan(90)
    expect(remediationPriority({ malicious: false, kev: false, epss: 0.01, severity: 'critical' })).toBe(60)
  })

  it('une ligne par paquet, version corrigée commune, tri par priorité', () => {
    const out = groupPackages([
      row('lodash', { fixed: ['4.17.21'], version: '4.17.20', severity: 'high' }),
      row('lodash', { fixed: ['4.17.19', '4.17.22'], version: '4.17.20', vulns: ['CVE-2026-0002'], kev: true }),
      row('minimist', { severity: 'critical' }),
      row('requests', { eco: 'PyPI', fixed: ['2.32.0'] }),
      row('inconnu', { eco: 'Hackage' }),
      row('sans-correctif', { fixed: [] }),
      row('$(rm -rf)', {}),
    ])
    expect(out.map(p => p.name)).toEqual(['lodash', 'minimist', 'requests'])
    expect(out[0]).toMatchObject({ datasource: 'npm', fixed: '4.17.22', kev: true, priority: 90, vuln_ids: ['CVE-2026-0001', 'CVE-2026-0002'] })
    expect(out[2]).toMatchObject({ datasource: 'pypi', ecosystem: 'PyPI' })
  })

  it('version corrigée : la plus petite au-dessus de la version actuelle', () => {
    expect(fixedVersion(['2.0.0', '1.2.6', '1.3.0'], '1.2.5')).toBe('1.2.6')
    expect(fixedVersion(['1.0.0'], null)).toBe('1.0.0')
    expect(fixedVersion(['1.0.0'], '1.2.5')).toBeNull()
    expect(fixedVersion(['$(x)'], null)).toBeNull()
  })
})

describe('bloc « remediation »', () => {
  const pkgs = groupPackages([row('minimist'), row('requests', { eco: 'PyPI' })])
  it('API de la forge, hôte de clonage et registres publics des seuls types concernés', () => {
    const job = buildRemediationJob({ access: { kind: 'forgejo', base_url: 'https://forge.exemple.test', token: 'jeton-factice' }, repository: 'exemple/app', baseBranch: 'main', packages: pkgs, options: {} })!
    expect(remediationJob.safeParse(job).success).toBe(true)
    expect(job.endpoint).toBe('https://forge.exemple.test/api/v1/')
    expect(job.hosts).toEqual(['registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org'])
    expect(job.packages.map(p => p.datasource)).toEqual(['npm', 'pypi'])
  })

  it('GitHub : api.github.com et github.com pour le clonage', () => {
    expect(platformEndpoint({ kind: 'github', base_url: 'https://github.com' })).toEqual({ endpoint: 'https://api.github.com/', cloneHost: 'github.com' })
    expect(platformEndpoint({ kind: 'gitlab', base_url: 'https://gitlab.exemple.test/' }).endpoint).toBe('https://gitlab.exemple.test/api/v4/')
  })

  it('un registre interne déclaré remplace le registre public de son type', () => {
    expect(parseRegistries(['npm=https://npm.exemple.test', 'evil=https://x.exemple.test', 'pypi=http://pypi.exemple.test', 7])).toEqual([{ datasource: 'npm', url: 'https://npm.exemple.test' }])
    const job = buildRemediationJob({ access: { kind: 'forgejo', base_url: 'https://forge.exemple.test', token: 't' }, repository: 'exemple/app', baseBranch: 'main', packages: pkgs, options: { registries: ['npm=https://npm.exemple.test:8443/repo'], max_prs: 3 } })!
    expect(job.hosts).toEqual(['pypi.org', 'files.pythonhosted.org'])
    expect(job.registries).toEqual([{ datasource: 'npm', url: 'https://npm.exemple.test:8443/repo' }])
    expect(job.max_prs).toBe(3)
  })

  it('rien de vulnérable : aucune tâche', () => {
    expect(buildRemediationJob({ access: { kind: 'forgejo', base_url: 'https://forge.exemple.test', token: 't' }, repository: 'exemple/app', baseBranch: 'main', packages: [], options: {} })).toBeNull()
  })
})

describe('rapport de Renovate', () => {
  it('seules les PR sur une branche scanoria/renovate- sont retenues', () => {
    const doc = { runs: [{ results: [
      { ruleId: 'renovate/pull-request', properties: { pr_number: 3, branch: 'scanoria/renovate-minimist', upgrades: [{ name: 'minimist', from: '1.2.5', to: '1.2.8' }] } },
      { ruleId: 'renovate/pull-request', properties: { pr_number: 4, branch: 'main' } },
      { ruleId: 'renovate/pull-request', properties: { pr_number: -1, branch: 'scanoria/renovate-x' } },
      { ruleId: 'renovate/problem', message: { text: 'x' } },
    ] }] }
    expect(renovatePrs(doc)).toEqual([{ number: 3, branch: 'scanoria/renovate-minimist', title: null, upgrades: [{ datasource: null, name: 'minimist', from: '1.2.5', to: '1.2.8', package_file: null }] }])
    expect(renovatePrs(null)).toEqual([])
  })
})
