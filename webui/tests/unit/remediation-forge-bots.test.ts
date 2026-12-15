// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H8 : reconnaissance des PR Dependabot déjà ouvertes (aucune PR Renovate en
// double) et quarantaine H5 transmise à la tâche de Renovate.

import { describe, expect, it } from 'vitest'
import { covers, dependabotUpdate, samePackage } from '../../server/remediation/forge-bots'
import { buildRemediationJob, type VulnerablePackage } from '../../server/remediation/renovate'

const pr = (head_ref: string, title: string | null, author: string | null = 'dependabot[bot]') => ({ number: 12, head_ref, title, author })
const gh = (p: ReturnType<typeof pr>) => dependabotUpdate('github', p)
const pkg = (name: string, fixed: string, datasource: VulnerablePackage['datasource'] = 'npm'): VulnerablePackage => ({
  ecosystem: 'npm', datasource, name, from: '1.0.0', fixed, vuln_ids: ['CVE-2026-0001'], kev: false, epss: null, malicious: false, severity: 'high', priority: 50,
})

describe('PR Dependabot', () => {
  it('une dépendance : branche, auteur et titre reconnus', () => {
    expect(gh(pr('dependabot/npm_and_yarn/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8')))
      .toEqual({ number: 12, branch: 'dependabot/npm_and_yarn/minimist-1.2.8', datasource: 'npm', name: 'minimist', from: '1.2.5', to: '1.2.8' })
    expect(gh(pr('dependabot/npm_and_yarn/types/node-26.6.11', 'fix(deps-dev): bump @types/node from 22.20.5 to 26.6.11')))
      .toMatchObject({ name: '@types/node', to: '26.6.11' })
    expect(gh(pr('dependabot/go_modules/golang.org/x/net-0.17.0', 'Bump golang.org/x/net from v0.7.0 to v0.17.0')))
      .toMatchObject({ datasource: 'go', name: 'golang.org/x/net', from: '0.7.0', to: '0.17.0' })
    expect(gh(pr('dependabot/pip/requests-2.32.4', 'Bump requests from 2.31.0 to 2.32.4')))
      .toMatchObject({ datasource: 'pypi' })
  })

  it('refusée : autre forge, autre auteur, autre branche, sous-répertoire, PR groupée, écosystème ou titre inconnu', () => {
    const ok = pr('dependabot/npm_and_yarn/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8')
    expect(dependabotUpdate('forgejo', ok)).toBeNull()
    expect(dependabotUpdate('gitlab', ok)).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8', 'dependabot'))).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/docs/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8 in /docs'))).toBeNull()
    expect(gh(pr('dependabot/__proto__/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8'))).toBeNull()
    expect(gh(pr(`dependabot/npm_and_yarn/${'a'.repeat(170)}`, 'Bump minimist from 1.2.5 to 1.2.8'))).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8', 'dev-une'))).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8', null))).toBeNull()
    expect(gh(pr('feat/minimist', 'Bump minimist from 1.2.5 to 1.2.8'))).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/webui/nuxt-980b459ab9', 'Bump the nuxt group across 1 directory with 6 updates'))).toBeNull()
    expect(gh(pr('dependabot/docker/node-22', 'Bump node from 20 to 22'))).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/x-1', null))).toBeNull()
    expect(gh(pr('dependabot/bundler/rails-7', 'Update rails requirement from ~> 6.0 to ~> 7.0'))).toBeNull()
    expect(gh(pr('dependabot/npm_and_yarn/x-1', 'Bump x from 1 to $(id)'))).toBeNull()
  })

  it('couvre la dépendance si la version proposée atteint la version corrigée', () => {
    const up = gh(pr('dependabot/npm_and_yarn/minimist-1.2.8', 'Bump minimist from 1.2.5 to 1.2.8'))!
    expect(covers(up, pkg('minimist', '1.2.6'))).toBe(true)
    expect(covers(up, pkg('minimist', '1.2.8'))).toBe(true)
    expect(covers(up, pkg('minimist', '1.3.0'))).toBe(false)
    expect(covers(up, pkg('lodash', '1.2.6'))).toBe(false)
    expect(covers(up, pkg('minimist', '1.2.6', 'pypi'))).toBe(false)
  })

  it('noms PyPI comparés selon la PEP 503, les autres à l\'identique', () => {
    expect(samePackage('pypi', 'Django_Rest.framework', 'django-rest-framework')).toBe(true)
    expect(samePackage('npm', 'Lodash', 'lodash')).toBe(false)
  })
})

describe('quarantaine H5 dans la tâche Renovate', () => {
  const base = { access: { kind: 'forgejo' as const, base_url: 'https://forge.exemple.test', token: 't' }, repository: 'exemple/app', baseBranch: 'main', packages: [pkg('minimist', '1.2.6')], options: {} }
  it('transmise quand le gate en fixe une, absente sinon', () => {
    expect(buildRemediationJob({ ...base, minReleaseAgeDays: 7 })!.min_release_age_days).toBe(7)
    expect(buildRemediationJob({ ...base, minReleaseAgeDays: 0 })!).not.toHaveProperty('min_release_age_days')
    expect(buildRemediationJob(base)!).not.toHaveProperty('min_release_age_days')
  })
})
