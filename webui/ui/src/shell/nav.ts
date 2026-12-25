// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Menu latéral de la console, repris de layouts/default.vue : catégories
// (Analyse, Modules, Administration), sous-catégories repliables, entrées
// filtrées par rôle. Une entrée est active pour sa page et ses sous-pages.
// Ajouter une entrée : la placer dans la sous-catégorie qui correspond à son usage,
// ici et dans layouts/default.vue tant que les deux interfaces coexistent.

import type { ComponentType, SVGProps } from 'react'
import {
  Activity, AppWindow, BellRing, BookOpen, Bot, Boxes, Bug, ClipboardList, Container, Copy, FileChartColumn, FileCode2, FileCog, Filter, FolderGit2, Gauge, Globe, HardDrive, HardDriveDownload, IdCard, Info, KeyRound, Languages, Layers, LayoutDashboard,
  LayoutGrid, Link2, ListChecks, PackageCheck, PackageOpen, Plug, Radar, RefreshCw, Rss, Scale, ScanSearch, ScrollText,
  Server, ShieldCheck, ShieldUser, Sparkles, Stamp, Target, Ticket, Users,
} from 'lucide-react'
import type { Role } from '#shared/schemas'

export type NavIcon = ComponentType<SVGProps<SVGSVGElement>>

export interface NavLink {
  kind: 'link'
  label: string
  icon: NavIcon
  href: string
  active: boolean
  badge?: string
  external?: boolean
}

export interface NavGroup {
  kind: 'group'
  id: string
  label: string
  icon: NavIcon
  items: NavLink[]
  badge?: string
}

export interface NavSection {
  title: string | null
  entries: (NavLink | NavGroup)[]
}

export interface NavContext {
  path: string
  t: (key: string) => string
  can: (role: Role) => boolean
  pendingExceptions: number
  installBadge?: string
  updatesBadge?: string
  serviceApps: { id: string, name: string, url: string }[]
}

const SYSTEM_PAGES = ['/system/tls', '/system/users', '/system/ai', '/system/audit', '/system/about', '/system/licenses', '/system/offline', '/system/config', '/system/oidc', '/system/notifications', '/system/tickets', '/system/dast', '/system/registries', '/system/defectdojo', '/system/identity', '/system/monitoring', '/system/mcp']

export function buildNav(c: NavContext): NavSection[] {
  const under = (p: string) => c.path === p || c.path.startsWith(`${p}/`)
  const link = (label: string, icon: NavIcon, href: string, active: boolean, badge?: string): NavLink =>
    ({ kind: 'link', label, icon, href, active, ...(badge ? { badge } : {}) })
  const keep = (items: (NavLink | false)[]) => items.filter((i): i is NavLink => !!i)
  const group = (id: string, label: string, icon: NavIcon, items: (NavLink | false)[], badge?: string): NavGroup[] => {
    const kept = keep(items)
    return kept.length ? [{ kind: 'group', id, label, icon, items: kept, ...(badge ? { badge } : {}) }] : []
  }
  const pending = c.pendingExceptions ? String(c.pendingExceptions) : undefined

  return [
    { title: null, entries: [link(c.t('nav.dashboard'), LayoutDashboard, '/', c.path === '/')] },
    {
      title: c.t('nav.groups.analysis'),
      entries: [
        link(c.t('projects.nav'), FolderGit2, '/projects', under('/projects')),
        link(c.t('scans.nav'), ScanSearch, '/scans', under('/scans') && !under('/scans/health')),
        link(c.t('nav.findings'), ListChecks, '/findings', under('/findings') && !under('/findings/approvals') && !under('/findings/reliability') && !under('/findings/protections') && !under('/findings/coverage') && !under('/findings/variants') && !under('/findings/proofs')),
        link(c.t('online.nav'), Globe, '/applications', under('/applications')),
        link(c.t('veille.nav'), Rss, '/veille', under('/veille')),
        ...group('follow', c.t('nav.groups.follow'), ClipboardList, [
          c.can('admin') && link(c.t('triage.approvals.nav'), Stamp, '/findings/approvals', under('/findings/approvals'), pending),
          link(c.t('reliability.nav'), Target, '/findings/reliability', under('/findings/reliability')),
          link(c.t('variants.nav'), Copy, '/findings/variants', under('/findings/variants')),
          link(c.t('proofs.nav'), Link2, '/findings/proofs', under('/findings/proofs')),
          link(c.t('protections.nav'), Filter, '/findings/protections', under('/findings/protections')),
          link(c.t('codeCoverage.nav'), Languages, '/findings/coverage', under('/findings/coverage')),
          link(c.t('components.nav'), Boxes, '/components', under('/components')),
          link(c.t('reports.nav'), FileChartColumn, '/reports', under('/reports')),
          link(c.t('health.nav'), Activity, '/scans/health', under('/scans/health')),
        ], pending),
        ...group('policies', c.t('nav.groups.policies'), Gauge, [
          link(c.t('gates.nav'), Gauge, '/gates', under('/gates')),
          link(c.t('profiles.nav'), Layers, '/profiles', under('/profiles')),
          link(c.t('rulesets.nav'), FileCode2, '/rulesets', under('/rulesets')),
          link(c.t('licenses.nav'), Scale, '/system/licenses', under('/system/licenses')),
        ]),
      ],
    },
    {
      title: c.t('nav.groups.modules'),
      entries: [
        link(c.t('nav.catalog'), LayoutGrid, '/catalog', (under('/catalog') && !under('/catalog/updates')) || under('/modules'), c.installBadge),
        link(c.t('moduleUpdates.nav'), PackageCheck, '/catalog/updates', under('/catalog/updates'), c.updatesBadge),
        ...group('apps', c.t('nav.groups.apps'), AppWindow, c.serviceApps.map(app => ({ kind: 'link' as const, label: app.name, icon: AppWindow, href: app.url, active: false, external: true }))),
      ],
    },
    {
      title: c.t('nav.groups.admin'),
      entries: [
        ...group('integrations', c.t('nav.groups.integrations'), Plug, [
          c.can('admin') && link(c.t('tickets.nav'), Ticket, '/system/tickets', under('/system/tickets')),
          c.can('admin') && link(c.t('notify.nav'), BellRing, '/system/notifications', under('/system/notifications')),
          c.can('operator') && link(c.t('dast.nav'), Radar, '/system/dast', under('/system/dast')),
          c.can('admin') && link(c.t('registries.nav'), Container, '/system/registries', under('/system/registries')),
          c.can('admin') && link(c.t('dojo.nav'), Bug, '/system/defectdojo', under('/system/defectdojo')),
          c.can('admin') && link(c.t('oidcIssuers.nav'), KeyRound, '/system/oidc', under('/system/oidc')),
        ]),
        ...group('platform', c.t('nav.groups.platform'), Server, [
          link(c.t('nav.system'), Server, '/system', under('/system') && !SYSTEM_PAGES.some(under)),
          link(c.t('nav.tls'), ShieldCheck, '/system/tls', under('/system/tls')),
          c.can('operator') && link(c.t('nav.short.ai'), Sparkles, '/system/ai', under('/system/ai')),
          c.can('operator') && link(c.t('nav.offline'), PackageOpen, '/system/offline', under('/system/offline')),
          c.can('admin') && link(c.t('appconfig.nav'), FileCog, '/system/config', under('/system/config')),
          link(c.t('nav.updates'), RefreshCw, '/updates', under('/updates')),
        ]),
        ...group('access', c.t('nav.groups.access'), ShieldUser, [
          c.can('admin') && link(c.t('nav.users'), Users, '/system/users', under('/system/users')),
          c.can('admin') && link(c.t('identity.nav'), IdCard, '/system/identity', under('/system/identity')),
          c.can('operator') && link(c.t('nav.audit'), ScrollText, '/system/audit', under('/system/audit')),
          link(c.t('mcp.nav'), Bot, '/system/mcp', under('/system/mcp')),
        ]),
        ...group('operations', c.t('nav.groups.operations'), HardDrive, [
          c.can('admin') && link(c.t('backup.nav'), HardDriveDownload, '/backups', under('/backups')),
          c.can('admin') && link(c.t('monitoring.nav'), Activity, '/system/monitoring', under('/system/monitoring')),
        ]),
        link(c.t('glossary.nav'), BookOpen, '/help/glossary', under('/help/glossary')),
        link(c.t('nav.short.about'), Info, '/system/about', under('/system/about')),
      ],
    },
  ]
}
