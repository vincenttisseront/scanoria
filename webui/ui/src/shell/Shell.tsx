// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Coque de l'application React (équivalent de layouts/default.vue) : menu
// latéral repliable par sous-catégorie, applications web des modules
// « service » installés et sains, avancement d'une installation, mises à jour
// de modules, demandes d'exception en attente, menu du compte.
// Les groupes ouverts sont mémorisés par navigateur (même clé que Vue) ; le
// groupe de la page affichée s'ouvre de lui-même.

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { AppShell } from '@astryxdesign/core/AppShell'
import { Badge } from '@astryxdesign/core/Badge'
import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem } from '@astryxdesign/core/DropdownMenu'
import { Icon } from '@astryxdesign/core/Icon'
import { SideNav, SideNavHeading, SideNavItem, SideNavSection } from '@astryxdesign/core/SideNav'
import { Bell, CircleUser, LogOut, ScanSearch, UserCog } from 'lucide-react'
import { useI18n } from '../lib/i18n'
import { goTo } from '../lib/link'
import { useSession } from '../lib/session'
import { buildNav, type NavGroup, type NavLink } from './nav'

const NAV_KEY = 'scanoria.nav.open'
const DONE_STATES = new Set(['ok', 'failed', 'set_aside', 'rolled_back', 'cancelled'])

interface CatalogModule {
  id: string
  name: string
  update_available: string | null
  installed: null | { type: string, enabled: boolean, status: string, route?: { hostname: string, url: string } | null }
}
interface CatalogView {
  modules: CatalogModule[]
  operations?: { kind: string, finished_at: string | null, items?: { state: string }[] }[]
}

function readOpen(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(NAV_KEY) ?? '[]') as unknown
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  }
  catch {
    return []
  }
}

/** Lien affiché seulement en https, vers <libellé>.<nom de l'appliance>. */
export function safeAppUrl(r: { hostname: string, url: string } | null | undefined): string | null {
  if (!r?.hostname || !r.url) return null
  try {
    const u = new URL(r.url)
    return u.protocol === 'https:' && u.hostname.startsWith(`${r.hostname}.`) && !u.username && !u.password ? u.href : null
  }
  catch {
    return null
  }
}

function useShellData() {
  const { api, can, state } = useSession()
  const [apps, setApps] = useState<{ id: string, name: string, url: string }[]>([])
  const [installBadge, setInstallBadge] = useState<string>()
  const [updatesBadge, setUpdatesBadge] = useState<string>()
  const [pending, setPending] = useState(0)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)

  const loadCatalog = useCallback(async () => {
    if (timer.current) clearTimeout(timer.current)
    try {
      const view = await api<CatalogView>('/api/catalog')
      const op = (view.operations ?? []).find(o => !o.finished_at && o.kind === 'install')
      const items = op?.items ?? []
      setInstallBadge(op ? (items.length ? `${items.filter(i => DONE_STATES.has(i.state)).length}/${items.length}` : '…') : undefined)
      // Installation en cours : avancement relu toutes les 5 s.
      if (op) timer.current = setTimeout(() => void loadCatalog(), 5000)
      const updates = view.modules.filter(m => m.installed && m.update_available).length
      setUpdatesBadge(updates ? String(updates) : undefined)
      setApps(view.modules
        .filter(m => m.installed?.type === 'service' && m.installed.enabled && m.installed.status === 'healthy')
        .flatMap((m) => {
          const url = safeAppUrl(m.installed?.route)
          return url ? [{ id: m.id, name: m.name, url }] : []
        })
        .sort((a, b) => a.name.localeCompare(b.name)))
    }
    catch {
      // menu sans les applications : sans conséquence
    }
  }, [api])

  useEffect(() => {
    if (!state.user) return
    void loadCatalog()
    if (can('admin')) {
      api<{ count: number }>('/api/exceptions/pending-count')
        .then(r => setPending(r.count))
        .catch(() => { /* compteur non affiché */ })
    }
    return () => {
      if (timer.current) clearTimeout(timer.current)
    }
  }, [state.user, can, api, loadCatalog])

  return { apps, installBadge, updatesBadge, pending }
}

function NavEntryItem({ entry }: { entry: NavLink }) {
  return (
    <SideNavItem
      label={entry.label}
      icon={entry.icon}
      href={entry.href}
      isSelected={entry.active}
      size="sm"
      endContent={entry.badge ? <Badge label={entry.badge} variant="info" /> : undefined}
      {...(entry.external ? { target: '_blank', rel: 'noopener noreferrer' } : {})}
    />
  )
}

function NavGroupItem({ group, isOpen, onToggle }: { group: NavGroup, isOpen: boolean, onToggle: (open: boolean) => void }) {
  const active = group.items.some(i => i.active)
  return (
    <SideNavItem
      label={group.label}
      icon={group.icon}
      size="sm"
      isSelected={active && !isOpen}
      endContent={group.badge && !isOpen ? <Badge label={group.badge} variant="info" /> : undefined}
      collapsible={{ isCollapsed: !isOpen, onCollapsedChange: collapsed => onToggle(!collapsed) }}
    >
      {group.items.map(i => <NavEntryItem key={i.href} entry={i} />)}
    </SideNavItem>
  )
}

function UserMenu() {
  const { t } = useI18n()
  const { state, api, clear } = useSession()
  const user = state.user
  if (!user) return null
  async function logout() {
    try {
      await api('/api/auth/logout', { method: 'POST' })
    }
    catch {
      // session déjà close côté serveur : on se déconnecte quand même
    }
    clear()
    goTo('/login')
  }
  return (
    <DropdownMenu
      placement="above"
      button={{ label: user.display_name || user.username, variant: 'ghost', icon: <Icon icon={CircleUser} /> }}
    >
      <DropdownMenuItem label={t('nav.account')} icon={UserCog} href="/account" />
      <DropdownMenuItem label={t('notify.mine.nav')} icon={Bell} href="/notifications" />
      <DropdownMenuDivider />
      <DropdownMenuItem label={t('nav.logout')} icon={LogOut} onClick={() => void logout()} />
    </DropdownMenu>
  )
}

export function Shell({ children }: { children: ReactNode }) {
  const { t } = useI18n()
  const { can, state } = useSession()
  const { pathname } = useLocation()
  const data = useShellData()
  const [open, setOpen] = useState<string[]>(readOpen)

  const sections = useMemo(() => buildNav({
    path: pathname,
    t,
    can,
    pendingExceptions: data.pending,
    installBadge: data.installBadge,
    updatesBadge: data.updatesBadge,
    serviceApps: data.apps,
  }), [pathname, t, can, data])

  const saveOpen = useCallback((ids: string[]) => {
    setOpen(ids)
    try {
      localStorage.setItem(NAV_KEY, JSON.stringify(ids))
    }
    catch {
      // mémorisation indisponible : sans conséquence
    }
  }, [])

  // Le groupe qui contient la page affichée s'ouvre de lui-même.
  useEffect(() => {
    const current = sections.flatMap(s => s.entries).find(e => e.kind === 'group' && e.items.some(i => i.active))
    if (current?.kind === 'group' && !open.includes(current.id)) saveOpen([...open, current.id])
  }, [sections, open, saveOpen])

  const toggle = (id: string, isOpen: boolean) => saveOpen(isOpen ? [...new Set([...open, id])] : open.filter(x => x !== id))

  if (!state.user) return <>{children}</>

  return (
    <AppShell
      sideNav={(
        <SideNav
          collapsible
          header={<SideNavHeading heading={t('app.name')} headingHref="/" icon={<Icon icon={ScanSearch} />} />}
          footer={<UserMenu />}
        >
          {sections.map((section, i) => {
            const items = section.entries.map(e => e.kind === 'link'
              ? <NavEntryItem key={e.href} entry={e} />
              : <NavGroupItem key={e.id} group={e} isOpen={open.includes(e.id)} onToggle={o => toggle(e.id, o)} />)
            return (
              <SideNavSection key={section.title ?? `s${i}`} title={section.title ?? t('nav.label')} isHeaderHidden={!section.title}>
                {items}
              </SideNavSection>
            )
          })}
        </SideNav>
      )}
    >
      {children}
    </AppShell>
  )
}
