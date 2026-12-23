// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Coque de l'application React (équivalent de layouts/default.vue) : menu
// latéral repliable par sous-catégorie, applications web des modules
// « service » installés et sains, avancement d'une installation, mises à jour
// de modules, demandes d'exception en attente, menu du compte.
// Les groupes ouverts sont mémorisés par navigateur (même clé que Vue) ; le
// groupe de la page affichée s'ouvre de lui-même.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { AppShell } from '@astryxdesign/core/AppShell'
import { Badge } from '@astryxdesign/core/Badge'
import { Divider } from '@astryxdesign/core/Divider'
import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem } from '@astryxdesign/core/DropdownMenu'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { SideNav, SideNavHeading, SideNavItem, SideNavSection } from '@astryxdesign/core/SideNav'
import { VStack } from '@astryxdesign/core/VStack'
import { useMediaQuery } from '@astryxdesign/core/hooks'
import { Bell, ChevronsUpDown, CircleUser, LogOut, ScanSearch, UserCog } from 'lucide-react'
import { useI18n } from '../lib/i18n'
import { goTo } from '../lib/link'
import { useSession } from '../lib/session'
import { readSidebarCollapsed, saveSidebarCollapsed } from '../lib/prefs'
import { AssistantLauncher } from './Assistant'
import { GlobalSearch, SearchButton } from './GlobalSearch'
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

interface Collapse { isCollapsed: boolean, onCollapsedChange: (collapsed: boolean) => void }
const CollapseCtx = createContext<Collapse | null>(null)
/** Repli du menu, commandé par le bouton de la barre de titre (PageFrame) ; null hors de la coque et quand le menu est un tiroir. */
export const useMenuCollapse = () => useContext(CollapseCtx)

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
      aria-label={entry.badge ? `${entry.label} (${entry.badge})` : undefined}
      endContent={entry.badge ? <Badge label={entry.badge} variant="neutral" /> : undefined}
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
      aria-label={group.badge ? `${group.label} (${group.badge})` : undefined}
      endContent={group.badge && !isOpen ? <Badge label={group.badge} variant="neutral" /> : undefined}
      collapsible={{ isCollapsed: !isOpen, onCollapsedChange: collapsed => onToggle(!collapsed) }}
    >
      {group.items.map(i => <NavEntryItem key={i.href} entry={i} />)}
    </SideNavItem>
  )
}

function UserMenu({ isCollapsed }: { isCollapsed: boolean }) {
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
      button={{ label: user.display_name || user.username, variant: 'ghost', icon: <Icon icon={CircleUser} />, isIconOnly: isCollapsed, endContent: isCollapsed ? undefined : <Icon icon={ChevronsUpDown} size="sm" /> }}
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
  const [searchOpen, setSearchOpen] = useState(false)
  const [isCollapsed, setCollapsed] = useState(readSidebarCollapsed)
  // Sous le seuil « lg », le menu est un tiroir : ni largeur imposée, ni repli.
  const isWide = useMediaQuery('(min-width: 1024px)')
  const isRail = isWide && isCollapsed
  const collapse = useMemo<Collapse>(() => ({
    isCollapsed,
    onCollapsedChange: (collapsed) => {
      setCollapsed(collapsed)
      saveSidebarCollapsed(collapsed)
    },
  }), [isCollapsed])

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
    <CollapseCtx.Provider value={isWide ? collapse : null}>
      <AppShell
        variant="section"
        mobileNav={{ breakpoint: 'lg' }}
        sideNav={(
          <SideNav
            collapsible={{ ...collapse, hasButton: false }}
            // Largeur du menu Vue (15 %) ; replié, celle du rail d'Astryx.
            style={isRail || !isWide ? undefined : { width: 'max(15vw, 13rem)' }}
            header={(
              // Même hauteur que la barre de titre (64 px, marge haute de 8 px comprise).
              <VStack minHeight={48} vAlign="center">
                <SideNavHeading heading={t('app.name')} headingHref="/" icon={<Icon icon={ScanSearch} size="lg" color="accent" />} />
              </VStack>
            )}
            topContent={<SearchButton isCollapsed={isRail} onClick={() => setSearchOpen(true)} />}
            footer={(
              <VStack gap={2}>
                <Divider />
                <HStack><UserMenu isCollapsed={isRail} /></HStack>
              </VStack>
            )}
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
      <GlobalSearch isOpen={searchOpen} onOpenChange={setSearchOpen} sections={sections} />
      <AssistantLauncher />
    </CollapseCtx.Provider>
  )
}
