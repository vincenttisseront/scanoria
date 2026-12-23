// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Palette de commandes de l'application React (équivalent de GlobalSearch.vue) :
// Ctrl+K (⌘K sur Mac) ou le bouton du menu. Éléments récents, actions, pages,
// projets, analyses récentes, résultats (recherche côté serveur dès
// 3 caractères), affichage et glossaire ; « g » puis une lettre ouvre une page
// principale. Rien n'est lancé d'ici : chaque entrée ouvre une page ou change
// l'affichage.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '@astryxdesign/core/Button'
import { CommandPalette, CommandPaletteInput } from '@astryxdesign/core/CommandPalette'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon, type IconProps } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Kbd } from '@astryxdesign/core/Kbd'
import { StackItem } from '@astryxdesign/core/Stack'
import { Text } from '@astryxdesign/core/Text'
import type { SearchableItem, SearchSource } from '@astryxdesign/core/Typeahead'
import {
  Blocks, BookOpen, Bug, CircleCheck, CircleX, Download, FolderGit2, FolderPlus, KeyRound, Languages, ListChecks,
  ListOrdered, Moon, Play, Rows3, ScanSearch, Search, Siren, Sun,
} from 'lucide-react'
import { GLOSSARY_TERMS } from '#shared/glossary'
import { GO_SHORTCUTS, readRecents, rememberRecent, type RecentEntry } from '#shared/palette'
import { useI18n } from '../lib/i18n'
import { goTo } from '../lib/link'
import { useSession } from '../lib/session'
import { useDisplay } from './display'
import type { NavIcon, NavLink, NavSection } from './nav'

interface Project { id: string, name: string, slug: string, repo_full_name?: string | null, archived_at?: string | null }
interface Scan { id: string, project_name: string, number: number, ref: string, verdict: 'passed' | 'failed' | 'inconclusive' | null }
interface Finding { id: string, title: string, severity: string, project_name: string, path: string | null }

interface Aux {
  group: string
  icon: NavIcon
  color?: IconProps['color']
  prefix?: string
  suffix?: string
  keys?: string
  run: () => void
}
type Entry = SearchableItem<Aux>

const RECENT_ICONS: Record<RecentEntry['kind'], NavIcon> = { project: FolderGit2, scan: ScanSearch, finding: Bug }
const SEVERITY_COLOR: Record<string, IconProps['color']> = { critical: 'error', high: 'warning', medium: 'accent', low: 'info' }
const VERDICT: Record<string, { icon: NavIcon, color: IconProps['color'] }> = {
  passed: { icon: CircleCheck, color: 'success' },
  failed: { icon: CircleX, color: 'error' },
  inconclusive: { icon: ScanSearch, color: 'warning' },
}
const SEARCH_MIN = 3
const DEBOUNCE_MS = 250
const RELOAD_MS = 30_000

/** Sans accents ni casse : « resultats » trouve « Résultats ». */
export function fold(text: string): string {
  return text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
}

/** Tous les mots saisis, dans le libellé ou la précision. */
export function matches(query: string, label: string, suffix = ''): boolean {
  const text = fold(`${label} ${suffix}`)
  return fold(query).split(/\s+/).every(word => text.includes(word))
}

const goKeys = (to: string) => GO_SHORTCUTS.find(s => s.to === to)?.key

function isTyping(target: EventTarget | null): boolean {
  return target instanceof HTMLElement && (target.isContentEditable || /^(?:INPUT|TEXTAREA|SELECT)$/.test(target.tagName))
}

/** Ctrl+K ouvre la palette ; « g » puis une lettre ouvre une page, hors saisie et hors boîte de dialogue. */
function useShortcuts(openSearch: () => void) {
  const pressedG = useRef(0)
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const key = e.key.toLowerCase()
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && key === 'k') {
        e.preventDefault()
        openSearch()
        return
      }
      if (e.ctrlKey || e.metaKey || e.altKey || isTyping(e.target) || document.querySelector('dialog[open]')) return
      const to = Date.now() - pressedG.current < 800 ? GO_SHORTCUTS.find(s => s.key === key)?.to : undefined
      pressedG.current = key === 'g' ? Date.now() : 0
      if (to) goTo(to)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [openSearch])
}

export function SearchButton({ isCollapsed, onClick }: { isCollapsed: boolean, onClick: () => void }) {
  const { t } = useI18n()
  if (isCollapsed) return <IconButton label={t('search.button')} variant="ghost" icon={<Icon icon={Search} />} onClick={onClick} data-testid="search-button" />
  return (
    <Button
      label={t('search.button')}
      variant="secondary"
      width="100%"
      style={{ backgroundColor: 'transparent', boxShadow: 'inset 0 0 0 1px var(--color-border-emphasized)' }}
      icon={<Icon icon={Search} />}
      endContent={<Kbd keys="ctrl+k" />}
      onClick={onClick}
      data-testid="search-button"
    />
  )
}

/** Projets et analyses récentes : chargés à l'ouverture, relus après 30 s. */
function useRecentData(isOpen: boolean) {
  const { api } = useSession()
  const [projects, setProjects] = useState<Project[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const loadedAt = useRef(0)
  useEffect(() => {
    if (!isOpen || Date.now() - loadedAt.current < RELOAD_MS) return
    loadedAt.current = Date.now()
    api<{ items: Project[] }>('/api/projects').then(r => setProjects(r.items), () => setProjects([]))
    api<{ items: Scan[] }>('/api/scans', { query: { limit: 8 } }).then(r => setScans(r.items), () => setScans([]))
  }, [isOpen, api])
  return { projects, scans }
}

export function GlobalSearch({ isOpen, onOpenChange, sections }: { isOpen: boolean, onOpenChange: (open: boolean) => void, sections: NavSection[] }) {
  const { t, locale, setLocale } = useI18n()
  const { state, api, can } = useSession()
  const { theme, setTheme, density, setDensity } = useDisplay()
  const { projects, scans } = useRecentData(isOpen)
  const userId = state.user?.id
  const openSearch = useCallback(() => onOpenChange(true), [onOpenChange])
  useShortcuts(openSearch)

  const entries = useMemo<Entry[]>(() => {
    if (!isOpen) return []
    const entry = (id: string, label: string, aux: Aux): Entry => ({ id, label, auxiliaryData: aux })
    const open = (to: string) => () => goTo(to)
    const remember = (to: string, r: Omit<RecentEntry, 'to'>) => () => {
      rememberRecent(userId, { ...r, to })
      goTo(to)
    }
    const operator = can('operator')
    const admin = can('admin')
    const actions = t('search.actions')
    const prefs = t('search.prefs')
    const pages = (links: NavLink[], suffix?: string) => links.filter(l => !l.external)
      .map(l => entry(`page:${l.href}`, l.label, { group: t('search.pages'), icon: l.icon, suffix, keys: goKeys(l.href), run: open(l.href) }))
    const dark = theme === 'dark' || (theme === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches)
    const repo = (p: Project) => p.repo_full_name ?? p.slug

    return [
      ...readRecents(userId).map(r => entry(`recent:${r.to}`, r.label, { group: t('search.recent'), icon: RECENT_ICONS[r.kind], suffix: r.suffix, run: remember(r.to, r) })),
      ...(operator ? [entry('add-project', t('search.addProject'), { group: actions, icon: FolderPlus, run: open('/projects/new') })] : []),
      entry('open-findings', t('search.openFindings'), { group: actions, icon: ListChecks, keys: goKeys('/findings'), run: open('/findings') }),
      entry('critical-findings', t('search.criticalFindings'), { group: actions, icon: Siren, run: open('/findings?severity=critical,high') }),
      entry('secrets', t('search.secretsToRevoke'), { group: actions, icon: KeyRound, run: open('/findings?secret=true') }),
      entry('queue', t('search.openQueue'), { group: actions, icon: ListOrdered, keys: goKeys('/scans'), run: open('/scans') }),
      ...(admin
        ? [
            entry('install-module', t('search.installModule'), { group: actions, icon: Blocks, keys: goKeys('/catalog'), run: open('/catalog') }),
            entry('check-updates', t('search.checkUpdates'), { group: actions, icon: Download, run: open('/updates') }),
          ]
        : []),
      entry('glossary', t('glossary.title'), { group: actions, icon: BookOpen, run: open('/help/glossary') }),
      // Le lancement se confirme toujours dans la modale du projet.
      ...(operator
        ? projects.filter(p => !p.archived_at)
            .map(p => entry(`launch:${p.id}`, p.name, { group: t('search.launchScan'), icon: Play, suffix: repo(p), run: open(`/projects/${p.id}?launch=1`) }))
        : []),
      ...sections.flatMap(s => s.entries.flatMap(e => e.kind === 'link' ? pages([e]) : pages(e.items, e.label))),
      ...projects.map(p => entry(`project:${p.id}`, p.name, {
        group: t('search.projects'),
        icon: FolderGit2,
        suffix: repo(p),
        run: remember(`/projects/${p.id}`, { kind: 'project', label: p.name, suffix: repo(p) }),
      })),
      ...scans.map((s) => {
        const label = `${s.project_name} #${s.number}`
        return entry(`scan:${s.id}`, label, {
          group: t('search.scans'),
          ...(s.verdict ? VERDICT[s.verdict]! : { icon: ScanSearch }),
          suffix: [s.ref, s.verdict ? t(`scans.verdicts.${s.verdict}`) : null].filter(Boolean).join(' · '),
          run: remember(`/scans/${s.id}`, { kind: 'scan', label, suffix: s.ref }),
        })
      }),
      entry('theme', t(dark ? 'search.themeLight' : 'search.themeDark'), { group: prefs, icon: dark ? Sun : Moon, run: () => setTheme(dark ? 'light' : 'dark') }),
      entry('locale', t(locale === 'fr' ? 'search.switchToEnglish' : 'search.switchToFrench'), { group: prefs, icon: Languages, run: () => setLocale(locale === 'fr' ? 'en' : 'fr') }),
      entry('density', t(density === 'compact' ? 'search.densityComfortable' : 'search.densityCompact'), { group: prefs, icon: Rows3, run: () => setDensity(density === 'compact' ? 'comfortable' : 'compact') }),
      ...GLOSSARY_TERMS.map(id => entry(`term:${id}`, t(`glossary.terms.${id}.term`), {
        group: t('search.glossary'),
        icon: BookOpen,
        suffix: t(`glossary.terms.${id}.short`),
        run: open(`/help/glossary#${id}`),
      })),
    ]
  }, [isOpen, t, locale, setLocale, can, userId, theme, setTheme, density, setDensity, projects, scans, sections])

  // Résultats de la dernière recherche serveur : retrouvés au moment du choix.
  const found = useRef<Entry[]>([])
  const lastSearch = useRef(0)
  const source = useMemo<SearchSource<Entry>>(() => {
    let timer: ReturnType<typeof setTimeout> | undefined
    async function searchFindings(q: string): Promise<Entry[]> {
      await new Promise<void>((resolve) => {
        timer = setTimeout(resolve, DEBOUNCE_MS)
      })
      const r = await api<{ items: Finding[] }>('/api/findings', { query: { q, limit: 6, status: 'new,confirmed' } })
      return r.items.map(f => ({
        id: `finding:${f.id}`,
        label: f.title,
        auxiliaryData: {
          group: t('search.findings'),
          icon: Bug,
          color: SEVERITY_COLOR[f.severity],
          prefix: t(`findings.severity.${f.severity}`),
          suffix: [f.project_name, f.path].filter(Boolean).join(' · '),
          run: () => {
            const to = `/findings?finding=${f.id}`
            rememberRecent(userId, { kind: 'finding', label: f.title, suffix: f.project_name, to })
            goTo(to)
          },
        },
      }))
    }
    return {
      bootstrap: () => entries,
      cancel: () => clearTimeout(timer),
      async search(query, context) {
        const q = query.trim()
        const local = entries.filter(e => !e.id.startsWith('recent:') && matches(q, e.label, e.auxiliaryData?.suffix))
        found.current = []
        const mine = ++lastSearch.current
        if (q.length < SEARCH_MIN) return local
        context?.update(local)
        const findings = await searchFindings(q).catch(() => [])
        // Une réponse lente d'une saisie dépassée n'est pas retenue.
        if (mine === lastSearch.current) found.current = findings
        return [...local, ...findings]
      },
    }
  }, [entries, api, t, userId])

  return (
    <CommandPalette
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      searchSource={source}
      label={t('search.button')}
      input={<CommandPaletteInput placeholder={t('search.placeholder')} label={t('search.button')} />}
      emptySearchText={t('search.empty')}
      onValueChange={id => [...entries, ...found.current].find(e => e.id === id)?.auxiliaryData?.run()}
      renderItem={({ label, auxiliaryData: a }) => (
        <HStack gap={2} vAlign="center" width="100%">
          {a && <Icon icon={a.icon} size="sm" color={a.color ?? 'secondary'} />}
          {a?.prefix && <Text color="secondary">{a.prefix}</Text>}
          <Text>{label}</Text>
          <StackItem size="fill">
            {a?.suffix && <Text color="secondary" maxLines={1}>{a.suffix}</Text>}
          </StackItem>
          {a?.keys && (
            <HStack gap={1}>
              <Kbd keys="g" />
              <Kbd keys={a.keys} />
            </HStack>
          )}
        </HStack>
      )}
      data-testid="command-palette"
    />
  )
}
