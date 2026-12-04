<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Palette de commandes (Ctrl+K, ⌘K sur Mac) : éléments récents, actions,
pages, projets, analyses récentes, résultats (recherche côté serveur dès
3 caractères) et termes du glossaire. Actions par projet (« Lancer une
analyse… » ouvre la modale de lancement du projet, qui demande toujours la
confirmation), thème et langue, gravité et verdict en couleur, raccourcis
« g » puis une lettre vers les pages principales. Rien n'est lancé depuis la
palette : chaque entrée ouvre une page ou une modale de la console.
-->

<script setup lang="ts">
import type { CommandPaletteGroup, CommandPaletteItem, NavigationMenuItem } from '@nuxt/ui'
import type { Project } from '~/composables/useProjects'
import type { ScanSummary } from '~/composables/useScans'
import { verdictColor } from '~/composables/useScans'
import { GLOSSARY_TERMS } from '~/utils/glossary'
import { GO_SHORTCUTS, readRecents, rememberRecent, type RecentEntry } from '~/utils/palette'

const props = defineProps<{ pages: NavigationMenuItem[] }>()
const open = defineModel<boolean>('open', { default: false })

const { t, locale, setLocale } = useI18n()
const session = useSession()
const { api } = useApi()
const { theme, density, setDensity } = useDisplayPrefs()
const colorMode = useColorMode()

const term = ref('')
const projects = ref<Project[]>([])
const scans = ref<ScanSummary[]>([])
const findings = ref<{ id: string, title: string, severity: string, project_name: string, path: string | null }[]>([])
const recents = ref<RecentEntry[]>([])
const loading = ref(false)
let loadedAt = 0

// Projets et analyses récentes : chargés à l'ouverture, relus après 30 s.
watch(open, async (value) => {
  if (!value) return
  recents.value = readRecents(session.state.value.user?.id)
  if (Date.now() - loadedAt < 30_000) return
  loadedAt = Date.now()
  const [p, s] = await Promise.allSettled([
    api<{ items: Project[] }>('/api/projects'),
    api<{ items: ScanSummary[] }>('/api/scans', { query: { limit: 8 } }),
  ])
  projects.value = p.status === 'fulfilled' ? p.value.items : []
  scans.value = s.status === 'fulfilled' ? s.value.items : []
}, { immediate: true })

// Résultats : recherche côté serveur (titre, règle, chemin, CVE, paquet).
let timer: ReturnType<typeof setTimeout> | undefined
let seq = 0
watch(term, (value) => {
  if (timer) clearTimeout(timer)
  const q = value.trim()
  if (q.length < 3) {
    findings.value = []
    loading.value = false
    return
  }
  loading.value = true
  timer = setTimeout(async () => {
    const mine = ++seq
    try {
      const res = await api<{ items: typeof findings.value }>('/api/findings', { query: { q, limit: 6, status: 'new,confirmed' } })
      if (mine === seq) findings.value = res.items
    }
    catch {
      if (mine === seq) findings.value = []
    }
    finally {
      if (mine === seq) loading.value = false
    }
  }, 250)
})
onBeforeUnmount(() => timer && clearTimeout(timer))

// « g » puis une lettre : pages principales (hors champs de saisie, et
// jamais derrière une boîte de dialogue ouverte).
defineShortcuts(Object.fromEntries(GO_SHORTCUTS.map(s => [`g-${s.key}`, () => {
  if (!document.querySelector('[role="dialog"], [role="alertdialog"]')) void navigateTo(s.to)
}])))
const kbdsFor = (to: string) => {
  const s = GO_SHORTCUTS.find(x => x.to === to)
  return s ? ['G', s.key.toUpperCase()] : undefined
}

function flatten(items: NavigationMenuItem[], parent?: string): CommandPaletteItem[] {
  return items.flatMap((i) => {
    if (i.children?.length) return flatten(i.children, String(i.label ?? ''))
    if (typeof i.to !== 'string' || i.type === 'label' || i.target === '_blank') return []
    // Lien natif (href, ouverture dans un nouvel onglet) : seule une action passe par onSelect.
    return [{ label: String(i.label ?? ''), suffix: parent, icon: i.icon, kbds: kbdsFor(i.to), to: i.to }]
  })
}

const go = (to: string, recent?: Omit<RecentEntry, 'to'>) => () => {
  open.value = false
  if (recent) rememberRecent(session.state.value.user?.id, { ...recent, to })
  void navigateTo(to)
}

const SEVERITY_TEXT: Record<string, string> = {
  critical: 'text-error', high: 'text-warning', medium: 'text-primary', low: 'text-info', info: 'text-muted',
}
const VERDICT_TEXT: Record<string, string> = { success: 'text-success', error: 'text-error', warning: 'text-warning', neutral: 'text-muted' }
const ICONS: Record<RecentEntry['kind'], string> = {
  project: 'i-lucide-folder-git-2', scan: 'i-lucide-scan-search', finding: 'i-lucide-bug',
}

const projectItem = (p: Project): CommandPaletteItem => ({
  label: p.name,
  suffix: p.repo_full_name ?? p.slug,
  icon: ICONS.project,
  onSelect: go(`/projects/${p.id}`, { kind: 'project', label: p.name, suffix: p.repo_full_name ?? p.slug }),
})

const groups = computed<CommandPaletteGroup<CommandPaletteItem>[]>(() => {
  const canOperate = session.can('operator')
  const launchable = projects.value.filter(p => !p.archived_at)
  const dark = colorMode.value === 'dark'
  const actions: CommandPaletteItem[] = [
    ...(canOperate && launchable.length
      ? [{
          label: t('search.launchScan'),
          icon: 'i-lucide-play',
          placeholder: t('search.launchScanPlaceholder'),
          children: launchable.map(p => ({
            label: p.name,
            suffix: p.repo_full_name ?? p.slug,
            icon: ICONS.project,
            onSelect: go(`/projects/${p.id}?launch=1`),
          })),
        }]
      : []),
    ...(canOperate ? [{ label: t('search.addProject'), icon: 'i-lucide-folder-plus', onSelect: go('/projects/new') }] : []),
    { label: t('search.openFindings'), icon: 'i-lucide-list-checks', kbds: kbdsFor('/findings'), onSelect: go('/findings') },
    { label: t('search.criticalFindings'), icon: 'i-lucide-siren', onSelect: go('/findings?severity=critical,high') },
    { label: t('search.secretsToRevoke'), icon: 'i-lucide-key-round', onSelect: go('/findings?secret=true') },
    { label: t('search.openQueue'), icon: 'i-lucide-list-ordered', kbds: kbdsFor('/scans'), onSelect: go('/scans') },
    ...(session.can('admin')
      ? [
          { label: t('search.installModule'), icon: 'i-lucide-blocks', kbds: kbdsFor('/catalog'), onSelect: go('/catalog') },
          { label: t('search.checkUpdates'), icon: 'i-lucide-download', onSelect: go('/updates') },
        ]
      : []),
    { label: t('glossary.title'), icon: 'i-lucide-book-open', onSelect: go('/help/glossary') },
  ]
  const prefs: CommandPaletteItem[] = [
    {
      label: dark ? t('search.themeLight') : t('search.themeDark'),
      icon: dark ? 'i-lucide-sun' : 'i-lucide-moon',
      onSelect: () => {
        theme.value = dark ? 'light' : 'dark'
      },
    },
    {
      label: locale.value === 'fr' ? t('search.switchToEnglish') : t('search.switchToFrench'),
      icon: 'i-lucide-languages',
      onSelect: () => void setLocale(locale.value === 'fr' ? 'en' : 'fr'),
    },
    {
      label: density.value === 'compact' ? t('search.densityComfortable') : t('search.densityCompact'),
      icon: 'i-lucide-rows-3',
      onSelect: () => setDensity(density.value === 'compact' ? 'comfortable' : 'compact'),
    },
  ]
  const out: CommandPaletteGroup<CommandPaletteItem>[] = []
  if (recents.value.length && !term.value.trim()) {
    out.push({
      id: 'recent',
      label: t('search.recent'),
      items: recents.value.map(r => ({ label: r.label, suffix: r.suffix, icon: ICONS[r.kind], onSelect: go(r.to, r) })),
    })
  }
  if (findings.value.length) {
    out.push({
      id: 'findings',
      label: t('search.findings'),
      ignoreFilter: true,
      items: findings.value.map(f => ({
        label: f.title,
        prefix: t(`findings.severity.${f.severity}`),
        suffix: [f.project_name, f.path].filter(Boolean).join(' · '),
        icon: 'i-lucide-bug',
        ui: { itemLeadingIcon: SEVERITY_TEXT[f.severity] ?? 'text-muted', itemLabelPrefix: SEVERITY_TEXT[f.severity] ?? 'text-muted' },
        onSelect: go(`/findings?finding=${f.id}`, { kind: 'finding', label: f.title, suffix: f.project_name }),
      })),
    })
  }
  out.push(
    { id: 'actions', label: t('search.actions'), items: actions },
    { id: 'pages', label: t('search.pages'), items: flatten(props.pages) },
    { id: 'projects', label: t('search.projects'), items: projects.value.map(projectItem) },
    {
      id: 'scans',
      label: t('search.scans'),
      items: scans.value.map((s) => {
        const color = verdictColor(s.verdict)
        return {
          label: `${s.project_name} #${s.number}`,
          suffix: [s.ref, s.verdict ? t(`scans.verdicts.${s.verdict}`) : null].filter(Boolean).join(' · '),
          icon: s.verdict === 'passed' ? 'i-lucide-circle-check' : s.verdict === 'failed' ? 'i-lucide-circle-x' : 'i-lucide-scan-search',
          ui: { itemLeadingIcon: VERDICT_TEXT[color] },
          onSelect: go(`/scans/${s.id}`, { kind: 'scan', label: `${s.project_name} #${s.number}`, suffix: s.ref }),
        }
      }),
    },
    { id: 'prefs', label: t('search.prefs'), items: prefs },
    {
      id: 'glossary',
      label: t('search.glossary'),
      items: GLOSSARY_TERMS.map(id => ({ label: t(`glossary.terms.${id}.term`), suffix: t(`glossary.terms.${id}.short`), icon: 'i-lucide-book-open', onSelect: go(`/help/glossary#${id}`) })),
    },
  )
  return out
})
</script>

<template>
  <UDashboardSearch
    v-model:open="open"
    v-model:search-term="term"
    :groups="groups"
    :loading="loading"
    :placeholder="t('search.placeholder')"
    :color-mode="false"
    shortcut="meta_k"
    data-testid="command-palette"
  >
    <template #empty>
      <p class="py-6 text-center text-sm text-muted">
        {{ t('search.empty') }}
      </p>
    </template>
    <template #footer>
      <div
        class="hidden items-center justify-between gap-4 px-1 text-xs text-muted sm:flex"
        data-testid="palette-footer"
      >
        <span class="flex items-center gap-1.5">
          <UKbd value="↑" /><UKbd value="↓" /> {{ t('search.hintMove') }}
        </span>
        <span class="flex items-center gap-1.5">
          <UKbd value="enter" /> {{ t('search.hintOpen') }}
        </span>
        <span class="flex items-center gap-1.5">
          <UKbd value="G" /> + <UKbd value="P" /> {{ t('search.hintGo') }}
        </span>
        <span class="flex items-center gap-1.5">
          <UKbd value="escape" /> {{ t('search.hintClose') }}
        </span>
      </div>
    </template>
  </UDashboardSearch>
</template>
