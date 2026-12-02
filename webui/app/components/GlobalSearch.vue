<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Recherche globale (Ctrl+K, ⌘K sur Mac) : pages de la console, actions
rapides, projets, analyses récentes, résultats (recherche côté serveur dès
3 caractères) et termes du glossaire. Lecture seule : chaque entrée ouvre une
page ; rien n'est lancé sans passer par la page et sa confirmation.
-->

<script setup lang="ts">
import type { CommandPaletteGroup, CommandPaletteItem, NavigationMenuItem } from '@nuxt/ui'
import type { Project } from '~/composables/useProjects'
import type { ScanSummary } from '~/composables/useScans'
import { GLOSSARY_TERMS } from '~/utils/glossary'

const props = defineProps<{ pages: NavigationMenuItem[] }>()
const open = defineModel<boolean>('open', { default: false })

const { t } = useI18n()
const session = useSession()
const { api } = useApi()
const { density, setDensity } = useDisplayPrefs()

const term = ref('')
const projects = ref<Project[]>([])
const scans = ref<ScanSummary[]>([])
const findings = ref<{ id: string, title: string, severity: string, project_name: string, path: string | null }[]>([])
const loading = ref(false)
let loadedAt = 0

// Projets et analyses récentes : chargés à l'ouverture, relus après 30 s.
watch(open, async (value) => {
  if (!value || Date.now() - loadedAt < 30_000) return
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

function flatten(items: NavigationMenuItem[], parent?: string): CommandPaletteItem[] {
  return items.flatMap((i) => {
    if (i.children?.length) return flatten(i.children, String(i.label ?? ''))
    if (typeof i.to !== 'string' || i.type === 'label' || i.target === '_blank') return []
    return [{ label: String(i.label ?? ''), suffix: parent, icon: i.icon, to: i.to }]
  })
}

const go = (to: string) => () => {
  open.value = false
  void navigateTo(to)
}

const groups = computed<CommandPaletteGroup<CommandPaletteItem>[]>(() => {
  const actions: CommandPaletteItem[] = [
    ...(session.can('operator') ? [{ label: t('search.addProject'), icon: 'i-lucide-folder-plus', onSelect: go('/projects/new') }] : []),
    { label: t('search.openFindings'), icon: 'i-lucide-list-checks', onSelect: go('/findings') },
    { label: t('search.openQueue'), icon: 'i-lucide-list-ordered', onSelect: go('/scans') },
    { label: t('glossary.title'), icon: 'i-lucide-book-open', onSelect: go('/help/glossary') },
    {
      label: density.value === 'compact' ? t('search.densityComfortable') : t('search.densityCompact'),
      icon: 'i-lucide-rows-3',
      onSelect: () => setDensity(density.value === 'compact' ? 'comfortable' : 'compact'),
    },
  ]
  const out: CommandPaletteGroup<CommandPaletteItem>[] = [
    { id: 'actions', label: t('search.actions'), items: actions },
    { id: 'pages', label: t('search.pages'), items: flatten(props.pages) },
    {
      id: 'projects',
      label: t('search.projects'),
      items: projects.value.map(p => ({ label: p.name, suffix: p.repo_full_name ?? p.slug, icon: 'i-lucide-folder-git-2', onSelect: go(`/projects/${p.id}`) })),
    },
    {
      id: 'scans',
      label: t('search.scans'),
      items: scans.value.map(s => ({ label: `${s.project_name} #${s.number}`, suffix: s.ref, icon: 'i-lucide-scan-search', onSelect: go(`/scans/${s.id}`) })),
    },
    {
      id: 'glossary',
      label: t('search.glossary'),
      items: GLOSSARY_TERMS.map(id => ({ label: t(`glossary.terms.${id}.term`), suffix: t(`glossary.terms.${id}.short`), icon: 'i-lucide-book-open', onSelect: go(`/help/glossary#${id}`) })),
    },
  ]
  if (findings.value.length) {
    out.splice(1, 0, {
      id: 'findings',
      label: t('search.findings'),
      ignoreFilter: true,
      items: findings.value.map(f => ({
        label: f.title,
        suffix: [f.project_name, f.path].filter(Boolean).join(' · '),
        icon: 'i-lucide-bug',
        onSelect: go(`/findings?finding=${f.id}`),
      })),
    })
  }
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
  >
    <template #empty>
      <p class="py-6 text-center text-sm text-muted">
        {{ t('search.empty') }}
      </p>
    </template>
  </UDashboardSearch>
</template>
