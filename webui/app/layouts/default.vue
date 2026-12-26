<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

<script setup lang="ts">
import type { DropdownMenuItem, NavigationMenuItem } from '@nuxt/ui'
import type { CatalogView } from '~/composables/useCatalog'

const { t, locale, setLocale } = useI18n()
const session = useSession()
const { api, errorToast } = useApi()
const toast = useToast()
const loggingOut = ref(false)

const user = computed(() => session.state.value.user)

// Langue : celle du compte au chargement, puis enregistrée à chaque changement.
const appliedUserLocale = ref(false)
watchEffect(() => {
  if (user.value && !appliedUserLocale.value) {
    appliedUserLocale.value = true
    if (user.value.locale !== locale.value) void setLocale(user.value.locale)
  }
})
watch(locale, async (value) => {
  const u = user.value
  if (!u || u.locale === value || (value !== 'fr' && value !== 'en')) return
  try {
    await api('/api/account', { method: 'PATCH', body: { locale: value } })
    u.locale = value
  }
  catch {
    // préférence non enregistrée : sans conséquence
  }
})

// Applications web des modules « service » installés, sains et actifs
// (section 3.4 : <libellé>.<nom de l'appliance>). Chargées à l'ouverture,
// puis rechargées en quittant le catalogue, ou au changement de page
// quand la dernière lecture date de plus de 30 s.
const route = useRoute()
// Lien affiché seulement en https, vers <libellé>.<nom de l'appliance>.
function safeAppUrl(r: { hostname: string, url: string } | null | undefined): string | null {
  if (!r?.hostname || !r.url) return null
  try {
    const u = new URL(r.url)
    return u.protocol === 'https:' && u.hostname.startsWith(`${r.hostname}.`) && !u.username && !u.password ? u.href : null
  }
  catch {
    return null
  }
}
const serviceApps = ref<{ id: string, name: string, url: string }[]>([])
// Installation de modules en cours : avancement « n/N » sur l'entrée Catalogue,
// relu toutes les 5 s tant qu'elle dure, où que l'on soit dans la console.
const installBadge = ref<string | undefined>(undefined)
// Mises à jour de modules disponibles (catalogue signé plus récent que la version installée).
const updatesBadge = ref<string | undefined>(undefined)
let installTimer: ReturnType<typeof setTimeout> | undefined
const DONE_STATES = new Set(['ok', 'failed', 'set_aside', 'rolled_back', 'cancelled'])
function trackInstall(view: CatalogView) {
  const op = (view.operations ?? []).find(o => !o.finished_at && o.kind === 'install')
  const items = op?.items ?? []
  installBadge.value = op ? (items.length ? `${items.filter(i => DONE_STATES.has(i.state)).length}/${items.length}` : '…') : undefined
  if (installTimer) clearTimeout(installTimer)
  installTimer = op ? setTimeout(() => void loadServiceApps(), 5000) : undefined
}
onBeforeUnmount(() => installTimer && clearTimeout(installTimer))
// Installation lancée depuis une boîte d'installation : suivie aussitôt.
const installStarted = useState<number>('scanoria.installStarted', () => 0)
watch(installStarted, () => void loadServiceApps())
async function loadServiceApps() {
  try {
    const view = await api<CatalogView>('/api/catalog')
    trackInstall(view)
    const updates = view.modules.filter(m => m.installed && m.update_available).length
    updatesBadge.value = updates ? String(updates) : undefined
    serviceApps.value = view.modules
      .filter(m => m.installed?.type === 'service' && m.installed.enabled && m.installed.status === 'healthy')
      .flatMap((m) => {
        const url = safeAppUrl(m.installed!.route)
        return url ? [{ id: m.id, name: m.name, url }] : []
      })
      .sort((a, b) => a.name.localeCompare(b.name))
  }
  catch {
    // menu sans les applications : sans conséquence ; une installation suivie
    // continue d'être relue (console redémarrée pendant une mise à jour…).
    if (installBadge.value) {
      if (installTimer) clearTimeout(installTimer)
      installTimer = setTimeout(() => void loadServiceApps(), 5000)
    }
  }
}
let loadedAt = 0
async function refreshServiceApps() {
  loadedAt = Date.now()
  await loadServiceApps()
}
onMounted(refreshServiceApps)
watch(() => route.path, (to, from) => {
  if (from?.startsWith('/catalog') || Date.now() - loadedAt > 30_000) void refreshServiceApps()
})

// 0.7 (B, F5) : demandes d'exception en attente, pour les administrateurs.
const pending = usePendingExceptions()
onMounted(() => void pending.refresh())
watch(() => route.path, () => void pending.refreshIfStale())

/**
 * Menu latéral compact, en catégories et sous-catégories :
 * - catégorie = titre (Analyse, Modules, Administration), visible déplié ;
 * - sous-catégorie = groupe repliable (Suivi, Politiques, Intégrations…) ;
 * - les entrées les plus utilisées restent directement visibles.
 * Menu replié : chaque sous-catégorie ouvre au survol une liste de ses entrées.
 * Les groupes ouverts sont mémorisés par navigateur ; le groupe de la page
 * affichée s'ouvre de lui-même. Un groupe sans entrée visible (droits) disparaît.
 * Ajouter une entrée : la placer dans la sous-catégorie qui correspond à son usage.
 */
type NavEntry = NavigationMenuItem & { value?: string }
const NAV_KEY = 'scanoria.nav.open'
function readOpenGroups(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(NAV_KEY) ?? '[]')
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  }
  catch {
    return []
  }
}
const openGroups = ref<string[]>(readOpenGroups())
// Menu replié (icônes seules) : suivi de la barre latérale, qui le mémorise elle-même.
const sidebarCollapsed = ref(false)
function setOpenGroups(value: string[] | string | undefined) {
  openGroups.value = Array.isArray(value) ? value : value ? [value] : []
  try {
    localStorage.setItem(NAV_KEY, JSON.stringify(openGroups.value))
  }
  catch {
    // mémorisation indisponible (navigation privée…) : sans conséquence
  }
}

const navItems = computed<NavEntry[]>(() => {
  // Entrée active selon le chemin, sous-pages comprises (/scans/42 → Analyses).
  const under = (p: string) => route.path === p || route.path.startsWith(`${p}/`)
  const systemPages = ['/system/tls', '/system/users', '/system/ai', '/system/audit', '/system/about', '/system/licenses', '/system/offline', '/system/config', '/system/oidc', '/system/notifications', '/system/tickets', '/system/dast', '/system/registries', '/system/defectdojo', '/system/identity', '/system/monitoring', '/system/mcp']
  const keep = (items: (NavEntry | false)[]) => items.filter((i): i is NavEntry => !!i)
  const title = (label: string): NavEntry => ({ label, type: 'label' })
  // Sous-catégorie repliable ; mise en évidence quand elle est fermée sur la page active.
  const group = (value: string, label: string, icon: string, items: (NavEntry | false)[], badge?: string): NavEntry[] => {
    const children = keep(items)
    if (!children.length) return []
    // Mis en évidence quand ses entrées ne se voient pas : groupe fermé, ou menu replié.
    const hidden = sidebarCollapsed.value || !openGroups.value.includes(value)
    const active = children.some(c => c.active) && hidden
    // Menu replié : liste ouverte au clic (souris, toucher, Entrée ou Espace), pas seulement au survol.
    return [{ value, label, icon, children, active, badge: hidden ? badge : undefined, popover: { mode: 'click' } }]
  }
  const pendingBadge = pending.count.value ? String(pending.count.value) : undefined
  // Nom accessible explicite : le menu replié n'affiche que les icônes.
  const named = (i: NavEntry): NavEntry => i.type === 'label'
    ? i
    : { ...i, 'aria-label': i.badge ? `${i.label} (${i.badge})` : i.label, ...(i.children ? { children: i.children.map(named) } : {}) }

  return ([
    // Page React : le plugin ui-switch recharge la page, l'entrée n'est donc jamais active ici.
    { label: t('nav.dashboard'), icon: 'i-lucide-layout-dashboard', to: '/' },

    title(t('nav.groups.analysis')),
    { label: t('projects.nav'), icon: 'i-lucide-folder-git-2', to: '/projects', active: under('/projects') },
    { label: t('scans.nav'), icon: 'i-lucide-scan-search', to: '/scans', active: under('/scans') && !under('/scans/health') },
    { label: t('nav.findings'), icon: 'i-lucide-list-checks', to: '/findings', active: under('/findings') && !under('/findings/approvals') },
    // Page React (1.6.0) : jamais active ici.
    { label: t('online.nav'), icon: 'i-lucide-globe', to: '/applications' },
    { label: t('veille.nav'), icon: 'i-lucide-rss', to: '/veille', active: under('/veille') },
    ...group('follow', t('nav.groups.follow'), 'i-lucide-clipboard-list', [
      session.can('admin') && { label: t('triage.approvals.nav'), icon: 'i-lucide-stamp', to: '/findings/approvals', active: under('/findings/approvals'), badge: pendingBadge },
      { label: t('reliability.nav'), icon: 'i-lucide-target', to: '/findings/reliability' },
      { label: t('variants.nav'), icon: 'i-lucide-copy', to: '/findings/variants' },
      { label: t('proofs.nav'), icon: 'i-lucide-link-2', to: '/findings/proofs' },
      { label: t('protections.nav'), icon: 'i-lucide-filter', to: '/findings/protections' },
      { label: t('codeCoverage.nav'), icon: 'i-lucide-languages', to: '/findings/coverage' },
      { label: t('components.nav'), icon: 'i-lucide-boxes', to: '/components', active: under('/components') },
      { label: t('reports.nav'), icon: 'i-lucide-file-chart-column', to: '/reports', active: under('/reports') },
      { label: t('health.nav'), icon: 'i-lucide-activity', to: '/scans/health', active: under('/scans/health') },
    ], pendingBadge),
    ...group('policies', t('nav.groups.policies'), 'i-lucide-gauge', [
      { label: t('gates.nav'), icon: 'i-lucide-gauge', to: '/gates', active: under('/gates') },
      { label: t('profiles.nav'), icon: 'i-lucide-layers', to: '/profiles', active: under('/profiles') },
      { label: t('rulesets.nav'), icon: 'i-lucide-file-code-2', to: '/rulesets', active: under('/rulesets') },
      { label: t('licenses.nav'), icon: 'i-lucide-scale', to: '/system/licenses', active: under('/system/licenses') },
    ]),

    title(t('nav.groups.modules')),
    { label: t('nav.catalog'), icon: 'i-lucide-layout-grid', to: '/catalog', active: (under('/catalog') && !under('/catalog/updates')) || under('/modules'), badge: installBadge.value },
    { label: t('moduleUpdates.nav'), icon: 'i-lucide-package-check', to: '/catalog/updates', active: under('/catalog/updates'), badge: updatesBadge.value },
    ...group('apps', t('nav.groups.apps'), 'i-lucide-app-window', serviceApps.value.map(app => ({ label: app.name, icon: 'i-lucide-app-window', to: app.url, target: '_blank' }))),

    title(t('nav.groups.admin')),
    ...group('integrations', t('nav.groups.integrations'), 'i-lucide-plug', [
      session.can('admin') && { label: t('tickets.nav'), icon: 'i-lucide-ticket', to: '/system/tickets', active: under('/system/tickets') },
      session.can('admin') && { label: t('notify.nav'), icon: 'i-lucide-bell-ring', to: '/system/notifications', active: under('/system/notifications') },
      session.can('operator') && { label: t('dast.nav'), icon: 'i-lucide-radar', to: '/system/dast', active: under('/system/dast') },
      session.can('admin') && { label: t('registries.nav'), icon: 'i-lucide-container', to: '/system/registries', active: under('/system/registries') },
      session.can('admin') && { label: t('dojo.nav'), icon: 'i-lucide-bug', to: '/system/defectdojo', active: under('/system/defectdojo') },
      session.can('admin') && { label: t('oidcIssuers.nav'), icon: 'i-lucide-key-round', to: '/system/oidc', active: under('/system/oidc') },
    ]),
    ...group('platform', t('nav.groups.platform'), 'i-lucide-server', [
      { label: t('nav.system'), icon: 'i-lucide-server', to: '/system', active: under('/system') && !systemPages.some(under) },
      { label: t('nav.tls'), icon: 'i-lucide-shield-check', to: '/system/tls', active: under('/system/tls') },
      session.can('operator') && { label: t('nav.short.ai'), icon: 'i-lucide-sparkles', to: '/system/ai', active: under('/system/ai') },
      session.can('operator') && { label: t('nav.offline'), icon: 'i-lucide-package-open', to: '/system/offline', active: under('/system/offline') },
      session.can('admin') && { label: t('appconfig.nav'), icon: 'i-lucide-file-cog', to: '/system/config', active: under('/system/config') },
      { label: t('nav.updates'), icon: 'i-lucide-refresh-cw', to: '/updates', active: under('/updates') },
    ]),
    ...group('access', t('nav.groups.access'), 'i-lucide-shield-user', [
      session.can('admin') && { label: t('nav.users'), icon: 'i-lucide-users', to: '/system/users', active: under('/system/users') },
      session.can('admin') && { label: t('identity.nav'), icon: 'i-lucide-id-card', to: '/system/identity', active: under('/system/identity') },
      session.can('operator') && { label: t('nav.audit'), icon: 'i-lucide-scroll-text', to: '/system/audit', active: under('/system/audit') },
      { label: t('mcp.nav'), icon: 'i-lucide-bot', to: '/system/mcp', active: under('/system/mcp') },
    ]),
    ...group('operations', t('nav.groups.operations'), 'i-lucide-hard-drive', [
      session.can('admin') && { label: t('backup.nav'), icon: 'i-lucide-hard-drive-download', to: '/backups', active: under('/backups') },
      session.can('admin') && { label: t('monitoring.nav'), icon: 'i-lucide-activity', to: '/system/monitoring', active: under('/system/monitoring') },
    ]),
    { label: t('glossary.nav'), icon: 'i-lucide-book-open', to: '/help/glossary', active: under('/help/glossary') },
    { label: t('nav.short.about'), icon: 'i-lucide-info', to: '/system/about', active: under('/system/about') },
  ] as NavEntry[]).map(named)
})

// Le groupe qui contient la page affichée s'ouvre de lui-même (et le reste).
watch(() => route.path, () => {
  const current = navItems.value.find(i => i.children?.some(c => c.active))?.value
  if (current && !openGroups.value.includes(current)) setOpenGroups([...openGroups.value, current])
}, { immediate: true })

async function logout() {
  loggingOut.value = true
  try {
    await api('/api/auth/logout', { method: 'POST' })
  }
  catch (err) {
    toast.add(errorToast(err))
  }
  finally {
    loggingOut.value = false
    session.clear()
    await navigateTo('/login')
  }
}

const userMenu = computed<DropdownMenuItem[][]>(() => [
  [{ label: t('nav.account'), icon: 'i-lucide-user-cog', to: '/account' }, { label: t('notify.mine.nav'), icon: 'i-lucide-bell', to: '/notifications' }],
  [{ label: t('nav.logout'), icon: 'i-lucide-log-out', onSelect: () => void logout() }],
])
</script>

<template>
  <UDashboardGroup>
    <!-- id : cookie dashboard-sidebar-menu, partagé avec l'application React (ui/src/lib/prefs.ts). -->
    <UDashboardSidebar
      id="menu"
      v-model:collapsed="sidebarCollapsed"
      collapsible
      :ui="{ footer: 'border-t border-default' }"
    >
      <template #header="{ collapsed }">
        <!-- Lien simple : l'accueil est servi par l'application React, la page est rechargée. -->
        <a
          href="/"
          class="flex items-center gap-2 font-semibold"
        >
          <UIcon
            name="i-lucide-scan-search"
            class="size-6 text-primary"
          />
          <span v-if="!collapsed">{{ t('app.name') }}</span>
        </a>
      </template>

      <template #default="{ collapsed }">
        <!-- Recherche globale : Ctrl+K (⌘K sur Mac), ou ce bouton. -->
        <UDashboardSearchButton
          :collapsed="collapsed"
          :label="t('search.button')"
          class="mb-1"
          data-testid="search-button"
        />
        <UNavigationMenu
          :collapsed="collapsed"
          :items="navItems"
          :model-value="openGroups"
          orientation="vertical"
          tooltip
          :aria-label="t('nav.label')"
          :ui="{
            // Menu replié : un trait sépare les catégories (titres masqués).
            root: collapsed ? 'gap-0 [&_li:empty]:my-1.5 [&_li:empty]:mx-1 [&_li:empty]:border-t [&_li:empty]:border-default' : 'gap-0',
            list: 'gap-px',
            label: 'px-2.5 pt-3 pb-0.5 text-[10px]/4 font-semibold uppercase tracking-wider text-dimmed',
            link: 'py-1 text-[13px]',
            linkLeadingIcon: 'size-4',
            childList: collapsed ? undefined : 'ms-[18px] mt-px border-default',
            childItem: collapsed ? undefined : 'ps-1',
            childLink: 'py-1 text-[13px]',
          }"
          @update:model-value="setOpenGroups"
        />
      </template>

      <template #footer="{ collapsed }">
        <UDropdownMenu
          v-if="user"
          :items="userMenu"
          :content="{ align: 'start' }"
        >
          <UButton
            color="neutral"
            variant="ghost"
            block
            :loading="loggingOut"
            :label="collapsed ? undefined : user.display_name || user.username"
            :trailing-icon="collapsed ? undefined : 'i-lucide-chevrons-up-down'"
            icon="i-lucide-circle-user"
          />
        </UDropdownMenu>
      </template>
    </UDashboardSidebar>

    <slot />
    <GlobalSearch :pages="navItems" />
    <!-- 0.9 (E, I21) : assistant « Demander à Scanoria », masqué sans connecteur IA. -->
    <AssistantLauncher />
  </UDashboardGroup>
</template>
