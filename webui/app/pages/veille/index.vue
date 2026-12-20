<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Veille (W12, W16, W17, W18, W19, W20) : résumé de la semaine en tête du fil, fil des avis qui touchent nos projets, regroupés par
alias (CVE, GHSA, EUVD, OSV ; références CERT-FR et avis CSAF des éditeurs affichés), couverture des sources par écosystème,
et composants ou éditeurs suivis par la personne connectée. Lecture seule hors
de ses propres suivis ; indicateur d'attente pendant chaque chargement.
-->

<script setup lang="ts">
import { certfrUrl } from '#shared/certfr'

type Reason = 'malicious' | 'exploited' | 'weaponized'
interface Advisory {
  key: string
  ids: string[]
  title: string
  severity: string
  risk: Reason[]
  kev: boolean
  maturity: number | null
  epss: number | null
  threat: number | null
  withdrawn: boolean
  attack_path: boolean
  certfr?: string[]
  csaf?: { publisher: string, id: string, url: string }[]
  vendor_not_affected?: number
  mine: boolean
  findings: number
  first_seen_at: string
  activity_at: string
  alerted_at: string | null
  components: { ecosystem: string | null, name: string, version: string | null, fixed: string[] }[]
  projects: { id: string, slug: string, name: string, findings: number, attack_path: boolean, owners: string[] }[]
}
interface Feed { generated_at: string, days: number, total: number, truncated: boolean, items: Advisory[] }
interface SourceView { id: string, scanner: string | null, feed: string, scanner_active: boolean, feed_status: string | null, updated_at: string | null, age_days?: number | null, max_age_days?: number, fresh?: boolean, active: boolean, types: string[] }
interface Coverage {
  generated_at: string
  sources: SourceView[]
  totals: { components: number, covered: number, uncovered: number }
  ecosystems: { type: string, components: number, projects: number, sources: string[] }[]
  uncovered: { total: number, items: { purl: string, ecosystem: string, name: string, version: string | null, projects: { id: string, name: string }[] }[] }
  projects: { id: string, slug: string, name: string, components: number, uncovered: number }[]
}
interface Watch { id: string, kind: 'component' | 'vendor', ecosystem: string | null, name: string, created_at: string }

const { t } = useI18n()
useHead({ title: computed(() => t('veille.title')) })
const { api, errorMessage } = useApi()
const fmt = useFormat()
const route = useRoute()
const router = useRouter()
const toast = useToast()
/** Adresse d'un avis CSAF : https seulement (déjà contrôlée à l'import). */
const httpsUrl = (u: string) => (/^https:\/\/\S+$/.test(u) ? u : null)

const TABS = ['feed', 'coverage', 'sources', 'products', 'upstream', 'watches'] as const
type Tab = typeof TABS[number]
const ANY = 'any'
const WATCH_ECOSYSTEMS = ['npm', 'pypi', 'maven', 'golang', 'cargo', 'gem', 'nuget', 'composer', 'github', 'deb', 'rpm', 'apk']

function queryString(key: string): string | undefined {
  const v = route.query[key]
  return typeof v === 'string' && v ? v : undefined
}
const tab = ref<Tab>(TABS.includes(queryString('tab') as Tab) ? queryString('tab') as Tab : 'feed')
const tabItems = computed(() => TABS.map(v => ({ label: t(`veille.tabs.${v}`), value: v })))

const filters = reactive({
  days: ['7', '30', '90', '365'].includes(queryString('days') ?? '') ? queryString('days')! : '30',
  risk: queryString('risk') === 'high' ? 'high' : 'all',
  sort: queryString('sort') === 'risk' ? 'risk' : 'recent',
  mine: queryString('mine') === 'true',
  q: queryString('q') ?? '',
})
const projectId = queryString('project_id') && /^[0-9a-f-]{36}$/i.test(queryString('project_id')!) ? queryString('project_id') : undefined
const daysItems = computed(() => ['7', '30', '90', '365'].map(d => ({ label: t('veille.filters.days', { days: d }), value: d })))
const riskItems = computed(() => [{ label: t('veille.filters.riskAll'), value: 'all' }, { label: t('veille.filters.riskHigh'), value: 'high' }])
const sortItems = computed(() => [{ label: t('veille.filters.sortRecent'), value: 'recent' }, { label: t('veille.filters.sortRisk'), value: 'risk' }])

const feed = ref<Feed | null>(null)
const feedLoading = ref(false)
const feedError = ref<string | null>(null)

async function loadFeed() {
  feedLoading.value = true
  feedError.value = null
  const q = filters.q.trim()
  const query: Record<string, string> = { days: filters.days, risk: filters.risk, sort: filters.sort, mine: String(filters.mine) }
  if (q.length >= 2) query.q = q
  if (projectId) query.project_id = projectId
  try {
    feed.value = await api<Feed>('/api/veille', { query })
    void router.replace({ query: { tab: tab.value === 'feed' ? undefined : tab.value, ...query, mine: filters.mine ? 'true' : undefined, days: filters.days === '30' ? undefined : filters.days, risk: filters.risk === 'all' ? undefined : filters.risk, sort: filters.sort === 'recent' ? undefined : filters.sort } })
  }
  catch (err) {
    feedError.value = errorMessage(err)
    feed.value = null
  }
  finally {
    feedLoading.value = false
  }
}

const coverage = ref<Coverage | null>(null)
const coverageLoading = ref(false)
const coverageError = ref<string | null>(null)
async function loadCoverage() {
  coverageLoading.value = true
  coverageError.value = null
  try {
    coverage.value = await api<Coverage>('/api/veille/coverage')
  }
  catch (err) {
    coverageError.value = errorMessage(err)
  }
  finally {
    coverageLoading.value = false
  }
}

const watches = ref<Watch[] | null>(null)
const watchesLoading = ref(false)
const watchesError = ref<string | null>(null)
const watchForm = reactive({ kind: 'component' as 'component' | 'vendor', ecosystem: ANY, name: '' })
const kindItems = computed(() => [{ label: t('veille.watches.kindComponent'), value: 'component' }, { label: t('veille.watches.kindVendor'), value: 'vendor' }])
const ecosystemItems = computed(() => [{ label: t('veille.watches.anyEcosystem'), value: ANY }, ...WATCH_ECOSYSTEMS.map(e => ({ label: e, value: e }))])
const adding = ref(false)
const removing = ref<string | null>(null)

async function loadWatches() {
  watchesLoading.value = true
  watchesError.value = null
  try {
    watches.value = (await api<{ items: Watch[] }>('/api/veille/watches')).items
  }
  catch (err) {
    watchesError.value = errorMessage(err)
  }
  finally {
    watchesLoading.value = false
  }
}

async function addWatch() {
  if (!watchForm.name.trim()) return
  adding.value = true
  try {
    await api('/api/veille/watches', { method: 'POST', body: { kind: watchForm.kind, ecosystem: watchForm.ecosystem === ANY ? null : watchForm.ecosystem, name: watchForm.name.trim() } })
    watchForm.name = ''
    toast.add({ title: t('veille.watches.added'), color: 'success', icon: 'i-lucide-check' })
    await loadWatches()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    adding.value = false
  }
}

async function removeWatch(w: Watch) {
  removing.value = w.id
  try {
    await api(`/api/veille/watches/${w.id}`, { method: 'DELETE' })
    watches.value = (watches.value ?? []).filter(x => x.id !== w.id)
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    removing.value = null
  }
}

// Les onglets « Sources » (W19), « Produits » (W16) et « Notes de version amont » (W10) chargent eux-mêmes leurs données.
function load(which: Tab) {
  if (which === 'feed') return loadFeed()
  if (which === 'coverage') return loadCoverage()
  if (which === 'watches') return loadWatches()
}
function loaded(which: Tab): boolean {
  if (which === 'feed') return !!feed.value
  if (which === 'coverage') return !!coverage.value
  return which === 'sources' || which === 'products' || which === 'upstream' || !!watches.value
}
watch(tab, (v) => {
  void router.replace({ query: { ...route.query, tab: v === 'feed' ? undefined : v } })
  if (!loaded(v)) void load(v)
})
onMounted(() => {
  void load(tab.value)
  void loadStaleSources()
})

// 1.3.6 (W19) : bases de veille trop anciennes, signalées en tête de page.
const staleSources = ref<string[]>([])
async function loadStaleSources() {
  try {
    const r = await api<{ sources: { id: string, name: string }[], stale: string[] }>('/api/veille/sources')
    staleSources.value = r.stale.map(id => r.sources.find(s => s.id === id)?.name ?? id)
  }
  catch {
    staleSources.value = []
  }
}

const REASON_COLOR: Record<Reason, 'error' | 'warning'> = { malicious: 'error', exploited: 'error', weaponized: 'warning' }
function findingsLink(a: Advisory, projectIdOf: string) {
  return { path: '/findings', query: { project_id: projectIdOf, q: a.key, status: 'all' } }
}
/** Maturité affichée seulement quand aucune raison d'alerte ne la dit déjà (preuve de concept, avis retiré). */
function maturityBadge(a: Advisory): boolean {
  if (a.maturity === null || a.maturity < 1) return false
  return !(a.maturity === 3 && a.risk.includes('exploited')) && !(a.maturity === 2 && a.risk.includes('weaponized'))
}
function component(c: Advisory['components'][number]) {
  return `${c.ecosystem ? `${c.ecosystem}/` : ''}${c.name}${c.version ? `@${c.version}` : ''}`
}
function sourceLabel(id: string) {
  return t(`veille.coverage.source.${id}`)
}
</script>

<template>
  <PageShell
    :title="t('veille.title')"
    term="cve"
  >
    <p class="text-sm text-muted">
      {{ t('veille.help') }}
    </p>

    <UAlert
      v-if="staleSources.length"
      color="warning"
      variant="subtle"
      icon="i-lucide-clock-alert"
      :title="t('veille.sources.staleTitle', { list: staleSources.join(', ') })"
      :description="t('veille.sources.staleHelp')"
      :actions="tab === 'sources' ? [] : [{ label: t('veille.sources.show'), variant: 'soft', onClick: () => { tab = 'sources' } }]"
      data-testid="veille-sources-stale"
    />

    <UTabs
      v-model="tab"
      :items="tabItems"
      :content="false"
      data-testid="veille-tabs"
    />

    <!-- Fil des avis (W12). -->
    <template v-if="tab === 'feed'">
      <VeilleDigest />
      <UCard>
        <form
          class="grid gap-3 md:grid-cols-6"
          data-testid="veille-filters"
          @submit.prevent="loadFeed"
        >
          <UFormField
            :label="t('veille.filters.q')"
            class="md:col-span-2"
          >
            <UInput
              v-model="filters.q"
              :placeholder="t('veille.filters.qPlaceholder')"
              :maxlength="100"
              class="w-full"
              data-testid="veille-q"
            />
          </UFormField>
          <UFormField :label="t('veille.filters.period')">
            <USelect
              v-model="filters.days"
              :items="daysItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('veille.filters.risk')">
            <USelect
              v-model="filters.risk"
              :items="riskItems"
              class="w-full"
              data-testid="veille-risk"
            />
          </UFormField>
          <UFormField :label="t('veille.filters.sort')">
            <USelect
              v-model="filters.sort"
              :items="sortItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('veille.filters.mine')">
            <USwitch
              v-model="filters.mine"
              data-testid="veille-mine"
            />
          </UFormField>
          <div class="flex flex-wrap items-center gap-2 md:col-span-6">
            <UButton
              type="submit"
              icon="i-lucide-refresh-cw"
              :label="t('veille.filters.apply')"
              :loading="feedLoading"
              data-testid="veille-apply"
            />
            <span
              v-if="projectId"
              class="text-xs text-muted"
            >{{ t('veille.filters.projectOnly') }}</span>
          </div>
        </form>
      </UCard>

      <UAlert
        v-if="feedError"
        color="error"
        variant="subtle"
        icon="i-lucide-circle-alert"
        :title="feedError"
      />
      <div
        v-if="feedLoading && !feed"
        class="flex items-center gap-2 text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="size-4 animate-spin"
        />
        {{ t('app.loading') }}
      </div>

      <template v-if="feed">
        <p
          class="text-sm text-muted"
          data-testid="veille-summary"
        >
          {{ t('veille.summary', { n: feed.total, days: feed.days }) }}
          <span v-if="feed.truncated">{{ t('veille.truncated') }}</span>
        </p>
        <UCard v-if="!feed.items.length">
          <p
            class="text-sm text-muted"
            data-testid="veille-empty"
          >
            {{ t('veille.empty') }}
          </p>
        </UCard>
        <UCard
          v-for="a in feed.items"
          :key="a.key"
          :data-testid="`veille-advisory-${a.key}`"
        >
          <template #header>
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-2">
                <FindingsSeverityBadge :severity="a.severity" />
                <span class="font-mono font-semibold">{{ a.key }}</span>
                <UBadge
                  v-for="r in a.risk"
                  :key="r"
                  :color="REASON_COLOR[r]"
                  variant="solid"
                  size="sm"
                  :data-testid="`veille-reason-${r}`"
                >
                  {{ t(`veille.reasons.${r}`) }}
                </UBadge>
                <UBadge
                  v-if="a.kev && !a.risk.includes('exploited')"
                  color="error"
                  variant="subtle"
                  size="sm"
                >
                  {{ t('intel.kev') }}
                </UBadge>
                <UBadge
                  v-if="maturityBadge(a)"
                  color="warning"
                  variant="subtle"
                  size="sm"
                >
                  {{ t(`intel.maturity.${a.maturity}`) }}
                </UBadge>
                <UBadge
                  v-if="a.threat !== null"
                  color="neutral"
                  variant="outline"
                  size="sm"
                >
                  {{ t('intel.threat', { n: a.threat }) }}
                </UBadge>
                <UBadge
                  v-if="a.attack_path"
                  color="warning"
                  variant="outline"
                  size="sm"
                  icon="i-lucide-route"
                >
                  {{ t('veille.attackPath') }}
                </UBadge>
                <UBadge
                  v-if="a.withdrawn"
                  color="neutral"
                  variant="subtle"
                  size="sm"
                >
                  {{ t('veille.withdrawn') }}
                </UBadge>
                <UBadge
                  v-if="a.mine"
                  color="primary"
                  variant="subtle"
                  size="sm"
                >
                  {{ t('veille.mine') }}
                </UBadge>
              </div>
              <span class="text-xs text-muted">
                {{ t('veille.activity', { date: fmt.date(a.activity_at) }) }}
                <template v-if="a.alerted_at"> · {{ t('veille.alerted', { date: fmt.date(a.alerted_at) }) }}</template>
              </span>
            </div>
          </template>
          <p class="text-sm">
            {{ a.title }}
          </p>
          <p
            v-if="a.ids.length > 1"
            class="mt-1 font-mono text-xs text-muted break-all"
          >
            {{ t('veille.aliases', { ids: a.ids.filter(i => i !== a.key).join(', ') }) }}
          </p>
          <p
            v-if="a.certfr?.length"
            class="mt-1 text-xs text-muted"
            data-testid="veille-certfr"
          >
            {{ t('veille.certfr') }}
            <template
              v-for="(r, i) in a.certfr"
              :key="r"
            >
              {{ i ? ', ' : '' }}<a
                v-if="certfrUrl(r)"
                :href="certfrUrl(r)!"
                target="_blank"
                rel="noopener noreferrer"
                class="font-mono hover:underline"
              >{{ r }}</a>
            </template>
          </p>
          <p
            v-if="a.csaf?.length"
            class="mt-1 text-xs text-muted"
            data-testid="veille-csaf"
          >
            {{ t('veille.csaf') }}
            <template
              v-for="(c, i) in a.csaf"
              :key="c.url"
            >
              {{ i ? ', ' : '' }}<a
                v-if="httpsUrl(c.url)"
                :href="httpsUrl(c.url)!"
                target="_blank"
                rel="noopener noreferrer"
                class="hover:underline"
              >{{ c.publisher }} {{ c.id }}</a><span v-else>{{ c.publisher }} {{ c.id }}</span>
            </template>
          </p>
          <p
            v-if="a.vendor_not_affected"
            class="mt-1 text-xs text-muted"
            data-testid="veille-vendor-na"
          >
            {{ t('veille.vendorNotAffected', { n: a.vendor_not_affected, total: a.findings }) }}
          </p>
          <div class="mt-3 grid gap-3 md:grid-cols-2">
            <div>
              <h3 class="text-xs font-semibold text-muted uppercase">
                {{ t('veille.components') }}
              </h3>
              <ul class="mt-1 space-y-1 text-sm">
                <li
                  v-for="c in a.components"
                  :key="component(c)"
                  class="font-mono text-xs break-all"
                >
                  {{ component(c) }}
                  <span
                    v-if="c.fixed.length"
                    class="text-success"
                  >→ {{ c.fixed.join(', ') }}</span>
                  <span
                    v-else
                    class="text-muted"
                  >· {{ t('veille.noFix') }}</span>
                </li>
              </ul>
            </div>
            <div>
              <h3 class="text-xs font-semibold text-muted uppercase">
                {{ t('veille.projects', { n: a.projects.length }) }}
              </h3>
              <ul class="mt-1 space-y-1 text-sm">
                <li
                  v-for="p in a.projects"
                  :key="p.id"
                  class="flex flex-wrap items-center gap-1"
                >
                  <NuxtLink
                    :to="findingsLink(a, p.id)"
                    class="hover:underline"
                  >
                    {{ p.name }}
                  </NuxtLink>
                  <span class="text-xs text-muted">{{ t('veille.findings', { n: p.findings }) }}</span>
                  <UIcon
                    v-if="p.attack_path"
                    name="i-lucide-route"
                    class="size-3 text-warning"
                    :title="t('veille.attackPath')"
                  />
                  <span
                    v-if="p.owners.length"
                    class="text-xs text-muted"
                  >· {{ p.owners.slice(0, 3).join(', ') }}</span>
                </li>
              </ul>
            </div>
          </div>
        </UCard>
      </template>
    </template>

    <!-- Couverture de veille (W20). -->
    <template v-else-if="tab === 'coverage'">
      <UAlert
        v-if="coverageError"
        color="error"
        variant="subtle"
        icon="i-lucide-circle-alert"
        :title="coverageError"
      />
      <div
        v-if="coverageLoading && !coverage"
        class="flex items-center gap-2 text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="size-4 animate-spin"
        />
        {{ t('app.loading') }}
      </div>
      <template v-if="coverage">
        <p
          class="text-sm text-muted"
          data-testid="veille-coverage-summary"
        >
          {{ t('veille.coverage.summary', coverage.totals) }}
        </p>
        <UCard>
          <template #header>
            <h2 class="font-semibold">
              {{ t('veille.coverage.sources') }}
            </h2>
          </template>
          <ul class="space-y-2 text-sm">
            <li
              v-for="s in coverage.sources"
              :key="s.id"
              class="flex flex-wrap items-center gap-2"
              :data-testid="`veille-source-${s.id}`"
            >
              <UBadge
                :color="s.active ? 'success' : 'neutral'"
                variant="subtle"
                size="sm"
              >
                {{ s.active ? t('veille.coverage.active') : t('veille.coverage.inactive') }}
              </UBadge>
              <span class="font-medium">{{ sourceLabel(s.id) }}</span>
              <span class="text-xs text-muted">
                <template v-if="s.scanner">
                  {{ s.scanner_active ? t('veille.coverage.scannerOk', { scanner: s.scanner }) : t('veille.coverage.scannerMissing', { scanner: s.scanner }) }} ·
                </template>
                {{ s.feed_status ? t('veille.coverage.feed', { feed: s.feed, status: t(`veille.coverage.feedStatus.${s.feed_status}`) }) : t('veille.coverage.feedMissing', { feed: s.feed }) }}
                <template v-if="s.updated_at"> · {{ fmt.date(s.updated_at) }}</template>
                <template v-if="s.updated_at && s.fresh === false"> · {{ t('veille.coverage.tooOld', { days: s.age_days ?? 0, max: s.max_age_days ?? 7 }) }}</template>
              </span>
            </li>
          </ul>
        </UCard>
        <UCard>
          <template #header>
            <h2 class="font-semibold">
              {{ t('veille.coverage.ecosystems') }}
            </h2>
          </template>
          <div class="overflow-x-auto">
            <table class="w-full text-sm">
              <thead>
                <tr class="text-left text-muted">
                  <th class="py-1 font-normal">
                    {{ t('veille.coverage.col.type') }}
                  </th>
                  <th class="py-1 font-normal">
                    {{ t('veille.coverage.col.components') }}
                  </th>
                  <th class="py-1 font-normal">
                    {{ t('veille.coverage.col.projects') }}
                  </th>
                  <th class="py-1 font-normal">
                    {{ t('veille.coverage.col.sources') }}
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="e in coverage.ecosystems"
                  :key="e.type"
                  class="border-t border-default"
                  :data-testid="`veille-eco-${e.type}`"
                >
                  <td class="py-2 font-mono text-xs">
                    {{ e.type }}
                  </td>
                  <td class="py-2">
                    {{ e.components }}
                  </td>
                  <td class="py-2">
                    {{ e.projects }}
                  </td>
                  <td class="py-2">
                    <span v-if="e.sources.length">{{ e.sources.map(sourceLabel).join(', ') }}</span>
                    <UBadge
                      v-else
                      color="warning"
                      variant="subtle"
                      size="sm"
                    >
                      {{ t('veille.coverage.none') }}
                    </UBadge>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </UCard>
        <UCard v-if="coverage.uncovered.total">
          <template #header>
            <h2 class="font-semibold">
              {{ t('veille.coverage.uncovered', { n: coverage.uncovered.total }) }}
            </h2>
          </template>
          <p class="mb-2 text-xs text-muted">
            {{ t('veille.coverage.uncoveredHelp') }}
          </p>
          <ul class="space-y-1 text-sm">
            <li
              v-for="c in coverage.uncovered.items"
              :key="c.purl"
              class="flex flex-wrap items-center gap-2"
            >
              <span class="font-mono text-xs break-all">{{ c.purl }}</span>
              <span class="text-xs text-muted">{{ c.projects.map(p => p.name).join(', ') }}</span>
            </li>
          </ul>
        </UCard>
      </template>
    </template>

    <!-- Sources de la veille : âge, seuil, origine (W19). -->
    <VeilleSources v-else-if="tab === 'sources'" />

    <!-- Produits utilisés hors SBOM (W16). -->
    <VeilleProducts
      v-else-if="tab === 'products'"
      :project-id="projectId"
    />

    <!-- Notes de version amont des dépendances directes (W10). -->
    <VeilleUpstream
      v-else-if="tab === 'upstream'"
      :project-id="projectId"
    />

    <!-- Composants et éditeurs suivis (W17). -->
    <template v-else>
      <p class="text-sm text-muted">
        {{ t('veille.watches.help') }}
      </p>
      <UCard>
        <form
          class="grid gap-3 md:grid-cols-5"
          data-testid="veille-watch-form"
          @submit.prevent="addWatch"
        >
          <UFormField :label="t('veille.watches.kind')">
            <USelect
              v-model="watchForm.kind"
              :items="kindItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('veille.watches.ecosystem')">
            <USelect
              v-model="watchForm.ecosystem"
              :items="ecosystemItems"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="t('veille.watches.name')"
            class="md:col-span-2"
          >
            <UInput
              v-model="watchForm.name"
              :maxlength="255"
              :placeholder="watchForm.kind === 'vendor' ? 'org.apache.logging' : 'lodash'"
              class="w-full"
              data-testid="veille-watch-name"
            />
          </UFormField>
          <div class="flex items-end">
            <UButton
              type="submit"
              icon="i-lucide-plus"
              :label="t('veille.watches.add')"
              :loading="adding"
              :disabled="!watchForm.name.trim()"
              data-testid="veille-watch-add"
            />
          </div>
        </form>
      </UCard>
      <UAlert
        v-if="watchesError"
        color="error"
        variant="subtle"
        icon="i-lucide-circle-alert"
        :title="watchesError"
      />
      <div
        v-if="watchesLoading && !watches"
        class="flex items-center gap-2 text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="size-4 animate-spin"
        />
        {{ t('app.loading') }}
      </div>
      <UCard v-if="watches">
        <p
          v-if="!watches.length"
          class="text-sm text-muted"
          data-testid="veille-watches-empty"
        >
          {{ t('veille.watches.empty') }}
        </p>
        <ul
          v-else
          class="space-y-2"
        >
          <li
            v-for="w in watches"
            :key="w.id"
            class="flex flex-wrap items-center justify-between gap-2"
            :data-testid="`veille-watch-${w.name}`"
          >
            <span class="flex items-center gap-2 text-sm">
              <UBadge
                color="neutral"
                variant="outline"
                size="sm"
              >
                {{ w.kind === 'vendor' ? t('veille.watches.kindVendor') : t('veille.watches.kindComponent') }}
              </UBadge>
              <span class="font-mono">{{ w.ecosystem ? `${w.ecosystem}/` : '' }}{{ w.name }}</span>
            </span>
            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              icon="i-lucide-trash-2"
              :label="t('veille.watches.remove')"
              :loading="removing === w.id"
              @click="removeWatch(w)"
            />
          </li>
        </ul>
      </UCard>
    </template>
  </PageShell>
</template>
