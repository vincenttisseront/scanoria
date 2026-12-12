<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Chemin critique d'un projet (P1, 1.2) : zones critiques Z1–Z8 du dernier
calcul, déduites sans IA des index de l'analyse (liste des fichiers,
surface-index, reach-index) et de la clé « critical » de .scanoria.yml, avec
le signal qui a placé chaque fichier ; couverture des index (« inconnu »
n'est jamais « non critique ») ; chaînes toxiques C1–C6 (P3) ; résultats
ouverts les plus critiques. Lecture seule : la criticité relève la priorité de
tri ; elle n'entre dans le verdict que par les règles critical_* du gate,
inactives par défaut.
-->

<script setup lang="ts">
import { CRITICAL_ZONES, type CriticalZone } from '#shared/critical'

const props = defineProps<{ projectId: string }>()

interface Item { path: string | null, purl: string | null, signal: string, source: 'auto' | 'config' }
interface View {
  run: {
    scan_id: string
    scan_number: number
    commit_sha: string | null
    computed_at: string
    truncated: boolean
    counts: Record<CriticalZone, number>
    coverage: { tree_listed: boolean, tree_truncated?: boolean, surface: boolean, reach: boolean, reach_truncated: boolean, reach_languages: string[], config_rejected: number }
  } | null
  zones: { zone: CriticalZone, count: number, items: Item[] }[]
  chains: { chain: string, count: number }[]
  findings: { id: string, title: string, severity: string, category: string, path: string | null, score: number | null, zones: string[], chains: string[] }[]
}

const { t } = useI18n()
const { api, errorToast } = useApi()
const toast = useToast()
const view = ref<View | null>(null)
const loading = ref(false)
const open = ref<CriticalZone | null>(null)

async function load() {
  loading.value = true
  try {
    view.value = await api<View>(`/api/projects/${encodeURIComponent(props.projectId)}/critical`)
  }
  catch (err) {
    toast.add(errorToast(err))
  }
  finally {
    loading.value = false
  }
}
onMounted(() => void load())

const zones = computed(() => (view.value?.zones ?? []).filter(z => z.count > 0))
const gaps = computed(() => {
  const c = view.value?.run?.coverage
  if (!c) return []
  const out: string[] = []
  if (!c.tree_listed) out.push(t('critical.gapTree'))
  else if (c.tree_truncated) out.push(t('critical.gapTreeTruncated'))
  if (!c.surface) out.push(t('critical.gapSurface'))
  if (!c.reach) out.push(t('critical.gapReach'))
  else if (c.reach_truncated) out.push(t('critical.gapReachTruncated'))
  if (c.config_rejected) out.push(t('critical.gapConfig', { n: c.config_rejected }))
  return out
})
const zoneLabel = (z: string) => (CRITICAL_ZONES as readonly string[]).includes(z) ? `${z} · ${t(`critical.zone.${z}`)}` : z
const sevColor = (s: string) => (s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'neutral')
const signalLabel = (s: string) => {
  const [kind, value] = [s.slice(0, s.indexOf(':')), s.slice(s.indexOf(':') + 1)]
  if (s === 'config') return t('critical.signal.config')
  if (kind === 'import' || kind === 'call') return t(`critical.signal.${kind}`, { value })
  if (kind === 'reach') return t(`critical.signal.${value === 'import-from-zone' ? 'depZone' : 'dep'}`)
  if (kind === 'surface') return t('critical.signal.surface', { value })
  return t('critical.signal.path', { value })
}
</script>

<template>
  <UCard data-testid="critical-panel">
    <template #header>
      <h2 class="font-semibold">
        {{ t('critical.title') }}
      </h2>
    </template>
    <p class="mb-3 text-sm text-muted">
      {{ t('critical.help') }}
    </p>
    <div
      v-if="loading && !view"
      class="flex items-center gap-2 text-sm text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('app.loading') }}
    </div>
    <p
      v-else-if="!view?.run"
      class="text-sm text-muted"
      data-testid="critical-empty"
    >
      {{ t('critical.empty') }}
    </p>
    <div
      v-else
      class="space-y-4 text-sm"
    >
      <p class="text-muted">
        {{ t('critical.scan', { n: view.run.scan_number, sha: (view.run.commit_sha ?? '').slice(0, 12) }) }}
      </p>
      <UAlert
        v-if="gaps.length"
        color="warning"
        variant="subtle"
        icon="i-lucide-circle-help"
        :title="t('critical.gaps')"
        :description="gaps.join(' · ')"
        data-testid="critical-gaps"
      />
      <UAlert
        v-if="view.run.truncated"
        color="warning"
        variant="subtle"
        icon="i-lucide-scissors"
        :title="t('critical.truncated')"
      />

      <p
        v-if="!zones.length"
        data-testid="critical-none"
      >
        {{ t('critical.none') }}
      </p>
      <ul
        v-else
        class="divide-y divide-default"
      >
        <li
          v-for="z in zones"
          :key="z.zone"
          class="py-2"
          data-testid="critical-zone"
        >
          <button
            type="button"
            class="flex w-full items-center justify-between gap-2 text-left"
            :aria-expanded="open === z.zone"
            @click="open = open === z.zone ? null : z.zone"
          >
            <span class="font-medium">{{ zoneLabel(z.zone) }}</span>
            <UBadge
              variant="subtle"
              color="neutral"
              :label="String(z.count)"
            />
          </button>
          <ul
            v-if="open === z.zone"
            class="mt-2 space-y-1"
          >
            <li
              v-for="i in z.items"
              :key="`${i.path ?? i.purl}`"
              class="flex flex-wrap items-center gap-2"
            >
              <code class="break-all">{{ i.path ?? i.purl }}</code>
              <span class="text-muted">{{ signalLabel(i.signal) }}</span>
              <UBadge
                v-if="i.source === 'config'"
                size="sm"
                variant="subtle"
                color="info"
                :label="t('critical.fromConfig')"
              />
            </li>
            <li
              v-if="z.count > z.items.length"
              class="text-muted"
            >
              {{ t('critical.more', { n: z.count - z.items.length }) }}
            </li>
          </ul>
        </li>
      </ul>

      <section
        v-if="view.chains?.length"
        class="space-y-1"
        data-testid="critical-chains"
      >
        <h3 class="font-medium">
          {{ t('critical.chains.title') }}
        </h3>
        <p class="text-muted">
          {{ t('critical.chains.help') }}
        </p>
        <ul class="space-y-1">
          <li
            v-for="c in view.chains"
            :key="c.chain"
            class="flex flex-wrap items-center gap-2"
            :data-chain="c.chain"
          >
            <UBadge
              color="error"
              variant="subtle"
              :label="`${c.chain} ×${c.count}`"
            />
            <span>{{ t(`critical.chains.name.${c.chain}`) }}</span>
          </li>
        </ul>
      </section>

      <section
        v-if="view.findings.length"
        class="space-y-1"
      >
        <h3 class="font-medium">
          {{ t('critical.findings') }}
        </h3>
        <ul class="divide-y divide-default">
          <li
            v-for="f in view.findings"
            :key="f.id"
            class="flex flex-wrap items-center gap-2 py-1"
            data-testid="critical-finding"
          >
            <UBadge
              :color="sevColor(f.severity)"
              variant="subtle"
              :label="t(`findings.severity.${f.severity}`)"
            />
            <NuxtLink
              :to="`/findings?finding=${f.id}`"
              class="hover:underline"
            >
              {{ f.title }}
            </NuxtLink>
            <code
              v-if="f.path"
              class="text-muted break-all"
            >{{ f.path }}</code>
            <UBadge
              v-for="z in f.zones"
              :key="z"
              size="sm"
              variant="outline"
              color="neutral"
              :label="z"
            />
            <UBadge
              v-for="c in f.chains ?? []"
              :key="c"
              size="sm"
              variant="subtle"
              color="error"
              :label="c"
              :title="t(`critical.chains.name.${c}`)"
            />
          </li>
        </ul>
      </section>
    </div>
  </UCard>
</template>
