<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Actions du navigateur confiné d'une analyse (1.1.43, agent navigateur K14) :
chaque étape relevée par le courtier (heure, origine : exploration, sonde ou
modèle, action, chemin de la page, refus), avec sa capture d'écran quand le
courtier en a pris une. Jamais de texte saisi ; les
captures masquent tous les champs de saisie. Opérateurs seulement, comme les
journaux ; rien n'est affiché sans navigateur.
-->

<script setup lang="ts">
interface Step {
  t?: string
  action: string
  ok: boolean
  path?: string
  origin?: 'explore' | 'probe' | 'model'
  shot?: string
  // 1.1.44 : détail masqué par le courtier.
  kind?: string
  method?: string
  status?: number
  target?: string
  value?: string
  url?: string
  dialog?: string
  note?: string
  error?: string
}
interface Trace { module_id: string, steps: Step[] }

const props = defineProps<{ scanId: string }>()
const { t } = useI18n()
const { api } = useApi()
const fmt = useFormat()
const session = useSession()
const traces = ref<Trace[]>([])
const loading = ref(false)
const viewer = ref<{ module: string, shots: Step[], index: number } | null>(null)

onMounted(async () => {
  if (!session.can('operator')) return
  loading.value = true
  try {
    traces.value = (await api<{ modules: Trace[] }>(`/api/scans/${encodeURIComponent(props.scanId)}/browser`)).modules
      .filter(m => m.steps.length)
  }
  catch {
    traces.value = []
  }
  finally {
    loading.value = false
  }
})

const shotUrl = (module: string, shot: string) =>
  `/api/scans/${encodeURIComponent(props.scanId)}/modules/${encodeURIComponent(module)}/shots/${encodeURIComponent(shot)}`
const counts = (steps: Step[]) => ({
  total: steps.length,
  refused: steps.filter(s => !s.ok).length,
  pages: new Set(steps.filter(s => s.ok && s.path).map(s => s.path)).size,
  shots: steps.filter(s => s.shot).length,
})
const originColor = (o?: string) => (o === 'model' ? 'primary' : o === 'probe' ? 'warning' : 'neutral')

function open(trace: Trace, step: Step) {
  const shots = trace.steps.filter(s => s.shot)
  viewer.value = { module: trace.module_id, shots, index: Math.max(0, shots.indexOf(step)) }
}
const shotLoading = ref(false)
watch(() => viewer.value && viewer.value.shots[viewer.value.index]?.shot, (v) => {
  shotLoading.value = !!v
})
const current = computed(() => viewer.value ? viewer.value.shots[viewer.value.index] ?? null : null)
const viewerOpen = computed({ get: () => !!viewer.value, set: (v: boolean) => {
  if (!v) viewer.value = null
} })
function move(delta: number) {
  if (!viewer.value) return
  const n = viewer.value.shots.length
  viewer.value = { ...viewer.value, index: (viewer.value.index + delta + n) % n }
}
</script>

<template>
  <p
    v-if="loading"
    class="flex items-center gap-2 text-sm text-muted"
    data-browser-loading
  >
    <UIcon
      name="i-lucide-loader-circle"
      class="size-4 animate-spin"
    />
    {{ t('scans.browser.loading') }}
  </p>
  <UCard
    v-for="trace in traces"
    :key="trace.module_id"
    data-testid="browser-steps"
  >
    <template #header>
      <h2 class="font-semibold">
        {{ t('scans.browser.title', { module: trace.module_id }) }}
      </h2>
      <p class="text-sm text-muted">
        {{ t('scans.browser.help', counts(trace.steps)) }}
      </p>
    </template>
    <div class="max-h-[32rem] overflow-auto">
      <table class="w-full text-sm">
        <thead class="text-left text-xs text-muted">
          <tr>
            <th class="py-1 pr-2">
              #
            </th>
            <th class="py-1 pr-2">
              {{ t('scans.browser.time') }}
            </th>
            <th class="py-1 pr-2">
              {{ t('scans.browser.origin') }}
            </th>
            <th class="py-1 pr-2">
              {{ t('scans.browser.action') }}
            </th>
            <th class="py-1 pr-2">
              {{ t('scans.browser.detail') }}
            </th>
            <th class="py-1 pr-2">
              {{ t('scans.browser.page') }}
            </th>
            <th class="py-1">
              {{ t('scans.browser.shot') }}
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="(s, i) in trace.steps"
            :key="i"
            class="border-t border-default align-top"
            :class="s.ok ? '' : 'text-muted'"
            data-browser-step
          >
            <td class="py-1 pr-2 tabular-nums">
              {{ i + 1 }}
            </td>
            <td class="py-1 pr-2 whitespace-nowrap tabular-nums">
              {{ s.t ? fmt.time(s.t) : '—' }}
            </td>
            <td class="py-1 pr-2">
              <UBadge
                v-if="s.origin"
                size="sm"
                variant="subtle"
                :color="originColor(s.origin)"
                :label="t(`scans.browser.origins.${s.origin}`)"
              />
            </td>
            <td class="py-1 pr-2">
              {{ t(`scans.browser.actions.${s.action}`, s.action) }}
              <UBadge
                v-if="!s.ok"
                size="sm"
                variant="outline"
                color="error"
                :label="t('scans.browser.refused')"
              />
            </td>
            <td
              class="py-1 pr-2 min-w-64"
              data-browser-detail
            >
              <ScansBrowserStepDetail :step="s" />
            </td>
            <td class="py-1 pr-2 font-mono text-xs break-all">
              {{ s.path ?? '' }}
            </td>
            <td class="py-1">
              <button
                v-if="s.shot"
                type="button"
                class="block cursor-zoom-in"
                :aria-label="t('scans.browser.openShot', { n: i + 1 })"
                data-browser-shot
                @click="open(trace, s)"
              >
                <img
                  :src="shotUrl(trace.module_id, s.shot)"
                  :alt="t('scans.browser.shotAlt', { n: i + 1, path: s.path ?? '' })"
                  loading="lazy"
                  class="h-12 w-20 rounded border border-default object-cover object-top"
                >
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </UCard>

  <UModal
    v-model:open="viewerOpen"
    :title="current ? t('scans.browser.viewerTitle', { n: (viewer?.index ?? 0) + 1, total: viewer?.shots.length ?? 0, path: current.path ?? '' }) : ''"
    :ui="{ content: 'max-w-5xl' }"
  >
    <template #body>
      <div
        v-if="viewer && current?.shot"
        class="space-y-3"
        data-browser-viewer
      >
        <div
          v-if="shotLoading"
          class="flex items-center gap-2 text-sm text-muted"
          data-browser-shot-loading
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="size-4 animate-spin"
          />
          {{ t('scans.browser.loading') }}
        </div>
        <img
          :key="current.shot"
          :src="shotUrl(viewer.module, current.shot)"
          :alt="t('scans.browser.shotAlt', { n: viewer.index + 1, path: current.path ?? '' })"
          class="w-full rounded border border-default"
          @load="shotLoading = false"
          @error="shotLoading = false"
        >
        <ScansBrowserStepDetail
          :step="current"
          data-browser-viewer-detail
        />
        <div class="flex items-center justify-between gap-2">
          <UButton
            size="sm"
            variant="outline"
            icon="i-lucide-chevron-left"
            :label="t('scans.browser.previous')"
            :disabled="viewer.shots.length < 2"
            @click="move(-1)"
          />
          <span class="text-xs text-muted">
            {{ t(`scans.browser.actions.${current.action}`, current.action) }}
            <template v-if="current.origin">· {{ t(`scans.browser.origins.${current.origin}`) }}</template>
          </span>
          <UButton
            size="sm"
            variant="outline"
            trailing-icon="i-lucide-chevron-right"
            :label="t('scans.browser.next')"
            :disabled="viewer.shots.length < 2"
            @click="move(1)"
          />
        </div>
      </div>
    </template>
  </UModal>
</template>
