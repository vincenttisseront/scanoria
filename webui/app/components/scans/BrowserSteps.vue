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
interface Trace { module_id: string, steps: Step[], updated?: string }

// live (1.1.45) : analyse en cours, journal relu toutes les LIVE_EVERY_MS ; à la fin, relevé final.
const props = defineProps<{ scanId: string, live?: boolean }>()
const LIVE_EVERY_MS = 3000
const { t } = useI18n()
const { api } = useApi()
const fmt = useFormat()
const session = useSession()
const traces = ref<Trace[]>([])
const loading = ref(false)
const viewer = ref<{ module: string, shots: Step[], index: number } | null>(null)

const isLive = ref(false)
let timer: ReturnType<typeof setTimeout> | undefined
let polling = false

async function load(first = false) {
  if (!session.can('operator')) return
  if (first) loading.value = true
  try {
    const r = await api<{ live?: boolean, modules: Trace[] }>(`/api/scans/${encodeURIComponent(props.scanId)}/browser`)
    traces.value = r.modules.filter(m => m.steps.length)
    isLive.value = r.live === true
  }
  catch {
    if (first) traces.value = []
  }
  finally {
    loading.value = false
  }
}

// Relecture enchaînée après chaque réponse (jamais deux requêtes à la fois), suspendue onglet masqué.
function schedule() {
  timer = setTimeout(async () => {
    if (!polling) return
    if (!document.hidden) await load()
    if (polling) schedule()
  }, LIVE_EVERY_MS)
}

function poll(on: boolean) {
  polling = on
  if (timer) clearTimeout(timer)
  timer = undefined
  if (on) schedule()
}

onMounted(async () => {
  await load(true)
  poll(!!props.live)
})
watch(() => props.live, (on, was) => {
  poll(!!on)
  // Fin de l'analyse : relevé final (copié par le worker), à la place du direct.
  if (was && !on) void load()
})
onBeforeUnmount(() => poll(false))

/** Dernière étape avec capture, mise en avant pendant le direct (image et texte de la même étape). */
const latest = (trace: Trace): Step | null => [...trace.steps].reverse().find(s => s.shot) ?? null
const liveViews = computed(() => new Map(traces.value.map(tr => [tr.module_id, latest(tr)])))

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
      <h2 class="flex items-center gap-2 font-semibold">
        {{ t('scans.browser.title', { module: trace.module_id }) }}
        <UBadge
          v-if="isLive"
          size="sm"
          color="error"
          variant="soft"
          icon="i-lucide-radio"
          :label="t('scans.browser.live')"
          data-browser-live
        />
      </h2>
      <p class="text-sm text-muted">
        {{ t('scans.browser.help', counts(trace.steps)) }}
      </p>
    </template>
    <template
      v-for="step in [liveViews.get(trace.module_id)]"
      :key="step?.shot ?? 'none'"
    >
      <div
        v-if="isLive && step?.shot"
        class="mb-3 grid gap-3 md:grid-cols-[2fr_1fr]"
        data-browser-live-view
      >
        <img
          :src="shotUrl(trace.module_id, step.shot)"
          :alt="t('scans.browser.liveAlt', { path: step.path ?? '' })"
          class="w-full rounded border border-default"
        >
        <div class="space-y-1 text-sm">
          <p class="text-xs text-muted">
            {{ t('scans.browser.liveHelp', { time: trace.updated ? fmt.time(trace.updated) : '—' }) }}
          </p>
          <p class="font-medium">
            {{ t(`scans.browser.actions.${step.action}`, step.action) }}
            <span class="font-mono text-xs text-muted">{{ step.path ?? '' }}</span>
          </p>
          <ScansBrowserStepDetail :step="step" />
        </div>
      </div>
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
