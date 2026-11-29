<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Suivi détaillé d'une opération du moteur de modules, d'après l'état publié par
le helper : avancement global (n/N modules), étape courante et sa durée, état
de chaque module (en attente, en cours, installé, échec…), erreurs lisibles et
journal horodaté, consultable et téléchargeable. Utilisé pendant et après une
installation, dans la boîte d'installation comme dans le Catalogue.
-->

<script setup lang="ts">
import type { ModuleOperation, OperationItem, OperationLogEntry } from '~/composables/useCatalog'

const props = defineProps<{
  operation: ModuleOperation
  /** Noms affichés des modules (id → nom) ; l'identifiant sinon. */
  names?: Record<string, string>
  /** Journal déplié d'emblée (échec, par exemple). */
  logOpen?: boolean
}>()

const { t, te } = useI18n()
const fmt = useFormat()
const text = useModuleText()

const running = computed(() => !props.operation.finished_at)

// Horloge locale pour les durées qui courent (une seconde, seulement en cours).
const now = ref(Date.now())
let tick: ReturnType<typeof setInterval> | undefined
function syncClock() {
  if (running.value && !tick) {
    tick = setInterval(() => (now.value = Date.now()), 1000)
  }
  else if (!running.value && tick) {
    clearInterval(tick)
    tick = undefined
  }
  now.value = Date.now()
}
onMounted(syncClock)
watch(running, syncClock)
onBeforeUnmount(() => tick && clearInterval(tick))

const ms = (iso: string | null | undefined) => (iso ? Date.parse(iso) : Number.NaN)
function elapsed(from: string | null | undefined, to: string | null | undefined): string {
  const a = ms(from)
  const b = to ? ms(to) : now.value
  return Number.isNaN(a) || Number.isNaN(b) ? '—' : fmt.duration(Math.max(0, b - a))
}

const items = computed(() => props.operation.items ?? [])
const total = computed(() => items.value.length)
const FINISHED = new Set(['ok', 'failed', 'set_aside', 'rolled_back', 'cancelled'])
const processed = computed(() => items.value.filter(i => FINISHED.has(i.state)).length)
const counts = computed(() => {
  const c: Record<string, number> = {}
  for (const i of items.value) c[i.state] = (c[i.state] ?? 0) + 1
  return c
})
const currentItem = computed(() => items.value.find(i => i.state === 'running') ?? null)
const nameOf = (id: string | null | undefined) => (id ? props.names?.[id] ?? id : '')

const STATE_ICON: Record<OperationItem['state'], { icon: string, cls: string }> = {
  pending: { icon: 'i-lucide-circle-dashed', cls: 'text-muted' },
  running: { icon: 'i-lucide-loader-circle', cls: 'animate-spin text-primary' },
  ok: { icon: 'i-lucide-circle-check', cls: 'text-success' },
  failed: { icon: 'i-lucide-circle-x', cls: 'text-error' },
  set_aside: { icon: 'i-lucide-circle-minus', cls: 'text-warning' },
  rolled_back: { icon: 'i-lucide-undo-2', cls: 'text-warning' },
  cancelled: { icon: 'i-lucide-circle-slash', cls: 'text-muted' },
}
const stateLabel = (s: string) => (te(`catalog.progress.states.${s}`) ? t(`catalog.progress.states.${s}`) : s)
const codeText = (code: string | null | undefined) => (code && te(`codes.${code}`) ? t(`codes.${code}`) : code ?? '')

function errorText(e: { code?: string | null, message?: string | null }): string {
  return [codeText(e.code), e.message].filter(Boolean).join(' — ')
}

function itemDetail(i: OperationItem): string {
  if (i.state === 'running') return `${text.stepLabel(i.step)} · ${elapsed(i.started_at, null)}`
  if (i.state === 'pending' || i.state === 'cancelled') return stateLabel(i.state)
  const d = i.started_at ? ` · ${elapsed(i.started_at, i.finished_at)}` : ''
  return `${stateLabel(i.state)}${d}`
}

const resultText = computed(() => {
  if (props.operation.result !== 'failed') return t('catalog.progress.resultOk')
  if (props.operation.rollback === 'incomplete') return t('catalog.progress.resultRollbackIncomplete')
  return props.operation.rollback === 'complete' ? t('catalog.progress.resultRolledBack') : t('catalog.progress.resultFailed')
})

const failedItems = computed(() => items.value.filter(i => (i.state === 'failed' || i.state === 'set_aside' || (i.state === 'cancelled' && i.code)) && (i.code || i.message)))

// --- Journal ---
const showLog = ref(!!props.logOpen)
watch(() => props.logOpen, v => v && (showLog.value = true))
const log = computed(() => props.operation.log ?? [])
function eventLabel(e: OperationLogEntry): string {
  return te(`catalog.progress.states.${e.event}`) ? stateLabel(e.event) : text.stepLabel(e.event)
}
function logLine(e: OperationLogEntry): string {
  const err = errorText(e)
  return [fmt.time(e.at), e.module ? nameOf(e.module) : '', eventLabel(e), err].filter(Boolean).join(' · ')
}
function downloadLog() {
  const head = `${text.operationLabel(props.operation)} — ${props.operation.id}\n`
  const lines = log.value.map(e => [e.at, e.module ?? '-', e.event, e.code ?? '', e.message ?? ''].join('\t'))
  const blob = new Blob([head, lines.join('\n'), '\n'], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `scanoria-${props.operation.kind}-${props.operation.id.slice(0, 8)}.log`
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <div
    class="space-y-3 text-sm"
    :data-operation-progress="operation.id"
  >
    <div class="space-y-1">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span
          class="font-medium"
          data-progress-summary
        >
          <template v-if="total">{{ t('catalog.progress.processed', { done: processed, total }) }}</template>
          <template v-else>{{ text.operationLabel(operation) }}</template>
        </span>
        <span class="text-muted">
          {{ t('catalog.progress.elapsed', { duration: elapsed(operation.started_at, operation.finished_at) }) }}
        </span>
      </div>
      <UProgress
        :model-value="operation.progress ?? (running ? null : 100)"
        :color="operation.result === 'failed' ? 'error' : 'primary'"
        size="sm"
      />
      <p
        v-if="running"
        class="flex items-center gap-2 text-muted"
        role="status"
        aria-live="polite"
        data-progress-step
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="size-4 animate-spin"
        />
        <span>
          {{ currentItem
            ? t('catalog.progress.current', {
              step: text.stepLabel(operation.step),
              module: nameOf(currentItem.id),
              duration: elapsed(operation.step_started_at ?? operation.started_at, null),
            })
            : t('catalog.progress.currentNoModule', {
              step: text.stepLabel(operation.step),
              duration: elapsed(operation.step_started_at ?? operation.started_at, null),
            }) }}
        </span>
      </p>
      <p
        v-else
        class="flex items-center gap-2"
        :class="operation.result === 'failed' ? 'text-error' : 'text-success'"
        data-progress-result
      >
        <UIcon :name="operation.result === 'failed' ? 'i-lucide-circle-x' : 'i-lucide-circle-check'" />
        {{ resultText }}
      </p>
      <div
        v-if="total"
        class="flex flex-wrap gap-1"
      >
        <UBadge
          v-for="s in (['ok', 'running', 'pending', 'failed', 'set_aside', 'rolled_back', 'cancelled'] as const).filter(s => counts[s])"
          :key="s"
          :color="s === 'ok' ? 'success' : s === 'failed' ? 'error' : s === 'set_aside' || s === 'rolled_back' ? 'warning' : 'neutral'"
          variant="subtle"
          :label="`${stateLabel(s)} : ${counts[s]}`"
        />
      </div>
    </div>

    <UAlert
      v-for="i in failedItems"
      :key="`err-${i.id}`"
      :color="i.state === 'failed' ? 'error' : 'warning'"
      variant="subtle"
      icon="i-lucide-octagon-x"
      :title="`${nameOf(i.id)} : ${stateLabel(i.state)}`"
      :description="errorText(i)"
      :data-progress-error="i.id"
    />
    <UAlert
      v-if="operation.result === 'failed' && !failedItems.length && operation.message"
      color="error"
      variant="subtle"
      icon="i-lucide-octagon-x"
      :title="operation.message"
    />

    <ul
      v-if="total"
      class="max-h-72 divide-y divide-default overflow-y-auto rounded border border-default"
    >
      <li
        v-for="i in items"
        :key="i.id"
        class="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5"
        :data-progress-item="i.id"
        :data-state="i.state"
      >
        <span class="flex items-center gap-2">
          <UIcon
            :name="STATE_ICON[i.state].icon"
            class="size-4"
            :class="STATE_ICON[i.state].cls"
          />
          <span :class="i.state === 'running' ? 'font-medium' : ''">{{ nameOf(i.id) }}</span>
        </span>
        <span class="text-muted">{{ itemDetail(i) }}</span>
      </li>
    </ul>

    <div
      v-if="log.length"
      class="space-y-2"
    >
      <div class="flex flex-wrap gap-2">
        <UButton
          size="xs"
          color="neutral"
          variant="outline"
          :icon="showLog ? 'i-lucide-chevron-up' : 'i-lucide-scroll-text'"
          :label="showLog ? t('catalog.progress.hideLog') : t('catalog.progress.showLog', { count: log.length })"
          data-progress-log-toggle
          @click="showLog = !showLog"
        />
        <UButton
          size="xs"
          color="neutral"
          variant="ghost"
          icon="i-lucide-download"
          :label="t('catalog.progress.downloadLog')"
          @click="downloadLog"
        />
      </div>
      <ol
        v-if="showLog"
        class="max-h-64 overflow-y-auto rounded border border-default bg-elevated/50 p-2 font-mono text-xs"
        data-progress-log
      >
        <li
          v-for="(e, n) in log"
          :key="n"
          :class="e.code ? 'text-error' : ''"
        >
          {{ logLine(e) }}
        </li>
      </ol>
    </div>
  </div>
</template>
