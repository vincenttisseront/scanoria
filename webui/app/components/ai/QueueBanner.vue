<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Bannière de la file IA (pages Santé des analyses et Système › IA) : combien
de tâches attendent, dans quel ordre la file les sert, ce qui tourne, et
quand elle sera vide d'après les durées déjà mesurées. Relue toutes les
15 secondes. Rien sans connecteur ; rôle operator (comme /api/ai/status).
-->

<script setup lang="ts">
type QueueClass = 'probe' | 'model-testbed' | 'interactive' | 'precompute' | 'nightly-testbed'
interface QueueItem { kind: string, subject: string | null, class: QueueClass, since: string, estimate_s: number }
interface QueueOverview {
  enabled: boolean
  circuit: 'open' | 'slow' | 'closed'
  queued: number
  by_class: { class: QueueClass, n: number }[]
  running: (QueueItem & { elapsed_s: number }) | null
  next: QueueItem[]
  estimate_s: number | null
  estimate_partial: boolean
  expired_24h: number
  trimmed_24h?: number
}

const props = withDefaults(defineProps<{ refreshMs?: number }>(), { refreshMs: 15_000 })
const { t, te } = useI18n()
const { api } = useApi()
const fmt = useFormat()

const data = ref<QueueOverview | null>(null)
const loading = ref(true)
let timer: ReturnType<typeof setInterval> | undefined

async function load() {
  try {
    data.value = await api<QueueOverview>('/api/ai/queue')
  }
  catch {
    // Bannière d'information : sans réponse, elle ne s'affiche pas.
    data.value = null
  }
  finally {
    loading.value = false
  }
}
onMounted(() => {
  void load()
  timer = setInterval(() => void load(), props.refreshMs)
})
onBeforeUnmount(() => clearInterval(timer))

/** Libellé d'une tâche : type connu, ou banc d'essai de tel type. */
function taskLabel(i: QueueItem): string {
  const kindLabel = (k: string) => (te(`ai.kinds.${k}`) ? t(`ai.kinds.${k}`) : k)
  if (i.kind === 'probe') return t('ai.queue.probe')
  if (i.kind === 'testbed') return t('ai.queue.testbedOf', { kind: i.subject ? kindLabel(i.subject) : '—' })
  return kindLabel(i.kind)
}
const classLabel = (c: QueueClass) => t(`ai.queue.classes.${c}`)
const seconds = (s: number) => fmt.duration(s * 1000)

const busy = computed(() => !!data.value && (data.value.queued > 0 || !!data.value.running))
/** Plus de 30 min d'attente, serveur lent ou injoignable : avertissement. */
const color = computed(() => {
  const d = data.value
  if (!d || !busy.value) return 'success'
  return d.circuit !== 'closed' || (d.estimate_s ?? 0) > 1800 ? 'warning' : 'info'
})
const finishAt = computed(() => (data.value?.estimate_s ? fmt.time(new Date(Date.now() + data.value.estimate_s * 1000).toISOString()) : ''))
const title = computed(() => {
  const d = data.value
  if (!d || !busy.value) return t('ai.queue.empty')
  return d.queued === 1 ? t('ai.queue.titleOne') : t('ai.queue.title', { n: d.queued })
})
</script>

<template>
  <div
    v-if="loading"
    class="flex items-center gap-2 text-sm text-muted"
    data-testid="ai-queue-loading"
  >
    <UIcon
      name="i-lucide-loader-circle"
      class="animate-spin"
    />
    {{ t('app.loading') }}
  </div>
  <UAlert
    v-else-if="data && data.enabled"
    :color="color"
    variant="subtle"
    :icon="busy ? 'i-lucide-list-ordered' : 'i-lucide-circle-check'"
    :title="title"
    data-testid="ai-queue-banner"
  >
    <template
      v-if="busy"
      #description
    >
      <div class="space-y-2 text-sm">
        <p v-if="data.running">
          {{ t('ai.queue.running', { task: taskLabel(data.running), class: classLabel(data.running.class), elapsed: seconds(data.running.elapsed_s) }) }}
        </p>
        <p v-if="data.estimate_s !== null">
          {{ t('ai.queue.estimate', { duration: seconds(data.estimate_s), at: finishAt }) }}
          <span v-if="data.estimate_partial">{{ t('ai.queue.estimatePartial') }}</span>
        </p>
        <p
          v-if="data.circuit === 'open'"
          class="font-medium"
        >
          {{ t('ai.queue.circuitOpen') }}
        </p>
        <p
          v-else-if="data.circuit === 'slow'"
          class="font-medium"
          data-testid="ai-queue-slow"
        >
          {{ t('ai.queue.circuitSlow') }}
        </p>
        <p v-if="data.by_class.length">
          {{ t('ai.queue.byClass') }}
          <span
            v-for="(c, idx) in data.by_class"
            :key="c.class"
          >{{ idx ? ', ' : '' }}{{ classLabel(c.class) }} : {{ c.n }}</span>
        </p>
        <div v-if="data.next.length">
          <p class="text-muted">
            {{ t('ai.queue.next') }}
          </p>
          <ol
            class="list-decimal ps-5"
            data-testid="ai-queue-next"
          >
            <li
              v-for="(i, idx) in data.next"
              :key="idx"
            >
              {{ taskLabel(i) }} · {{ classLabel(i.class) }} · ≈ {{ seconds(i.estimate_s) }}
            </li>
          </ol>
        </div>
        <p class="text-muted">
          {{ t('ai.queue.order') }}
        </p>
        <p
          v-if="data.expired_24h"
          class="text-muted"
        >
          {{ data.expired_24h === 1 ? t('ai.queue.expiredOne') : t('ai.queue.expired', { n: data.expired_24h }) }}
        </p>
        <p
          v-if="data.trimmed_24h"
          class="text-muted"
        >
          {{ data.trimmed_24h === 1 ? t('ai.queue.trimmedOne') : t('ai.queue.trimmed', { n: data.trimmed_24h }) }}
        </p>
      </div>
    </template>
  </UAlert>
</template>
