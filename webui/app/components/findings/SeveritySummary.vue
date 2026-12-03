<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Synthèse des résultats ouverts par gravité (1.1.7) : une tuile par gravité avec
son nombre et une barre de proportion. Un clic filtre la liste sur la gravité,
un second clic retire le filtre (bouton à bascule, aria-pressed).
-->

<script setup lang="ts">
import { SEVERITIES } from '#shared/analysis'

type Counts = Record<(typeof SEVERITIES)[number], number>
const props = withDefaults(defineProps<{ counts: Counts, state?: 'loading' | 'ready' | 'error' }>(), { state: 'ready' })
const selected = defineModel<string>({ default: 'all' })
const { t } = useI18n()

const total = computed(() => SEVERITIES.reduce((n, s) => n + (props.counts[s] ?? 0), 0))
// Couleur de la pastille et du segment de la barre, depuis les jetons Nuxt UI.
const TONE: Record<string, string> = {
  critical: 'bg-error',
  high: 'bg-error/60',
  medium: 'bg-warning',
  low: 'bg-info/70',
  info: 'bg-(--ui-text-dimmed)',
}
const share = (s: (typeof SEVERITIES)[number]) => (total.value ? (props.counts[s] / total.value) * 100 : 0)
function toggle(s: string) {
  selected.value = selected.value === s ? 'all' : s
}
</script>

<template>
  <section
    class="rounded-lg border border-default bg-default p-4"
    :aria-label="t('findings.summary.title')"
    data-testid="severity-summary"
  >
    <div class="mb-3 flex flex-wrap items-baseline justify-between gap-2">
      <h2 class="text-sm font-semibold text-highlighted">
        {{ t('findings.summary.title') }}
      </h2>
      <span
        v-if="state === 'ready'"
        class="text-sm text-muted"
      >{{ t('findings.summary.total', { count: total }) }}</span>
      <span
        v-else-if="state === 'error'"
        class="text-sm text-muted"
        data-testid="summary-error"
      >{{ t('findings.summary.error') }}</span>
    </div>
    <div
      v-if="state === 'ready' && total"
      class="mb-4 flex h-1.5 overflow-hidden rounded-full bg-elevated"
      aria-hidden="true"
    >
      <span
        v-for="s in SEVERITIES"
        :key="s"
        :class="TONE[s]"
        :style="{ width: `${share(s)}%` }"
      />
    </div>
    <div class="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
      <button
        v-for="s in SEVERITIES"
        :key="s"
        type="button"
        class="group flex items-center justify-between gap-3 rounded-md border px-3 py-2.5 text-start transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
        :class="selected === s ? 'border-primary bg-primary/10' : 'border-default hover:bg-elevated/60'"
        :aria-pressed="selected === s"
        :title="t('findings.summary.filter', { severity: t(`findings.severity.${s}`) })"
        :data-testid="`summary-${s}`"
        @click="toggle(s)"
      >
        <span class="flex items-center gap-2 text-sm text-toned">
          <span
            class="size-2.5 shrink-0 rounded-full"
            :class="TONE[s]"
            aria-hidden="true"
          />
          {{ t(`findings.severity.${s}`) }}
        </span>
        <USkeleton
          v-if="state === 'loading'"
          class="h-5 w-6"
          data-testid="summary-loading"
        />
        <span
          v-else
          class="text-lg font-semibold tabular-nums"
          :class="state === 'ready' && counts[s] ? 'text-highlighted' : 'text-dimmed'"
        >{{ state === 'ready' ? counts[s] : '—' }}</span>
      </button>
    </div>
  </section>
</template>
