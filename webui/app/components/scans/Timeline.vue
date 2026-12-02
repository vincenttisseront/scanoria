<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Frise chronologique d'une analyse (1.1) : une ligne par module, une barre du
début à la fin de son exécution (jusqu'à maintenant s'il tourne encore), sur
un axe commun qui part du premier démarrage. Couleur = état du module, aussi
écrit dans l'info-bulle et la légende ; les modules jamais démarrés (en
attente, sans objet, repris du cache) restent sur leur ligne, sans barre.
-->

<script setup lang="ts">
import { TooltipProvider } from 'reka-ui'

export interface TimelineRow {
  id: string
  status: string
  label: string
  /** Début et fin en millisecondes depuis l'époque ; null si inconnus. */
  start: number | null
  end: number | null
  running: boolean
}

const props = defineProps<{ rows: TimelineRow[], now: number }>()
const { t } = useI18n()

const BAR: Record<string, string> = {
  success: 'bg-success',
  error: 'bg-error',
  warning: 'bg-warning',
  info: 'bg-info',
  neutral: 'bg-accented',
}
const barClass = (r: TimelineRow) => BAR[scanStatusColor(r.status)] ?? BAR.neutral

const span = computed(() => {
  const starts = props.rows.map(r => r.start).filter((v): v is number => v !== null)
  if (!starts.length) return null
  const t0 = Math.min(...starts)
  const t1 = Math.max(t0 + 1000, ...props.rows.map(r => (r.running ? props.now : r.end ?? r.start ?? t0)))
  return { t0, t1, total: t1 - t0 }
})
const pct = (v: number) => (span.value ? (100 * (v - span.value.t0)) / span.value.total : 0)
function geometry(r: TimelineRow) {
  if (!span.value || r.start === null) return null
  const end = r.running ? props.now : r.end ?? r.start
  const left = pct(r.start)
  // 0,6 % au moins : un module de quelques millisecondes reste visible.
  return { left: `${left}%`, width: `${Math.max(0.6, pct(end) - left)}%`, duration: end - r.start }
}
const ticks = computed(() => (span.value ? [0, 0.25, 0.5, 0.75, 1].map(f => ({ left: `${f * 100}%`, label: formatDuration(f * span.value!.total) })) : []))
const legend = computed(() => [...new Map(props.rows.filter(r => r.start !== null).map(r => [r.label, scanStatusColor(r.status)])).entries()])
</script>

<template>
  <TooltipProvider>
    <div
      v-if="span"
      class="space-y-1"
      data-testid="scan-timeline"
    >
      <div class="relative ms-[9rem] h-4 text-[10px] text-dimmed tabular-nums sm:ms-[11rem]">
        <span
          v-for="(tk, i) in ticks"
          :key="i"
          class="absolute -translate-x-1/2 first:translate-x-0 last:-translate-x-full"
          :style="{ left: tk.left }"
        >{{ tk.label }}</span>
      </div>
      <div
        v-for="r in rows"
        :key="r.id"
        class="flex items-center gap-2"
        :data-testid="`timeline-${r.id}`"
      >
        <span class="w-[8.5rem] shrink-0 truncate text-xs sm:w-[10.5rem]">{{ r.id }}</span>
        <div class="relative h-4 flex-1 rounded-sm bg-elevated/60">
          <span
            v-for="f in [0.25, 0.5, 0.75]"
            :key="f"
            class="absolute inset-y-0 border-s border-default/60"
            :style="{ left: `${f * 100}%` }"
          />
          <UTooltip
            v-if="geometry(r)"
            :text="`${r.id} · ${r.label} · ${formatDuration(geometry(r)!.duration)}`"
          >
            <span
              class="absolute inset-y-0.5 rounded-sm"
              :class="[barClass(r), r.running ? 'animate-pulse' : '']"
              :style="{ left: geometry(r)!.left, width: geometry(r)!.width }"
              :aria-label="`${r.id} : ${r.label}, ${formatDuration(geometry(r)!.duration)}`"
              role="img"
            />
          </UTooltip>
          <span
            v-else
            class="absolute inset-y-0 start-1 flex items-center text-[10px] text-dimmed"
          >{{ r.label }}</span>
        </div>
      </div>
      <div class="ms-[9rem] flex flex-wrap gap-3 pt-1 text-xs text-muted sm:ms-[11rem]">
        <span
          v-for="[lbl, color] in legend"
          :key="lbl"
          class="inline-flex items-center gap-1"
        >
          <span
            class="size-2.5 rounded-sm"
            :class="BAR[color]"
          />{{ lbl }}
        </span>
        <span class="text-dimmed">{{ t('scans.timeline.total', { time: formatDuration(span.total) }) }}</span>
      </div>
    </div>
  </TooltipProvider>
</template>
