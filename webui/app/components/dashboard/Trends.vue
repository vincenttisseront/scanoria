<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Tendance des vulnérabilités par projet sur 30 jours (1.1) : résultats ouverts
à la fin de chaque jour (trait principal) et ceux qui sont critiques ou élevés
(trait rouge), sur la même échelle, avec la valeur du jour et l'écart sur la
période. Les projets les plus exposés d'abord ; un clic ouvre leurs résultats.
-->

<script setup lang="ts">
interface Trend { project_id: string, project_name: string, open: number[], severe: number[] }

const LIMIT = 8
const W = 160
const H = 36

const { t, locale } = useI18n()
const { api } = useApi()

const days = ref<string[]>([])
const trends = ref<Trend[] | null>(null)
const failed = ref<unknown>(null)
onMounted(async () => {
  try {
    const res = await api<{ days: string[], projects: Trend[] }>('/api/findings/trend', { query: { days: 30 } })
    days.value = res.days
    trends.value = res.projects
  }
  catch (err) {
    failed.value = err
  }
})

const active = computed(() => (trends.value ?? []).filter(p => p.open.some(n => n > 0)))
const shown = computed(() => active.value.slice(0, LIMIT))
const hidden = computed(() => active.value.length - shown.value.length)

function path(values: number[], max: number): string {
  const n = values.length
  return values.map((v, i) => `${i ? 'L' : 'M'}${((W * i) / Math.max(1, n - 1)).toFixed(1)},${(H - 2 - ((H - 4) * v) / max).toFixed(1)}`).join(' ')
}
function view(p: Trend) {
  const max = Math.max(1, ...p.open)
  const now = p.open.at(-1) ?? 0
  return { now, severe: p.severe.at(-1) ?? 0, delta: now - (p.open[0] ?? 0), open: path(p.open, max), sev: path(p.severe, max) }
}

const hover = ref<{ project: string, i: number } | null>(null)
const step = computed(() => W / Math.max(1, days.value.length - 1))
function dayLabel(d: string | undefined): string {
  if (!d) return ''
  return new Date(`${d}T12:00:00Z`).toLocaleDateString(locale.value === 'en' ? 'en-US' : 'fr-FR', { day: 'numeric', month: 'short' })
}
function pointTitle(p: Trend, i: number): string {
  return t('dashboard.trends.point', { date: dayLabel(days.value[i]), open: p.open[i] ?? 0, severe: p.severe[i] ?? 0 })
}
</script>

<template>
  <UCard data-testid="dashboard-trends">
    <template #header>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('dashboard.trends.title') }}
        </h2>
        <div class="flex items-center gap-4 text-xs text-muted">
          <span class="inline-flex items-center gap-1.5"><span class="h-0.5 w-4 rounded bg-primary" />{{ t('dashboard.trends.open') }}</span>
          <span class="inline-flex items-center gap-1.5"><span class="h-0.5 w-4 rounded bg-error" />{{ t('dashboard.trends.severe') }}</span>
        </div>
      </div>
    </template>
    <ErrorAlert
      v-if="failed"
      :error="failed"
    />
    <div
      v-else-if="!trends"
      class="flex items-center gap-2 text-sm text-muted"
      role="status"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="size-4 animate-spin"
      />
      {{ t('app.loading') }}
    </div>
    <p
      v-else-if="!shown.length"
      class="text-sm text-muted"
    >
      {{ t('dashboard.trends.empty') }}
    </p>
    <ul
      v-else
      class="divide-y divide-default"
    >
      <li
        v-for="p in shown"
        :key="p.project_id"
        class="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 py-2 sm:grid-cols-[minmax(0,1fr)_10rem_minmax(9rem,auto)]"
        :data-testid="`trend-${p.project_id}`"
      >
        <NuxtLink
          :to="`/findings?project_id=${p.project_id}`"
          class="truncate text-sm font-medium hover:text-primary"
        >{{ p.project_name }}</NuxtLink>
        <svg
          :viewBox="`0 0 ${W} ${H}`"
          class="order-last col-span-2 h-9 w-full overflow-visible sm:order-none sm:col-span-1"
          preserveAspectRatio="none"
          role="img"
          :aria-label="t('dashboard.trends.aria', { name: p.project_name, open: view(p).now, severe: view(p).severe })"
          @mouseleave="hover = null"
        >
          <line
            x1="0"
            :x2="W"
            :y1="H - 2"
            :y2="H - 2"
            class="stroke-(--ui-border)"
            stroke-width="1"
            vector-effect="non-scaling-stroke"
          />
          <path
            :d="view(p).open"
            fill="none"
            class="stroke-(--ui-primary)"
            stroke-width="2"
            stroke-linejoin="round"
            vector-effect="non-scaling-stroke"
          />
          <path
            :d="view(p).sev"
            fill="none"
            class="stroke-(--ui-error)"
            stroke-width="2"
            stroke-linejoin="round"
            vector-effect="non-scaling-stroke"
          />
          <line
            v-if="hover?.project === p.project_id"
            :x1="hover.i * step"
            :x2="hover.i * step"
            y1="0"
            :y2="H"
            class="stroke-(--ui-text-dimmed)"
            stroke-width="1"
            vector-effect="non-scaling-stroke"
          />
          <rect
            v-for="(_, i) in days"
            :key="i"
            :x="i * step - step / 2"
            y="0"
            :width="step"
            :height="H"
            fill="transparent"
            @mouseenter="hover = { project: p.project_id, i }"
          >
            <title>{{ pointTitle(p, i) }}</title>
          </rect>
        </svg>
        <span class="flex items-center justify-end gap-2 text-sm tabular-nums">
          <span
            v-if="hover?.project === p.project_id"
            class="text-xs text-muted"
          >{{ pointTitle(p, hover.i) }}</span>
          <template v-else>
            <span class="font-semibold">{{ view(p).now }}</span>
            <UBadge
              v-if="view(p).severe"
              color="error"
              variant="subtle"
              size="sm"
              :label="t('dashboard.trends.severeCount', { count: view(p).severe })"
            />
            <span
              class="inline-flex items-center text-xs"
              :class="view(p).delta > 0 ? 'text-error' : view(p).delta < 0 ? 'text-success' : 'text-muted'"
              :title="t('dashboard.trends.deltaHelp')"
            >
              <UIcon
                :name="view(p).delta > 0 ? 'i-lucide-trending-up' : view(p).delta < 0 ? 'i-lucide-trending-down' : 'i-lucide-minus'"
                class="me-0.5 size-3.5"
              />{{ view(p).delta > 0 ? `+${view(p).delta}` : view(p).delta }}
            </span>
          </template>
        </span>
      </li>
    </ul>
    <p
      v-if="hidden > 0"
      class="mt-2 text-xs text-muted"
    >
      {{ t('dashboard.trends.more', { count: hidden }) }}
    </p>
  </UCard>
</template>
