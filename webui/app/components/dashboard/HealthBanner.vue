<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Bandeau de santé globale, en haut du tableau de bord : un état (bonne, à
surveiller, critique), un score sur 100 et les trois raisons principales,
chacune avec un lien vers la page où agir ; les autres raisons se déplient.
Données : GET /api/dashboard/health, relu chaque minute et au retour sur
l'onglet. Indicatif : il ne bloque rien et n'entre dans aucun verdict.
-->

<script setup lang="ts">
interface Reason { code: string, level: 'warning' | 'critical', weight: number, params: Record<string, string | number>, to: string }
interface Health { level: 'good' | 'warning' | 'critical', score: number, reasons: Reason[], checks: string[], generated_at: string }

const TOP = 3
const R = 26
const C = 2 * Math.PI * R

const { t } = useI18n()
const { api } = useApi()
const fmt = useFormat()

const health = ref<Health | null>(null)
const failed = ref(false)
const loading = ref(false)
const expanded = ref(false)

const restId = useId()
// Une seule lecture compte : la plus récente (le bouton Actualiser et la minuterie peuvent se croiser).
let seq = 0
async function load() {
  const mine = ++seq
  loading.value = true
  try {
    const out = await api<Health>('/api/dashboard/health')
    if (mine !== seq) return
    health.value = out
    failed.value = false
  }
  catch {
    // Après un premier succès, l'état affiché reste visible mais marqué périmé.
    if (mine === seq) failed.value = true
  }
  finally {
    if (mine === seq) loading.value = false
  }
}
let timer: ReturnType<typeof setInterval> | undefined
const onVisible = () => {
  if (document.visibilityState === 'visible') void load()
}
onMounted(() => {
  void load()
  timer = setInterval(() => {
    if (document.visibilityState !== 'hidden') void load()
  }, 60_000)
  document.addEventListener('visibilitychange', onVisible)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  document.removeEventListener('visibilitychange', onVisible)
})
defineExpose({ load })

const STYLE = {
  good: { icon: 'i-lucide-shield-check', ring: 'text-success', band: 'bg-success', soft: 'bg-success/5 border-success/25' },
  warning: { icon: 'i-lucide-shield-alert', ring: 'text-warning', band: 'bg-warning', soft: 'bg-warning/5 border-warning/30' },
  critical: { icon: 'i-lucide-shield-x', ring: 'text-error', band: 'bg-error', soft: 'bg-error/5 border-error/30' },
} as const
const style = computed(() => STYLE[health.value?.level ?? 'good'])
const top = computed(() => health.value?.reasons.slice(0, TOP) ?? [])
const rest = computed(() => health.value?.reasons.slice(TOP) ?? [])
const dash = computed(() => `${(C * (health.value?.score ?? 0)) / 100} ${C}`)
const reasonText = (r: Reason) => t(`dashboard.health.reasons.${r.code}`, r.params)
</script>

<template>
  <section
    v-if="health"
    class="relative overflow-hidden rounded-lg border"
    :class="style.soft"
    :data-level="health.level"
    :aria-busy="loading"
    data-testid="health-banner"
  >
    <span
      class="absolute inset-y-0 start-0 w-1"
      :class="style.band"
      aria-hidden="true"
    />
    <div class="flex flex-col gap-4 p-4 ps-5 sm:flex-row sm:items-center sm:gap-6">
      <div class="flex items-center gap-4">
        <div
          class="relative size-16 shrink-0"
          role="img"
          :aria-label="t('dashboard.health.scoreAria', { score: health.score })"
        >
          <svg
            viewBox="0 0 64 64"
            class="size-16 -rotate-90"
            aria-hidden="true"
          >
            <circle
              cx="32"
              cy="32"
              :r="R"
              fill="none"
              stroke-width="6"
              class="stroke-current text-accented"
            />
            <circle
              cx="32"
              cy="32"
              :r="R"
              fill="none"
              stroke-width="6"
              stroke-linecap="round"
              class="stroke-current transition-[stroke-dasharray] duration-500"
              :class="style.ring"
              :stroke-dasharray="dash"
            />
          </svg>
          <span
            class="absolute inset-0 grid place-items-center text-lg font-semibold tabular-nums text-highlighted"
            data-testid="health-score"
          >{{ health.score }}</span>
        </div>
        <div class="min-w-0">
          <p class="flex items-center gap-1.5 text-xs font-medium tracking-wide text-muted uppercase">
            <UIcon
              :name="style.icon"
              class="size-4"
              :class="style.ring"
            />
            {{ t('dashboard.health.title') }}
          </p>
          <p
            class="text-lg font-semibold text-highlighted"
            data-testid="health-level"
          >
            {{ t(`dashboard.health.level.${health.level}`) }}
          </p>
          <p class="text-xs text-muted">
            {{ health.reasons.length ? t('dashboard.health.count', { count: health.reasons.length, checks: health.checks.length }) : t('dashboard.health.allGood', { checks: health.checks.length }) }}
          </p>
          <div
            v-if="loading || failed"
            class="mt-1 flex items-center gap-1.5 text-xs"
            :class="failed ? 'text-warning' : 'text-muted'"
            aria-live="polite"
          >
            <UIcon
              v-if="loading"
              name="i-lucide-loader-circle"
              class="size-3.5 animate-spin"
              data-testid="health-refreshing"
            />
            <span
              v-if="failed && !loading"
              data-testid="health-stale"
            >
              <UIcon
                name="i-lucide-triangle-alert"
                class="size-3.5 align-[-2px]"
              />
              {{ t('dashboard.health.stale', { date: fmt.date(health.generated_at) }) }}
            </span>
            <span
              v-else
              class="sr-only"
            >{{ t('dashboard.health.refreshing') }}</span>
          </div>
        </div>
      </div>

      <ul
        v-if="top.length"
        class="grid min-w-0 flex-1 gap-1.5"
        data-testid="health-reasons"
      >
        <li
          v-for="r in top"
          :key="r.code"
        >
          <NuxtLink
            :to="r.to"
            class="group flex items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors hover:bg-elevated/70 focus-visible:outline-2 focus-visible:outline-primary"
            :data-reason="r.code"
          >
            <UIcon
              :name="r.level === 'critical' ? 'i-lucide-circle-alert' : 'i-lucide-triangle-alert'"
              class="size-4 shrink-0"
              :class="r.level === 'critical' ? 'text-error' : 'text-warning'"
            />
            <span class="min-w-0 flex-1 break-words">{{ reasonText(r) }}</span>
            <UIcon
              name="i-lucide-chevron-right"
              class="size-4 shrink-0 text-dimmed transition-transform group-hover:translate-x-0.5"
            />
          </NuxtLink>
        </li>
      </ul>
      <p
        v-else
        class="flex-1 text-sm text-toned"
      >
        {{ t('dashboard.health.goodHelp') }}
      </p>
    </div>

    <div
      v-if="rest.length"
      class="border-t border-default/60 px-4 ps-5 py-2"
    >
      <UButton
        :label="expanded ? t('dashboard.health.less') : t('dashboard.health.more', { count: rest.length })"
        :trailing-icon="expanded ? 'i-lucide-chevron-up' : 'i-lucide-chevron-down'"
        color="neutral"
        variant="link"
        size="xs"
        class="px-0"
        :aria-expanded="expanded"
        :aria-controls="restId"
        data-testid="health-more"
        @click="expanded = !expanded"
      />
      <ul
        v-if="expanded"
        :id="restId"
        class="mt-1 grid gap-1 sm:grid-cols-2"
      >
        <li
          v-for="r in rest"
          :key="r.code"
        >
          <NuxtLink
            :to="r.to"
            class="flex items-center gap-2 rounded px-2 py-1 text-xs text-toned hover:bg-elevated/70"
            :data-reason="r.code"
          >
            <UIcon
              :name="r.level === 'critical' ? 'i-lucide-circle-alert' : 'i-lucide-triangle-alert'"
              class="size-3.5 shrink-0"
              :class="r.level === 'critical' ? 'text-error' : 'text-warning'"
            />
            {{ reasonText(r) }}
          </NuxtLink>
        </li>
      </ul>
    </div>
    <p class="sr-only">
      {{ t('dashboard.health.checkedAt', { date: fmt.date(health.generated_at) }) }}
    </p>
  </section>
  <UAlert
    v-else-if="failed"
    color="neutral"
    variant="subtle"
    icon="i-lucide-shield-question"
    :title="t('dashboard.health.unavailable')"
    data-testid="health-failed"
  />
  <USkeleton
    v-else
    class="h-24 w-full rounded-lg"
    data-testid="health-loading"
  />
</template>
