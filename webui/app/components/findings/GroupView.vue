<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Résultats regroupés (1.1) : par fichier (ou paquet), module ou gravité, sous
les filtres de la page. Chaque groupe montre son total, ses compteurs par
gravité et une barre empilée ; un clic filtre la liste sur ce groupe.
-->

<script setup lang="ts">
import { SEVERITIES } from '#shared/analysis'

type By = 'file' | 'tool' | 'severity'
interface Group { key: string | null, total: number, critical: number, high: number, medium: number, low: number, info: number }

const props = defineProps<{ by: By, query: Record<string, unknown> }>()
const emit = defineEmits<{ pick: [by: By, key: string] }>()

const { t } = useI18n()
const { api, errorToast } = useApi()
const toast = useToast()

const groups = ref<Group[]>([])
const totalGroups = ref(0)
const loading = ref(false)
let seq = 0
async function load() {
  const mine = ++seq
  loading.value = true
  try {
    const res = await api<{ groups: Group[], total_groups: number }>('/api/findings/groups', { query: { ...props.query, by: props.by } })
    if (mine !== seq) return
    groups.value = res.groups
    totalGroups.value = res.total_groups
  }
  catch (err) {
    if (mine === seq) toast.add(errorToast(err))
  }
  finally {
    if (mine === seq) loading.value = false
  }
}
watch(() => [props.by, JSON.stringify(props.query)], load, { immediate: true })

const max = computed(() => Math.max(1, ...groups.value.map(g => g.total)))
// Barre empilée : gravité = intensité (critique le plus marqué) ; les nombres
// sont aussi écrits en clair, la couleur n'est jamais seule.
const SEV_BAR: Record<string, string> = {
  critical: 'bg-error',
  high: 'bg-error/55',
  medium: 'bg-warning',
  low: 'bg-info/60',
  info: 'bg-accented',
}
const label = (g: Group) => {
  if (props.by === 'severity') return t(`findings.severity.${g.key}`)
  return g.key ?? t('findings.groups.noLocation')
}
const segments = (g: Group) => SEVERITIES.filter(s => g[s] > 0).map(s => ({ s, n: g[s], pct: (100 * g[s]) / max.value }))
</script>

<template>
  <UCard data-testid="group-view">
    <p class="mb-3 text-xs text-muted">
      {{ t('findings.groups.summary', { groups: totalGroups }) }} · {{ t('findings.groups.hint') }}
    </p>
    <div
      v-if="loading && !groups.length"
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
      v-else-if="!groups.length"
      class="text-sm text-muted"
    >
      {{ t('common.none') }}
    </p>
    <ul
      v-else
      class="divide-y divide-default"
    >
      <li
        v-for="g in groups"
        :key="g.key ?? '—'"
      >
        <button
          type="button"
          class="grid w-full grid-cols-1 items-center gap-x-4 gap-y-1 rounded px-1 py-2 text-left hover:bg-elevated sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_auto]"
          :disabled="g.key === null"
          :data-testid="`group-${g.key}`"
          @click="g.key !== null && emit('pick', by, g.key)"
        >
          <span
            class="truncate text-sm"
            :class="by === 'severity' ? 'font-medium' : 'font-mono text-xs'"
            :title="label(g)"
          >{{ label(g) }}</span>
          <span
            class="flex h-2.5 w-full gap-0.5"
            aria-hidden="true"
          >
            <span
              v-for="seg in segments(g)"
              :key="seg.s"
              class="h-full rounded-[2px] first:rounded-s-full last:rounded-e-full"
              :class="SEV_BAR[seg.s]"
              :style="{ width: `${seg.pct}%` }"
            />
          </span>
          <span class="flex flex-wrap items-center justify-end gap-1 text-xs tabular-nums">
            <template
              v-for="seg in segments(g)"
              :key="seg.s"
            >
              <span class="inline-flex items-center gap-1 rounded border border-default px-1.5 py-0.5">
                <span
                  class="size-2 rounded-full"
                  :class="SEV_BAR[seg.s]"
                />
                {{ t(`findings.severity.${seg.s}`) }} {{ seg.n }}
              </span>
            </template>
            <span class="ms-1 font-semibold">{{ t('findings.groups.total', { count: g.total }) }}</span>
          </span>
        </button>
      </li>
    </ul>
  </UCard>
</template>
