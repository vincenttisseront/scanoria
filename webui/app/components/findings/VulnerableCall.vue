<script setup lang="ts">
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.8 (Q5) : fonction vulnérable d'une CVE cherchée dans le code, sans
// exécution. Pastille de la liste (appel relevé seulement) ou détail de la
// fiche : fonctions nommées par l'avis, emplacements, limites de la conclusion.
import type { VulnerableCall } from '#shared/vulnerable-call'

const props = defineProps<{ call: VulnerableCall | null | undefined, compact?: boolean }>()
const { t } = useI18n()
const SHOWN = 5
const state = computed(() => props.call?.state ?? 'unknown')
const color = computed(() => (state.value === 'called' ? (props.call?.tests_only ? 'neutral' as const : 'error' as const) : 'neutral' as const))
const note = computed(() => {
  const c = props.call
  if (!c) return 'never'
  if (c.state === 'called' && c.tests_only) return 'tests'
  return c.note ?? null
})
const all = ref(false)
watch(() => props.call, () => (all.value = false))
const locations = computed(() => (all.value ? props.call?.locations : props.call?.locations.slice(0, SHOWN)) ?? [])
const hidden = computed(() => (props.call?.locations.length ?? 0) - locations.value.length)
</script>

<template>
  <UBadge
    v-if="compact && call?.state === 'called'"
    :color="color"
    variant="soft"
    size="sm"
    icon="i-lucide-phone-call"
    :label="t(call.tests_only ? 'findings.call.badgeTests' : call.note === 'package' ? 'findings.call.badgePackage' : 'findings.call.badge')"
    :title="`${call.functions.slice(0, 3).join(', ')} · ${t(`findings.call.source.${call.source ?? 'text'}`)}`"
    data-testid="call-badge"
  />
  <div
    v-else-if="!compact"
    class="flex min-w-0 flex-col gap-1"
    data-testid="vulnerable-call"
  >
    <span :class="state === 'called' && !call?.tests_only ? 'font-medium text-error' : ''">{{ t(`findings.call.title.${call?.note === 'package' ? 'package' : state}`) }}</span>
    <span
      v-if="note"
      class="text-xs text-muted"
    >{{ t(`findings.call.note.${note}`) }}</span>
    <ul
      v-if="locations.length"
      class="flex flex-col gap-0.5"
    >
      <li
        v-for="l in locations"
        :key="`${l.path}:${l.line}`"
        class="font-mono text-xs break-all"
      >
        {{ l.path }}:{{ l.line }} <span class="text-muted">{{ l.symbol }}</span>
      </li>
    </ul>
    <UButton
      v-if="hidden > 0"
      class="self-start"
      size="xs"
      variant="link"
      color="neutral"
      :label="t('findings.call.more', { n: hidden })"
      @click="all = true"
    />
    <details
      v-if="call?.functions.length"
      class="text-xs text-muted"
    >
      <summary class="cursor-pointer">
        {{ t(`findings.call.source.${call.source ?? 'text'}`) }}
      </summary>
      <p class="mt-1 font-mono break-all">
        {{ call.functions.join(', ') }}
      </p>
    </details>
    <span class="text-xs text-muted">{{ state === 'called' ? t('findings.call.effectCalled') : t('findings.call.effect') }}</span>
  </div>
</template>
