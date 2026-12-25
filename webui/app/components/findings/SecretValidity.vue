<script setup lang="ts">
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.3 (Q6) : validité d'un secret d'après sa seule forme, et ce qu'il est
// conseillé d'en faire. Le choix reste celui de la personne (boutons de F7).
import { UNUSABLE_KINDS, USABLE_KINDS, validityKind, type SecretValidity } from '#shared/secret-validity'

const props = defineProps<{ validity: SecretValidity | null | undefined, compact?: boolean }>()
const { t } = useI18n()
const fmt = useFormat()

const kind = computed(() => validityKind(props.validity))
const color = computed(() => (UNUSABLE_KINDS.includes(kind.value) ? 'neutral' as const : USABLE_KINDS.includes(kind.value) ? 'error' as const : 'warning' as const))
const icon = computed(() => (UNUSABLE_KINDS.includes(kind.value) ? 'i-lucide-key-square' : USABLE_KINDS.includes(kind.value) ? 'i-lucide-triangle-alert' : 'i-lucide-circle-help'))
const date = computed(() => (props.validity?.expires_at ? fmt.date(props.validity.expires_at) : ''))
</script>

<template>
  <UBadge
    v-if="compact && kind !== 'unknown'"
    :color="color"
    variant="soft"
    size="sm"
    :label="t(`findings.validity.badge.${kind}`)"
    :title="t(`findings.validity.title.${kind}`, { date })"
    data-testid="validity-badge"
  />
  <UAlert
    v-else-if="!compact"
    :color="color"
    variant="subtle"
    :icon="icon"
    :title="t(`findings.validity.title.${kind}`, { date })"
    :description="t(`findings.validity.advice.${kind}`)"
    data-testid="validity"
  />
</template>
