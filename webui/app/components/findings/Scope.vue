<script setup lang="ts">
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.4 (Q4) : portée d'un résultat, pastille de la liste ou explication de la
// fiche avec le fichier qui la justifie.
import type { ScopeInfo } from '#shared/scope'

const props = defineProps<{ scope: ScopeInfo | null | undefined, compact?: boolean }>()
const { t } = useI18n()
const shipped = computed(() => !props.scope || props.scope.scope === 'production')
</script>

<template>
  <UBadge
    v-if="compact && scope && !shipped"
    color="neutral"
    variant="soft"
    size="sm"
    :label="t(`findings.scope.badge.${scope.scope}`)"
    :title="t(`findings.scope.reason.${scope.reason}`, { file: scope.file })"
    data-testid="scope-badge"
  />
  <div
    v-else-if="!compact"
    class="flex flex-col gap-1"
    data-testid="scope"
  >
    <span>{{ t(`findings.scope.name.${scope?.scope ?? 'unknown'}`) }}</span>
    <span class="text-xs text-muted break-words">{{ scope ? t(`findings.scope.reason.${scope.reason}`, { file: scope.file }) : t('findings.scope.reason.unknown') }}</span>
    <span
      v-if="!shipped"
      class="text-xs text-muted"
    >{{ t('findings.scope.effect') }}</span>
  </div>
</template>
