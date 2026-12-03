<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

F16 (0.5) : « confirmé par N outils », quand un même problème est trouvé par
plusieurs outils (clé de recoupement partagée). Rien pour un résultat seul.
compact (1.1.7, liste des résultats) : icône et nombre seulement, le libellé
complet reste lu par les lecteurs d'écran et dans l'info-bulle.
-->

<script setup lang="ts">
const props = defineProps<{ group: { confirmations: number, tools: string[] } | null | undefined, compact?: boolean }>()
const { t } = useI18n()
const show = computed(() => !!props.group && props.group.confirmations >= 2)
</script>

<template>
  <span
    v-if="show && compact"
    class="inline-flex items-center gap-1 rounded-sm bg-elevated px-1.5 py-0.5 text-xs font-medium text-toned"
    :title="t('intel.correlation.confirmedHelp', { tools: group!.tools.join(', ') })"
    data-testid="correlation-badge"
  >
    <UIcon
      name="i-lucide-layers"
      class="size-3.5"
      aria-hidden="true"
    />
    <span aria-hidden="true">{{ group!.confirmations }}</span>
    <span class="sr-only">{{ t('intel.correlation.confirmed', { count: group!.confirmations }) }}</span>
  </span>
  <UBadge
    v-else-if="show"
    color="primary"
    variant="subtle"
    icon="i-lucide-layers"
    :label="t('intel.correlation.confirmed', { count: group!.confirmations })"
    :title="t('intel.correlation.confirmedHelp', { tools: group!.tools.join(', ') })"
    data-testid="correlation-badge"
  />
</template>
