<script setup lang="ts">
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 1.6.10 (Q3) : sur la fiche d'un résultat confirmé, nombre d'endroits qui lui
// ressemblent et lien vers la page Variantes. Rien pour les autres résultats.
import type { VariantDetail } from '#shared/variants'

const props = defineProps<{ findingId: string }>()
const { t } = useI18n()
const { api } = useApi()
const count = ref<number | null>(null)
let seq = 0
watch(() => props.findingId, async (id) => {
  const mine = ++seq
  count.value = null
  const d = await api<VariantDetail>(`/api/variants/${encodeURIComponent(id)}`).catch(() => null)
  if (mine === seq && d) count.value = d.same_project.length + d.other_projects.length
}, { immediate: true })
</script>

<template>
  <UAlert
    v-if="count !== null"
    :color="count ? 'warning' : 'neutral'"
    variant="subtle"
    icon="i-lucide-copy"
    :title="count ? t('variants.sheet.found', { n: count }) : t('variants.sheet.none')"
    data-testid="finding-variants"
  >
    <template #description>
      <a
        :href="`/findings/variants?finding=${findingId}`"
        class="underline"
      >{{ t('variants.sheet.open') }}</a>
    </template>
  </UAlert>
</template>
