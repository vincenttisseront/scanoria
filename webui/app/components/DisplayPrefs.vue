<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Affichage : thème (système, clair, sombre) et densité (confortable, compacte),
mémorisés dans le navigateur.
-->

<script setup lang="ts">
import type { DropdownMenuItem } from '@nuxt/ui'

const { t } = useI18n()
const { theme, density, setDensity } = useDisplayPrefs()

const items = computed<DropdownMenuItem[][]>(() => [
  [
    { label: t('display.theme'), type: 'label' },
    ...(['system', 'light', 'dark'] as const).map(v => ({
      label: t(`display.${v}`),
      icon: v === 'system' ? 'i-lucide-monitor' : v === 'light' ? 'i-lucide-sun' : 'i-lucide-moon',
      type: 'checkbox' as const,
      checked: theme.value === v,
      onSelect: (e: Event) => {
        e.preventDefault()
        theme.value = v
      },
    })),
  ],
  [
    { label: t('display.density'), type: 'label' },
    ...(['comfortable', 'compact'] as const).map(v => ({
      label: t(`display.${v}`),
      icon: v === 'compact' ? 'i-lucide-rows-4' : 'i-lucide-rows-3',
      type: 'checkbox' as const,
      checked: density.value === v,
      onSelect: (e: Event) => {
        e.preventDefault()
        setDensity(v)
      },
    })),
  ],
])
</script>

<template>
  <UDropdownMenu
    :items="items"
    :content="{ align: 'end' }"
  >
    <UButton
      color="neutral"
      variant="ghost"
      icon="i-lucide-sun-moon"
      :aria-label="t('display.title')"
      data-testid="display-prefs"
    />
  </UDropdownMenu>
</template>
