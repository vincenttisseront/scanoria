<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Cadre commun d'une page : barre de titre et corps défilant.
-->

<script setup lang="ts">
import type { GlossaryTermId } from '~/utils/glossary'

// term : terme du glossaire expliqué par une info-bulle à côté du titre.
// wide : le corps prend toute la largeur (pages faites d'une grande table).
defineProps<{ title: string, term?: GlossaryTermId, wide?: boolean }>()
</script>

<template>
  <UDashboardPanel>
    <template #header>
      <UDashboardNavbar :title="title">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template
          v-if="term"
          #title
        >
          <span class="inline-flex items-center gap-1.5">
            {{ title }}
            <GlossaryTerm
              :term="term"
              icon
            />
          </span>
        </template>
        <template #right>
          <slot name="actions" />
          <DisplayPrefs />
          <LocaleSwitch />
        </template>
      </UDashboardNavbar>
    </template>
    <template #body>
      <div
        class="mx-auto w-full space-y-6"
        :class="wide ? 'max-w-none' : 'max-w-6xl'"
      >
        <slot />
      </div>
    </template>
  </UDashboardPanel>
</template>
