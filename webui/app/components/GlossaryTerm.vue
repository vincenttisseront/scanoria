<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Terme du glossaire : info-bulle avec la définition courte, et lien vers la
page Glossaire. Sans contenu, affiche le terme ; avec `icon`, une simple
icône d'aide à côté d'un libellé existant.
-->

<script setup lang="ts">
import { TooltipProvider } from 'reka-ui'
import type { GlossaryTermId } from '~/utils/glossary'

const props = defineProps<{ term: GlossaryTermId, icon?: boolean }>()
const { t } = useI18n()
const short = computed(() => t(`glossary.terms.${props.term}.short`))
</script>

<template>
  <!-- Fournisseur propre : le terme fonctionne aussi hors de UApp (tests, fenêtres). -->
  <TooltipProvider>
    <UTooltip
      :text="short"
      :content="{ side: 'top' }"
      :ui="{ content: 'max-w-xs h-auto whitespace-normal py-1.5' }"
    >
      <NuxtLink
        :to="`/help/glossary#${term}`"
        :aria-label="icon ? `${t(`glossary.terms.${term}.term`)} : ${short}` : undefined"
        :class="icon
          ? 'inline-flex align-middle text-dimmed hover:text-primary'
          : 'underline decoration-dotted decoration-from-font underline-offset-2 hover:text-primary'"
        :data-testid="`glossary-${term}`"
      >
        <UIcon
          v-if="icon"
          name="i-lucide-circle-help"
          class="size-3.5"
        />
        <slot v-else>{{ t(`glossary.terms.${term}.term`) }}</slot>
      </NuxtLink>
    </UTooltip>
  </TooltipProvider>
</template>
