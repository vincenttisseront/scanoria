<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

I21 (0.9) : bouton « Demander à Scanoria », présent sur toutes les pages de
la console, qui ouvre le panneau latéral de l'assistant. Masqué sans
connecteur IA : rien d'autre ne change.
-->

<script setup lang="ts">
const { t } = useI18n()
const assistant = useAssistant()
onMounted(() => void assistant.refresh(true))
</script>

<template>
  <div v-if="assistant.enabled.value">
    <UButton
      class="fixed right-4 bottom-4 z-40 shadow-lg"
      icon="i-lucide-message-circle-question"
      :label="t('assistant.open')"
      data-testid="assistant-open"
      @click="assistant.open.value = true"
    />
    <USlideover
      v-model:open="assistant.open.value"
      :title="t('assistant.title')"
      :description="t('assistant.subtitle')"
      side="right"
      :modal="false"
      :ui="{ content: 'max-w-lg', body: 'flex flex-col' }"
    >
      <template #body>
        <AssistantPanel />
      </template>
    </USlideover>
  </div>
</template>
