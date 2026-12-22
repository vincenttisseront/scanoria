<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Prompt de correction (1.4.14) d'un résultat ou d'une analyse, à coller dans un
agent de codage. Le texte est rédigé sans IA par la console et montré en entier
avant la copie : la personne voit ce qui partira chez son IA.
-->

<script setup lang="ts">
const props = defineProps<{
  /** Adresse de l'API : /api/findings/{id}/fix-prompt ou /api/scans/{id}/fix-prompt. */
  url: string
}>()

interface FixPrompt { text: string, included: number, total: number }

const { t, locale } = useI18n()
const { api } = useApi()
const toast = useToast()

const open = ref(false)
const loading = ref(false)
const prompt = ref<FixPrompt | null>(null)
const error = ref<unknown>(null)

async function show() {
  open.value = true
  loading.value = true
  prompt.value = null
  error.value = null
  try {
    prompt.value = await api<FixPrompt>(props.url, { query: { locale: locale.value === 'en' ? 'en' : 'fr' } })
  }
  catch (err) {
    error.value = err
  }
  finally {
    loading.value = false
  }
}

async function copy() {
  if (!prompt.value) return
  try {
    await navigator.clipboard.writeText(prompt.value.text)
    toast.add({ title: t('findings.fixPrompt.copied'), color: 'success' })
    open.value = false
  }
  catch {
    toast.add({ title: t('findings.fixPrompt.copyFailed'), color: 'error' })
  }
}
</script>

<template>
  <div>
    <UButton
      size="sm"
      color="neutral"
      variant="outline"
      icon="i-lucide-clipboard-pen-line"
      :label="t('findings.fixPrompt.button')"
      data-testid="fix-prompt"
      @click="show"
    />
    <UModal
      v-model:open="open"
      :title="t('findings.fixPrompt.title')"
      :ui="{ content: 'max-w-2xl' }"
    >
      <template #body>
        <div class="space-y-3 text-sm">
          <p class="text-muted">
            {{ t('findings.fixPrompt.help') }}
          </p>
          <p
            v-if="loading"
            class="flex items-center gap-2 py-6"
            role="status"
          >
            <UIcon
              name="i-lucide-loader-circle"
              class="size-5 animate-spin"
            />{{ t('findings.fixPrompt.loading') }}
          </p>
          <ErrorAlert
            v-else-if="error"
            :error="error"
          />
          <p
            v-else-if="prompt && !prompt.text"
            data-testid="fix-prompt-empty"
          >
            {{ t('findings.fixPrompt.empty') }}
          </p>
          <template v-else-if="prompt">
            <UAlert
              v-if="prompt.total > prompt.included"
              color="info"
              variant="subtle"
              :title="t('findings.fixPrompt.partial', { included: prompt.included, total: prompt.total })"
            />
            <textarea
              readonly
              rows="16"
              class="w-full rounded bg-muted p-3 font-mono text-xs"
              :aria-label="t('findings.fixPrompt.text')"
              :value="prompt.text"
              data-testid="fix-prompt-text"
            />
          </template>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            :label="t('common.close')"
            @click="open = false"
          />
          <UButton
            icon="i-lucide-copy"
            :disabled="!prompt?.text"
            :label="t('findings.fixPrompt.copy')"
            data-testid="fix-prompt-copy"
            @click="copy"
          />
        </div>
      </template>
    </UModal>
  </div>
</template>
