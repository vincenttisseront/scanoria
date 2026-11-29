<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

I21 (0.9) : page de la documentation embarquée, citée par l'assistant
« Demander à Scanoria ». Texte brut par section (aucun HTML interprété), la
section citée mise en évidence.
-->

<script setup lang="ts">
interface Section { anchor: string, heading: string, text: string }

const { t } = useI18n()
const route = useRoute()
const { api, errorMessage } = useApi()
const file = computed(() => String(route.params.file ?? ''))
useHead({ title: computed(() => `${t('assistant.docs.title')} · ${file.value}`) })

const sections = ref<Section[]>([])
const loading = ref(true)
const error = ref<string | null>(null)
const current = computed(() => {
  try {
    return decodeURIComponent(route.hash.replace(/^#/, ''))
  }
  catch {
    return ''
  }
})

async function load() {
  loading.value = true
  error.value = null
  try {
    sections.value = (await api<{ sections: Section[] }>(`/api/assistant/docs/${encodeURIComponent(file.value)}`)).sections
    await nextTick()
    if (current.value) document.getElementById(`doc-${current.value}`)?.scrollIntoView({ block: 'start' })
  }
  catch (err) {
    error.value = errorMessage(err)
  }
  finally {
    loading.value = false
  }
}
watch(file, load)
onMounted(load)
</script>

<template>
  <PageShell :title="`${t('assistant.docs.title')} · ${file}`">
    <div
      v-if="loading"
      class="flex justify-center py-8"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="size-6 animate-spin"
      />
    </div>
    <UAlert
      v-else-if="error"
      color="error"
      :title="error"
    />
    <div
      v-else
      class="space-y-4"
      data-testid="docs-page"
    >
      <section
        v-for="s in sections"
        :id="`doc-${s.anchor}`"
        :key="s.anchor"
        :class="s.anchor === current ? 'rounded border border-primary p-3' : 'p-3'"
      >
        <h2 class="mb-2 font-semibold">
          {{ s.heading }}
        </h2>
        <p class="whitespace-pre-wrap break-words font-mono text-xs">
          {{ s.text }}
        </p>
      </section>
    </div>
  </PageShell>
</template>
