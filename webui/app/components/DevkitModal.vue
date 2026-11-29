<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

0.9 (chantier D, F20) : kit développeur d'un projet. Modale de la console
avec le téléchargement de l'installateur (versionné avec l'appliance) et
l'installation en trois commandes. Le kit ne contient aucun secret.
-->

<script setup lang="ts">
const props = defineProps<{ projectId: string }>()
const open = defineModel<boolean>('open', { default: false })
const { t } = useI18n()

const href = computed(() => `/api/projects/${encodeURIComponent(props.projectId)}/devkit`)
const commands = [
  'sh scanoria-devkit.sh',
  'git config core.hooksPath .scanoria/hooks',
  'SCANORIA_TOKEN=scn_… .scanoria/scan --ref "$(git rev-parse --abbrev-ref HEAD)" --wait',
]
const downloading = ref(false)
function started() {
  downloading.value = true
  setTimeout(() => {
    downloading.value = false
  }, 2000)
}
</script>

<template>
  <UModal
    v-model:open="open"
    :title="t('devkit.title')"
  >
    <template #body>
      <div
        class="space-y-3 text-sm"
        data-devkit
      >
        <p class="text-muted">
          {{ t('devkit.intro') }}
        </p>
        <ul class="list-disc pl-5 text-xs text-muted">
          <li>{{ t('devkit.contents.hook') }}</li>
          <li>{{ t('devkit.contents.client') }}</li>
          <li>{{ t('devkit.contents.editor') }}</li>
        </ul>
        <UButton
          :to="href"
          external
          download="scanoria-devkit.sh"
          icon="i-lucide-download"
          :loading="downloading"
          :label="t('devkit.download')"
          data-devkit-download
          @click="started"
        />
        <ol class="list-decimal space-y-2 pl-5">
          <li
            v-for="(c, i) in commands"
            :key="c"
          >
            <p>{{ t(`devkit.steps.${i + 1}`) }}</p>
            <pre class="mt-1 overflow-auto rounded bg-elevated p-2 text-xs"><code>{{ c }}</code></pre>
          </li>
        </ol>
        <p class="text-xs text-muted">
          {{ t('devkit.noSecret') }}
        </p>
      </div>
    </template>
  </UModal>
</template>
