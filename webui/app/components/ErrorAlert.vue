<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Message d'erreur actionnable : le message, puis, quand le code est connu, la
cause probable, ce qu'il faut faire, une commande de diagnostic à copier
(à lancer sur l'appliance) et les liens vers l'aide et la page qui corrige.
-->

<script setup lang="ts">
const props = withDefaults(defineProps<{
  /** Erreur de l'API, ou code (E_…, network, classe d'erreur d'une analyse). */
  error?: unknown
  code?: string
  /** Message à afficher ; par défaut, celui du code. */
  title?: string
  /** Détail propre à l'erreur, affiché avant l'aide. */
  detail?: string
  color?: 'error' | 'warning'
}>(), { error: undefined, code: undefined, title: undefined, detail: undefined, color: 'error' })

const { t } = useI18n()
const { errorHelp, errorMessage } = useApi()
const toast = useToast()

const help = computed(() => errorHelp(props.code ?? props.error))
const message = computed(() => props.title ?? errorMessage(props.error))

async function copy() {
  if (!help.value?.command) return
  try {
    await navigator.clipboard.writeText(help.value.command)
    toast.add({ title: t('errorHelp.copied'), color: 'success' })
  }
  catch {
    // presse-papiers indisponible : la commande reste sélectionnable
  }
}
</script>

<template>
  <UAlert
    :color="color"
    variant="subtle"
    icon="i-lucide-circle-alert"
    :title="message"
    data-testid="error-alert"
  >
    <template
      v-if="help || detail"
      #description
    >
      <p
        v-if="detail"
        class="text-sm"
      >
        {{ detail }}
      </p>
      <div
        v-if="help"
        class="mt-1 space-y-2 text-sm"
      >
        <p><span class="font-medium">{{ t('errorHelp.cause') }} :</span> {{ help.cause }}</p>
        <p><span class="font-medium">{{ t('errorHelp.action') }} :</span> {{ help.action }}</p>
        <div
          v-if="help.command"
          class="space-y-1"
        >
          <p class="font-medium">
            {{ t('errorHelp.command') }}
          </p>
          <div class="flex items-center gap-2">
            <code
              class="block flex-1 overflow-x-auto rounded bg-default px-2 py-1 font-mono text-xs text-highlighted"
              data-testid="error-command"
            >{{ help.command }}</code>
            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              icon="i-lucide-copy"
              :aria-label="t('errorHelp.copy')"
              @click="copy"
            />
          </div>
        </div>
        <div
          v-if="help.doc || help.to"
          class="flex flex-wrap gap-2"
        >
          <UButton
            v-if="help.doc"
            :to="help.doc"
            size="xs"
            color="neutral"
            variant="outline"
            icon="i-lucide-life-buoy"
            :label="t('errorHelp.help')"
          />
          <UButton
            v-if="help.to"
            :to="help.to"
            size="xs"
            color="neutral"
            variant="outline"
            icon="i-lucide-arrow-right"
            :label="t('errorHelp.open')"
          />
        </div>
      </div>
    </template>
  </UAlert>
</template>
