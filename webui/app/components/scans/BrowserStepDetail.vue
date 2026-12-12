<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Détail d'une étape du navigateur confiné (1.1.44) : nature de la sonde,
élément visé, valeur envoyée (charge d'une sonde ou texte choisi par le
modèle), adresse demandée, statut HTTP, boîte de dialogue relevée (preuve d'un
script exécuté), raison donnée par le modèle, erreur. Tout est masqué par le
courtier (l'authentification de la cible n'en sort jamais) et rendu comme du
texte, jamais comme du HTML.
-->

<script setup lang="ts">
interface Detail {
  action: string
  kind?: string
  method?: string
  status?: number
  target?: string
  value?: string
  url?: string
  dialog?: string
  note?: string
  error?: string
}
defineProps<{ step: Detail }>()
const { t } = useI18n()
const kindColor = (k?: string) => (k === 'model' ? 'primary' : k === 'explore' || k === 'headers' ? 'neutral' : 'warning')
</script>

<template>
  <div class="space-y-0.5 text-xs">
    <div class="flex flex-wrap items-center gap-1">
      <UBadge
        v-if="step.kind"
        size="sm"
        variant="soft"
        :color="kindColor(step.kind)"
        :label="t(`scans.browser.kinds.${step.kind}`, step.kind)"
        data-browser-kind
      />
      <span
        v-if="step.target"
        class="text-default"
        data-browser-target
      >{{ step.target }}</span>
      <UBadge
        v-if="step.status"
        size="sm"
        variant="outline"
        :color="step.status >= 400 ? 'error' : 'neutral'"
        :label="`HTTP ${step.status}`"
      />
    </div>
    <div
      v-if="step.url"
      class="font-mono break-all text-muted"
      data-browser-url
    >
      {{ step.method ? `${step.method} ${step.url}` : step.url }}
    </div>
    <div
      v-if="step.value"
      class="font-mono break-all"
      data-browser-value
    >
      <span class="text-muted">{{ t('scans.browser.sent') }}</span>
      <code class="rounded bg-elevated px-1">{{ step.value }}</code>
    </div>
    <div
      v-if="step.dialog"
      class="font-mono break-all text-warning"
      data-browser-dialog
    >
      {{ t('scans.browser.dialog', { dialog: step.dialog }) }}
    </div>
    <div
      v-if="step.note"
      class="italic text-muted"
      data-browser-note
    >
      {{ t('scans.browser.note', { note: step.note }) }}
    </div>
    <div
      v-if="step.error"
      class="break-all text-error"
      data-browser-error
    >
      {{ step.error }}
    </div>
  </div>
</template>
