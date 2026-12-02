<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Rapport d'une analyse (§ 6.3) : page imprimable ouverte dans un nouvel
onglet (le navigateur l'imprime ou l'enregistre en PDF), ou PDF produit par
l'appliance et téléchargé. Indicateur d'attente pendant la préparation du PDF.
-->

<script setup lang="ts">
const props = defineProps<{ scanId: string }>()
const { t, locale } = useI18n()
const { scanError } = useScanText()
const toast = useToast()
const busy = ref(false)
const { downloadFile } = useFileDownload()

const url = (format: 'html' | 'pdf') =>
  `/api/scans/${encodeURIComponent(props.scanId)}/report?format=${format}&locale=${locale.value === 'en' ? 'en' : 'fr'}`

function openHtml() {
  // Sans « noopener » dans les options, le navigateur rend la fenêtre : un blocage se voit.
  const w = window.open(url('html'), '_blank')
  if (!w) {
    toast.add({ title: t('scans.report.blocked'), color: 'warning' })
    return
  }
  w.opener = null
}

async function downloadPdf() {
  if (busy.value) return
  busy.value = true
  try {
    await downloadFile(url('pdf'), 'scanoria-rapport.pdf')
  }
  catch (err) {
    toast.add({ title: scanError(err), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

const items = computed(() => [
  { label: t('scans.report.html'), icon: 'i-lucide-printer', onSelect: openHtml },
  { label: t('scans.report.pdf'), icon: 'i-lucide-file-text', onSelect: downloadPdf },
])
</script>

<template>
  <UDropdownMenu :items="items">
    <UButton
      size="sm"
      color="neutral"
      variant="outline"
      icon="i-lucide-file-chart-column"
      :loading="busy"
      :label="busy ? t('scans.report.preparing') : t('scans.report.button')"
      data-testid="scan-report"
    />
  </UDropdownMenu>
</template>
