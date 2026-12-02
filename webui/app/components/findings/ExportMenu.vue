<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Export de la vue des résultats (§ 6.3) : CSV, JSON ou SARIF 2.1.0 fusionné,
avec les filtres reçus (vue consolidée F16 par défaut, analyse, gravité…).
Le fichier est produit par GET /api/findings/export ; le bouton affiche un
indicateur d'attente pendant sa préparation. CSV en point-virgule pour un
tableur en français.
-->

<script setup lang="ts">
const props = defineProps<{
  /** Filtres de GET /api/findings, sans pagination. */
  query: Record<string, unknown>
  size?: 'xs' | 'sm' | 'md'
}>()
const { t, locale } = useI18n()
// Erreurs des analyses (E_SCAN_NOT_FOUND…) puis erreurs communes.
const { scanError } = useScanText()
const toast = useToast()
const busy = ref(false)

type Format = 'csv' | 'json' | 'sarif'

function exportUrl(format: Format): string {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(props.query)) {
    if (k === 'limit' || k === 'offset' || v === undefined || v === null || v === '') continue
    params.set(k, String(v))
  }
  params.set('format', format)
  if (format === 'csv' && locale.value !== 'en') params.set('delimiter', 'semicolon')
  return `/api/findings/export?${params.toString()}`
}

function fileName(res: Response, format: Format): string {
  const m = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')
  return m?.[1] ?? `scanoria-resultats.${format}`
}

async function download(format: Format) {
  if (busy.value) return
  busy.value = true
  try {
    const res = await fetch(exportUrl(format), { credentials: 'same-origin' })
    if (!res.ok) {
      let data: unknown = null
      try {
        data = await res.json()
      }
      catch {
        // corps vide
      }
      throw Object.assign(new Error(res.statusText), { status: res.status, data })
    }
    const blob = await res.blob()
    const href = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = href
    a.download = fileName(res, format)
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(href), 1000)
  }
  catch (err) {
    toast.add({ title: scanError(err), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

const items = computed(() => [
  { label: t('findings.export.csv'), icon: 'i-lucide-sheet', onSelect: () => download('csv') },
  { label: t('findings.export.json'), icon: 'i-lucide-braces', onSelect: () => download('json') },
  { label: t('findings.export.sarif'), icon: 'i-lucide-file-code', onSelect: () => download('sarif') },
])
</script>

<template>
  <UDropdownMenu :items="items">
    <UButton
      :size="size ?? 'sm'"
      color="neutral"
      variant="outline"
      icon="i-lucide-download"
      :loading="busy"
      :label="busy ? t('findings.export.preparing') : t('findings.export.button')"
      data-testid="findings-export"
    />
  </UDropdownMenu>
</template>
