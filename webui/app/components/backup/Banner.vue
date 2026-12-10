<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Bandeau de santé des sauvegardes (1.0, chantier C) sur le tableau de bord,
administrateurs seulement : dernière sauvegarde en échec, clé non confirmée,
aucune destination (sauf appliance sauvegardée en externe), sauvegarde trop ancienne, jamais restaurée à l'essai.
Rien n'est affiché si tout va bien ou si la lecture échoue.
-->

<script setup lang="ts">
import { RESTORE_TEST_DAYS, type BackupHealth } from '#shared/backups'

const { t } = useI18n()
const { api } = useApi()
const session = useSession()
const fmt = useFormat()
const health = ref<BackupHealth | null>(null)

async function load() {
  if (!session.can('admin')) return
  try {
    health.value = (await api<{ health: BackupHealth }>('/api/backups')).health
  }
  catch {
    health.value = null
  }
}
onMounted(load)
defineExpose({ load })

const color = computed(() => (health.value?.state === 'failed' ? 'error' : 'warning'))
const title = computed(() => {
  const h = health.value
  if (!h) return ''
  if (h.state === 'failed') return t('backup.health.failed', { list: h.failed.join(', ') })
  return t(`backup.health.${h.state}`, { days: RESTORE_TEST_DAYS })
})
</script>

<template>
  <UAlert
    v-if="health && health.state !== 'ok' && health.state !== 'external'"
    :color="color"
    variant="subtle"
    icon="i-lucide-hard-drive-download"
    :title="title"
    :data-backup-banner="health.state"
  >
    <template #description>
      <p
        v-if="health.last_success_at"
        class="text-xs"
      >
        {{ t('backup.health.lastSuccess', { date: fmt.date(health.last_success_at) }) }}
      </p>
      <NuxtLink
        to="/backups"
        class="text-xs font-medium underline"
      >
        {{ t('backup.health.open') }}
      </NuxtLink>
    </template>
  </UAlert>
</template>
