<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Clé de sauvegarde (1.0, chantier C). Mode « shown » : la clé vient d'être
créée et n'est affichée qu'ici, une seule fois ; la personne la copie puis
retape ses derniers caractères. Mode « confirm » : confirmation d'une clé en
attente (sans l'afficher). Mode « import » : reprise de la clé d'une autre
installation. La valeur n'est jamais gardée au-delà de la fermeture.
-->

<script setup lang="ts">
import { BACKUP_KEY_CONFIRM_CHARS, BACKUP_KEY_RE } from '#shared/backups'

const props = defineProps<{ mode: 'shown' | 'confirm' | 'import', value?: string | null, fingerprint?: string | null }>()
const emit = defineEmits<{ done: [], cleared: [] }>()
const open = defineModel<boolean>('open', { default: false })

const { t, te } = useI18n()
const { api, errorMessage } = useApi()
const toast = useToast()
const fmt = useFormat()

const suffix = ref('')
const imported = ref('')
const busy = ref(false)
const error = ref('')

watch(open, (v) => {
  suffix.value = ''
  imported.value = ''
  error.value = ''
  // La valeur affichée ne survit pas à la fermeture de la modale.
  if (!v) emit('cleared')
})

const canSubmit = computed(() => (props.mode === 'import'
  ? BACKUP_KEY_RE.test(imported.value.trim())
  : suffix.value.length === BACKUP_KEY_CONFIRM_CHARS))

async function copy() {
  try {
    await navigator.clipboard.writeText(props.value ?? '')
    toast.add({ title: t('backup.key.copied'), color: 'success', icon: 'i-lucide-copy-check' })
  }
  catch {
    toast.add({ title: t('backup.key.copyFailed'), color: 'warning' })
  }
}

function message(err: unknown): string {
  const data = (err as { data?: { data?: { reason?: unknown } } })?.data?.data
  if (typeof data?.reason === 'string' && te(`backup.reasons.${data.reason}`)) return t(`backup.reasons.${data.reason}`)
  return errorMessage(err)
}

async function submit() {
  if (!canSubmit.value) return
  busy.value = true
  error.value = ''
  try {
    if (props.mode === 'import') {
      await api('/api/backups/key', { method: 'POST', body: { mode: 'import', value: imported.value.trim() } })
      toast.add({ title: t('backup.key.importDone'), color: 'success' })
    }
    else {
      await api('/api/backups/key/confirm', { method: 'POST', body: { suffix: suffix.value } })
      toast.add({ title: t('backup.key.confirmedDone'), color: 'success', icon: 'i-lucide-key-round' })
    }
    open.value = false
    emit('done')
  }
  catch (err) {
    error.value = message(err)
  }
  finally {
    busy.value = false
  }
}

const title = computed(() => {
  if (props.mode === 'import') return t('backup.key.importTitle')
  return props.mode === 'shown' ? t('backup.key.shownTitle') : t('backup.key.confirmTitle')
})
</script>

<template>
  <UModal
    v-model:open="open"
    :title="title"
    :dismissible="!busy"
  >
    <template #body>
      <div
        class="space-y-3 text-sm"
        :data-backup-key-modal="mode"
      >
        <UAlert
          v-if="error"
          color="error"
          variant="subtle"
          :title="error"
          data-backup-key-error
        />
        <template v-if="mode === 'shown'">
          <UAlert
            color="warning"
            variant="subtle"
            icon="i-lucide-triangle-alert"
            :title="t('backup.key.shownBody')"
          />
          <div class="flex items-center gap-2">
            <code
              class="flex-1 break-all rounded bg-elevated p-2 font-mono text-sm select-all"
              data-backup-key-value
            >{{ value }}</code>
            <UButton
              icon="i-lucide-copy"
              color="neutral"
              variant="outline"
              :label="t('backup.key.copy')"
              @click="copy"
            />
          </div>
          <p
            v-if="fingerprint"
            class="text-xs text-muted"
          >
            {{ t('backup.key.fingerprint', { fp: fmt.fingerprint(fingerprint) }) }}
          </p>
        </template>
        <p
          v-else-if="mode === 'confirm'"
          class="text-muted"
        >
          {{ t('backup.key.confirmBody', { n: BACKUP_KEY_CONFIRM_CHARS }) }}
        </p>
        <p
          v-else
          class="text-muted"
        >
          {{ t('backup.key.importBody') }}
        </p>
        <UFormField
          v-if="mode === 'import'"
          :label="t('backup.key.importLabel')"
        >
          <UInput
            v-model="imported"
            type="password"
            autocomplete="off"
            class="w-full font-mono"
            data-backup-key-import
          />
        </UFormField>
        <UFormField
          v-else
          :label="t('backup.key.suffixLabel', { n: BACKUP_KEY_CONFIRM_CHARS })"
        >
          <UInput
            v-model="suffix"
            :maxlength="BACKUP_KEY_CONFIRM_CHARS"
            autocomplete="off"
            class="w-40 font-mono"
            data-backup-key-suffix
            @keydown.enter.prevent="submit"
          />
        </UFormField>
      </div>
    </template>
    <template #footer>
      <div class="flex w-full justify-end gap-2">
        <UButton
          color="neutral"
          variant="ghost"
          :disabled="busy"
          :label="mode === 'import' ? t('common.cancel') : t('backup.key.later')"
          @click="open = false"
        />
        <UButton
          :loading="busy"
          :disabled="!canSubmit"
          :label="mode === 'import' ? t('backup.key.import') : t('backup.key.confirmLabel')"
          data-backup-key-submit
          @click="submit"
        />
      </div>
    </template>
  </UModal>
</template>
