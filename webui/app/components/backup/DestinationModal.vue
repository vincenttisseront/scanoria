<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Ajout ou modification d'une destination de sauvegarde (1.0, chantier C). Les
champs suivent le type ; le mot de passe SMB ou la clé secrète S3 ne
reviennent jamais de l'API (laisser vide garde le secret actuel).
-->

<script setup lang="ts">
import { BACKUP_KINDS, NFS_VERSIONS, SMB_VERSIONS, type BackupDestination, type BackupKind } from '#shared/backups'

export interface SavedDestination {
  destination: BackupDestination
  request_id: string | null
  key?: { value: string, fingerprint: string }
}

const props = defineProps<{ destination?: BackupDestination | null }>()
const emit = defineEmits<{ saved: [SavedDestination] }>()
const open = defineModel<boolean>('open', { default: false })

const { t, te } = useI18n()
const { api, errorMessage } = useApi()

const FIELDS: Record<BackupKind, string[]> = {
  local: [],
  smb: ['host', 'share', 'path', 'domain'],
  nfs: ['host', 'export', 'path'],
  s3: ['endpoint', 'bucket', 'region', 'prefix'],
}

const name = ref('')
const kind = ref<BackupKind>('local')
const config = ref<Record<string, string>>({})
const version = ref('')
const caPem = ref('')
const username = ref('')
const secret = ref('')
const retentionCount = ref(7)
const retentionDays = ref(30)
const enabled = ref(true)
const saving = ref(false)
const error = ref('')

const editing = computed(() => !!props.destination)
const needsCredential = computed(() => kind.value === 'smb' || kind.value === 's3')
const versions = computed(() => (kind.value === 'smb' ? SMB_VERSIONS : kind.value === 'nfs' ? NFS_VERSIONS : []))
const kindItems = computed(() => BACKUP_KINDS.map(k => ({ label: t(`backup.kinds.${k}`), value: k })))
const versionItems = computed(() => versions.value.map((v): { label: string, value: string } => ({ label: v, value: v })))

watch(open, (v) => {
  if (!v) return
  const d = props.destination
  error.value = ''
  name.value = d?.name ?? ''
  kind.value = d?.kind ?? 'local'
  config.value = Object.fromEntries(Object.entries(d?.config ?? {}).filter(([k]) => k !== 'version' && k !== 'ca_pem'))
  version.value = d?.config.version ?? ''
  caPem.value = d?.config.ca_pem ?? ''
  username.value = d?.credential?.username ?? ''
  secret.value = ''
  retentionCount.value = d?.retention_count ?? 7
  retentionDays.value = d?.retention_days ?? 30
  enabled.value = d?.enabled ?? true
}, { immediate: true })
watch(kind, () => {
  if (!versions.value.includes(version.value as never)) version.value = versions.value[0] ?? ''
})

function label(field: string): string {
  return t(`backup.form.${field}`)
}

function body(): Record<string, unknown> {
  const cfg: Record<string, string> = {}
  for (const f of FIELDS[kind.value]) {
    const v = (config.value[f] ?? '').trim()
    if (v) cfg[f] = v
  }
  if (versions.value.length && version.value) cfg.version = version.value
  if (kind.value === 's3' && caPem.value.trim()) cfg.ca_pem = caPem.value.trim()
  const out: Record<string, unknown> = {
    config: cfg, retention_count: Number(retentionCount.value), retention_days: Number(retentionDays.value), enabled: enabled.value,
  }
  if (needsCredential.value && (secret.value || !editing.value)) out.credential = { username: username.value.trim(), secret: secret.value }
  if (!editing.value) Object.assign(out, { name: name.value.trim(), kind: kind.value })
  return out
}

function message(err: unknown): string {
  const data = (err as { data?: { data?: { reason?: unknown, code?: unknown } } })?.data?.data
  if (typeof data?.reason === 'string' && te(`backup.reasons.${data.reason}`)) return t(`backup.reasons.${data.reason}`)
  return errorMessage(err)
}

async function save() {
  saving.value = true
  error.value = ''
  try {
    const out = editing.value
      ? await api<SavedDestination>(`/api/backups/destinations/${encodeURIComponent(props.destination!.id)}`, { method: 'PUT', body: body() })
      : await api<SavedDestination>('/api/backups/destinations', { method: 'POST', body: body() })
    open.value = false
    emit('saved', out)
  }
  catch (err) {
    error.value = message(err)
  }
  finally {
    saving.value = false
  }
}
</script>

<template>
  <UModal
    v-model:open="open"
    :title="editing ? t('backup.form.editTitle', { name: destination?.name ?? '' }) : t('backup.form.createTitle')"
    :dismissible="!saving"
  >
    <template #body>
      <form
        class="space-y-3"
        data-backup-form
        @submit.prevent="save"
      >
        <UAlert
          v-if="error"
          color="error"
          variant="subtle"
          :title="error"
          data-backup-form-error
        />
        <div
          v-if="!editing"
          class="grid gap-3 sm:grid-cols-2"
        >
          <UFormField
            :label="t('backup.form.name')"
            :help="t('backup.form.nameHelp')"
            required
          >
            <UInput
              v-model="name"
              class="w-full"
              data-backup-name
            />
          </UFormField>
          <UFormField :label="t('backup.form.kind')">
            <USelect
              v-model="kind"
              :items="kindItems"
              class="w-full"
              data-backup-kind
            />
          </UFormField>
        </div>
        <p
          v-if="kind === 'local'"
          class="text-xs text-muted"
        >
          {{ t('backup.form.localHelp') }}
        </p>
        <p
          v-if="kind === 'nfs'"
          class="text-xs text-muted"
        >
          {{ t('backup.form.nfsHelp') }}
        </p>
        <div
          v-if="FIELDS[kind].length"
          class="grid gap-3 sm:grid-cols-2"
        >
          <UFormField
            v-for="f in FIELDS[kind]"
            :key="f"
            :label="label(f)"
            :help="f === 'host' ? t('backup.form.hostHelp') : undefined"
          >
            <UInput
              v-model="config[f]"
              class="w-full font-mono"
              :data-backup-field="f"
            />
          </UFormField>
          <UFormField
            v-if="versionItems.length"
            :label="t('backup.form.version')"
          >
            <USelect
              v-model="version"
              :items="versionItems"
              class="w-full"
            />
          </UFormField>
        </div>
        <UFormField
          v-if="kind === 's3'"
          :label="t('backup.form.ca')"
        >
          <UTextarea
            v-model="caPem"
            :rows="3"
            class="w-full font-mono text-xs"
          />
        </UFormField>
        <template v-if="needsCredential">
          <div class="grid gap-3 sm:grid-cols-2">
            <UFormField :label="kind === 's3' ? t('backup.form.accessKey') : t('backup.form.username')">
              <UInput
                v-model="username"
                class="w-full font-mono"
                autocomplete="off"
                data-backup-username
              />
            </UFormField>
            <UFormField
              :label="kind === 's3' ? t('backup.form.secretKey') : t('backup.form.password')"
              :help="editing && destination?.credential ? t('backup.form.secretKeep', { hint: destination.credential.hint }) : undefined"
            >
              <UInput
                v-model="secret"
                type="password"
                class="w-full"
                autocomplete="new-password"
                data-backup-secret
              />
            </UFormField>
          </div>
          <p class="text-xs text-muted">
            {{ t('backup.form.secretsHelp') }}
          </p>
        </template>
        <div class="grid gap-3 sm:grid-cols-2">
          <UFormField :label="t('backup.form.retentionCount')">
            <UInputNumber
              v-model="retentionCount"
              :min="1"
              :max="1000"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('backup.form.retentionDays')">
            <UInputNumber
              v-model="retentionDays"
              :min="1"
              :max="3650"
              class="w-full"
            />
          </UFormField>
        </div>
        <USwitch
          v-model="enabled"
          :label="t('backup.form.enabled')"
        />
      </form>
    </template>
    <template #footer>
      <div class="flex w-full justify-end gap-2">
        <UButton
          color="neutral"
          variant="ghost"
          :disabled="saving"
          :label="t('common.cancel')"
          @click="open = false"
        />
        <UButton
          :loading="saving"
          :label="editing ? t('backup.form.save') : t('backup.form.create')"
          data-backup-save
          @click="save"
        />
      </div>
    </template>
  </UModal>
</template>
