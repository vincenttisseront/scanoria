<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Catalogues privés (0.10, F15) : clé publique Ed25519 de l'entreprise ajoutée
par un administrateur (empreinte confirmée dans une modale), index signé tiré
d'une adresse HTTPS ou téléversé (hors ligne), modules publiés avec leur
origine « private:<nom> », retrait bloqué tant qu'un module installé en vient.
Le SDK de scanner se télécharge depuis cette page.
-->

<script setup lang="ts">
import type { HelperRequestStatus } from '~/composables/useHelperRequest'

interface PrivateModule { id: string, name: string, version: string, type: string, shadowed: boolean }
interface PrivateCatalog {
  id: string
  name: string
  origin: string
  fingerprint: string
  index_url: string | null
  enabled: boolean
  index_version: number | null
  last_refresh_at: string | null
  last_error: string | null
  added_at: string
  published: { version: number | null, published_at: string | null, modules: number } | null
  modules: PrivateModule[]
  installed: string[]
  pending: { request_id: string, status: string } | null
}
interface PrivateList { official_fingerprint: string | null, max: number, catalogs: PrivateCatalog[] }

const { t, te } = useI18n()
useHead({ title: computed(() => t('catalog.private.title')) })
const session = useSession()
const isAdmin = computed(() => session.can('admin'))
const fmt = useFormat()
const { api, errorMessage } = useApi()
const toast = useToast()

const view = ref<PrivateList | null>(null)
const loadError = ref('')
async function load() {
  try {
    view.value = await api<PrivateList>('/api/catalog/private')
    loadError.value = ''
  }
  catch (err) {
    loadError.value = errorMessage(err)
  }
}
onMounted(load)

const req = useHelperRequest()
const busy = ref(false)
const working = computed(() => busy.value || req.running.value)

function fail(err: unknown) {
  const reason = (err as { data?: { data?: { reason?: string } } })?.data?.data?.reason
  const key = reason ? `catalog.private.keyProblems.${reason}` : ''
  toast.add({ title: key && te(key) ? t(key) : errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
}

function errorLabel(code: string | null): string {
  if (!code) return ''
  // last_error = « CODE: message » : le code est traduit, le message du helper suit.
  const key = /^E_[A-Z_]+/.exec(code)?.[0] ?? ''
  return key && te(`codes.${key}`) ? t(`codes.${key}`) : code
}

// ---------------------------------------------------------------- clé (ajout et changement)
const keyModal = ref(false)
const keyTarget = ref<PrivateCatalog | null>(null)
const form = reactive({ name: '', public_key: '', index_url: '' })
const preview = ref<string | null>(null)
const keyAck = ref(false)

function openAdd() {
  keyTarget.value = null
  Object.assign(form, { name: '', public_key: '', index_url: '' })
  preview.value = null
  keyAck.value = false
  keyModal.value = true
}
function openKeyChange(c: PrivateCatalog) {
  keyTarget.value = c
  Object.assign(form, { name: c.name, public_key: '', index_url: c.index_url ?? '' })
  preview.value = null
  keyAck.value = false
  keyModal.value = true
}
watch(() => form.public_key, () => {
  preview.value = null
  keyAck.value = false
})

async function computeFingerprint() {
  busy.value = true
  try {
    preview.value = (await api<{ fingerprint: string }>('/api/catalog/private/fingerprint', { method: 'POST', body: { public_key: form.public_key } })).fingerprint
  }
  catch (err) {
    fail(err)
  }
  finally {
    busy.value = false
  }
}

async function saveKey() {
  if (!preview.value || !keyAck.value) return
  const target = keyTarget.value
  const url = form.index_url.trim() || null
  busy.value = true
  try {
    const out = target
      ? await api<{ request_id: string | null }>(`/api/catalog/private/${target.id}`, { method: 'PATCH', body: { public_key: form.public_key, fingerprint: preview.value } })
      : await api<{ request_id: string | null }>('/api/catalog/private', { method: 'POST', body: { name: form.name.trim(), public_key: form.public_key, fingerprint: preview.value, index_url: url } })
    keyModal.value = false
    toast.add({ title: t(target ? 'catalog.private.keyChanged' : 'catalog.private.added'), color: 'success', icon: 'i-lucide-circle-check' })
    if (out.request_id) await follow(out.request_id)
  }
  catch (err) {
    fail(err)
  }
  finally {
    busy.value = false
  }
  await load()
}

// Suivi d'une demande déjà déposée (ajout, changement de clé) : même indicateur.
const followLabel = ref('')
async function follow(requestId: string) {
  followLabel.value = t('request.pending')
  try {
    for (let i = 0; i < 450; i++) {
      await new Promise(resolve => setTimeout(resolve, 2000))
      const r = await api<HelperRequestStatus>(`/api/requests/${requestId}`)
      followLabel.value = r.step && te(`steps.${r.step}`) ? t('request.stepLabel', { step: t(`steps.${r.step}`) }) : t(`request.${r.status}`)
      if (['ok', 'error', 'rejected', 'lost'].includes(r.status)) {
        toast.add({ title: req.codeMessage(r.code), color: r.status === 'ok' ? 'success' : 'error', icon: r.status === 'ok' ? 'i-lucide-circle-check' : 'i-lucide-circle-x' })
        return
      }
    }
  }
  catch (err) {
    fail(err)
  }
  finally {
    followLabel.value = ''
  }
}

// ---------------------------------------------------------------- actions
async function refresh(c: PrivateCatalog) {
  await req.run(`/api/catalog/private/${c.id}/refresh`, {})
  await load()
}

const uploadModal = ref(false)
const uploadTarget = ref<PrivateCatalog | null>(null)
const uploadFile = ref<File | null>(null)
function openUpload(c: PrivateCatalog) {
  uploadTarget.value = c
  uploadFile.value = null
  uploadModal.value = true
}
function pickFile(e: Event) {
  uploadFile.value = (e.target as HTMLInputElement).files?.[0] ?? null
}
async function upload() {
  const c = uploadTarget.value
  if (!c || !uploadFile.value) return
  uploadModal.value = false
  await req.run(`/api/catalog/private/${c.id}/upload`, uploadFile.value, { method: 'PUT' })
  await load()
}

// Retrait ou désactivation : bloqués tant qu'un module installé en vient.
const blockedModal = ref(false)
const blocked = ref<{ name: string, modules: string[] } | null>(null)
function showBlocked(c: PrivateCatalog, modules = c.installed) {
  blocked.value = { name: c.name, modules }
  blockedModal.value = true
}
function inUse(err: unknown): string[] | null {
  const d = (err as { data?: { data?: { code?: string, modules?: string[] } } })?.data?.data
  return d?.code === 'E_PRIVCAT_IN_USE' ? (d.modules ?? []) : null
}

async function toggle(c: PrivateCatalog) {
  if (c.enabled && c.installed.length) return showBlocked(c)
  busy.value = true
  try {
    const out = await api<{ request_id: string | null }>(`/api/catalog/private/${c.id}`, { method: 'PATCH', body: { enabled: !c.enabled } })
    if (out.request_id) await follow(out.request_id)
  }
  catch (err) {
    const modules = inUse(err)
    if (modules) showBlocked(c, modules)
    else fail(err)
  }
  finally {
    busy.value = false
  }
  await load()
}

const removeModal = ref(false)
const removeTarget = ref<PrivateCatalog | null>(null)
function askRemove(c: PrivateCatalog) {
  if (c.installed.length) return showBlocked(c)
  removeTarget.value = c
  removeModal.value = true
}
async function remove() {
  const c = removeTarget.value
  if (!c) return
  removeModal.value = false
  const r = await req.run(`/api/catalog/private/${c.id}`, null, { method: 'DELETE' })
  if (r?.code === 'E_PRIVCAT_IN_USE') showBlocked(c, (r.output?.modules as string[] | undefined) ?? c.installed)
  await load()
}

// SDK : téléchargement réel, indicateur d'attente jusqu'à la réception du fichier.
const downloading = ref(false)
async function downloadSdk() {
  downloading.value = true
  try {
    const res = await fetch('/api/catalog/sdk', { credentials: 'same-origin' })
    if (!res.ok) throw Object.assign(new Error('sdk'), { statusCode: res.status, data: await res.json().catch(() => ({})) })
    const url = URL.createObjectURL(await res.blob())
    const a = document.createElement('a')
    a.href = url
    a.download = 'scanoria-sdk.sh'
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  catch (err) {
    fail(err)
  }
  finally {
    downloading.value = false
  }
}

const canAdd = computed(() => !!view.value && view.value.catalogs.length < view.value.max)
const nameOk = computed(() => /^[a-z0-9][a-z0-9-]{0,39}$/.test(form.name.trim()))
const urlOk = computed(() => !form.index_url.trim() || /^https:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(\/[A-Za-z0-9._~%+/-]{0,400})?$/.test(form.index_url.trim()))
</script>

<template>
  <PageShell :title="t('catalog.private.title')">
    <template #actions>
      <UButton
        to="/catalog"
        icon="i-lucide-arrow-left"
        color="neutral"
        variant="ghost"
        :label="t('catalog.title')"
      />
      <UButton
        icon="i-lucide-download"
        color="neutral"
        variant="outline"
        :loading="downloading"
        :label="t('catalog.private.sdk')"
        @click="downloadSdk"
      />
      <UButton
        v-if="isAdmin"
        icon="i-lucide-plus"
        :disabled="!canAdd || working"
        :label="t('catalog.private.add')"
        @click="openAdd"
      />
    </template>

    <p class="text-sm text-muted">
      {{ t('catalog.private.help') }}
    </p>

    <RequestProgress
      :active="req.running.value || !!followLabel"
      :label="followLabel || req.label.value"
    />

    <UAlert
      v-if="loadError"
      color="error"
      variant="subtle"
      :title="loadError"
    />
    <div
      v-else-if="!view"
      class="flex items-center gap-2 text-sm text-muted"
      role="status"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="size-4 animate-spin"
      />
      {{ t('app.loading') }}
    </div>

    <template v-if="view">
      <p
        v-if="!view.catalogs.length"
        class="text-sm text-muted"
      >
        {{ t('catalog.private.none') }}
      </p>
      <UCard
        v-for="c in view.catalogs"
        :key="c.id"
      >
        <template #header>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              <h2 class="font-semibold">
                {{ c.name }}
              </h2>
              <UBadge
                color="info"
                variant="subtle"
                :label="c.origin"
              />
              <UBadge
                :color="c.enabled ? 'success' : 'neutral'"
                variant="subtle"
                :label="t(c.enabled ? 'catalog.private.enabled' : 'catalog.private.disabled')"
              />
            </div>
            <div
              v-if="isAdmin"
              class="flex flex-wrap gap-2"
            >
              <UButton
                v-if="c.index_url"
                size="sm"
                icon="i-lucide-refresh-cw"
                color="neutral"
                variant="outline"
                :disabled="!c.enabled || working"
                :label="t('catalog.private.refresh')"
                @click="refresh(c)"
              />
              <UButton
                size="sm"
                icon="i-lucide-upload"
                color="neutral"
                variant="outline"
                :disabled="!c.enabled || working"
                :label="t('catalog.private.upload')"
                @click="openUpload(c)"
              />
              <UButton
                size="sm"
                icon="i-lucide-key-round"
                color="neutral"
                variant="outline"
                :disabled="working"
                :label="t('catalog.private.changeKey')"
                @click="openKeyChange(c)"
              />
              <UButton
                size="sm"
                color="neutral"
                variant="outline"
                :disabled="working"
                :label="t(c.enabled ? 'catalog.private.disable' : 'catalog.private.enable')"
                @click="toggle(c)"
              />
              <UButton
                size="sm"
                icon="i-lucide-trash-2"
                color="error"
                variant="outline"
                :disabled="working"
                :label="t('catalog.private.remove')"
                @click="askRemove(c)"
              />
            </div>
          </div>
        </template>
        <ul class="space-y-1 text-sm">
          <li>
            {{ t('catalog.private.fingerprint') }} :
            <code class="break-all">{{ fmt.fingerprint(c.fingerprint) }}</code>
          </li>
          <li>
            {{ t('catalog.private.source') }} :
            {{ c.index_url ?? t('catalog.private.uploadOnly') }}
          </li>
          <li>
            {{ t('catalog.private.published') }} :
            {{ c.published ? t('catalog.private.publishedValue', { version: c.published.version ?? '?', date: fmt.date(c.published.published_at), count: c.published.modules }) : t('catalog.private.notPublished') }}
          </li>
          <li v-if="c.last_refresh_at">
            {{ t('catalog.private.lastRefresh') }} : {{ fmt.date(c.last_refresh_at) }}
          </li>
        </ul>
        <UAlert
          v-if="c.last_error"
          class="mt-3"
          color="error"
          variant="subtle"
          :title="t('catalog.private.lastError')"
          :description="errorLabel(c.last_error)"
        />
        <ul
          v-if="c.modules.length"
          class="mt-3 space-y-1 text-sm"
        >
          <li
            v-for="m in c.modules"
            :key="m.id"
          >
            <NuxtLink
              v-if="!m.shadowed"
              :to="`/catalog/${m.id}`"
              class="font-medium hover:underline"
            >
              {{ m.name }}
            </NuxtLink>
            <span
              v-else
              class="font-medium"
            >{{ m.name }}</span>
            <span class="text-muted"> {{ m.version }}</span>
            <UBadge
              v-if="c.installed.includes(m.id)"
              class="ml-1"
              color="success"
              variant="subtle"
              :label="t('catalog.private.installed')"
            />
            <UBadge
              v-if="m.shadowed"
              class="ml-1"
              color="warning"
              variant="subtle"
              :label="t('catalog.private.shadowed')"
            />
          </li>
        </ul>
      </UCard>
    </template>

    <!-- Ajout ou changement de clé : empreinte calculée, comparée puis confirmée. -->
    <UModal
      v-model:open="keyModal"
      :title="t(keyTarget ? 'catalog.private.changeKeyTitle' : 'catalog.private.addTitle')"
      :dismissible="!busy"
    >
      <template #body>
        <div class="space-y-4">
          <UFormField
            v-if="!keyTarget"
            :label="t('catalog.private.name')"
            :help="t('catalog.private.nameHelp')"
          >
            <UInput
              v-model="form.name"
              class="w-full"
              autocomplete="off"
            />
          </UFormField>
          <UFormField
            :label="t('catalog.private.publicKey')"
            :help="t('catalog.private.publicKeyHelp')"
          >
            <UTextarea
              v-model="form.public_key"
              class="w-full font-mono"
              :rows="4"
              autocomplete="off"
              spellcheck="false"
            />
          </UFormField>
          <UFormField
            v-if="!keyTarget"
            :label="t('catalog.private.indexUrl')"
            :help="t('catalog.private.indexUrlHelp')"
          >
            <UInput
              v-model="form.index_url"
              class="w-full"
              placeholder="https://catalogue.exemple.test/scanoria"
            />
          </UFormField>
          <UButton
            color="neutral"
            variant="outline"
            :loading="busy && !preview"
            :disabled="form.public_key.trim().length < 40"
            :label="t('catalog.private.computeFingerprint')"
            @click="computeFingerprint"
          />
          <div
            v-if="preview"
            class="space-y-2"
          >
            <p class="text-sm">
              {{ t('catalog.private.compareFingerprint') }}
            </p>
            <code class="block break-all rounded bg-elevated p-2 text-sm">{{ fmt.fingerprint(preview) }}</code>
            <UCheckbox
              v-model="keyAck"
              :label="t('catalog.private.fingerprintAck')"
            />
            <UAlert
              v-if="keyTarget"
              color="warning"
              variant="subtle"
              :title="t('catalog.private.keyChangeWarning')"
            />
          </div>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="ghost"
            :disabled="busy"
            :label="t('common.cancel')"
            @click="keyModal = false"
          />
          <UButton
            :loading="busy && !!preview"
            :disabled="!preview || !keyAck || (!keyTarget && (!nameOk || !urlOk))"
            :label="t('common.confirm')"
            @click="saveKey"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="uploadModal"
      :title="t('catalog.private.uploadTitle', { name: uploadTarget?.name ?? '' })"
      :body="t('catalog.private.uploadHelp')"
      :confirm-label="t('catalog.private.upload')"
      @confirm="upload"
    >
      <label
        for="private-catalog-upload"
        class="block text-sm font-medium"
      >{{ t('catalog.private.uploadFile') }}</label>
      <input
        id="private-catalog-upload"
        type="file"
        accept=".tar,application/x-tar"
        class="text-sm"
        @change="pickFile"
      >
    </ConfirmModal>

    <ConfirmModal
      v-model:open="removeModal"
      color="error"
      :title="t('catalog.private.removeTitle', { name: removeTarget?.name ?? '' })"
      :body="t('catalog.private.removeHelp')"
      :confirm-label="t('catalog.private.remove')"
      :ack="t('catalog.private.removeAck')"
      @confirm="remove"
    />

    <UModal
      v-model:open="blockedModal"
      :title="t('catalog.private.blockedTitle', { name: blocked?.name ?? '' })"
    >
      <template #body>
        <p class="text-sm">
          {{ t('catalog.private.blockedHelp') }}
        </p>
        <ul class="mt-2 list-disc pl-5 text-sm">
          <li
            v-for="m in blocked?.modules ?? []"
            :key="m"
          >
            <NuxtLink
              :to="`/catalog/${m}`"
              class="hover:underline"
            >
              {{ m }}
            </NuxtLink>
          </li>
        </ul>
      </template>
      <template #footer>
        <div class="flex w-full justify-end">
          <UButton
            :label="t('common.close')"
            @click="blockedModal = false"
          />
        </div>
      </template>
    </UModal>
  </PageShell>
</template>
