<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Registres surveillés (H10, 0.10 chantier B) : un administrateur déclare un
registre d'images (Harbor, OCI générique ou Forgejo) par son adresse HTTPS et
un jeton en lecture ; ses dépôts et étiquettes sont ensuite découverts seuls,
chaque nouvelle empreinte est analysée (profil « conteneur ») et rattachée à
un projet quand c'est sans ambiguïté. Filtres facultatifs, découverte
immédiate, suppression confirmée par une modale.
-->

<script setup lang="ts">
const { t, te } = useI18n()
const fmt = useFormat()
useHead({ title: computed(() => t('registries.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const session = useSession()

interface Registry {
  id: string
  name: string
  kind: 'harbor' | 'oci' | 'forgejo'
  base_url: string
  include: string[]
  exclude: string[]
  enabled: boolean
  has_token: boolean
  last_discovery_at: string | null
  last_error: string | null
  images: number
  scanned: number
  gone: number
  project_id: string | null
}
interface Image {
  id: string
  repository: string
  tag: string | null
  digest: string
  project_slug: string | null
  project_name: string | null
  scanned: boolean
  last_scan_id: string | null
  last_scan_number: number | null
  last_scan_status: string | null
  verdict: string | null
  last_seen_at: string
  gone_at: string | null
}
interface Outcome { repositories: number, images: number, added: number, gone: number, attached: number, enqueued: number, truncated: boolean }

const registries = ref<Registry[]>([])
const loading = ref(false)

function reasonLabel(code: string | null | undefined): string {
  const c = (code ?? '').split(' ')[0]!
  return c && te(`registries.errors.${c}`) ? t(`registries.errors.${c}`) : t('registries.errors.E_REGISTRY_UNREACHABLE')
}
function message(err: unknown): string {
  const data = (err as { data?: { data?: { code?: string, reason?: string } } })?.data?.data
  if (data?.code === 'E_REGISTRY') return reasonLabel(data.reason)
  const code = gateErrorCode(err)
  return code && te(`errors.${code}`) ? t(`errors.${code}`) : errorMessage(err)
}

async function load() {
  loading.value = true
  try {
    registries.value = (await api<{ registries: Registry[] }>('/api/registries')).registries
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}
onMounted(() => {
  if (session.can('admin')) void load()
})

const kinds = computed(() => (['harbor', 'oci', 'forgejo'] as const).map(k => ({ label: t(`registries.kinds.${k}`), value: k })))
const splitList = (s: string) => s.split(/[\s,]+/).map(x => x.trim()).filter(Boolean)

// Ajout ou modification (le jeton n'est jamais relu).
const formOpen = ref(false)
const editing = ref<Registry | null>(null)
const form = reactive({ name: '', kind: 'oci' as Registry['kind'], base_url: '', username: '', token: '', include: '', exclude: '' })
const saving = ref(false)
const canSave = computed(() => (editing.value || /^[a-z0-9][a-z0-9-]{0,39}$/.test(form.name.trim()))
  && /^https:\/\/[^/@\s]+\/?$/.test(form.base_url.trim()))
function openAdd() {
  editing.value = null
  Object.assign(form, { name: '', kind: 'oci', base_url: '', username: '', token: '', include: '', exclude: '' })
  formOpen.value = true
}
function openEdit(r: Registry) {
  editing.value = r
  Object.assign(form, { name: r.name, kind: r.kind, base_url: r.base_url, username: '', token: '', include: r.include.join(', '), exclude: r.exclude.join(', ') })
  formOpen.value = true
}
async function save() {
  saving.value = true
  const filters = { include: splitList(form.include), exclude: splitList(form.exclude) }
  const secret = form.token ? { token: form.token, ...(form.username.trim() ? { username: form.username.trim() } : {}) } : {}
  try {
    if (editing.value) {
      await api(`/api/registries/${editing.value.id}`, { method: 'PATCH', body: { base_url: form.base_url.trim(), ...filters, ...secret } })
    }
    else {
      await api('/api/registries', { method: 'POST', body: { name: form.name.trim(), kind: form.kind, base_url: form.base_url.trim(), ...filters, ...secret } })
    }
    form.token = ''
    formOpen.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    saving.value = false
  }
}

const discovering = ref<string | null>(null)
async function discover(r: Registry) {
  discovering.value = r.id
  try {
    const o = await api<Outcome>(`/api/registries/${r.id}/discover`, { method: 'POST' })
    toast.add({ title: t('registries.discovered', { name: r.name, images: o.images, added: o.added, enqueued: o.enqueued }), color: 'success' })
    await load()
    if (shown.value?.id === r.id) await loadImages(r)
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
    await load()
  }
  finally {
    discovering.value = null
  }
}

// Images d'un registre (panneau déplié).
const shown = ref<Registry | null>(null)
const images = ref<Image[]>([])
const imagesLoading = ref(false)
const showGone = ref(false)
async function loadImages(r: Registry) {
  imagesLoading.value = true
  try {
    images.value = (await api<{ images: Image[] }>(`/api/registries/${r.id}/images${showGone.value ? '?gone=1' : ''}`)).images
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    imagesLoading.value = false
  }
}
async function toggleImages(r: Registry) {
  if (shown.value?.id === r.id) {
    shown.value = null
    return
  }
  shown.value = r
  await loadImages(r)
}
watch(showGone, () => {
  if (shown.value) void loadImages(shown.value)
})
function imageState(i: Image): { label: string, color: 'success' | 'warning' | 'error' | 'neutral' | 'info' } {
  if (i.gone_at) return { label: t('registries.state.gone'), color: 'neutral' }
  if (i.scanned) {
    return i.verdict === 'failed'
      ? { label: t('registries.state.failed'), color: 'error' }
      : i.verdict === 'inconclusive'
        ? { label: t('registries.state.inconclusive'), color: 'warning' }
        : { label: t('registries.state.passed'), color: 'success' }
  }
  if (i.last_scan_status && ['queued', 'dispatched', 'running', 'ingesting'].includes(i.last_scan_status)) return { label: t('registries.state.scanning'), color: 'info' }
  if (i.last_scan_status === 'error') return { label: t('registries.state.error'), color: 'error' }
  return { label: t('registries.state.pending'), color: 'neutral' }
}

const target = ref<Registry | null>(null)
const toggleOpen = ref(false)
const deleteOpen = ref(false)
const busy = ref(false)
function askToggle(r: Registry) {
  target.value = r
  toggleOpen.value = true
}
function askDelete(r: Registry) {
  target.value = r
  deleteOpen.value = true
}
async function run(fn: () => Promise<unknown>, open: Ref<boolean>) {
  busy.value = true
  try {
    await fn()
    open.value = false
    if (shown.value?.id === target.value?.id) shown.value = null
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    busy.value = false
  }
}
const toggle = () => run(() => api(`/api/registries/${target.value!.id}`, { method: 'PATCH', body: { enabled: !target.value!.enabled } }), toggleOpen)
const remove = () => run(() => api(`/api/registries/${target.value!.id}`, { method: 'DELETE' }), deleteOpen)
</script>

<template>
  <PageShell :title="t('registries.title')">
    <UAlert
      v-if="!session.can('admin')"
      color="neutral"
      variant="subtle"
      :title="t('common.adminOnly')"
    />
    <template v-else>
      <UCard>
        <template #header>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <p class="text-sm text-muted">
              {{ t('registries.help') }}
            </p>
            <UButton
              icon="i-lucide-plus"
              :label="t('registries.add')"
              data-testid="registry-add"
              @click="openAdd"
            />
          </div>
        </template>
        <div
          v-if="loading && !registries.length"
          class="flex items-center gap-2 text-sm text-muted"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="animate-spin"
          />
          {{ t('app.loading') }}
        </div>
        <p
          v-else-if="!registries.length"
          class="text-sm text-muted"
          data-testid="registry-none"
        >
          {{ t('registries.none') }}
        </p>
        <ul
          v-else
          class="divide-y divide-default text-sm"
        >
          <li
            v-for="r in registries"
            :key="r.id"
            class="py-2"
            data-testid="registry"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="min-w-0">
                <span class="font-medium">{{ r.name }}</span>
                <UBadge
                  class="ms-2"
                  variant="subtle"
                  color="neutral"
                  :label="t(`registries.kinds.${r.kind}`)"
                />
                <UBadge
                  class="ms-1"
                  variant="subtle"
                  :color="r.enabled ? 'success' : 'neutral'"
                  :label="r.enabled ? t('registries.enabled') : t('registries.disabled')"
                />
                <div class="text-xs text-muted">
                  {{ r.base_url }}
                  · {{ t('registries.counts', { images: r.images, scanned: r.scanned }) }}
                  · {{ r.last_discovery_at ? t('registries.lastDiscovery', { date: fmt.date(r.last_discovery_at) }) : t('registries.neverDiscovered') }}
                  <template v-if="!r.has_token">
                    · {{ t('registries.anonymous') }}
                  </template>
                </div>
                <div
                  v-if="r.include.length || r.exclude.length"
                  class="text-xs text-muted"
                >
                  {{ t('registries.filters', { include: r.include.join(', ') || '*', exclude: r.exclude.join(', ') || '—' }) }}
                </div>
                <UAlert
                  v-if="r.last_error"
                  class="mt-1"
                  color="error"
                  variant="subtle"
                  icon="i-lucide-triangle-alert"
                  :title="reasonLabel(r.last_error)"
                  data-testid="registry-error"
                />
              </div>
              <div class="flex flex-wrap gap-1">
                <UButton
                  size="xs"
                  variant="soft"
                  icon="i-lucide-radar"
                  :loading="discovering === r.id"
                  :disabled="!r.enabled"
                  :label="t('registries.discover')"
                  data-testid="registry-discover"
                  @click="discover(r)"
                />
                <UButton
                  size="xs"
                  variant="soft"
                  color="neutral"
                  :icon="shown?.id === r.id ? 'i-lucide-chevron-up' : 'i-lucide-chevron-down'"
                  :label="t('registries.images')"
                  data-testid="registry-images"
                  @click="toggleImages(r)"
                />
                <UButton
                  size="xs"
                  variant="soft"
                  color="neutral"
                  icon="i-lucide-pencil"
                  :label="t('common.edit')"
                  @click="openEdit(r)"
                />
                <UButton
                  size="xs"
                  variant="soft"
                  :color="r.enabled ? 'warning' : 'primary'"
                  :label="r.enabled ? t('registries.disable') : t('registries.enable')"
                  @click="askToggle(r)"
                />
                <UButton
                  size="xs"
                  variant="soft"
                  color="error"
                  icon="i-lucide-trash-2"
                  :label="t('common.delete')"
                  data-testid="registry-delete"
                  @click="askDelete(r)"
                />
              </div>
            </div>
            <div
              v-if="shown?.id === r.id"
              class="mt-2 rounded border border-default p-2"
              data-testid="registry-image-list"
            >
              <div class="mb-2 flex items-center justify-between gap-2">
                <p class="text-xs text-muted">
                  {{ t('registries.imagesHelp') }}
                </p>
                <UCheckbox
                  v-model="showGone"
                  :label="t('registries.showGone')"
                />
              </div>
              <div
                v-if="imagesLoading"
                class="flex items-center gap-2 text-xs text-muted"
              >
                <UIcon
                  name="i-lucide-loader-circle"
                  class="animate-spin"
                />
                {{ t('app.loading') }}
              </div>
              <p
                v-else-if="!images.length"
                class="text-xs text-muted"
              >
                {{ t('registries.noImages') }}
              </p>
              <ul
                v-else
                class="divide-y divide-default"
              >
                <li
                  v-for="i in images"
                  :key="i.id"
                  class="flex flex-wrap items-center justify-between gap-2 py-1 text-xs"
                  data-testid="registry-image"
                >
                  <div class="min-w-0">
                    <span class="font-mono">{{ i.repository }}<template v-if="i.tag">:{{ i.tag }}</template></span>
                    <span class="ms-2 font-mono text-muted">{{ i.digest.slice(0, 19) }}…</span>
                    <div class="text-muted">
                      {{ i.project_name ? t('registries.attached', { project: i.project_name }) : t('registries.unattached') }}
                    </div>
                  </div>
                  <div class="flex items-center gap-2">
                    <UBadge
                      variant="subtle"
                      :color="imageState(i).color"
                      :label="imageState(i).label"
                    />
                    <ULink
                      v-if="i.last_scan_id"
                      :to="`/scans/${i.last_scan_id}`"
                      class="text-primary"
                    >
                      {{ t('registries.scanLink', { n: i.last_scan_number ?? '' }) }}
                    </ULink>
                  </div>
                </li>
              </ul>
            </div>
          </li>
        </ul>
      </UCard>
    </template>

    <UModal
      v-model:open="formOpen"
      :title="editing ? t('registries.edit') : t('registries.add')"
      :dismissible="!saving"
    >
      <template #body>
        <div class="space-y-4">
          <UFormField
            v-if="!editing"
            :label="t('registries.name')"
            :help="t('registries.nameHelp')"
          >
            <UInput
              v-model="form.name"
              class="w-full"
              data-testid="registry-name"
            />
          </UFormField>
          <UFormField
            v-if="!editing"
            :label="t('registries.kind')"
          >
            <USelect
              v-model="form.kind"
              :items="kinds"
              class="w-full"
              data-testid="registry-kind"
            />
          </UFormField>
          <UFormField
            :label="t('registries.baseUrl')"
            :help="t('registries.baseUrlHelp')"
          >
            <UInput
              v-model="form.base_url"
              placeholder="https://registre.exemple.test"
              class="w-full"
              data-testid="registry-url"
            />
          </UFormField>
          <UFormField
            :label="t('registries.username')"
            :help="t('registries.usernameHelp')"
          >
            <UInput
              v-model="form.username"
              autocomplete="off"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="t('registries.token')"
            :help="editing ? t('registries.tokenKeep') : t('registries.tokenHelp')"
          >
            <UInput
              v-model="form.token"
              type="password"
              autocomplete="off"
              class="w-full"
              data-testid="registry-token"
            />
          </UFormField>
          <UFormField
            :label="t('registries.include')"
            :help="t('registries.filtersHelp')"
          >
            <UInput
              v-model="form.include"
              placeholder="equipe/*"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('registries.exclude')">
            <UInput
              v-model="form.exclude"
              placeholder="**:*-dev"
              class="w-full"
            />
          </UFormField>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            variant="ghost"
            color="neutral"
            :label="t('common.cancel')"
            :disabled="saving"
            @click="formOpen = false"
          />
          <UButton
            :loading="saving"
            :disabled="!canSave"
            :label="t('common.save')"
            data-testid="registry-save"
            @click="save"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="toggleOpen"
      :title="target?.enabled ? t('registries.disableTitle') : t('registries.enableTitle')"
      :body="t(target?.enabled ? 'registries.disableBody' : 'registries.enableBody', { name: target?.name ?? '' })"
      :color="target?.enabled ? 'warning' : 'primary'"
      :loading="busy"
      :confirm-label="target?.enabled ? t('registries.disable') : t('registries.enable')"
      @confirm="toggle"
    />
    <ConfirmModal
      v-model:open="deleteOpen"
      :title="t('registries.deleteTitle')"
      :body="t('registries.deleteBody', { name: target?.name ?? '' })"
      color="error"
      :loading="busy"
      :confirm-label="t('common.delete')"
      @confirm="remove"
    />
  </PageShell>
</template>
