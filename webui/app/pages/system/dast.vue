<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Cibles DAST autorisées (0.10, chantier A, § 6.5). Rien n'est scanné hors de
ces cibles. Lecture pour tous ; déclaration, suspension, reprise, retrait,
mode actif et nouvelle résolution réservés aux administrateurs ; analyse
passive à la demande pour les opérateurs. Le mode actif passe par une modale
qui montre ce qui sera envoyé et les risques, avec une case à cocher.
Chaque action affiche un indicateur d'attente ; jamais de boîte native.
-->

<script setup lang="ts">
import { dastUrlInsecure, type DastTarget } from '#shared/dast'

const { t, te } = useI18n()
useHead({ title: computed(() => t('dast.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const fmt = useFormat()
const session = useSession()

const targets = ref<DastTarget[]>([])
const loading = ref(false)
const loadError = ref('')
const busy = ref<string | null>(null)

function message(err: unknown): string {
  const data = (err as { data?: { data?: { reason?: unknown, code?: unknown } } })?.data?.data
  if (typeof data?.reason === 'string' && te(`dast.reasons.${data.reason}`)) return t(`dast.reasons.${data.reason}`)
  if (typeof data?.code === 'string' && te(`errors.${data.code}`)) return t(`errors.${data.code}`)
  return errorMessage(err)
}

async function load() {
  loading.value = true
  try {
    targets.value = (await api<{ targets: DastTarget[] }>('/api/dast/targets')).targets
    loadError.value = ''
  }
  catch (err) {
    loadError.value = message(err)
  }
  finally {
    loading.value = false
  }
}

// Suivi tant qu'une résolution est en cours chez le service système.
let timer: ReturnType<typeof setInterval> | null = null
const pending = computed(() => targets.value.some(x => x.request && ['pending', 'running'].includes(x.request.status)))
watch(pending, (p) => {
  if (p && !timer) timer = setInterval(() => void load(), 3000)
  if (!p && timer) {
    clearInterval(timer)
    timer = null
  }
})
onMounted(() => void load())
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})

async function act(target: DastTarget, key: string, path: string, method: 'POST' | 'DELETE', body?: Record<string, unknown>, done?: string) {
  busy.value = `${target.id}:${key}`
  try {
    await api(`/api/dast/targets/${encodeURIComponent(target.id)}${path}`, { method, ...(body ? { body } : {}) })
    if (done) toast.add({ title: t(done, { name: target.name }), color: 'info', icon: 'i-lucide-send' })
    await load()
    return true
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error', icon: 'i-lucide-circle-x' })
    return false
  }
  finally {
    busy.value = null
  }
}
const isBusy = (target: DastTarget, key: string) => busy.value === `${target.id}:${key}`

// Déclaration
const createOpen = ref(false)

// Mode actif : modale avec ce qui sera envoyé et les risques.
const activeTarget = ref<DastTarget | null>(null)
const activeOpen = ref(false)
function askActive(target: DastTarget) {
  activeTarget.value = target
  activeOpen.value = true
}
async function confirmActive() {
  const target = activeTarget.value
  if (!target) return
  if (await act(target, 'active', '/active', 'POST', { confirm: true, url: target.url }, 'dast.activeDone')) activeOpen.value = false
}

// 1.1.41 : cible éphémère déclarée à la main utilisée comme recette (K11, K14),
// sans la chaîne de déploiement. URL retapée, case « pas la production »,
// durée courte, et accusé du mode actif.
const recetteTarget = ref<DastTarget | null>(null)
const recetteOpen = ref(false)
const recetteUrl = ref('')
const recetteNotProd = ref(false)
const recetteTtl = ref(240)
const recetteTtlItems = computed(() => [60, 240, 480, 1440].map(m => ({ label: t('dast.recetteModal.ttl', { hours: m / 60 }), value: m })))
function askRecette(target: DastTarget) {
  recetteTarget.value = target
  recetteUrl.value = ''
  recetteNotProd.value = false
  recetteTtl.value = 240
  recetteOpen.value = true
}
const recetteReady = computed(() => !!recetteTarget.value && recetteUrl.value.trim() === recetteTarget.value.url && recetteNotProd.value)
async function confirmRecette() {
  const target = recetteTarget.value
  if (!target || !recetteReady.value) return
  const body = { url: recetteUrl.value.trim(), not_production: true, confirm: true, ttl_minutes: recetteTtl.value }
  if (await act(target, 'recette', '/recette', 'POST', body, 'dast.recetteDone')) recetteOpen.value = false
}

// Retrait
const removeTarget = ref<DastTarget | null>(null)
const removeOpen = ref(false)
function askRemove(target: DastTarget) {
  removeTarget.value = target
  removeOpen.value = true
}
async function confirmRemove() {
  const target = removeTarget.value
  if (!target) return
  if (await act(target, 'remove', '', 'DELETE', undefined, 'dast.removeDone')) removeOpen.value = false
}

// Analyse à la demande : passive (opérateur), ou active (administrateur, cible
// en mode actif confirmé ; c'est elle qui lance l'agent navigateur et Xalgorix).
const scanTarget = ref<DastTarget | null>(null)
const scanMode = ref<'passive' | 'active'>('passive')
const scanOpen = ref(false)
const scanProject = ref('')
const projects = ref<{ id: string, name: string }[]>([])
const scanning = ref(false)
async function askScan(target: DastTarget, mode: 'passive' | 'active' = 'passive') {
  scanTarget.value = target
  scanMode.value = mode
  scanProject.value = target.project_id ?? ''
  scanOpen.value = true
  if (!target.project_id && !projects.value.length) {
    try {
      projects.value = (await api<{ items: { id: string, name: string }[] }>('/api/projects')).items
      scanProject.value = projects.value[0]?.id ?? ''
    }
    catch (err) {
      toast.add({ title: message(err), color: 'error' })
    }
  }
}
const projectItems = computed(() => projects.value.map(p => ({ label: p.name, value: p.id })))
async function launchScan() {
  const target = scanTarget.value
  if (!target || !scanProject.value) return
  scanning.value = true
  try {
    const out = await api<{ url: string }>(`/api/dast/targets/${encodeURIComponent(target.id)}/scans`, {
      method: 'POST', body: target.project_id ? { mode: scanMode.value } : { mode: scanMode.value, project_id: scanProject.value },
    })
    scanOpen.value = false
    await navigateTo(out.url)
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    scanning.value = false
  }
}

function stateColor(s: DastTarget['state']): 'success' | 'warning' | 'neutral' | 'error' {
  if (s === 'active') return 'success'
  if (s === 'suspended') return 'warning'
  if (s === 'expired') return 'error'
  return 'neutral'
}
const resolutionChanged = (x: DastTarget) => x.request?.code === 'E_DAST_RESOLUTION_CHANGED'
function requestText(x: DastTarget): string | null {
  const code = x.request?.code
  if (!code || code === 'OK') return null
  return te(`dast.helperCodes.${code}`) ? t(`dast.helperCodes.${code}`) : code
}
</script>

<template>
  <PageShell :title="t('dast.title')">
    <template #actions>
      <UButton
        v-if="session.can('admin')"
        icon="i-lucide-plus"
        :label="t('dast.add')"
        data-dast-add
        @click="createOpen = true"
      />
    </template>
    <UCard>
      <template #header>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <p class="text-sm text-muted">
            {{ t('dast.help') }}
          </p>
          <UButton
            icon="i-lucide-refresh-cw"
            size="sm"
            color="neutral"
            variant="ghost"
            :loading="loading"
            :label="t('dast.refresh')"
            @click="load"
          />
        </div>
      </template>
      <UAlert
        v-if="loadError"
        color="error"
        variant="subtle"
        :title="loadError"
      />
      <div
        v-if="loading && !targets.length"
        class="flex items-center gap-2 text-sm text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="animate-spin"
        />
        {{ t('dast.loading') }}
      </div>
      <p
        v-else-if="!targets.length"
        class="text-sm text-muted"
        data-dast-none
      >
        {{ t('dast.none') }}
      </p>
      <ul
        v-else
        class="divide-y divide-default text-sm"
      >
        <li
          v-for="x in targets"
          :key="x.id"
          class="py-3"
          data-dast-target
        >
          <div class="flex flex-wrap items-start justify-between gap-2">
            <div class="min-w-0 space-y-1">
              <p class="flex flex-wrap items-center gap-1">
                <span class="font-semibold">{{ x.name }}</span>
                <UBadge
                  variant="subtle"
                  :color="stateColor(x.state)"
                  :label="t(`dast.states.${x.state}`)"
                />
                <UBadge
                  variant="outline"
                  :color="x.mode === 'active' ? 'warning' : 'neutral'"
                  :label="t(`dast.modes.${x.mode}`)"
                  data-dast-mode
                />
                <UBadge
                  v-if="x.kind === 'ephemeral'"
                  variant="outline"
                  color="info"
                  :label="t('dast.kinds.ephemeral')"
                />
                <UBadge
                  v-if="x.created_via === 'recette'"
                  variant="subtle"
                  color="info"
                  icon="i-lucide-flask-conical"
                  :label="t('dast.recetteBadge')"
                  data-dast-recette
                />
                <UBadge
                  v-if="x.llm_app"
                  variant="outline"
                  color="neutral"
                  :label="t('dast.llmApp')"
                />
              </p>
              <p class="font-mono text-xs break-all">
                {{ x.url }}
                <UIcon
                  v-if="dastUrlInsecure(x.url)"
                  name="i-lucide-triangle-alert"
                  class="text-warning"
                  :title="t('dast.form.insecure')"
                />
              </p>
              <p class="text-xs text-muted">
                {{ t('dast.ownerLine', { owner: x.owner, by: x.attested_by ?? '?', date: fmt.date(x.attested_at) }) }}
                <template v-if="x.project_name">
                  · {{ t('dast.projectLine', { project: x.project_name }) }}
                </template>
                <template v-if="x.expires_at">
                  · {{ t('dast.expiresLine', { date: fmt.date(x.expires_at) }) }}
                </template>
              </p>
              <p class="text-xs text-muted">
                {{ x.addresses.length ? t('dast.addresses', { list: x.addresses.join(', ') }) : t('dast.unresolved') }}
                <template v-if="x.auth">
                  · {{ t('dast.authLine', { header: x.auth.header, hint: x.auth.hint }) }}
                </template>
              </p>
              <p
                v-if="x.mode === 'active' && x.active_confirmed_at"
                class="text-xs text-warning"
              >
                {{ t('dast.activeLine', { by: x.active_confirmed_by ?? '?', date: fmt.date(x.active_confirmed_at) }) }}
              </p>
              <p
                v-if="requestText(x)"
                class="text-xs text-warning"
                data-dast-request-error
              >
                {{ requestText(x) }}
              </p>
            </div>
            <div
              v-if="x.state !== 'removed'"
              class="flex flex-wrap gap-2"
            >
              <UButton
                v-if="session.can('operator') && x.state === 'active'"
                size="sm"
                icon="i-lucide-radar"
                :label="t('dast.scan')"
                data-dast-scan
                @click="askScan(x)"
              />
              <UButton
                v-if="session.can('admin') && x.state === 'active' && x.mode === 'active'"
                size="sm"
                color="warning"
                icon="i-lucide-zap"
                :label="t('dast.scanActive')"
                data-dast-scan-active
                @click="askScan(x, 'active')"
              />
              <template v-if="session.can('admin')">
                <UButton
                  v-if="x.state === 'active' && x.mode === 'passive'"
                  size="sm"
                  color="warning"
                  variant="outline"
                  icon="i-lucide-zap"
                  :disabled="!x.addresses.length"
                  :label="t('dast.activate')"
                  data-dast-activate
                  @click="askActive(x)"
                />
                <UButton
                  v-if="x.kind === 'ephemeral' && x.state === 'active' && x.created_via !== 'recette'"
                  size="sm"
                  color="warning"
                  variant="outline"
                  icon="i-lucide-flask-conical"
                  :disabled="!x.addresses.length"
                  :label="t('dast.useAsRecette')"
                  data-dast-recette-use
                  @click="askRecette(x)"
                />
                <UButton
                  v-if="x.mode === 'active'"
                  size="sm"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-shield"
                  :loading="isBusy(x, 'passive')"
                  :label="t('dast.passive')"
                  @click="act(x, 'passive', '/active', 'DELETE', undefined, 'dast.passiveDone')"
                />
                <UButton
                  v-if="resolutionChanged(x)"
                  size="sm"
                  color="warning"
                  variant="outline"
                  icon="i-lucide-check"
                  :loading="isBusy(x, 'accept')"
                  :label="t('dast.acceptChange')"
                  @click="act(x, 'accept', '/resolve', 'POST', { accept_change: true }, 'dast.resolveDone')"
                />
                <UButton
                  v-else
                  size="sm"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-refresh-ccw"
                  :loading="isBusy(x, 'resolve')"
                  :label="t('dast.resolve')"
                  @click="act(x, 'resolve', '/resolve', 'POST', { accept_change: false }, 'dast.resolveDone')"
                />
                <UButton
                  v-if="x.state === 'active'"
                  size="sm"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-pause"
                  :loading="isBusy(x, 'suspend')"
                  :label="t('dast.suspend')"
                  data-dast-suspend
                  @click="act(x, 'suspend', '/state', 'POST', { state: 'suspended' }, 'dast.suspendDone')"
                />
                <UButton
                  v-else-if="x.state === 'suspended'"
                  size="sm"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-play"
                  :loading="isBusy(x, 'resume')"
                  :label="t('dast.resume')"
                  @click="act(x, 'resume', '/state', 'POST', { state: 'active' }, 'dast.resumeDone')"
                />
                <UButton
                  size="sm"
                  color="error"
                  variant="outline"
                  icon="i-lucide-trash-2"
                  :label="t('dast.remove')"
                  data-dast-remove
                  @click="askRemove(x)"
                />
              </template>
            </div>
          </div>
          <RequestProgress
            :active="!!x.request && ['pending', 'running'].includes(x.request.status)"
            :label="t('dast.resolving')"
          />
        </li>
      </ul>
    </UCard>

    <DastTargetModal
      v-model:open="createOpen"
      @created="load"
    />

    <ConfirmModal
      v-model:open="activeOpen"
      :title="t('dast.activeModal.title', { name: activeTarget?.name ?? '' })"
      :body="t('dast.activeModal.body')"
      :ack="t('dast.activeModal.ack')"
      :confirm-label="t('dast.activeModal.confirm')"
      color="warning"
      :loading="!!activeTarget && isBusy(activeTarget, 'active')"
      @confirm="confirmActive"
    >
      <div
        v-if="activeTarget"
        class="space-y-2 text-sm"
        data-dast-active-modal
      >
        <p class="font-semibold">
          {{ t('dast.activeModal.sent') }}
        </p>
        <ul class="list-disc pl-5 text-xs">
          <li class="font-mono break-all">
            {{ activeTarget.url }}
          </li>
          <li>{{ t('dast.addresses', { list: activeTarget.addresses.join(', ') }) }}</li>
          <li>{{ t('dast.activeModal.payloads') }}</li>
          <li v-if="activeTarget.auth">
            {{ t('dast.activeModal.auth', { header: activeTarget.auth.header }) }}
          </li>
        </ul>
        <p class="font-semibold">
          {{ t('dast.activeModal.risks') }}
        </p>
        <ul class="list-disc pl-5 text-xs">
          <li>{{ t('dast.activeModal.risk1') }}</li>
          <li>{{ t('dast.activeModal.risk2') }}</li>
          <li>{{ t('dast.activeModal.risk3') }}</li>
        </ul>
        <p class="text-xs text-muted">
          {{ t('dast.activeModal.never') }}
        </p>
      </div>
    </ConfirmModal>

    <ConfirmModal
      v-model:open="recetteOpen"
      :title="t('dast.recetteModal.title', { name: recetteTarget?.name ?? '' })"
      :body="t('dast.recetteModal.body')"
      :ack="t('dast.activeModal.ack')"
      :confirm-label="t('dast.recetteModal.confirm')"
      color="warning"
      :disabled="!recetteReady"
      :loading="!!recetteTarget && isBusy(recetteTarget, 'recette')"
      @confirm="confirmRecette"
    >
      <div
        v-if="recetteTarget"
        class="space-y-3 text-sm"
        data-dast-recette-modal
      >
        <ul class="list-disc pl-5 text-xs">
          <li class="font-mono break-all">
            {{ recetteTarget.url }}
          </li>
          <li>{{ t('dast.addresses', { list: recetteTarget.addresses.join(', ') }) }}</li>
          <li>{{ t('dast.activeModal.payloads') }}</li>
          <li>{{ t('dast.activeModal.risk1') }}</li>
          <li>{{ t('dast.activeModal.risk2') }}</li>
        </ul>
        <UFormField
          :label="t('dast.recetteModal.url')"
          :help="t('dast.recetteModal.urlHelp')"
        >
          <UInput
            v-model="recetteUrl"
            class="w-full font-mono"
            autocomplete="off"
            data-dast-recette-url
          />
        </UFormField>
        <UFormField :label="t('dast.recetteModal.duration')">
          <USelect
            v-model="recetteTtl"
            :items="recetteTtlItems"
            class="w-full"
          />
        </UFormField>
        <UCheckbox
          v-model="recetteNotProd"
          :label="t('dast.recetteModal.notProd')"
          data-dast-recette-notprod
        />
      </div>
    </ConfirmModal>

    <ConfirmModal
      v-model:open="removeOpen"
      :title="t('dast.removeModal.title', { name: removeTarget?.name ?? '' })"
      :body="t('dast.removeModal.body')"
      :confirm-label="t('dast.remove')"
      color="error"
      :loading="!!removeTarget && isBusy(removeTarget, 'remove')"
      @confirm="confirmRemove"
    />

    <ConfirmModal
      v-model:open="scanOpen"
      :title="t('dast.scanModal.title', { name: scanTarget?.name ?? '' })"
      :body="scanMode === 'active' ? t('dast.scanModal.bodyActive') : t('dast.scanModal.body')"
      :confirm-label="scanMode === 'active' ? t('dast.scanActive') : t('dast.scan')"
      :color="scanMode === 'active' ? 'warning' : 'primary'"
      :loading="scanning"
      @confirm="launchScan"
    >
      <p
        v-if="scanTarget && scanMode === 'active'"
        class="font-mono text-xs break-all text-warning"
        data-dast-scan-active-url
      >
        {{ scanTarget.url }}
      </p>
      <UAlert
        v-if="scanTarget && scanMode === 'active' && scanTarget.kind === 'permanent'"
        color="error"
        variant="subtle"
        icon="i-lucide-triangle-alert"
        :title="t('dast.scanModal.permanentWarning', { url: scanTarget.url })"
        data-dast-scan-permanent-warning
      />
      <UFormField
        v-if="scanTarget && !scanTarget.project_id"
        :label="t('dast.form.project')"
      >
        <USelect
          v-model="scanProject"
          :items="projectItems"
          class="w-full"
        />
      </UFormField>
    </ConfirmModal>
  </PageShell>
</template>
