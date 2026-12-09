<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Mises à jour des modules (§ 4.3) : pour chaque module installé, version et
empreinte en service face à la dernière version de l'index signé, ce qui
change, notes publiées et risque ; mise à jour d'un module ou de tous ceux qui
sont prêts (une demande update-module par module, l'une après l'autre : le
service root sauvegarde un module à état, contrôle sa santé et revient en
arrière en cas d'échec). Âge des bases de vulnérabilités et mise à jour immédiate.
Mise à jour automatique dans une fenêtre de maintenance (scanners et bases par
défaut, services sur choix confirmé) et gel d'un module à sa version.
-->

<script setup lang="ts">
import type { LocalizedText, PlanIssue } from '~/composables/useCatalog'
import { WEEK_DAYS, requestParamSchemas } from '#shared/schemas'

type WeekDay = (typeof WEEK_DAYS)[number]
type AutoMode = 'off' | 'scanners' | 'all'
interface AutoItem { id: string, version: string, reason: string | null }
interface ModulePolicy {
  auto: AutoMode
  window: { days: WeekDay[], start: string, duration_minutes: number }
  window_default: boolean
  frozen: string[]
  error?: boolean
  last_run: { at: string, updated: AutoItem[], failed: AutoItem[], deferred: AutoItem[] } | null
}

type Risk = 'low' | 'medium' | 'high'
interface Change {
  kind: string
  feature?: string
  version?: string
  variant?: boolean
  from?: string | number | boolean | null
  to?: string | number | boolean | null
  key?: string
  level?: string
  added?: string[]
  removed?: string[]
}
interface ModuleUpdate {
  id: string
  name: string
  type: string
  status: string
  enabled: boolean
  origin: string
  in_catalog: boolean
  digest_drift: boolean
  installed: { version: string, digest: string | null }
  available: { version: string, digest: string | null, variant?: { feature: string, version: string } | null } | null
  busy: string | null
  frozen: boolean
  auto: boolean | null
  changes: Change[]
  risk: Risk | null
  risk_reasons: string[]
  notes: { risk: Risk, summary: LocalizedText, breaking: boolean, url?: string } | null
  upstream: { homepage?: string, source?: string } | null
  licenses_to_accept: string[]
  blockers: PlanIssue[]
  last_backup: { created_at: string, module_version: string } | null
}
interface FeedRow { id: string, updated_at?: string | null, size_mb: number | null, status: string, error?: string | null }
interface UpdatesView {
  index: { available: boolean, version: number | null, generated_at: string | null }
  state_available: boolean
  count: number
  ready: string[]
  modules: ModuleUpdate[]
  feeds: FeedRow[]
  policy: ModulePolicy | null
}

const { t, te } = useI18n()
useHead({ title: computed(() => t('moduleUpdates.title')) })
const session = useSession()
const isAdmin = computed(() => session.can('admin'))
const fmt = useFormat()
const text = useModuleText()
const { api, errorToast } = useApi()
const toast = useToast()

const view = ref<UpdatesView | null>(null)
const loading = ref(true)
async function load() {
  try {
    view.value = await api<UpdatesView>('/api/catalog/updates')
  }
  catch (err) {
    toast.add(errorToast(err))
  }
  finally {
    loading.value = false
  }
}
onMounted(load)

const pending = computed(() => (view.value?.modules ?? []).filter(m => m.available))
const upToDate = computed(() => (view.value?.modules ?? []).filter(m => !m.available))
// « Tout mettre à jour » : modules prêts dont la licence n'est pas à accepter (accord donné module par module).
const batchIds = computed(() => (view.value?.ready ?? []).filter(id => !pending.value.find(m => m.id === id)?.licenses_to_accept.length))

const RISK_COLOR: Record<Risk, 'success' | 'warning' | 'error'> = { low: 'success', medium: 'warning', high: 'error' }
const shortDigest = (d: string | null | undefined) => (d ? `${d.slice(0, 19)}…` : '—')
const feedAge = (at: string | null | undefined) => (at ? Math.max(0, Math.floor((Date.now() - Date.parse(at)) / 86_400_000)) : null)

function value(v: Change['from']): string {
  if (v === null || v === undefined || v === '') return t('moduleUpdates.changes.none')
  if (typeof v === 'boolean') return v ? t('common.yes') : t('common.no')
  return String(v)
}
// Fonction ajoutée par une variante (« l'analyse des branches et des PR »), sinon son identifiant.
const featureText = (f: string | undefined) => (f && te(`moduleUpdates.variantFeatures.${f}`) ? t(`moduleUpdates.variantFeatures.${f}`) : f ?? '')
// Même version, autre image (variante) : jamais « x → x ».
function versionLine(m: ModuleUpdate): string {
  const v = m.available?.variant
  if (v) return t('moduleUpdates.variantLine', { version: m.installed.version, feature: featureText(v.feature) })
  return `${m.installed.version} → ${m.available?.version ?? ''}`
}
function changeText(c: Change): string {
  if (c.kind === 'data' && c.variant) return t('moduleUpdates.changes.dataVariant')
  const key = `moduleUpdates.changes.${c.kind}`
  if (!te(key)) return c.kind
  if (c.kind === 'feature_lost') return t(key, { feature: featureText(c.feature) })
  if (c.kind === 'variant') return t(key, { feature: featureText(c.feature), version: c.version ?? '', from: shortDigest(c.from as string | null), to: shortDigest(c.to as string | null) })
  if (c.kind === 'version') return t(key, { from: value(c.from), to: value(c.to), level: te(`moduleUpdates.levels.${c.level}`) ? t(`moduleUpdates.levels.${c.level}`) : '' })
  if (c.kind === 'image') return t(key, { from: shortDigest(c.from as string | null), to: shortDigest(c.to as string | null) })
  if (c.kind === 'resources') return t(key, { what: t(`moduleUpdates.resources.${c.key}`), from: value(c.from), to: value(c.to) })
  if (c.kind === 'requires' || c.kind === 'feeds') {
    return t(key, { added: c.added?.join(', ') || t('moduleUpdates.changes.none'), removed: c.removed?.join(', ') || t('moduleUpdates.changes.none') })
  }
  return t(key, { key: c.key ?? '', from: value(c.from), to: value(c.to) })
}
const reasonText = (r: string) => (te(`moduleUpdates.reasons.${r}`) ? t(`moduleUpdates.reasons.${r}`) : r)

// --- Vérification immédiate (index signé) ---
const checkReq = useHelperRequest()
async function check() {
  await checkReq.run('/api/catalog/refresh', {})
  await load()
}

// --- Mise à jour d'un module ---
const req = useHelperRequest()
const confirmFor = ref<ModuleUpdate | null>(null)
const confirmOpen = computed({
  get: () => !!confirmFor.value,
  set: (v) => {
    if (!v) confirmFor.value = null
  },
})
const confirmAck = computed(() => {
  const m = confirmFor.value
  return m?.licenses_to_accept.length ? t('moduleUpdates.licenseAck', { name: m.name }) : undefined
})
const confirmBody = computed(() => {
  const m = confirmFor.value
  if (!m) return ''
  return m.type === 'service' ? t('moduleUpdates.confirmService') : t('moduleUpdates.confirmBody')
})
async function updateOne(m: ModuleUpdate, acceptLicense: boolean) {
  await req.run(`/api/catalog/modules/${encodeURIComponent(m.id)}/update`, {
    version: m.available?.version,
    accept_licenses: acceptLicense ? [m.id] : [],
  }, { timeoutMs: 60 * 60_000 })
  return req.result.value?.status === 'ok'
}
async function confirmUpdate() {
  const m = confirmFor.value
  if (!m) return
  await updateOne(m, m.licenses_to_accept.length > 0)
  confirmFor.value = null
  await load()
}

// --- Tout mettre à jour : l'une après l'autre, arrêt au premier échec ---
const batchOpen = ref(false)
const batch = ref<{ done: number, total: number, current: string | null } | null>(null)
const batchLabel = computed(() => (batch.value
  ? t('moduleUpdates.batchProgress', { done: batch.value.done, total: batch.value.total, name: batch.value.current ?? '' })
  : ''))
async function updateAll() {
  batchOpen.value = false
  const ids = [...batchIds.value]
  batch.value = { done: 0, total: ids.length, current: null }
  try {
    for (const id of ids) {
      const m = pending.value.find(x => x.id === id)
      if (!m) continue
      batch.value.current = m.name
      if (!(await updateOne(m, false))) {
        toast.add({ title: t('moduleUpdates.batchStopped', { name: m.name }), color: 'error', icon: 'i-lucide-circle-x' })
        break
      }
      batch.value.done++
      await load()
    }
  }
  finally {
    batch.value = null
    await load()
  }
}

// --- Bases de vulnérabilités ---
const feedReq = useHelperRequest()
async function refreshFeeds() {
  await feedReq.run('/api/catalog/feeds/refresh', { ids: (view.value?.feeds ?? []).map(f => f.id) }, { timeoutMs: 60 * 60_000 })
  await load()
}

// --- Mise à jour automatique et gel ---
const policyReq = useHelperRequest()
const form = reactive({ auto: 'scanners' as AutoMode, customWindow: false, days: [...WEEK_DAYS] as WeekDay[], start: '03:00', duration_minutes: 120 })
// Formulaire modifié et pas encore enregistré : jamais écrasé par un rechargement.
const dirty = ref(false)
function resetForm() {
  const p = view.value?.policy
  if (!p) return
  form.auto = p.auto
  form.customWindow = !p.window_default
  form.days = WEEK_DAYS.filter(d => p.window.days.includes(d))
  form.start = p.window.start
  form.duration_minutes = p.window.duration_minutes
  dirty.value = false
}
watch(() => view.value?.policy, () => {
  if (!dirty.value) resetForm()
})
watch(form, () => {
  dirty.value = true
}, { deep: true, flush: 'sync' })
function policyParams(frozen: string[]) {
  return {
    auto: form.auto,
    window: form.customWindow
      ? { days: WEEK_DAYS.filter(d => form.days.includes(d)), start: form.start, duration_minutes: Number(form.duration_minutes) }
      : null,
    frozen: [...frozen].sort((a, b) => a.localeCompare(b)),
  }
}
/** Politique enregistrée telle quelle, gel changé seulement (la saisie en cours n'est pas envoyée). */
function savedParams(frozen: string[]) {
  const p = view.value!.policy!
  return {
    auto: p.auto,
    window: p.window_default ? null : p.window,
    frozen: [...frozen].sort((a, b) => a.localeCompare(b)),
  }
}
const formValid = computed(() => requestParamSchemas['set-module-update-policy'].safeParse(policyParams(view.value?.policy?.frozen ?? [])).success)
const allOpen = ref(false)
async function sendPolicy(frozen: string[]) {
  await policyReq.run('/api/catalog/updates/policy', policyParams(frozen))
  if (policyReq.result.value?.status === 'ok') dirty.value = false
  await load()
}
async function savePolicy() {
  // Services mis à jour d'office : choix à risque, confirmé dans une modale.
  if (form.auto === 'all' && view.value?.policy?.auto !== 'all') {
    allOpen.value = true
    return
  }
  await sendPolicy(view.value?.policy?.frozen ?? [])
}
async function confirmAll() {
  await sendPolicy(view.value?.policy?.frozen ?? [])
  allOpen.value = false
}
async function toggleFreeze(m: ModuleUpdate) {
  const cur = view.value?.policy?.frozen ?? []
  await policyReq.run('/api/catalog/updates/policy', savedParams(m.frozen ? cur.filter(x => x !== m.id) : [...cur, m.id]))
  await load()
}
const modeItems = computed(() => (['scanners', 'all', 'off'] as const).map(v => ({ label: t(`moduleUpdates.auto.modes.${v}`), value: v })))
const dayItems = computed(() => WEEK_DAYS.map(d => ({ label: t(`updates.days.${d}`), value: d })))
const windowText = computed(() => {
  const w = view.value?.policy?.window
  if (!w) return ''
  const days = w.days.length === 7 ? t('moduleUpdates.auto.everyDay') : w.days.map(d => t(`updates.days.${d}`)).join(', ')
  return t('moduleUpdates.auto.windowLine', { days, start: w.start, hours: Math.round(w.duration_minutes / 6) / 10 })
})
const autoReason = (r: string | null) => (r && te(`moduleUpdates.auto.reasons.${r}`) ? t(`moduleUpdates.auto.reasons.${r}`) : (r ?? ''))
const nameOf = (id: string) => view.value?.modules.find(m => m.id === id)?.name ?? id

const running = computed(() => req.running.value || checkReq.running.value || feedReq.running.value || policyReq.running.value || !!batch.value)
</script>

<template>
  <PageShell :title="t('moduleUpdates.title')">
    <template #actions>
      <UButton
        v-if="isAdmin"
        icon="i-lucide-refresh-cw"
        color="neutral"
        variant="outline"
        :loading="checkReq.running.value"
        :disabled="running && !checkReq.running.value"
        :label="t('moduleUpdates.check')"
        @click="check"
      />
      <UButton
        v-if="isAdmin && batchIds.length"
        icon="i-lucide-download"
        :loading="!!batch"
        :disabled="running && !batch"
        :label="t('moduleUpdates.updateAll', { count: batchIds.length })"
        @click="batchOpen = true"
      />
    </template>

    <div class="space-y-4">
      <p class="text-sm text-muted">
        {{ t('moduleUpdates.intro') }}
        <NuxtLink
          to="/updates"
          class="text-primary underline"
        >{{ t('moduleUpdates.applianceLink') }}</NuxtLink>
      </p>

      <div class="space-y-1">
        <RequestProgress
          :active="checkReq.running.value"
          :label="checkReq.label.value"
        />
        <RequestProgress
          :active="!!batch"
          :label="batchLabel"
        />
        <RequestProgress
          :active="req.running.value"
          :label="req.label.value"
        />
        <RequestProgress
          :active="feedReq.running.value"
          :label="feedReq.label.value"
        />
      </div>

      <div
        v-if="loading"
        class="flex items-center gap-2 text-sm text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="size-4 animate-spin"
        />
        {{ t('moduleUpdates.loading') }}
      </div>

      <template v-else-if="view">
        <UAlert
          v-if="!view.index.available"
          color="warning"
          icon="i-lucide-triangle-alert"
          :title="t('moduleUpdates.noIndex')"
        />
        <p
          v-else
          class="text-sm text-muted"
        >
          {{ t('moduleUpdates.indexLine', { version: view.index.version ?? '?', date: fmt.date(view.index.generated_at) }) }}
        </p>

        <UAlert
          v-if="view.policy?.error || (!view.policy && view.state_available)"
          color="warning"
          icon="i-lucide-triangle-alert"
          :title="view.policy?.error ? t('moduleUpdates.auto.policyError') : t('moduleUpdates.auto.policyMissing')"
        />
        <UCard
          v-if="view.policy"
          data-testid="auto-policy"
        >
          <template #header>
            <h2 class="font-semibold">
              {{ t('moduleUpdates.auto.title') }}
            </h2>
          </template>
          <div class="space-y-3 text-sm">
            <p>
              {{ t(`moduleUpdates.auto.summary.${view.policy.auto}`) }}
              <span v-if="view.policy.auto !== 'off'">{{ windowText }}</span>
            </p>
            <p class="text-muted">
              {{ t('moduleUpdates.auto.help') }}
            </p>
            <div
              v-if="view.policy.last_run"
              class="space-y-1"
              data-testid="auto-last-run"
            >
              <p>
                {{ t('moduleUpdates.auto.lastRun', { date: fmt.date(view.policy.last_run.at), updated: view.policy.last_run.updated.length, failed: view.policy.last_run.failed.length, deferred: view.policy.last_run.deferred.length }) }}
              </p>
              <ul class="list-inside list-disc text-muted">
                <li
                  v-for="i in view.policy.last_run.failed"
                  :key="`f-${i.id}`"
                  class="text-error"
                >
                  {{ t('moduleUpdates.auto.failedItem', { name: nameOf(i.id), version: i.version, code: i.reason ?? '' }) }}
                </li>
                <li
                  v-for="i in view.policy.last_run.deferred"
                  :key="`d-${i.id}`"
                >
                  {{ t('moduleUpdates.auto.deferredItem', { name: nameOf(i.id), version: i.version, reason: autoReason(i.reason) }) }}
                </li>
              </ul>
            </div>
            <div
              v-if="isAdmin"
              class="grid gap-4 border-t border-default pt-3 md:grid-cols-2"
            >
              <UFormField :label="t('moduleUpdates.auto.mode')">
                <URadioGroup
                  v-model="form.auto"
                  :items="modeItems"
                />
              </UFormField>
              <div class="pt-6">
                <USwitch
                  v-model="form.customWindow"
                  :label="t('moduleUpdates.auto.customWindow')"
                />
              </div>
              <template v-if="form.customWindow">
                <UFormField
                  :label="t('updates.windowDays')"
                  class="md:col-span-2"
                >
                  <UCheckboxGroup
                    v-model="form.days"
                    :items="dayItems"
                    orientation="horizontal"
                  />
                </UFormField>
                <UFormField :label="t('updates.windowStart')">
                  <UInput
                    v-model="form.start"
                    type="time"
                    class="w-40"
                  />
                </UFormField>
                <UFormField :label="t('updates.windowDuration')">
                  <UInputNumber
                    v-model="form.duration_minutes"
                    :min="30"
                    :max="480"
                    :step="30"
                    class="w-40"
                  />
                </UFormField>
              </template>
              <div class="flex items-center gap-4 md:col-span-2">
                <UButton
                  icon="i-lucide-calendar-clock"
                  :disabled="!formValid || (running && !policyReq.running.value)"
                  :loading="policyReq.running.value"
                  :label="t('moduleUpdates.auto.save')"
                  data-testid="auto-save"
                  @click="savePolicy"
                />
                <RequestProgress
                  :active="policyReq.running.value"
                  :label="policyReq.label.value"
                />
              </div>
            </div>
          </div>
        </UCard>

        <UCard>
          <template #header>
            <h2 class="font-semibold">
              {{ t('moduleUpdates.available', { count: view.count }) }}
            </h2>
          </template>
          <p
            v-if="!pending.length"
            class="text-sm text-muted"
          >
            {{ t('moduleUpdates.allUpToDate') }}
          </p>
          <ul
            v-else
            class="divide-y divide-default"
          >
            <li
              v-for="m in pending"
              :key="m.id"
              class="space-y-2 py-3"
              :data-module="m.id"
            >
              <div class="flex flex-wrap items-center gap-2">
                <NuxtLink
                  :to="`/catalog/${encodeURIComponent(m.id)}`"
                  class="font-medium hover:underline"
                >
                  {{ m.name }}
                </NuxtLink>
                <UBadge
                  color="neutral"
                  variant="subtle"
                  :label="text.typeLabel(m.type)"
                />
                <span
                  class="font-mono text-sm"
                  :data-testid="`version-${m.id}`"
                >{{ versionLine(m) }}</span>
                <UBadge
                  v-if="m.risk"
                  :color="RISK_COLOR[m.risk]"
                  variant="subtle"
                  :label="t(`moduleUpdates.risk.${m.risk}`)"
                />
                <UBadge
                  v-if="m.notes?.breaking"
                  color="error"
                  variant="outline"
                  :label="t('moduleUpdates.breaking')"
                />
                <UBadge
                  v-if="m.busy"
                  color="info"
                  variant="subtle"
                  :label="t('moduleUpdates.busy')"
                />
                <UBadge
                  v-if="m.frozen"
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-snowflake"
                  :label="t('moduleUpdates.auto.frozen')"
                />
                <UBadge
                  v-else-if="m.auto !== null"
                  color="neutral"
                  variant="subtle"
                  :label="m.auto ? t('moduleUpdates.auto.automatic') : t('moduleUpdates.auto.manual')"
                />
                <div class="ms-auto flex gap-2">
                  <UButton
                    v-if="isAdmin && view.policy"
                    size="sm"
                    color="neutral"
                    variant="ghost"
                    :icon="m.frozen ? 'i-lucide-sun' : 'i-lucide-snowflake'"
                    :disabled="running"
                    :label="m.frozen ? t('moduleUpdates.auto.unfreeze') : t('moduleUpdates.auto.freeze')"
                    :data-testid="`freeze-${m.id}`"
                    @click="toggleFreeze(m)"
                  />
                  <UButton
                    v-if="isAdmin"
                    size="sm"
                    icon="i-lucide-download"
                    :disabled="running || m.blockers.length > 0 || !!m.busy"
                    :label="t('moduleUpdates.update')"
                    @click="confirmFor = m"
                  />
                </div>
              </div>
              <p
                v-if="m.notes"
                class="text-sm"
              >
                {{ text.localized(m.notes.summary) }}
                <a
                  v-if="m.notes.url"
                  :href="m.notes.url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="text-primary underline"
                >{{ t('moduleUpdates.upstreamNotes') }}</a>
              </p>
              <ul class="list-inside list-disc text-sm text-muted">
                <li
                  v-for="(c, i) in m.changes"
                  :key="i"
                >
                  {{ changeText(c) }}
                </li>
              </ul>
              <p
                v-if="m.risk_reasons.length"
                class="text-xs text-muted"
              >
                {{ t('moduleUpdates.riskBecause', { list: m.risk_reasons.map(reasonText).join(', ') }) }}
              </p>
              <p
                v-if="m.type === 'service' && m.last_backup"
                class="text-xs text-muted"
              >
                {{ t('moduleUpdates.lastBackup', { date: fmt.date(m.last_backup.created_at), version: m.last_backup.module_version }) }}
              </p>
              <UAlert
                v-for="(b, i) in m.blockers"
                :key="`b${i}`"
                color="warning"
                variant="subtle"
                icon="i-lucide-octagon-alert"
                :description="text.issueText(b)"
              />
            </li>
          </ul>
        </UCard>

        <UCard>
          <template #header>
            <h2 class="font-semibold">
              {{ t('moduleUpdates.installed') }}
            </h2>
          </template>
          <p
            v-if="!upToDate.length"
            class="text-sm text-muted"
          >
            {{ t('moduleUpdates.noneInstalled') }}
          </p>
          <table
            v-else
            class="w-full text-sm"
          >
            <thead class="text-left text-muted">
              <tr>
                <th class="py-1 pe-3 font-normal">
                  {{ t('moduleUpdates.columns.module') }}
                </th>
                <th class="py-1 pe-3 font-normal">
                  {{ t('moduleUpdates.columns.version') }}
                </th>
                <th class="py-1 pe-3 font-normal">
                  {{ t('moduleUpdates.columns.digest') }}
                </th>
                <th class="py-1 font-normal">
                  {{ t('moduleUpdates.columns.status') }}
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="m in upToDate"
                :key="m.id"
                class="border-t border-default"
              >
                <td class="py-1 pe-3">
                  <NuxtLink
                    :to="`/catalog/${encodeURIComponent(m.id)}`"
                    class="hover:underline"
                  >
                    {{ m.name }}
                  </NuxtLink>
                </td>
                <td class="py-1 pe-3 font-mono">
                  {{ m.installed.version }}
                </td>
                <td
                  class="py-1 pe-3 font-mono"
                  :title="m.installed.digest ?? undefined"
                >
                  {{ shortDigest(m.installed.digest) }}
                </td>
                <td class="py-1">
                  {{ m.in_catalog ? t('moduleUpdates.upToDate') : t('moduleUpdates.notInCatalog') }}
                  <UBadge
                    v-if="m.digest_drift"
                    color="warning"
                    variant="subtle"
                    :label="t('moduleUpdates.digestDrift')"
                  />
                  <UBadge
                    v-if="m.frozen"
                    color="neutral"
                    variant="outline"
                    icon="i-lucide-snowflake"
                    :label="t('moduleUpdates.auto.frozen')"
                  />
                  <UButton
                    v-if="isAdmin && view.policy"
                    size="xs"
                    color="neutral"
                    variant="ghost"
                    :icon="m.frozen ? 'i-lucide-sun' : 'i-lucide-snowflake'"
                    :disabled="running"
                    :label="m.frozen ? t('moduleUpdates.auto.unfreeze') : t('moduleUpdates.auto.freeze')"
                    :data-testid="`freeze-${m.id}`"
                    @click="toggleFreeze(m)"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </UCard>

        <UCard v-if="view.feeds.length">
          <template #header>
            <div class="flex items-center gap-2">
              <h2 class="font-semibold">
                {{ t('moduleUpdates.feeds') }}
              </h2>
              <UButton
                v-if="isAdmin"
                class="ms-auto"
                size="sm"
                color="neutral"
                variant="outline"
                icon="i-lucide-database-zap"
                :loading="feedReq.running.value"
                :disabled="running && !feedReq.running.value"
                :label="t('moduleUpdates.refreshFeeds')"
                @click="refreshFeeds"
              />
            </div>
          </template>
          <ul class="space-y-1 text-sm">
            <li
              v-for="f in view.feeds"
              :key="f.id"
              class="flex flex-wrap items-center gap-2"
            >
              <span class="font-medium">{{ f.id }}</span>
              <UBadge
                :color="f.status === 'ok' ? 'success' : f.status === 'stale' ? 'warning' : 'error'"
                variant="subtle"
                :label="t(`moduleUpdates.feedStatus.${f.status}`)"
              />
              <span class="text-muted">
                {{ feedAge(f.updated_at) === null ? t('moduleUpdates.feedNever') : t('moduleUpdates.feedAge', { days: feedAge(f.updated_at) ?? 0, date: fmt.date(f.updated_at) }) }}
              </span>
            </li>
          </ul>
        </UCard>
      </template>
    </div>

    <ConfirmModal
      v-model:open="confirmOpen"
      :title="confirmFor?.available?.variant
        ? t('moduleUpdates.confirmTitleVariant', { name: confirmFor.name, feature: featureText(confirmFor.available.variant.feature) })
        : t('moduleUpdates.confirmTitle', { name: confirmFor?.name ?? '', version: confirmFor?.available?.version ?? '' })"
      :body="confirmBody"
      :ack="confirmAck"
      :confirm-label="t('moduleUpdates.update')"
      :loading="req.running.value"
      @confirm="confirmUpdate"
    />
    <ConfirmModal
      v-model:open="batchOpen"
      :title="t('moduleUpdates.batchTitle', { count: batchIds.length })"
      :body="t('moduleUpdates.batchBody', { list: batchIds.map(id => pending.find(m => m.id === id)?.name ?? id).join(', ') })"
      :confirm-label="t('moduleUpdates.updateAll', { count: batchIds.length })"
      @confirm="updateAll"
    />
    <ConfirmModal
      v-model:open="allOpen"
      :title="t('moduleUpdates.auto.allTitle')"
      :body="t('moduleUpdates.auto.allBody')"
      :confirm-label="t('moduleUpdates.auto.save')"
      :loading="policyReq.running.value"
      @confirm="confirmAll"
    />
  </PageShell>
</template>
