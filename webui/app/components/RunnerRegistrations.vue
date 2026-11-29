<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

0.9 (chantier D, § 8) : enregistrements d'un module runner CI. Liste (état,
raison d'un refus, unité active, adresses épinglées), enregistrement d'une
portée (dépôt ou organisation), retrait dans une modale, jobs récents. Pour
GitHub : note de facturation à accepter dans une modale avant tout
enregistrement, dépôts privés seulement. Jamais de jeton affiché : le champ
est vidé dès l'envoi. Chaque action affiche un indicateur d'attente.
-->

<script setup lang="ts">
import type { RunnerJob, RunnerRegistration } from '#shared/runners'

const props = defineProps<{
  moduleId: string
  forge: 'forgejo' | 'github'
  admin: boolean
}>()

interface Billing {
  version: string
  sources: string[]
  accepted: boolean
  accepted_by: string | null
  accepted_at: string | null
}
interface ForgeItem { id: string, name: string, kind: string }

const { t } = useI18n()
const fmt = useFormat()
const toast = useToast()
const { api, errorMessage } = useApi()

const regs = ref<RunnerRegistration[]>([])
const billing = ref<Billing | null>(null)
const forges = ref<ForgeItem[]>([])
const loading = ref(false)
const loadError = ref('')

async function load() {
  loading.value = true
  try {
    const [r, f] = await Promise.all([
      api<{ registrations: RunnerRegistration[], github_billing: Billing }>('/api/runners', { query: { module: props.moduleId } }),
      api<{ items: ForgeItem[] }>('/api/forges'),
    ])
    regs.value = r.registrations
    billing.value = r.github_billing
    forges.value = f.items.filter(x => x.kind === props.forge)
    if (!form.forge_id && forges.value[0]) form.forge_id = forges.value[0].id
    loadError.value = ''
  }
  catch (err) {
    loadError.value = errorMessage(err)
  }
  finally {
    loading.value = false
  }
}

// Suivi tant qu'un enregistrement est en attente du service système.
let timer: ReturnType<typeof setInterval> | null = null
const pending = computed(() => regs.value.some(r => r.status === 'pending' || (r.request && ['pending', 'running'].includes(r.request.status))))
watch(pending, (p) => {
  if (p && !timer) timer = setInterval(() => void load(), 3000)
  if (!p && timer) {
    clearInterval(timer)
    timer = null
  }
})
// Liste réservée aux administrateurs (API admin) : rien n'est chargé sinon.
onMounted(() => {
  if (props.admin) void load()
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})

const needsBilling = computed(() => props.forge === 'github' && !billing.value?.accepted)

// Note de facturation (GitHub)
const billingOpen = ref(false)
const billingBusy = ref(false)
async function acceptBilling() {
  if (!billing.value) return
  billingBusy.value = true
  try {
    await api('/api/runners/billing', { method: 'POST', body: { version: billing.value.version, accept: true } })
    billingOpen.value = false
    toast.add({ title: t('runners.billing.accepted'), color: 'success', icon: 'i-lucide-circle-check' })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    billingBusy.value = false
  }
}

// Enregistrement
const form = reactive({ forge_id: '', scope: '', labels: 'scanoria', token: '' })
const submitting = ref(false)
const formMessage = ref('')
const forgeOptions = computed(() => forges.value.map(f => ({ label: f.name, value: f.id })))
const labelsList = computed(() => form.labels.split(/[\s,]+/).map(s => s.trim()).filter(Boolean))
const tokenRequired = computed(() => props.forge === 'github')
const canSubmit = computed(() => !!form.forge_id && !!form.scope.trim() && labelsList.value.length > 0
  && (!tokenRequired.value || !!form.token) && !needsBilling.value && !submitting.value)

async function register() {
  submitting.value = true
  const body: Record<string, unknown> = { module_id: props.moduleId, forge_id: form.forge_id, scope: form.scope.trim(), labels: labelsList.value }
  if (form.token) body.token = form.token
  form.token = ''
  formMessage.value = ''
  try {
    const out = await api<{ registration: RunnerRegistration, request_id: string | null }>('/api/runners', { method: 'POST', body })
    if (out.registration.status === 'refused') {
      formMessage.value = t(`runners.refusals.${out.registration.refused_reason ?? 'forge-unreachable'}`)
      toast.add({ title: formMessage.value, color: 'warning', icon: 'i-lucide-shield-x' })
    }
    else {
      toast.add({ title: t('runners.submitted'), color: 'info', icon: 'i-lucide-send' })
      form.scope = ''
    }
    await load()
  }
  catch (err) {
    formMessage.value = errorMessage(err)
    toast.add({ title: formMessage.value, color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    submitting.value = false
  }
}

// Retrait
const removeTarget = ref<RunnerRegistration | null>(null)
const removeOpen = ref(false)
const removing = ref(false)
function askRemove(r: RunnerRegistration) {
  removeTarget.value = r
  removeOpen.value = true
}
async function remove() {
  if (!removeTarget.value) return
  removing.value = true
  try {
    await api(`/api/runners/${encodeURIComponent(removeTarget.value.id)}`, { method: 'DELETE' })
    removeOpen.value = false
    toast.add({ title: t('runners.removeSubmitted'), color: 'info', icon: 'i-lucide-send' })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    removing.value = false
  }
}

// Jobs récents
const jobs = ref<Record<string, { loading: boolean, items: RunnerJob[], error: string | null }>>({})
async function loadJobs(r: RunnerRegistration) {
  jobs.value[r.id] = { loading: true, items: [], error: null }
  try {
    const out = await api<{ jobs: RunnerJob[], error: string | null }>(`/api/runners/${encodeURIComponent(r.id)}/jobs`)
    jobs.value[r.id] = { loading: false, items: out.jobs, error: out.error }
  }
  catch (err) {
    jobs.value[r.id] = { loading: false, items: [], error: errorMessage(err) }
  }
}

function statusColor(s: RunnerRegistration['status']): 'success' | 'warning' | 'error' | 'neutral' | 'info' {
  if (s === 'registered') return 'success'
  if (s === 'refused') return 'warning'
  if (s === 'error') return 'error'
  if (s === 'pending') return 'info'
  return 'neutral'
}
</script>

<template>
  <div
    class="mt-4 rounded border border-default p-3"
    data-runners
  >
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="text-sm font-semibold">
        {{ t('runners.title') }}
      </h3>
      <UButton
        v-if="admin"
        icon="i-lucide-refresh-cw"
        size="sm"
        color="neutral"
        variant="ghost"
        :loading="loading"
        :label="t('runners.refresh')"
        @click="load"
      />
    </div>
    <p class="text-xs text-muted">
      {{ forge === 'github' ? t('runners.helpGithub') : t('runners.helpForgejo') }}
    </p>
    <p
      v-if="!admin"
      class="mt-2 text-xs text-muted"
      data-runners-admin-only
    >
      {{ t('runners.adminOnly') }}
    </p>
    <UAlert
      v-if="loadError"
      class="mt-2"
      color="error"
      variant="subtle"
      :title="loadError"
    />

    <UAlert
      v-if="forge === 'github' && billing"
      class="mt-2"
      :color="billing.accepted ? 'neutral' : 'warning'"
      variant="subtle"
      icon="i-lucide-receipt"
      :title="billing.accepted ? t('runners.billing.acceptedOn', { version: billing.version, date: billing.accepted_at ? fmt.date(billing.accepted_at) : '' }) : t('runners.billing.warning', { version: billing.version })"
      data-runner-billing
    >
      <template
        v-if="!billing.accepted && admin"
        #actions
      >
        <UButton
          size="sm"
          color="warning"
          :label="t('runners.billing.review')"
          data-runner-billing-review
          @click="billingOpen = true"
        />
      </template>
    </UAlert>

    <p
      v-if="admin && !regs.length && !loading"
      class="mt-2 text-sm text-muted"
    >
      {{ t('runners.none') }}
    </p>
    <ul
      v-else
      class="mt-2 divide-y divide-default text-sm"
    >
      <li
        v-for="r in regs"
        :key="r.id"
        class="py-2"
        data-runner
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p>
              <span class="font-mono">{{ r.scope }}</span>
              <span class="text-muted"> · {{ r.forge_name }}</span>
              <UBadge
                class="ml-1"
                variant="subtle"
                :color="statusColor(r.status)"
                :label="t(`runners.statuses.${r.status}`)"
              />
              <UBadge
                v-if="r.status === 'registered' && r.active !== null"
                class="ml-1"
                variant="outline"
                :color="r.active ? 'success' : 'warning'"
                :label="r.active ? t('runners.active') : t('runners.inactive')"
              />
            </p>
            <p class="text-xs text-muted">
              {{ t('runners.labels', { list: (r.labels.length ? r.labels : ['scanoria']).join(', ') }) }}
              <template v-if="r.addresses.length">
                · {{ t('runners.addresses', { list: r.addresses.join(', ') }) }}
              </template>
            </p>
            <p
              v-if="r.refused_reason"
              class="text-xs text-warning"
            >
              {{ t(`runners.refusals.${r.refused_reason}`) }}
            </p>
            <p
              v-if="r.error"
              class="text-xs text-error"
            >
              {{ r.error }}
            </p>
          </div>
          <div class="flex gap-2">
            <UButton
              v-if="r.status === 'registered'"
              size="sm"
              color="neutral"
              variant="outline"
              icon="i-lucide-list"
              :loading="jobs[r.id]?.loading"
              :label="t('runners.jobs.show')"
              @click="loadJobs(r)"
            />
            <UButton
              v-if="admin && r.status !== 'removed'"
              size="sm"
              color="error"
              variant="outline"
              icon="i-lucide-trash-2"
              :disabled="r.status === 'pending'"
              :label="t('runners.remove')"
              data-runner-remove
              @click="askRemove(r)"
            />
          </div>
        </div>
        <RequestProgress
          :active="r.status === 'pending'"
          :label="t('runners.pending')"
        />
        <div
          v-if="jobs[r.id] && !jobs[r.id]!.loading"
          class="mt-1 text-xs"
        >
          <p
            v-if="jobs[r.id]!.error"
            class="text-error"
          >
            {{ t('runners.jobs.error') }}
          </p>
          <p
            v-else-if="!jobs[r.id]!.items.length"
            class="text-muted"
          >
            {{ t('runners.jobs.none') }}
          </p>
          <ul v-else>
            <li
              v-for="j in jobs[r.id]!.items"
              :key="j.id"
            >
              <ULink
                v-if="j.url"
                :to="j.url"
                target="_blank"
                rel="noopener noreferrer"
              >
                {{ j.name }}
              </ULink>
              <span v-else>{{ j.name }}</span>
              · {{ j.status }}
              <template v-if="j.created_at">
                · {{ fmt.date(j.created_at) }}
              </template>
            </li>
          </ul>
        </div>
      </li>
    </ul>

    <form
      v-if="admin"
      class="mt-3 grid gap-2 sm:grid-cols-2"
      data-runner-form
      @submit.prevent="register"
    >
      <UFormField :label="t('runners.form.forge')">
        <USelect
          v-model="form.forge_id"
          :items="forgeOptions"
          :placeholder="t('runners.form.noForge')"
          class="w-full"
        />
      </UFormField>
      <UFormField
        :label="t('runners.form.scope')"
        :help="t('runners.form.scopeHelp')"
      >
        <UInput
          v-model="form.scope"
          class="w-full"
          placeholder="equipe/depot"
          autocomplete="off"
        />
      </UFormField>
      <UFormField
        :label="t('runners.form.labels')"
        :help="t('runners.form.labelsHelp')"
      >
        <UInput
          v-model="form.labels"
          class="w-full"
          autocomplete="off"
        />
      </UFormField>
      <UFormField
        :label="tokenRequired ? t('runners.form.tokenGithub') : t('runners.form.tokenForgejo')"
        :help="tokenRequired ? t('runners.form.tokenGithubHelp') : t('runners.form.tokenForgejoHelp')"
      >
        <UInput
          v-model="form.token"
          class="w-full"
          type="password"
          autocomplete="off"
        />
      </UFormField>
      <p
        v-if="formMessage"
        class="sm:col-span-2 text-xs text-warning"
        role="status"
        data-runner-form-message
      >
        {{ formMessage }}
      </p>
      <div class="sm:col-span-2 flex items-center justify-end gap-2">
        <span
          v-if="needsBilling"
          class="text-xs text-warning"
        >{{ t('runners.billing.required') }}</span>
        <UButton
          type="submit"
          icon="i-lucide-plus"
          :loading="submitting"
          :disabled="!canSubmit"
          :label="t('runners.form.submit')"
          data-runner-submit
        />
      </div>
    </form>

    <ConfirmModal
      v-model:open="billingOpen"
      :title="t('runners.billing.title')"
      :body="t('runners.billing.body', { version: billing?.version ?? '' })"
      :ack="t('runners.billing.ack')"
      :confirm-label="t('runners.billing.accept')"
      color="warning"
      :loading="billingBusy"
      @confirm="acceptBilling"
    >
      <ul class="list-disc pl-5 text-xs">
        <li
          v-for="s in billing?.sources ?? []"
          :key="s"
        >
          <ULink
            :to="s"
            target="_blank"
            rel="noopener noreferrer"
          >
            {{ s }}
          </ULink>
        </li>
      </ul>
    </ConfirmModal>

    <ConfirmModal
      v-model:open="removeOpen"
      :title="t('runners.removeTitle')"
      :body="t('runners.removeBody', { scope: removeTarget?.scope ?? '' })"
      :confirm-label="t('runners.remove')"
      color="error"
      :loading="removing"
      @confirm="remove"
    />
  </div>
</template>
