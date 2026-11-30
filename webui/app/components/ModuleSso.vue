<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Connexion unique d'un module « service » par le fournisseur OIDC de la console
(1.0, contrat 56) : état (désactivée, active, en erreur, non disponible),
proposition automatique quand un fournisseur est actif (principe 8), bouton
« Activer / Désactiver » avec modale (ce qui change, secours conservé) et
indicateur d'attente. Le compte local du module reste toujours valable.
-->

<script setup lang="ts">
interface SsoView {
  module_id: string
  supported: boolean
  unsupported_reason: string | null
  ready: boolean
  state: 'unsupported' | 'unavailable' | 'disabled' | 'active' | 'error'
  reverted: boolean
  reason: string | null
  error: { code: string, message: string | null } | null
  provider: { id: string, name: string, public: boolean } | null
  wanted: boolean
  client_id: string | null
  effective_client_id: string | null
  proposed: boolean
  redirect_uri: string | null
  issuer: string | null
  applied_at: string | null
  pending_request: string | null
}

const props = defineProps<{ moduleId: string, name: string, isAdmin: boolean }>()

const { t, te } = useI18n()
const { api, errorMessage } = useApi()
const toast = useToast()
const req = useHelperRequest()

const view = ref<SsoView | null>(null)
const loading = ref(false)
const confirmOpen = ref(false)
const target = ref(true)
const clientId = ref('')
const saving = ref(false)

const url = computed(() => `/api/catalog/modules/${encodeURIComponent(props.moduleId)}/sso`)

async function load() {
  loading.value = true
  try {
    view.value = await api<SsoView>(url.value)
    clientId.value = view.value.client_id ?? ''
  }
  catch {
    view.value = null
  }
  finally {
    loading.value = false
  }
}
onMounted(load)

const stateColor = computed(() => {
  switch (view.value?.state) {
    case 'active': return 'success'
    case 'error': return 'error'
    default: return 'neutral'
  }
})
const needsClient = computed(() => !!view.value?.provider && !view.value.provider.public && !clientId.value.trim())
const busy = computed(() => req.running.value || saving.value || !!view.value?.pending_request)

function ask(enabled: boolean) {
  target.value = enabled
  confirmOpen.value = true
}

async function apply() {
  const body: Record<string, unknown> = { enabled: target.value }
  if (target.value) body.client_id = clientId.value.trim() || null
  await req.run(url.value, body, { timeoutMs: 30 * 60_000 })
  confirmOpen.value = false
  if (req.result.value?.status === 'ok') toast.add({ title: t('sso.done'), color: 'success', icon: 'i-lucide-check' })
  await load()
}

async function later() {
  saving.value = true
  try {
    await api(url.value, { method: 'POST', body: { enabled: false, declined: true } })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error', icon: 'i-lucide-circle-x' })
  }
  finally {
    saving.value = false
  }
}

const errorText = computed(() => {
  const c = view.value?.error?.code
  return c && te(`codes.${c}`) ? t(`codes.${c}`) : (view.value?.error?.message ?? '')
})
</script>

<template>
  <UCard data-testid="module-sso">
    <template #header>
      <div class="flex items-center justify-between gap-2">
        <h2 class="font-semibold">
          {{ t('sso.title') }}
        </h2>
        <UBadge
          v-if="view"
          data-testid="module-sso-state"
          :color="stateColor"
          variant="subtle"
          :label="t(`sso.states.${view.state}`)"
        />
      </div>
    </template>
    <div
      v-if="loading && !view"
      class="text-sm text-muted"
    >
      <RequestProgress
        :active="true"
        :label="t('app.loading')"
      />
    </div>
    <div
      v-else-if="view"
      class="space-y-3 text-sm"
    >
      <p
        v-if="!view.supported"
        data-testid="module-sso-unsupported"
        class="text-muted"
      >
        {{ t(`sso.unsupported.${view.unsupported_reason ?? 'no-oidc'}`) }}
      </p>
      <template v-else>
        <UAlert
          v-if="view.reverted"
          data-testid="module-sso-reverted"
          color="warning"
          variant="subtle"
          icon="i-lucide-triangle-alert"
          :title="t('sso.reverted')"
        />
        <p v-if="view.state === 'active' && view.provider">
          {{ t('sso.activeBody', { name, provider: view.provider.name }) }}
        </p>
        <p
          v-else-if="!view.provider"
          class="text-muted"
        >
          {{ t('sso.noProvider') }}
        </p>
        <p
          v-else
          class="text-muted"
        >
          {{ t('sso.disabledBody') }}
        </p>
        <UAlert
          v-if="view.proposed && isAdmin"
          data-testid="module-sso-proposal"
          color="info"
          variant="subtle"
          icon="i-lucide-key-square"
          :title="t('sso.proposal', { name })"
          :actions="[
            { label: t('sso.enable'), color: 'primary', onClick: () => ask(true) },
            { label: t('sso.later'), color: 'neutral', variant: 'outline', loading: saving, onClick: later },
          ]"
        />
        <p
          v-if="view.error && view.state !== 'disabled'"
          class="text-error"
        >
          {{ t('sso.lastError') }} : {{ errorText }}
        </p>
        <dl
          v-if="isAdmin && view.provider"
          class="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]"
        >
          <dt class="text-muted">
            {{ t('sso.provider') }}
          </dt>
          <dd>{{ view.provider.name }}</dd>
          <template v-if="view.issuer">
            <dt class="text-muted">
              {{ t('sso.issuer') }}
            </dt>
            <dd class="break-all">
              <code>{{ view.issuer }}</code>
            </dd>
          </template>
          <template v-if="view.redirect_uri">
            <dt class="text-muted">
              {{ t('sso.redirect') }}
            </dt>
            <dd class="break-all">
              <code data-testid="module-sso-redirect">{{ view.redirect_uri }}</code>
            </dd>
          </template>
        </dl>
        <UFormField
          v-if="isAdmin && view.provider && view.state !== 'active'"
          :label="t('sso.clientId')"
          :help="t('sso.clientIdHelp')"
        >
          <UInput
            v-model="clientId"
            data-testid="module-sso-client"
            :placeholder="view.provider.public ? (view.effective_client_id ?? '') : ''"
            maxlength="200"
          />
        </UFormField>
        <p class="text-muted">
          {{ t('sso.rescue') }}
        </p>
        <div
          v-if="isAdmin && view.ready"
          class="flex flex-wrap gap-2"
        >
          <UButton
            v-if="view.state !== 'active' && view.provider"
            data-testid="module-sso-enable"
            icon="i-lucide-log-in"
            :loading="busy"
            :disabled="busy || needsClient"
            :label="t('sso.enable')"
            @click="ask(true)"
          />
          <UButton
            v-if="view.state === 'active' || view.state === 'error' || view.wanted"
            data-testid="module-sso-disable"
            icon="i-lucide-log-out"
            color="warning"
            variant="outline"
            :loading="busy"
            :disabled="busy"
            :label="t('sso.disable')"
            @click="ask(false)"
          />
        </div>
        <RequestProgress
          :active="req.running.value || !!view.pending_request"
          :label="req.label.value || t('sso.applying')"
        />
      </template>
    </div>

    <ConfirmModal
      v-model:open="confirmOpen"
      :title="t(target ? 'sso.confirmEnableTitle' : 'sso.confirmDisableTitle', { name })"
      :body="target ? t('sso.confirmEnableBody', { provider: view?.provider?.name ?? '' }) : t('sso.confirmDisableBody')"
      :confirm-label="t(target ? 'sso.enable' : 'sso.disable')"
      :color="target ? 'primary' : 'warning'"
      :loading="req.running.value"
      @confirm="apply"
    />
  </UCard>
</template>
