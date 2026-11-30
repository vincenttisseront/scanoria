<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Supervision (J10, 1.0 chantier D) : adresse de /metrics (Prometheus),
jetons de portée metrics (créés, montrés une seule fois, révoqués), accès
sans jeton depuis les réseaux d'administration, exemple de configuration
de Prometheus, renvoi vers les canaux (syslog, Mattermost, Teams, Matrix)
de la page Notifications. Administrateur.
-->

<script setup lang="ts">
const { t } = useI18n()
useHead({ title: computed(() => t('monitoring.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const fmt = useFormat()
const session = useSession()

interface Token { id: string, name: string, prefix: string, created_at: string, expires_at: string | null, last_used_at: string | null, revoked_at: string | null }
interface Monitoring {
  metrics_url: string | null
  settings: { allow_admin_networks: boolean }
  admin_networks: string[]
  tokens: Token[]
  prometheus_example: string
}

const data = ref<Monitoring | null>(null)
const loading = ref(false)
async function load() {
  loading.value = true
  try {
    data.value = await api<Monitoring>('/api/system/monitoring')
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}
onMounted(() => {
  if (session.can('admin')) void load()
})

const activeTokens = computed(() => (data.value?.tokens ?? []).filter(x => !x.revoked_at))
const revokedTokens = computed(() => (data.value?.tokens ?? []).filter(x => !!x.revoked_at))
const expired = (x: Token) => !!x.expires_at && Date.parse(x.expires_at) < Date.now()

// --- nouveau jeton ---
const addOpen = ref(false)
const creating = ref(false)
const form = reactive({ name: 'prometheus', expires: '365' })
const expiryItems = computed(() => [
  { label: t('monitoring.expiry.d90'), value: '90' },
  { label: t('monitoring.expiry.d365'), value: '365' },
  { label: t('monitoring.expiry.d730'), value: '730' },
  { label: t('monitoring.expiry.never'), value: 'never' },
])
const shownToken = ref<string | null>(null)
async function create() {
  creating.value = true
  try {
    const r = await api<{ token: string }>('/api/system/monitoring/tokens', {
      method: 'POST', body: { name: form.name.trim(), expires_in_days: form.expires === 'never' ? null : Number(form.expires) },
    })
    addOpen.value = false
    shownToken.value = r.token
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    creating.value = false
  }
}

// --- révocation et réglage (modales de la console) ---
const confirmOpen = ref(false)
const confirmAction = ref<'revoke' | 'networks' | ''>('')
const target = ref<Token | null>(null)
const busy = ref(false)
function askRevoke(x: Token) {
  target.value = x
  confirmAction.value = 'revoke'
  confirmOpen.value = true
}
function askNetworks() {
  confirmAction.value = 'networks'
  confirmOpen.value = true
}
const confirmTitle = computed(() => {
  if (confirmAction.value === 'revoke') return t('monitoring.revokeTitle', { name: target.value?.name ?? '' })
  return data.value?.settings.allow_admin_networks ? t('monitoring.networksOffTitle') : t('monitoring.networksOnTitle')
})
const confirmBody = computed(() => {
  if (confirmAction.value === 'revoke') return t('monitoring.revokeBody')
  return data.value?.settings.allow_admin_networks ? t('monitoring.networksOffBody') : t('monitoring.networksOnBody')
})
async function runConfirm() {
  busy.value = true
  try {
    if (confirmAction.value === 'revoke' && target.value) await api(`/api/system/monitoring/tokens/${target.value.id}`, { method: 'DELETE' })
    else if (confirmAction.value === 'networks' && data.value) {
      await api('/api/system/monitoring', { method: 'PATCH', body: { allow_admin_networks: !data.value.settings.allow_admin_networks } })
    }
    confirmOpen.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast.add({ title: t('monitoring.copied'), color: 'success' })
  }
  catch {
    toast.add({ title: t('monitoring.copyFailed'), color: 'warning' })
  }
}
</script>

<template>
  <PageShell :title="t('monitoring.title')">
    <UAlert
      v-if="!session.can('admin')"
      color="neutral"
      variant="subtle"
      :title="t('common.adminOnly')"
    />
    <template v-else>
      <div
        v-if="loading && !data"
        class="flex items-center gap-2 text-sm text-muted"
      >
        <UIcon
          name="i-lucide-loader-circle"
          class="animate-spin"
        />
        {{ t('app.loading') }}
      </div>
      <template v-if="data">
        <UCard>
          <template #header>
            <h2 class="font-semibold">
              {{ t('monitoring.prometheus') }}
            </h2>
            <p class="text-sm text-muted">
              {{ t('monitoring.prometheusHelp') }}
            </p>
          </template>
          <div class="space-y-3 text-sm">
            <p>
              {{ t('monitoring.address') }}
              <code data-testid="metrics-url">{{ data.metrics_url ?? '/metrics' }}</code>
            </p>
            <UAlert
              color="info"
              variant="subtle"
              icon="i-lucide-wand-sparkles"
              :title="t('monitoring.autoTitle')"
              :description="data.settings.allow_admin_networks
                ? (data.admin_networks.length ? t('monitoring.networksOn', { networks: data.admin_networks.join(', ') }) : t('monitoring.networksNone'))
                : t('monitoring.networksOff')"
            />
            <div class="flex justify-end">
              <UButton
                size="xs"
                variant="soft"
                :color="data.settings.allow_admin_networks ? 'warning' : 'primary'"
                :label="data.settings.allow_admin_networks ? t('monitoring.networksDisable') : t('monitoring.networksEnable')"
                data-testid="metrics-networks"
                @click="askNetworks"
              />
            </div>
          </div>
        </UCard>

        <UCard>
          <template #header>
            <div class="flex items-center justify-between gap-2">
              <div>
                <h2 class="font-semibold">
                  {{ t('monitoring.tokens') }}
                </h2>
                <p class="text-sm text-muted">
                  {{ t('monitoring.tokensHelp') }}
                </p>
              </div>
              <UButton
                icon="i-lucide-plus"
                :label="t('monitoring.addToken')"
                data-testid="metrics-token-add"
                @click="addOpen = true"
              />
            </div>
          </template>
          <p
            v-if="!activeTokens.length"
            class="text-sm text-muted"
          >
            {{ t('monitoring.noToken') }}
          </p>
          <ul
            v-else
            class="divide-y divide-default text-sm"
          >
            <li
              v-for="x in activeTokens"
              :key="x.id"
              class="flex flex-wrap items-center justify-between gap-2 py-2"
              data-testid="metrics-token"
            >
              <div class="min-w-0">
                <span class="font-medium">{{ x.name }}</span>
                <code class="ms-2 text-xs">{{ x.prefix }}…</code>
                <UBadge
                  v-if="expired(x)"
                  class="ms-2"
                  variant="subtle"
                  color="warning"
                  :label="t('monitoring.expired')"
                />
                <div class="text-xs text-muted">
                  {{ t('monitoring.created', { at: fmt.date(x.created_at) }) }}
                  · {{ x.expires_at ? t('monitoring.expires', { at: fmt.date(x.expires_at) }) : t('monitoring.noExpiry') }}
                  · {{ x.last_used_at ? t('monitoring.lastUsed', { at: fmt.date(x.last_used_at) }) : t('monitoring.neverUsed') }}
                </div>
              </div>
              <UButton
                size="xs"
                variant="soft"
                color="error"
                :label="t('monitoring.revoke')"
                @click="askRevoke(x)"
              />
            </li>
          </ul>
          <p
            v-if="revokedTokens.length"
            class="mt-2 text-xs text-muted"
          >
            {{ t('monitoring.revokedCount', { n: revokedTokens.length }) }}
          </p>
        </UCard>

        <UCard>
          <template #header>
            <div class="flex items-center justify-between gap-2">
              <h2 class="font-semibold">
                {{ t('monitoring.example') }}
              </h2>
              <UButton
                size="xs"
                variant="ghost"
                icon="i-lucide-copy"
                :label="t('monitoring.copy')"
                @click="copy(data.prometheus_example)"
              />
            </div>
            <p class="text-sm text-muted">
              {{ t('monitoring.exampleHelp') }}
            </p>
          </template>
          <pre
            class="overflow-x-auto rounded bg-elevated p-3 text-xs"
            data-testid="metrics-example"
          >{{ data.prometheus_example }}</pre>
        </UCard>

        <UCard>
          <template #header>
            <h2 class="font-semibold">
              {{ t('monitoring.channels') }}
            </h2>
          </template>
          <p class="text-sm">
            {{ t('monitoring.channelsHelp') }}
          </p>
          <div class="mt-3 flex justify-end">
            <UButton
              to="/system/notifications"
              variant="soft"
              icon="i-lucide-bell-ring"
              :label="t('monitoring.openChannels')"
            />
          </div>
        </UCard>
      </template>
    </template>

    <UModal
      v-model:open="addOpen"
      :title="t('monitoring.addToken')"
      :dismissible="!creating"
    >
      <template #body>
        <div class="space-y-3">
          <UFormField :label="t('monitoring.tokenName')">
            <UInput
              v-model="form.name"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('monitoring.tokenExpiry')">
            <USelect
              v-model="form.expires"
              :items="expiryItems"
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
            :disabled="creating"
            @click="addOpen = false"
          />
          <UButton
            :loading="creating"
            :disabled="!form.name.trim()"
            :label="t('monitoring.create')"
            data-testid="metrics-token-create"
            @click="create"
          />
        </div>
      </template>
    </UModal>

    <UModal
      :open="!!shownToken"
      :title="t('monitoring.tokenTitle')"
      @update:open="(v: boolean) => { if (!v) shownToken = null }"
    >
      <template #body>
        <p class="mb-2 text-sm">
          {{ t('monitoring.tokenBody') }}
        </p>
        <code
          class="block break-all rounded bg-elevated p-2 text-xs"
          data-testid="metrics-token-value"
        >{{ shownToken }}</code>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            variant="soft"
            icon="i-lucide-copy"
            :label="t('monitoring.copy')"
            @click="shownToken && copy(shownToken)"
          />
          <UButton
            :label="t('monitoring.tokenDone')"
            @click="shownToken = null"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="confirmOpen"
      :title="confirmTitle"
      :body="confirmBody"
      :color="confirmAction === 'revoke' ? 'error' : 'warning'"
      :loading="busy"
      @confirm="runConfirm"
    />
  </PageShell>
</template>
