<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Notifications (F10, 0.9 chantier A) : canaux SMTP et webhook signé (HMAC),
et depuis la 1.0 (J10, chantier D) Mattermost, Teams, Matrix et syslog RFC 5424,
message d'essai, abonnements par canal, événement et projet, derniers envois.
Le secret HMAC d'un webhook est généré par l'appliance et montré une seule
fois. Les abonnements par défaut des administrateurs sont affichés comme une
décision automatique (principe 8). Administrateur.
-->

<script setup lang="ts">
const { t, te } = useI18n()
useHead({ title: computed(() => t('notify.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const fmt = useFormat()
const session = useSession()

interface Channel {
  id: string
  kind: 'smtp' | 'webhook' | 'mattermost' | 'teams' | 'matrix' | 'syslog'
  name: string
  config: Record<string, unknown>
  enabled: boolean
  last_error: string | null
  secret: { hint: string, rotated_at: string | null } | null
  stats: { pending: number, sent: number, failed: number, dead: number }
}
interface Subscription { id: string, channel_id: string, channel_name: string, event: string, project_id: string | null, project_name: string | null, user_id: number | null, username: string | null }
interface Delivery { id: string, channel_name: string, event: string, username: string | null, status: string, attempts: number, error: string | null, created_at: string, sent_at: string | null }
interface Project { id: string, name: string }

const EVENTS = ['scan.failed', 'scan.summary', 'gate.blocked', 'release.verdict', 'deploy.failed', 'secret.new', 'secret.unrevoked', 'finding.kev',
  'finding.malicious', 'exception.requested', 'exception.expiring', 'module.vulnerable', 'feed.stale', 'appliance.alert', 'remediation.opened', 'report.monthly',
  'backup.failed', 'login.failed']
const eventKey = (e: string) => e.replace(/[.-]/g, '_')
const eventLabel = (e: string) => (te(`notify.events.${eventKey(e)}`) ? t(`notify.events.${eventKey(e)}`) : e)

const channels = ref<Channel[]>([])
const personal = ref<{ id: string, name: string } | null>(null)
const subscriptions = ref<Subscription[]>([])
const deliveries = ref<Delivery[]>([])
const projects = ref<Project[]>([])
const loading = ref(false)

function message(err: unknown): string {
  const data = (err as { data?: { data?: { reason?: string } } })?.data?.data
  const reason = data?.reason
  return reason && te(`notify.errors.${reason}`) ? t(`notify.errors.${reason}`) : errorMessage(err)
}

async function load() {
  loading.value = true
  try {
    const [c, s, d, p] = await Promise.all([
      api<{ channels: Channel[], personal_channel: { id: string, name: string } | null }>('/api/notifications/channels'),
      api<{ subscriptions: Subscription[] }>('/api/notifications/subscriptions'),
      api<{ deliveries: Delivery[] }>('/api/notifications/deliveries?limit=50'),
      api<{ items: Project[] }>('/api/projects'),
    ])
    channels.value = c.channels
    personal.value = c.personal_channel
    subscriptions.value = s.subscriptions
    deliveries.value = d.deliveries
    projects.value = p.items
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

function target(c: Channel): string {
  if (c.kind === 'webhook') return String(c.config.url ?? '')
  if (c.kind === 'mattermost' || c.kind === 'teams') return String(c.config.host ?? '')
  if (c.kind === 'matrix') return `${String(c.config.room_id ?? '')} · ${String(c.config.homeserver ?? '')}`
  if (c.kind === 'syslog') {
    const port = c.config.port ?? (c.config.transport === 'tls' ? 6514 : 514)
    return `${String(c.config.transport ?? 'tls').toUpperCase()} ${String(c.config.host ?? '')}:${String(port)} · ${String(c.config.facility ?? 'local0')}`
  }
  return `${String(c.config.host ?? '')}:${String(c.config.port ?? '')} · ${t(`notify.security.${String(c.config.security ?? 'starttls')}`)}`
}

// --- nouveau canal ---
const addOpen = ref(false)
const saving = ref(false)
const form = reactive({
  kind: 'smtp' as Channel['kind'], name: '', host: '', port: 587, security: 'starttls', allow_insecure: false,
  from: '', to: '', username: '', password: '', url: '', ca_pem: '', locale: 'fr',
  // 1.0 (J10) : canaux natifs et syslog.
  hook_url: '', mm_channel: '', teams_format: 'adaptive-card', homeserver: '', room_id: '', matrix_token: '',
  sl_host: '', sl_port: null as number | null, sl_transport: 'tls', sl_allow_insecure: false, sl_facility: 'local0', sl_severity: 'auto', sl_audit: false,
})
const KINDS = ['smtp', 'webhook', 'mattermost', 'teams', 'matrix', 'syslog'] as const
const kindItems = computed(() => KINDS.map(k => ({ label: t(`notify.kinds.${k}`), value: k })))
const transportItems = computed(() => ['tls', 'tcp', 'udp'].map(v => ({ label: t(`notify.native.transports.${v}`), value: v })))
const facilityItems = ['local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7', 'auth', 'authpriv', 'daemon', 'user', 'syslog'].map(v => ({ label: v, value: v }))
const severityItems = computed(() => [{ label: t('notify.native.severityAuto'), value: 'auto' }, ...['crit', 'err', 'warning', 'notice', 'info'].map(v => ({ label: v, value: v }))])
const teamsFormatItems = computed(() => [{ label: t('notify.native.adaptiveCard'), value: 'adaptive-card' }, { label: t('notify.native.plainText'), value: 'text' }])
const hasCa = computed(() => form.kind !== 'syslog' || form.sl_transport === 'tls')
const securityItems = computed(() => ['starttls', 'tls', 'none'].map(v => ({ label: t(`notify.security.${v}`), value: v })))
const localeItems = [{ label: 'Français', value: 'fr' }, { label: 'English', value: 'en' }]
const canSave = computed(() => {
  if (!form.name.trim()) return false
  switch (form.kind) {
    case 'webhook': return form.url.trim().startsWith('https://')
    case 'mattermost':
    case 'teams': return form.hook_url.trim().startsWith('https://')
    case 'matrix': return form.homeserver.trim().startsWith('https://') && form.room_id.trim().startsWith('!') && form.matrix_token.length >= 8
    case 'syslog': return !!form.sl_host.trim() && (form.sl_transport === 'tls' || form.sl_allow_insecure)
    default: return !!form.host.trim() && !!form.from.trim() && (form.security !== 'none' || form.allow_insecure)
  }
})

function channelBody(ca: string | null): Record<string, unknown> {
  const name = form.name.trim()
  const locale = form.locale
  switch (form.kind) {
    case 'webhook': return { kind: 'webhook', name, config: { url: form.url.trim(), ca_pem: ca, locale } }
    case 'mattermost': return { kind: 'mattermost', name, url: form.hook_url.trim(), config: { host: null, channel: form.mm_channel.trim() || null, ca_pem: ca, locale } }
    case 'teams': return { kind: 'teams', name, url: form.hook_url.trim(), config: { host: null, format: form.teams_format, ca_pem: ca, locale } }
    case 'matrix': return { kind: 'matrix', name, token: form.matrix_token, config: { homeserver: form.homeserver.trim().replace(/\/+$/, ''), room_id: form.room_id.trim(), ca_pem: ca, locale } }
    case 'syslog': return {
      kind: 'syslog', name,
      config: {
        host: form.sl_host.trim(), port: form.sl_port || null, transport: form.sl_transport, allow_insecure: form.sl_transport !== 'tls' && form.sl_allow_insecure,
        facility: form.sl_facility, severity: form.sl_severity === 'auto' ? null : form.sl_severity, audit: form.sl_audit, ca_pem: form.sl_transport === 'tls' ? ca : null, locale,
      },
    }
    default: return {
      kind: 'smtp', name, password: form.password || null,
      config: {
        host: form.host.trim(), port: Number(form.port), security: form.security, allow_insecure: form.allow_insecure, from: form.from.trim(),
        to: form.to.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean), username: form.security === 'none' ? null : form.username.trim() || null, ca_pem: ca, locale,
      },
    }
  }
}
const shownSecret = ref<string | null>(null)

async function save() {
  saving.value = true
  try {
    const ca = form.ca_pem.trim() ? `${form.ca_pem.trim()}\n` : null
    const r = await api<{ id: string, secret: string | null }>('/api/notifications/channels', { method: 'POST', body: channelBody(ca) })
    addOpen.value = false
    form.password = ''
    form.hook_url = ''
    form.matrix_token = ''
    shownSecret.value = r.secret
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    saving.value = false
  }
}

// --- actions sur un canal ---
const busy = ref<string | null>(null)
async function test(c: Channel) {
  busy.value = `test:${c.id}`
  try {
    const r = await api<{ ok: boolean, error: string | null }>(`/api/notifications/channels/${c.id}/test`, { method: 'POST' })
    toast.add(r.ok ? { title: t('notify.testOk'), color: 'success' } : { title: t('notify.testFailed', { error: r.error ?? '' }), color: 'error' })
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    busy.value = null
  }
}

const dialogOpen = ref(false)
const dialogAction = ref<'toggle' | 'delete' | 'rotate' | ''>('')
const dialogChannel = ref<Channel | null>(null)
function ask(action: 'toggle' | 'delete' | 'rotate', c: Channel) {
  dialogAction.value = action
  dialogChannel.value = c
  dialogOpen.value = true
}
const confirmTitle = computed(() => {
  const c = dialogChannel.value
  if (!c) return ''
  if (dialogAction.value === 'delete') return t('notify.deleteTitle', { name: c.name })
  if (dialogAction.value === 'rotate') return t('notify.rotateTitle', { name: c.name })
  return c.enabled ? t('notify.disableTitle', { name: c.name }) : t('notify.enableTitle', { name: c.name })
})
const confirmBody = computed(() => (dialogAction.value === 'delete' ? t('notify.deleteBody') : dialogAction.value === 'rotate' ? t('notify.rotateBody') : ''))
async function runConfirm() {
  const c = dialogChannel.value
  if (!c) return
  busy.value = `confirm:${c.id}`
  try {
    if (dialogAction.value === 'delete') await api(`/api/notifications/channels/${c.id}`, { method: 'DELETE' })
    else if (dialogAction.value === 'rotate') shownSecret.value = (await api<{ secret: string | null }>(`/api/notifications/channels/${c.id}`, { method: 'PATCH', body: { rotate_secret: true } })).secret
    else await api(`/api/notifications/channels/${c.id}`, { method: 'PATCH', body: { enabled: !c.enabled } })
    dialogOpen.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    busy.value = null
  }
}

// --- abonnements ---
const sub = reactive({ channel_id: '', project_id: 'all', events: [] as string[] })
const channelItems = computed(() => channels.value.map(c => ({ label: c.name, value: c.id })))
const projectItems = computed(() => [{ label: t('notify.allProjects'), value: 'all' }, ...projects.value.map(p => ({ label: p.name, value: p.id }))])
const eventItems = computed(() => EVENTS.map(e => ({ label: eventLabel(e), value: e })))
const subscribing = ref(false)
async function subscribe() {
  subscribing.value = true
  try {
    const r = await api<{ created: number }>('/api/notifications/subscriptions', {
      method: 'POST', body: { channel_id: sub.channel_id, events: sub.events, project_id: sub.project_id === 'all' ? null : sub.project_id },
    })
    toast.add({ title: t('notify.subscribed', { n: r.created }), color: 'success' })
    sub.events = []
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    subscribing.value = false
  }
}
const removing = ref<string | null>(null)
async function unsubscribe(s: Subscription) {
  removing.value = s.id
  try {
    await api(`/api/notifications/subscriptions/${s.id}`, { method: 'DELETE' })
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    removing.value = null
  }
}
const statusColor = (s: string) => (s === 'sent' ? 'success' : s === 'dead' ? 'error' : s === 'failed' ? 'warning' : 'neutral')
</script>

<template>
  <PageShell :title="t('notify.title')">
    <UAlert
      v-if="!session.can('admin')"
      color="neutral"
      variant="subtle"
      :title="t('common.adminOnly')"
    />
    <template v-else>
      <UAlert
        color="info"
        variant="subtle"
        icon="i-lucide-wand-sparkles"
        :title="t('notify.autoTitle')"
        :description="personal ? t('notify.autoBody', { channel: personal.name }) : t('notify.autoNone')"
      />

      <UCard>
        <template #header>
          <div class="flex items-center justify-between gap-2">
            <div>
              <h2 class="font-semibold">
                {{ t('notify.channels') }}
              </h2>
              <p class="text-sm text-muted">
                {{ t('notify.channelsHelp') }}
              </p>
            </div>
            <UButton
              icon="i-lucide-plus"
              :label="t('notify.add')"
              data-testid="notify-add"
              @click="addOpen = true"
            />
          </div>
        </template>
        <div
          v-if="loading && !channels.length"
          class="flex items-center gap-2 text-sm text-muted"
        >
          <UIcon
            name="i-lucide-loader-circle"
            class="animate-spin"
          />
          {{ t('app.loading') }}
        </div>
        <p
          v-else-if="!channels.length"
          class="text-sm text-muted"
        >
          {{ t('notify.none') }}
        </p>
        <ul
          v-else
          class="divide-y divide-default text-sm"
        >
          <li
            v-for="c in channels"
            :key="c.id"
            class="flex flex-wrap items-center justify-between gap-2 py-2"
            data-testid="notify-channel"
          >
            <div class="min-w-0">
              <span class="font-medium">{{ c.name }}</span>
              <UBadge
                class="ms-2"
                variant="subtle"
                :label="t(`notify.kinds.${c.kind}`)"
              />
              <UBadge
                class="ms-1"
                variant="subtle"
                :color="c.enabled ? 'success' : 'neutral'"
                :label="c.enabled ? t('notify.enabled') : t('notify.disabled')"
              />
              <UBadge
                v-if="c.kind === 'syslog' && c.config.audit"
                class="ms-1"
                variant="subtle"
                color="info"
                :label="t('notify.native.auditBadge')"
              />
              <UBadge
                v-if="(c.kind === 'smtp' && c.config.security === 'none') || (c.kind === 'syslog' && c.config.transport !== 'tls')"
                class="ms-1"
                variant="subtle"
                color="warning"
                :label="t('notify.plaintext')"
              />
              <div class="truncate text-xs text-muted">
                <code>{{ target(c) }}</code>
                · {{ t('notify.stats', c.stats) }}
                <template v-if="c.secret">
                  · {{ t('notify.secretHint', { hint: c.secret.hint }) }}
                </template>
              </div>
              <div
                v-if="c.last_error"
                class="text-xs text-error"
              >
                {{ t('notify.lastError', { error: c.last_error }) }}
              </div>
            </div>
            <div class="flex gap-1">
              <UButton
                size="xs"
                variant="soft"
                icon="i-lucide-send"
                :label="t('notify.test')"
                :loading="busy === `test:${c.id}`"
                data-testid="notify-test"
                @click="test(c)"
              />
              <UButton
                v-if="c.kind === 'webhook'"
                size="xs"
                variant="soft"
                color="neutral"
                :label="t('notify.rotate')"
                @click="ask('rotate', c)"
              />
              <UButton
                size="xs"
                variant="soft"
                :color="c.enabled ? 'warning' : 'primary'"
                :label="c.enabled ? t('notify.disable') : t('notify.enable')"
                @click="ask('toggle', c)"
              />
              <UButton
                size="xs"
                variant="soft"
                color="error"
                icon="i-lucide-trash-2"
                :aria-label="t('notify.delete')"
                @click="ask('delete', c)"
              />
            </div>
          </li>
        </ul>
      </UCard>

      <UCard v-if="channels.length">
        <template #header>
          <h2 class="font-semibold">
            {{ t('notify.subscriptions') }}
          </h2>
        </template>
        <div class="grid gap-3 md:grid-cols-2">
          <UFormField :label="t('notify.channel')">
            <USelect
              v-model="sub.channel_id"
              :items="channelItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('notify.project')">
            <USelect
              v-model="sub.project_id"
              :items="projectItems"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="t('notify.eventsLabel')"
            class="md:col-span-2"
          >
            <UCheckboxGroup
              v-model="sub.events"
              :items="eventItems"
              class="grid gap-1 sm:grid-cols-2"
            />
          </UFormField>
        </div>
        <div class="mt-3 flex justify-end">
          <UButton
            :label="t('notify.subscribe')"
            :loading="subscribing"
            :disabled="!sub.channel_id || !sub.events.length"
            data-testid="notify-subscribe"
            @click="subscribe"
          />
        </div>
        <ul class="mt-4 divide-y divide-default text-sm">
          <li
            v-for="s in subscriptions"
            :key="s.id"
            class="flex items-center justify-between gap-2 py-1.5"
          >
            <span>
              <span class="font-medium">{{ eventLabel(s.event) }}</span>
              · {{ s.channel_name }}
              · {{ s.project_name ?? t('notify.allProjects') }}
              <template v-if="s.username">· {{ t('notify.personalOf', { user: s.username }) }}</template>
            </span>
            <UButton
              size="xs"
              variant="ghost"
              color="error"
              icon="i-lucide-x"
              :loading="removing === s.id"
              :aria-label="t('notify.unsubscribe')"
              @click="unsubscribe(s)"
            />
          </li>
        </ul>
      </UCard>

      <UCard v-if="deliveries.length">
        <template #header>
          <h2 class="font-semibold">
            {{ t('notify.deliveries') }}
          </h2>
          <p class="text-sm text-muted">
            {{ t('notify.deliveriesHelp') }}
          </p>
        </template>
        <ul class="divide-y divide-default text-sm">
          <li
            v-for="d in deliveries"
            :key="d.id"
            class="flex flex-wrap items-center justify-between gap-2 py-1.5"
          >
            <span>
              {{ eventLabel(d.event) }} · {{ d.channel_name }}<template v-if="d.username"> · {{ d.username }}</template>
              <span class="text-xs text-muted"> · {{ fmt.date(d.sent_at ?? d.created_at) }}</span>
              <span
                v-if="d.error"
                class="block text-xs text-error"
              >{{ d.error }}</span>
            </span>
            <UBadge
              variant="subtle"
              :color="statusColor(d.status)"
              :label="t(`notify.status.${d.status}`, { n: d.attempts })"
            />
          </li>
        </ul>
      </UCard>
    </template>

    <UModal
      v-model:open="addOpen"
      :title="t('notify.add')"
      :dismissible="!saving"
    >
      <template #body>
        <div class="space-y-3">
          <UFormField :label="t('notify.kind')">
            <USelect
              v-model="form.kind"
              :items="kindItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('notify.name')">
            <UInput
              v-model="form.name"
              class="w-full"
            />
          </UFormField>
          <template v-if="form.kind === 'smtp'">
            <div class="grid grid-cols-3 gap-2">
              <UFormField
                :label="t('notify.host')"
                class="col-span-2"
              >
                <UInput
                  v-model="form.host"
                  placeholder="smtp.exemple.test"
                  class="w-full"
                />
              </UFormField>
              <UFormField :label="t('notify.port')">
                <UInputNumber
                  v-model="form.port"
                  :min="1"
                  :max="65535"
                />
              </UFormField>
            </div>
            <UFormField :label="t('notify.securityLabel')">
              <USelect
                v-model="form.security"
                :items="securityItems"
                class="w-full"
              />
            </UFormField>
            <template v-if="form.security === 'none'">
              <UAlert
                color="warning"
                variant="subtle"
                icon="i-lucide-triangle-alert"
                :title="t('notify.plaintextWarning')"
              />
              <UCheckbox
                v-model="form.allow_insecure"
                :label="t('notify.allowInsecure')"
              />
            </template>
            <UFormField :label="t('notify.from')">
              <UInput
                v-model="form.from"
                placeholder="scanoria@exemple.test"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('notify.to')"
              :help="t('notify.toHelp')"
            >
              <UInput
                v-model="form.to"
                placeholder="securite@exemple.test"
                class="w-full"
              />
            </UFormField>
            <div class="grid grid-cols-2 gap-2">
              <UFormField :label="t('notify.username')">
                <UInput
                  v-model="form.username"
                  autocomplete="off"
                  class="w-full"
                />
              </UFormField>
              <UFormField :label="t('notify.password')">
                <UInput
                  v-model="form.password"
                  type="password"
                  autocomplete="new-password"
                  class="w-full"
                />
              </UFormField>
            </div>
          </template>
          <UFormField
            v-else-if="form.kind === 'webhook'"
            :label="t('notify.url')"
            :help="t('notify.urlHelp')"
          >
            <UInput
              v-model="form.url"
              placeholder="https://hooks.exemple.test/scanoria"
              class="w-full"
            />
          </UFormField>
          <template v-else-if="form.kind === 'mattermost' || form.kind === 'teams'">
            <UFormField
              :label="t('notify.native.hookUrl')"
              :help="t('notify.native.hookUrlHelp')"
            >
              <UInput
                v-model="form.hook_url"
                type="password"
                autocomplete="off"
                :placeholder="form.kind === 'teams' ? 'https://teams.exemple.test/workflows/…' : 'https://chat.exemple.test/hooks/…'"
                class="w-full"
                data-testid="notify-hook-url"
              />
            </UFormField>
            <UFormField
              v-if="form.kind === 'mattermost'"
              :label="t('notify.native.mmChannel')"
              :help="t('notify.native.mmChannelHelp')"
            >
              <UInput
                v-model="form.mm_channel"
                placeholder="securite"
                class="w-full"
              />
            </UFormField>
            <UFormField
              v-else
              :label="t('notify.native.teamsFormat')"
            >
              <USelect
                v-model="form.teams_format"
                :items="teamsFormatItems"
                class="w-full"
              />
            </UFormField>
          </template>
          <template v-else-if="form.kind === 'matrix'">
            <UFormField :label="t('notify.native.homeserver')">
              <UInput
                v-model="form.homeserver"
                placeholder="https://matrix.exemple.test"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('notify.native.roomId')"
              :help="t('notify.native.roomIdHelp')"
            >
              <UInput
                v-model="form.room_id"
                placeholder="!salon:exemple.test"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('notify.native.matrixToken')"
              :help="t('notify.native.matrixTokenHelp')"
            >
              <UInput
                v-model="form.matrix_token"
                type="password"
                autocomplete="new-password"
                class="w-full"
              />
            </UFormField>
          </template>
          <template v-else-if="form.kind === 'syslog'">
            <div class="grid grid-cols-3 gap-2">
              <UFormField
                :label="t('notify.native.syslogHost')"
                class="col-span-2"
              >
                <UInput
                  v-model="form.sl_host"
                  placeholder="siem.exemple.test"
                  class="w-full"
                />
              </UFormField>
              <UFormField
                :label="t('notify.port')"
                :help="t('notify.native.portHelp')"
              >
                <UInputNumber
                  v-model="form.sl_port"
                  :min="1"
                  :max="65535"
                />
              </UFormField>
            </div>
            <UFormField :label="t('notify.native.transport')">
              <USelect
                v-model="form.sl_transport"
                :items="transportItems"
                class="w-full"
              />
            </UFormField>
            <template v-if="form.sl_transport !== 'tls'">
              <UAlert
                color="warning"
                variant="subtle"
                icon="i-lucide-triangle-alert"
                :title="t('notify.native.plaintextWarning')"
              />
              <UCheckbox
                v-model="form.sl_allow_insecure"
                :label="t('notify.native.allowInsecure')"
              />
            </template>
            <div class="grid grid-cols-2 gap-2">
              <UFormField :label="t('notify.native.facility')">
                <USelect
                  v-model="form.sl_facility"
                  :items="facilityItems"
                  class="w-full"
                />
              </UFormField>
              <UFormField :label="t('notify.native.severity')">
                <USelect
                  v-model="form.sl_severity"
                  :items="severityItems"
                  class="w-full"
                />
              </UFormField>
            </div>
            <UCheckbox
              v-model="form.sl_audit"
              :label="t('notify.native.audit')"
              :description="t('notify.native.auditHelp')"
            />
          </template>
          <UFormField
            v-if="hasCa"
            :label="t('notify.ca')"
            :help="t('notify.caHelp')"
          >
            <UTextarea
              v-model="form.ca_pem"
              :rows="3"
              class="w-full font-mono text-xs"
            />
          </UFormField>
          <UFormField :label="t('notify.locale')">
            <USelect
              v-model="form.locale"
              :items="localeItems"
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
            @click="addOpen = false"
          />
          <UButton
            :loading="saving"
            :disabled="!canSave"
            :label="t('common.save')"
            data-testid="notify-save"
            @click="save"
          />
        </div>
      </template>
    </UModal>

    <UModal
      :open="!!shownSecret"
      :title="t('notify.secretTitle')"
      @update:open="(v: boolean) => { if (!v) shownSecret = null }"
    >
      <template #body>
        <p class="mb-2 text-sm">
          {{ t('notify.secretBody') }}
        </p>
        <code
          class="block break-all rounded bg-elevated p-2 text-xs"
          data-testid="notify-secret"
        >{{ shownSecret }}</code>
      </template>
      <template #footer>
        <div class="flex w-full justify-end">
          <UButton
            :label="t('notify.secretDone')"
            @click="shownSecret = null"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="dialogOpen"
      :title="confirmTitle"
      :body="confirmBody"
      :color="dialogAction === 'delete' ? 'error' : 'warning'"
      :loading="busy?.startsWith('confirm:')"
      @confirm="runConfirm"
    />
  </PageShell>
</template>
