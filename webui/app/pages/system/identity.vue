<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Identité de la console (1.0, chantier A) : annuaires LDAP/AD (LDAPS seulement)
et fournisseurs OIDC. Un fournisseur s'active seulement après un essai de
connexion réussi de l'administrateur ; la correspondance groupes → rôles est
obligatoire (aucun rôle implicite) ; un compte local administrateur reste
toujours possible. Les secrets ne sont jamais relus : seuls leur présence et
leur indice s'affichent. Rattachement explicite d'une identité à un compte
existant. Administrateur.
-->

<script setup lang="ts">
const { t, te } = useI18n()
const fmt = useFormat()
useHead({ title: computed(() => t('identity.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()
const session = useSession()
const route = useRoute()
const router = useRouter()

type Kind = 'ldap' | 'oidc'
type Role = 'viewer' | 'operator' | 'admin'
interface GroupRole { group: string, role: Role }
interface Provider {
  id: string
  kind: Kind
  name: string
  config: Record<string, unknown>
  group_roles: GroupRole[]
  enabled: boolean
  last_error: string | null
  last_test_at: string | null
  updated_at: string
  secret: { present: boolean, hint: string | null }
  identities: number
}
interface Identity {
  id: string
  user_id: string
  username: string
  provider_id: string
  provider_name: string
  provider_kind: Kind
  subject: string
  last_login_at: string | null
}
interface Overview { providers: Provider[], identities: Identity[], redirect_uri: string | null, local_admins: number }
interface TestResult { ok: boolean, code?: string, detail?: string | null, redirect?: string, username?: string, display_name?: string | null, role?: string | null, groups?: string[], matched_groups?: string[] }
interface UserItem { id: string, username: string, auth_source: string }

const data = ref<Overview | null>(null)
const loading = ref(false)

function codeLabel(code: string | null | undefined): string {
  const c = (code ?? '').split(/[ :]/)[0]!
  return c && te(`identity.codes.${c}`) ? t(`identity.codes.${c}`) : t('identity.codes.E_IDP_RESPONSE')
}

function message(err: unknown): string {
  const d = (err as { data?: { data?: { code?: string, reason?: string } } })?.data?.data
  if (d?.code === 'E_IDP' && d.reason) return codeLabel(d.reason)
  return errorMessage(err)
}

async function load() {
  loading.value = true
  try {
    data.value = await api<Overview>('/api/system/identity')
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}

onMounted(async () => {
  if (!session.can('admin')) return
  await load()
  // Retour d'un essai OIDC : résultat affiché une fois, puis retiré de l'adresse.
  const tested = route.query.tested
  const result = route.query.result
  if (typeof tested === 'string' && typeof result === 'string') {
    const p = data.value?.providers.find(x => x.id === tested)
    toast.add(result === 'ok'
      ? { title: t('identity.test.okOidc', { name: p?.name ?? '' }), color: 'success' }
      : { title: t('identity.test.failed', { reason: codeLabel(result) }), color: 'error' })
    await router.replace({ query: {} })
  }
})

const roleItems = computed(() => (['viewer', 'operator', 'admin'] as const).map(r => ({ label: t(`roles.${r}`), value: r })))
const groupModeItems = computed(() => [{ label: t('identity.form.memberOf'), value: 'memberOf' as const }, { label: t('identity.form.groupSearch'), value: 'search' as const }])
const kindItems = computed(() => (['ldap', 'oidc'] as const).map(k => ({ label: t(`identity.kinds.${k}`), value: k })))

function testState(p: Provider): { label: string, color: 'success' | 'warning' | 'error' | 'neutral' } {
  if (p.enabled) return { label: t('identity.state.enabled'), color: 'success' }
  if (p.last_error) return { label: t('identity.state.failed'), color: 'error' }
  if (p.last_test_at) return { label: t('identity.state.tested'), color: 'warning' }
  return { label: t('identity.state.untested'), color: 'neutral' }
}

async function copyRedirect() {
  if (!data.value?.redirect_uri) return
  try {
    await navigator.clipboard.writeText(data.value.redirect_uri)
    toast.add({ title: t('identity.copied'), color: 'success' })
  }
  catch {
    toast.add({ title: t('identity.copyFailed'), color: 'warning' })
  }
}

// ---- Formulaire d'ajout ou de modification ----
const formOpen = ref(false)
const editing = ref<Provider | null>(null)
const emptyForm = () => ({
  kind: 'ldap' as Kind,
  name: '',
  secret: '',
  removeSecret: false,
  // LDAP
  url: '',
  bind_dn: '',
  user_base: '',
  user_filter: '',
  username_attribute: '',
  group_mode: 'memberOf' as 'memberOf' | 'search',
  group_base: '',
  group_filter: '',
  sync: true,
  // OIDC
  issuer: '',
  client_id: '',
  scopes: 'openid profile email',
  groups_claim: 'groups',
  username_claim: 'preferred_username',
  display_name: '',
  // Les deux
  ca: '',
  groups: [] as GroupRole[],
})
const form = reactive(emptyForm())
const saving = ref(false)

const nameValid = computed(() => /^[a-z0-9][a-z0-9-]{0,39}$/.test(form.name.trim()))
const groupsValid = computed(() => form.groups.every(g => g.group.trim().length > 0))
const issuerPlaceholder = 'https://idp.exemple.test/realms/entreprise'
const formIsLdap = computed(() => form.kind === 'ldap')
const formValid = computed(() => {
  if (!editing.value && !nameValid.value) return false
  if (!groupsValid.value) return false
  if (form.kind === 'ldap') {
    return /^ldaps:\/\/[^/\s@]+\/?$/i.test(form.url.trim()) && !!form.bind_dn.trim() && !!form.user_base.trim()
      && (form.group_mode === 'memberOf' || !!form.group_base.trim())
      && (!!editing.value?.secret.present || !!form.secret)
  }
  return /^https:\/\/\S+$/.test(form.issuer.trim()) && !!form.client_id.trim()
})

function str(v: unknown): string {
  return typeof v === 'string' ? v : ''
}

function openAdd() {
  editing.value = null
  Object.assign(form, emptyForm())
  formOpen.value = true
}

function openEdit(p: Provider) {
  editing.value = p
  const c = p.config
  Object.assign(form, emptyForm(), {
    kind: p.kind,
    name: p.name,
    url: str(c.url), bind_dn: str(c.bind_dn), user_base: str(c.user_base), user_filter: str(c.user_filter),
    username_attribute: str(c.username_attribute), group_mode: c.group_mode === 'search' ? 'search' : 'memberOf',
    group_base: str(c.group_base), group_filter: str(c.group_filter), sync: c.sync !== false,
    issuer: str(c.issuer), client_id: str(c.client_id),
    scopes: Array.isArray(c.scopes) ? (c.scopes as string[]).join(' ') : 'openid profile email',
    groups_claim: str(c.groups_claim) || 'groups', username_claim: str(c.username_claim) || 'preferred_username',
    display_name: str(c.display_name), ca: str(c.ca),
    groups: p.group_roles.map(g => ({ ...g })),
  })
  formOpen.value = true
}

function addGroup() {
  form.groups.push({ group: '', role: 'viewer' })
}

function removeGroup(i: number) {
  form.groups.splice(i, 1)
}

/** Configuration envoyée : champs vides omis (le serveur applique ses défauts). */
function buildConfig(): Record<string, unknown> {
  const opt = (k: string, v: string) => (v.trim() ? { [k]: v.trim() } : {})
  if (form.kind === 'ldap') {
    return {
      url: form.url.trim(), bind_dn: form.bind_dn.trim(), user_base: form.user_base.trim(),
      ...opt('user_filter', form.user_filter), ...opt('username_attribute', form.username_attribute),
      group_mode: form.group_mode, ...(form.group_mode === 'search' ? opt('group_base', form.group_base) : {}),
      ...opt('group_filter', form.group_filter), sync: form.sync, ...opt('ca', form.ca),
    }
  }
  return {
    issuer: form.issuer.trim(), client_id: form.client_id.trim(),
    scopes: form.scopes.split(/\s+/).filter(Boolean),
    ...opt('groups_claim', form.groups_claim), ...opt('username_claim', form.username_claim),
    ...opt('display_name', form.display_name), ...opt('ca', form.ca),
  }
}

async function save() {
  saving.value = true
  const group_roles = form.groups.map(g => ({ group: g.group.trim(), role: g.role }))
  try {
    if (editing.value) {
      const secret = form.removeSecret ? { secret: null } : form.secret ? { secret: form.secret } : {}
      const r = await api<{ retest: boolean, unlinked?: number }>(`/api/system/identity/providers/${editing.value.id}`, {
        method: 'PATCH', body: { config: buildConfig(), group_roles, ...secret },
      })
      if (r.retest) toast.add({ title: t('identity.retest'), color: 'warning' })
      if (r.unlinked) toast.add({ title: t('identity.unlinkedStale', { n: r.unlinked }), color: 'warning' })
    }
    else {
      await api('/api/system/identity/providers', {
        method: 'POST',
        body: { kind: form.kind, name: form.name.trim(), config: buildConfig(), group_roles, ...(form.secret ? { secret: form.secret } : {}) },
      })
    }
    form.secret = ''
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

// ---- Essai ----
const testOpen = ref(false)
const testTarget = ref<Provider | null>(null)
const testForm = ref({ username: '', password: '' })
const testing = ref(false)
const testResult = ref<TestResult | null>(null)

const testIsLdap = computed(() => testTarget.value?.kind === 'ldap')
const testReady = computed(() => !testIsLdap.value || (!!testForm.value.username.trim() && !!testForm.value.password))

function openTest(p: Provider) {
  testTarget.value = p
  testResult.value = null
  testForm.value = { username: '', password: '' }
  testOpen.value = true
}

async function runTest() {
  const p = testTarget.value
  if (!p) return
  testing.value = true
  try {
    const body = p.kind === 'ldap' ? { username: testForm.value.username.trim(), password: testForm.value.password } : {}
    const r = await api<TestResult>(`/api/system/identity/providers/${p.id}/test`, { method: 'POST', body })
    testForm.value.password = ''
    if (r.ok && r.redirect) {
      // OIDC : connexion réelle de l'administrateur chez le fournisseur ; le retour enregistre l'essai.
      window.location.assign(r.redirect)
      return
    }
    testResult.value = r
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    testing.value = false
  }
}

// ---- Activation, retrait ----
const target = ref<Provider | null>(null)
const toggleOpen = ref(false)
const deleteOpen = ref(false)
const busy = ref(false)

function askToggle(p: Provider) {
  target.value = p
  toggleOpen.value = true
}

function askDelete(p: Provider) {
  target.value = p
  deleteOpen.value = true
}

async function run(fn: () => Promise<unknown>, open: Ref<boolean>) {
  busy.value = true
  try {
    await fn()
    open.value = false
    await load()
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
  }
  finally {
    busy.value = false
  }
}

const toggle = () => run(() => api(`/api/system/identity/providers/${target.value!.id}/enable`, { method: 'POST', body: { enabled: !target.value!.enabled } }), toggleOpen)
const remove = () => run(() => api(`/api/system/identity/providers/${target.value!.id}`, { method: 'DELETE' }), deleteOpen)

// ---- Rattachement explicite ----
const linkOpen = ref(false)
const users = ref<UserItem[]>([])
const linkForm = ref({ user_id: '', provider_id: '', subject: '', username: '' })
const linkProvider = computed(() => data.value?.providers.find(p => p.id === linkForm.value.provider_id) ?? null)
const linkValid = computed(() => !!linkForm.value.user_id && !!linkProvider.value
  && (linkProvider.value.kind === 'ldap' ? (!!linkForm.value.username.trim() || !!linkForm.value.subject.trim()) : !!linkForm.value.subject.trim()))
const userItems = computed(() => users.value.map(u => ({ label: `${u.username} (${t(`identity.sources.${u.auth_source}`)})`, value: u.id })))
const providerItems = computed(() => (data.value?.providers ?? []).map(p => ({ label: `${p.name} (${t(`identity.kinds.${p.kind}`)})`, value: p.id })))
const linkConvertsLocal = computed(() => users.value.find(u => u.id === linkForm.value.user_id)?.auth_source === 'local')

async function openLink() {
  linkForm.value = { user_id: '', provider_id: '', subject: '', username: '' }
  try {
    users.value = (await api<{ items: UserItem[] }>('/api/users')).items
  }
  catch (err) {
    toast.add({ title: message(err), color: 'error' })
    return
  }
  linkOpen.value = true
}

async function link() {
  const p = linkProvider.value
  if (!p) return
  const ident = linkForm.value.subject.trim() ? { subject: linkForm.value.subject.trim() } : { username: linkForm.value.username.trim() }
  await run(() => api('/api/system/identity/identities', {
    method: 'POST', body: { user_id: Number(linkForm.value.user_id), provider_id: p.id, ...ident },
  }), linkOpen)
}

const unlinkTarget = ref<Identity | null>(null)
const unlinkOpen = ref(false)

function askUnlink(i: Identity) {
  unlinkTarget.value = i
  unlinkOpen.value = true
}

const unlink = () => run(() => api(`/api/system/identity/identities/${unlinkTarget.value!.id}`, { method: 'DELETE' }), unlinkOpen)
</script>

<template>
  <PageShell :title="t('identity.title')">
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
              {{ t('identity.help') }}
            </p>
            <UButton
              icon="i-lucide-plus"
              :label="t('identity.add')"
              data-testid="identity-add"
              @click="openAdd"
            />
          </div>
        </template>
        <div class="space-y-3 text-sm">
          <UAlert
            color="info"
            variant="subtle"
            icon="i-lucide-life-buoy"
            :title="t('identity.fallback', { n: data?.local_admins ?? 0 })"
            data-testid="identity-fallback"
          />
          <div
            v-if="data"
            class="flex flex-wrap items-center gap-2"
          >
            <span class="text-muted">{{ t('identity.redirectUri') }}</span>
            <code
              v-if="data.redirect_uri"
              class="break-all"
              data-testid="identity-redirect"
            >{{ data.redirect_uri }}</code>
            <span
              v-else
              class="text-warning"
            >{{ t('identity.noRedirect') }}</span>
            <UButton
              v-if="data.redirect_uri"
              size="xs"
              variant="ghost"
              icon="i-lucide-copy"
              :aria-label="t('identity.copy')"
              @click="copyRedirect"
            />
          </div>
        </div>
      </UCard>

      <UCard>
        <template #header>
          <h2 class="font-semibold">
            {{ t('identity.providers') }}
          </h2>
        </template>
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
        <p
          v-else-if="!data?.providers.length"
          class="text-sm text-muted"
          data-testid="identity-none"
        >
          {{ t('identity.none') }}
        </p>
        <ul
          v-else
          class="divide-y divide-default text-sm"
        >
          <li
            v-for="p in data.providers"
            :key="p.id"
            class="py-3"
            data-testid="identity-provider"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="min-w-0 space-y-1">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-medium">{{ p.name }}</span>
                  <UBadge
                    variant="subtle"
                    color="neutral"
                    :label="t(`identity.kinds.${p.kind}`)"
                  />
                  <UBadge
                    variant="subtle"
                    :color="testState(p).color"
                    :label="testState(p).label"
                  />
                </div>
                <p class="text-muted break-all">
                  {{ p.kind === 'ldap' ? p.config.url : p.config.issuer }}
                  · {{ t('identity.mappings', { n: p.group_roles.length }) }}
                  · {{ t('identity.accounts', { n: p.identities }) }}
                  <template v-if="p.secret.present">
                    · {{ t('identity.secretHint') }}
                  </template>
                </p>
                <p
                  v-if="p.last_test_at"
                  class="text-muted"
                >
                  {{ t('identity.lastTest', { at: fmt.date(p.last_test_at) }) }}
                </p>
                <p
                  v-if="p.last_error"
                  class="text-error"
                >
                  {{ codeLabel(p.last_error) }}
                </p>
                <p
                  v-if="!p.group_roles.length"
                  class="text-warning"
                >
                  {{ t('identity.noMappings') }}
                </p>
              </div>
              <div class="flex flex-wrap gap-1">
                <UButton
                  size="sm"
                  variant="soft"
                  icon="i-lucide-plug-zap"
                  :label="t('identity.test.action')"
                  data-testid="identity-test"
                  @click="openTest(p)"
                />
                <UButton
                  size="sm"
                  variant="soft"
                  :color="p.enabled ? 'warning' : 'primary'"
                  :icon="p.enabled ? 'i-lucide-pause' : 'i-lucide-play'"
                  :label="p.enabled ? t('identity.disable') : t('identity.enable')"
                  :disabled="!p.enabled && !p.last_test_at"
                  data-testid="identity-toggle"
                  @click="askToggle(p)"
                />
                <UButton
                  size="sm"
                  variant="ghost"
                  icon="i-lucide-pencil"
                  :aria-label="t('identity.edit')"
                  @click="openEdit(p)"
                />
                <UButton
                  size="sm"
                  variant="ghost"
                  color="error"
                  icon="i-lucide-trash-2"
                  :aria-label="t('identity.remove')"
                  @click="askDelete(p)"
                />
              </div>
            </div>
          </li>
        </ul>
      </UCard>

      <UCard>
        <template #header>
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 class="font-semibold">
                {{ t('identity.identities') }}
              </h2>
              <p class="text-sm text-muted">
                {{ t('identity.identitiesHelp') }}
              </p>
            </div>
            <UButton
              variant="soft"
              icon="i-lucide-link"
              :label="t('identity.link.action')"
              :disabled="!data?.providers.length"
              data-testid="identity-link"
              @click="openLink"
            />
          </div>
        </template>
        <p
          v-if="!data?.identities.length"
          class="text-sm text-muted"
        >
          {{ t('identity.noIdentities') }}
        </p>
        <ul
          v-else
          class="divide-y divide-default text-sm"
        >
          <li
            v-for="i in data.identities"
            :key="i.id"
            class="flex flex-wrap items-center justify-between gap-2 py-2"
          >
            <div class="min-w-0">
              <span class="font-medium">{{ i.username }}</span>
              <span class="text-muted"> · {{ i.provider_name }} · </span>
              <code class="break-all text-xs">{{ i.subject }}</code>
              <span
                v-if="i.last_login_at"
                class="text-muted"
              > · {{ t('identity.lastLogin', { at: fmt.date(i.last_login_at) }) }}</span>
            </div>
            <UButton
              size="xs"
              variant="ghost"
              color="error"
              icon="i-lucide-unlink"
              :aria-label="t('identity.unlink.action')"
              @click="askUnlink(i)"
            />
          </li>
        </ul>
      </UCard>
    </template>

    <!-- Ajout ou modification -->
    <UModal
      v-model:open="formOpen"
      :title="editing ? t('identity.form.editTitle', { name: editing.name }) : t('identity.form.addTitle')"
      :dismissible="!saving"
    >
      <template #body>
        <div class="space-y-3">
          <template v-if="!editing">
            <UFormField :label="t('identity.form.kind')">
              <USelect
                v-model="form.kind"
                :items="kindItems"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('identity.form.name')"
              :help="t('identity.form.nameHelp')"
            >
              <UInput
                v-model="form.name"
                class="w-full"
                data-testid="identity-name"
              />
            </UFormField>
          </template>
          <template v-if="formIsLdap">
            <UFormField
              :label="t('identity.form.url')"
              :help="t('identity.form.urlHelp')"
            >
              <UInput
                v-model="form.url"
                placeholder="ldaps://annuaire.exemple.test"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('identity.form.bindDn')">
              <UInput
                v-model="form.bind_dn"
                placeholder="cn=scanoria,ou=services,dc=exemple,dc=test"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('identity.form.bindPassword')"
              :help="editing?.secret.present ? t('identity.form.secretKeep') : undefined"
            >
              <UInput
                v-model="form.secret"
                type="password"
                autocomplete="new-password"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('identity.form.userBase')">
              <UInput
                v-model="form.user_base"
                placeholder="ou=personnes,dc=exemple,dc=test"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('identity.form.userFilter')"
              :help="t('identity.form.userFilterHelp')"
            >
              <UInput
                v-model="form.user_filter"
                class="w-full font-mono"
              />
            </UFormField>
            <UFormField
              :label="t('identity.form.usernameAttribute')"
              :help="t('identity.form.usernameAttributeHelp')"
            >
              <UInput
                v-model="form.username_attribute"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('identity.form.groupMode')">
              <USelect
                v-model="form.group_mode"
                :items="groupModeItems"
                class="w-full"
              />
            </UFormField>
            <template v-if="form.group_mode === 'search'">
              <UFormField :label="t('identity.form.groupBase')">
                <UInput
                  v-model="form.group_base"
                  placeholder="ou=groupes,dc=exemple,dc=test"
                  class="w-full"
                />
              </UFormField>
              <UFormField
                :label="t('identity.form.groupFilter')"
                :help="t('identity.form.groupFilterHelp')"
              >
                <UInput
                  v-model="form.group_filter"
                  class="w-full font-mono"
                />
              </UFormField>
            </template>
            <UCheckbox
              :model-value="form.sync"
              :label="t('identity.form.sync')"
              @update:model-value="form.sync = $event === true"
            />
          </template>
          <template v-if="!formIsLdap">
            <UFormField
              :label="t('identity.form.issuer')"
              :help="t('identity.form.issuerHelp')"
            >
              <UInput
                v-model="form.issuer"
                :placeholder="issuerPlaceholder"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('identity.form.clientId')">
              <UInput
                v-model="form.client_id"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('identity.form.clientSecret')"
              :help="editing?.secret.present ? t('identity.form.secretKeep') : t('identity.form.clientSecretHelp')"
            >
              <UInput
                v-model="form.secret"
                type="password"
                autocomplete="new-password"
                class="w-full"
                :disabled="form.removeSecret"
              />
            </UFormField>
            <UCheckbox
              v-if="editing?.secret.present"
              :model-value="form.removeSecret"
              :label="t('identity.form.removeSecret')"
              @update:model-value="form.removeSecret = $event === true"
            />
            <UFormField :label="t('identity.form.scopes')">
              <UInput
                v-model="form.scopes"
                class="w-full"
              />
            </UFormField>
            <UFormField
              :label="t('identity.form.groupsClaim')"
              :help="t('identity.form.groupsClaimHelp')"
            >
              <UInput
                v-model="form.groups_claim"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('identity.form.usernameClaim')">
              <UInput
                v-model="form.username_claim"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('identity.form.displayName')">
              <UInput
                v-model="form.display_name"
                class="w-full"
              />
            </UFormField>
          </template>
          <UFormField
            :label="t('identity.form.ca')"
            :help="t('identity.form.caHelp')"
          >
            <UTextarea
              v-model="form.ca"
              :rows="3"
              class="w-full font-mono text-xs"
            />
          </UFormField>

          <div class="space-y-2">
            <div class="flex items-center justify-between">
              <span class="text-sm font-medium">{{ t('identity.form.groups') }}</span>
              <UButton
                size="xs"
                variant="soft"
                icon="i-lucide-plus"
                :label="t('identity.form.addGroup')"
                @click="addGroup"
              />
            </div>
            <p class="text-xs text-muted">
              {{ t('identity.form.groupsHelp') }}
            </p>
            <div
              v-for="(g, i) in form.groups"
              :key="i"
              class="flex items-center gap-2"
            >
              <UInput
                v-model="g.group"
                :placeholder="t('identity.form.groupPlaceholder')"
                class="flex-1"
              />
              <USelect
                v-model="g.role"
                :items="roleItems"
                class="w-40"
              />
              <UButton
                size="xs"
                variant="ghost"
                color="error"
                icon="i-lucide-x"
                :aria-label="t('identity.form.removeGroup')"
                @click="removeGroup(i)"
              />
            </div>
          </div>
          <UAlert
            v-if="editing?.enabled"
            color="warning"
            variant="subtle"
            :title="t('identity.form.disablesOnChange')"
          />
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            variant="ghost"
            :label="t('common.cancel')"
            :disabled="saving"
            @click="formOpen = false"
          />
          <UButton
            :label="t('common.save')"
            :loading="saving"
            :disabled="!formValid"
            data-testid="identity-save"
            @click="save"
          />
        </div>
      </template>
    </UModal>

    <!-- Essai -->
    <UModal
      v-model:open="testOpen"
      :title="t('identity.test.title', { name: testTarget?.name ?? '' })"
      :dismissible="!testing"
    >
      <template #body>
        <div class="space-y-3 text-sm">
          <p class="text-muted">
            {{ testTarget?.kind === 'ldap' ? t('identity.test.ldapHelp') : t('identity.test.oidcHelp') }}
          </p>
          <template v-if="testIsLdap">
            <UFormField :label="t('login.username')">
              <UInput
                v-model="testForm.username"
                autocomplete="off"
                class="w-full"
              />
            </UFormField>
            <UFormField :label="t('login.password')">
              <UInput
                v-model="testForm.password"
                type="password"
                autocomplete="off"
                class="w-full"
              />
            </UFormField>
          </template>
          <UAlert
            v-if="testResult"
            :color="testResult.ok ? 'success' : 'error'"
            variant="subtle"
            :title="testResult.ok ? t('identity.test.ok', { user: testResult.username ?? '', role: t(`roles.${testResult.role ?? 'viewer'}`) }) : t('identity.test.failed', { reason: codeLabel(testResult.code) })"
            data-testid="identity-test-result"
          >
            <template
              v-if="testResult.groups?.length"
              #description
            >
              {{ t('identity.test.groups', { groups: (testResult.matched_groups?.length ? testResult.matched_groups : testResult.groups).join(', ') }) }}
            </template>
          </UAlert>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            variant="ghost"
            :label="t('common.close')"
            :disabled="testing"
            @click="testOpen = false"
          />
          <UButton
            :label="testTarget?.kind === 'oidc' ? t('identity.test.goOidc') : t('identity.test.run')"
            :loading="testing"
            :disabled="!testReady"
            data-testid="identity-test-run"
            @click="runTest"
          />
        </div>
      </template>
    </UModal>

    <ConfirmModal
      v-model:open="toggleOpen"
      :title="target?.enabled ? t('identity.confirmDisable', { name: target?.name ?? '' }) : t('identity.confirmEnable', { name: target?.name ?? '' })"
      :body="target?.enabled ? t('identity.confirmDisableBody') : t('identity.confirmEnableBody')"
      :color="target?.enabled ? 'warning' : 'primary'"
      :loading="busy"
      @confirm="toggle"
    />
    <ConfirmModal
      v-model:open="deleteOpen"
      :title="t('identity.confirmDelete', { name: target?.name ?? '' })"
      :body="t('identity.confirmDeleteBody', { n: target?.identities ?? 0 })"
      color="error"
      :ack="t('identity.confirmDeleteAck')"
      :loading="busy"
      @confirm="remove"
    />
    <ConfirmModal
      v-model:open="unlinkOpen"
      :title="t('identity.unlink.title', { user: unlinkTarget?.username ?? '' })"
      :body="t('identity.unlink.body')"
      color="warning"
      :loading="busy"
      @confirm="unlink"
    />

    <!-- Rattachement -->
    <UModal
      v-model:open="linkOpen"
      :title="t('identity.link.title')"
      :dismissible="!busy"
    >
      <template #body>
        <div class="space-y-3 text-sm">
          <p class="text-muted">
            {{ t('identity.link.help') }}
          </p>
          <UFormField :label="t('identity.link.user')">
            <USelect
              v-model="linkForm.user_id"
              :items="userItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('identity.link.provider')">
            <USelect
              v-model="linkForm.provider_id"
              :items="providerItems"
              class="w-full"
            />
          </UFormField>
          <UFormField
            v-if="linkProvider?.kind === 'ldap'"
            :label="t('identity.link.username')"
            :help="t('identity.link.usernameHelp')"
          >
            <UInput
              v-model="linkForm.username"
              class="w-full"
            />
          </UFormField>
          <UFormField
            :label="t('identity.link.subject')"
            :help="t('identity.link.subjectHelp')"
          >
            <UInput
              v-model="linkForm.subject"
              class="w-full font-mono"
            />
          </UFormField>
          <UAlert
            v-if="linkConvertsLocal"
            color="warning"
            variant="subtle"
            :title="t('identity.link.convertsLocal')"
          />
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            variant="ghost"
            :label="t('common.cancel')"
            :disabled="busy"
            @click="linkOpen = false"
          />
          <UButton
            :label="t('identity.link.confirm')"
            :loading="busy"
            :disabled="!linkValid"
            @click="link"
          />
        </div>
      </template>
    </UModal>
  </PageShell>
</template>
