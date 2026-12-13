<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

<script setup lang="ts">
import type { FormSubmitEvent } from '@nuxt/ui'
import { loginSchema } from '#shared/schemas'

definePageMeta({ layout: 'auth', public: true })

const { t } = useI18n()
useHead({ title: computed(() => t('login.title')) })

const session = useSession()
const { api, errorMessage } = useApi()
const route = useRoute()

const form = reactive({ username: '', password: '' })
const loading = ref(false)
const error = ref('')

const { data: about } = await useFetch<{ version: string, license: string, source_url: string | null }>('/api/about')

// 1.0 (A) : fournisseurs OIDC actifs (un bouton chacun) ; l'identifiant d'annuaire passe par le formulaire.
const { data: providers } = await useFetch<{ ldap: boolean, oidc: { id: string, name: string, label: string }[] }>('/api/auth/providers', { default: () => ({ ldap: false, oidc: [] }) })
const ssoLoading = ref<string | null>(null)

function nextPath(raw: unknown): string {
  return typeof raw === 'string' && raw.startsWith('/') && !raw.startsWith('//') && !raw.startsWith('/\\') ? raw : '/'
}

function startSso(id: string) {
  ssoLoading.value = id
  const next = nextPath(route.query.next)
  window.location.assign(`/api/auth/oidc/${encodeURIComponent(id)}/start?next=${encodeURIComponent(next)}`)
}

// Retour du fournisseur OIDC : la session est relue ici (le cookie SameSite=Strict
// n'accompagne pas une navigation venue d'un autre site), puis direction `next`.
onMounted(async () => {
  const sso = route.query.sso
  if (sso === 'ok') {
    await session.refresh()
    if (session.state.value.user) await navigateTo(nextPath(route.query.next))
    else error.value = t('login.ssoError')
  }
  else if (sso === 'denied') error.value = t('login.ssoDenied')
  else if (sso === 'error') error.value = t('login.ssoError')
})

async function onSubmit(event: FormSubmitEvent<{ username: string, password: string }>) {
  loading.value = true
  error.value = ''
  try {
    await api('/api/auth/login', { method: 'POST', body: event.data })
    await session.refresh()
    await navigateTo(nextPath(route.query.next))
  }
  catch (err) {
    error.value = errorMessage(err)
    form.password = ''
  }
  finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="w-full max-w-sm space-y-4">
    <div class="flex items-center justify-between">
      <div class="flex items-center gap-2 text-lg font-semibold">
        <UIcon
          name="i-lucide-scan-search"
          class="size-7 text-primary"
        />
        {{ t('app.name') }}
      </div>
      <LocaleSwitch />
    </div>
    <UCard>
      <template #header>
        <h1 class="text-xl font-semibold">
          {{ t('login.title') }}
        </h1>
        <p class="text-sm text-muted">
          {{ t('login.subtitle') }}
        </p>
      </template>
      <UForm
        :schema="loginSchema"
        :state="form"
        class="space-y-4"
        @submit="onSubmit"
      >
        <UFormField
          :label="t('login.username')"
          name="username"
        >
          <UInput
            v-model="form.username"
            type="text"
            autocomplete="username"
            autofocus
            class="w-full"
          />
        </UFormField>
        <UFormField
          :label="t('login.password')"
          name="password"
        >
          <UInput
            v-model="form.password"
            type="password"
            autocomplete="current-password"
            class="w-full"
          />
        </UFormField>
        <UAlert
          v-if="error"
          color="error"
          variant="subtle"
          icon="i-lucide-circle-x"
          :title="error"
        />
        <UButton
          type="submit"
          block
          :loading="loading"
          :label="t('login.submit')"
        />
        <p
          v-if="providers?.ldap"
          class="text-xs text-muted"
          data-testid="login-ldap-hint"
        >
          {{ t('login.ldapHint') }}
        </p>
      </UForm>
      <div
        v-if="providers?.oidc.length"
        class="mt-4 space-y-2 border-t border-default pt-4"
      >
        <UButton
          v-for="p in providers.oidc"
          :key="p.id"
          block
          variant="outline"
          icon="i-lucide-key-round"
          :loading="ssoLoading === p.id"
          :disabled="!!ssoLoading"
          :label="t('login.ssoWith', { name: p.label })"
          data-testid="login-sso"
          @click="startSso(p.id)"
        />
      </div>
    </UCard>
    <p class="text-center text-xs text-muted">
      Scanoria {{ about?.version }} · {{ about?.license }} ·
      <a
        v-if="about?.source_url"
        :href="about.source_url"
        class="underline"
        rel="noopener noreferrer"
        target="_blank"
      >{{ t('about.sourceTitle') }}</a>
      <!-- Page servie par la console React (shared/ui-routes.ts) : chargement complet. -->
      <a
        v-else
        href="/system/about"
        class="underline"
      >{{ t('nav.about') }}</a>
    </p>
  </div>
</template>
