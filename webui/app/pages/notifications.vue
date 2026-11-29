<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Mes notifications (F10, 0.9 chantier A) : chaque utilisateur s'abonne
lui-même, par courriel (adresse de son compte), aux événements que son rôle
lui permet de voir, pour un projet ou pour tous.
-->

<script setup lang="ts">
const { t, te } = useI18n()
useHead({ title: computed(() => t('notify.mine.title')) })
const { api, errorMessage } = useApi()
const toast = useToast()

interface Subscription { id: string, event: string, project_id: string | null, project_name: string | null }
interface Me { channel: { id: string, name: string } | null, email: string | null, events: string[], subscriptions: Subscription[] }
const me = ref<Me | null>(null)
const projects = ref<{ id: string, name: string }[]>([])
const loading = ref(false)
const eventKey = (e: string) => e.replace(/[.-]/g, '_')
const eventLabel = (e: string) => (te(`notify.events.${eventKey(e)}`) ? t(`notify.events.${eventKey(e)}`) : e)

async function load() {
  loading.value = true
  try {
    const [m, p] = await Promise.all([api<Me>('/api/notifications/me'), api<{ items: { id: string, name: string }[] }>('/api/projects')])
    me.value = m
    projects.value = p.items
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    loading.value = false
  }
}
onMounted(() => void load())

const form = reactive({ project_id: 'all', events: [] as string[] })
const projectItems = computed(() => [{ label: t('notify.allProjects'), value: 'all' }, ...projects.value.map(p => ({ label: p.name, value: p.id }))])
const eventItems = computed(() => (me.value?.events ?? []).map(e => ({ label: eventLabel(e), value: e })))
const saving = ref(false)
async function subscribe() {
  saving.value = true
  try {
    await api('/api/notifications/me', { method: 'POST', body: { events: form.events, project_id: form.project_id === 'all' ? null : form.project_id } })
    form.events = []
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    saving.value = false
  }
}
const removing = ref<string | null>(null)
async function remove(s: Subscription) {
  removing.value = s.id
  try {
    await api(`/api/notifications/subscriptions/${s.id}`, { method: 'DELETE' })
    await load()
  }
  catch (err) {
    toast.add({ title: errorMessage(err), color: 'error' })
  }
  finally {
    removing.value = null
  }
}
</script>

<template>
  <PageShell :title="t('notify.mine.title')">
    <div
      v-if="loading && !me"
      class="flex items-center gap-2 text-sm text-muted"
    >
      <UIcon
        name="i-lucide-loader-circle"
        class="animate-spin"
      />
      {{ t('app.loading') }}
    </div>
    <template v-else-if="me">
      <UAlert
        v-if="!me.channel"
        color="neutral"
        variant="subtle"
        :title="t('notify.mine.noChannel')"
      />
      <UAlert
        v-else-if="!me.email"
        color="warning"
        variant="subtle"
        :title="t('notify.mine.noEmail')"
      />
      <UCard v-else>
        <template #header>
          <p class="text-sm text-muted">
            {{ t('notify.mine.help', { email: me.email }) }}
          </p>
        </template>
        <div class="space-y-3">
          <UFormField :label="t('notify.project')">
            <USelect
              v-model="form.project_id"
              :items="projectItems"
              class="w-full"
            />
          </UFormField>
          <UFormField :label="t('notify.eventsLabel')">
            <UCheckboxGroup
              v-model="form.events"
              :items="eventItems"
              class="grid gap-1 sm:grid-cols-2"
            />
          </UFormField>
          <div class="flex justify-end">
            <UButton
              :label="t('notify.subscribe')"
              :loading="saving"
              :disabled="!form.events.length"
              data-testid="notify-me-subscribe"
              @click="subscribe"
            />
          </div>
        </div>
      </UCard>
      <UCard v-if="me.subscriptions.length">
        <template #header>
          <h2 class="font-semibold">
            {{ t('notify.mine.current') }}
          </h2>
        </template>
        <ul class="divide-y divide-default text-sm">
          <li
            v-for="s in me.subscriptions"
            :key="s.id"
            class="flex items-center justify-between py-1.5"
            data-testid="notify-me-subscription"
          >
            <span>{{ eventLabel(s.event) }} · {{ s.project_name ?? t('notify.allProjects') }}</span>
            <UButton
              size="xs"
              variant="ghost"
              color="error"
              icon="i-lucide-x"
              :loading="removing === s.id"
              :aria-label="t('notify.unsubscribe')"
              @click="remove(s)"
            />
          </li>
        </ul>
      </UCard>
    </template>
  </PageShell>
</template>
