<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

0.10 (chantier A, § 6.5) : déclaration d'une cible DAST autorisée, dans une
modale de la console. Propriétaire et attestation d'autorisation
obligatoires ; une cible naît toujours en mode passif. Une URL en clair
(http) affiche un avertissement. L'authentification (en-tête ou cookie) est
envoyée une fois, puis le champ est vidé : elle n'est jamais relue.
Réutilisée par la cartographie de la surface d'attaque (I22, prefill).
-->

<script setup lang="ts">
import { dastUrlInsecure, parseDastUrl, type DastTarget } from '#shared/dast'

const props = withDefaults(defineProps<{
  prefill?: { name?: string, url?: string, projectId?: string, llmApp?: boolean }
  createdVia?: 'manual' | 'surface'
}>(), {
  prefill: () => ({}),
  createdVia: 'manual',
})
const emit = defineEmits<{ created: [target: DastTarget] }>()
const open = defineModel<boolean>('open', { default: false })

const { t, te } = useI18n()
const toast = useToast()
const { api, errorMessage } = useApi()

const NO_PROJECT = 'none'
const projects = ref<{ id: string, name: string }[]>([])
const form = reactive({
  name: '', url: '', owner: '', attestation: '', kind: 'permanent' as 'permanent' | 'ephemeral', expires: '',
  project: NO_PROJECT, llm: false, authHeader: '', authValue: '',
})
const submitting = ref(false)
const formError = ref('')

watch(open, async (value) => {
  if (!value) return
  Object.assign(form, {
    name: props.prefill.name ?? '', url: props.prefill.url ?? '', owner: '', attestation: '', kind: 'permanent', expires: '',
    project: props.prefill.projectId ?? NO_PROJECT, llm: props.prefill.llmApp ?? false, authHeader: '', authValue: '',
  })
  formError.value = ''
  try {
    projects.value = (await api<{ items: { id: string, name: string }[] }>('/api/projects')).items
  }
  catch {
    projects.value = []
  }
}, { immediate: true })

const projectItems = computed(() => [
  { label: t('dast.form.noProject'), value: NO_PROJECT },
  ...projects.value.map(p => ({ label: p.name, value: p.id })),
])
const kindItems = computed(() => [
  { label: t('dast.kinds.permanent'), value: 'permanent' },
  { label: t('dast.kinds.ephemeral'), value: 'ephemeral' },
])
const urlValid = computed(() => !form.url || parseDastUrl(form.url) !== null)
const insecure = computed(() => !!form.url && urlValid.value && dastUrlInsecure(form.url))
const authPartial = computed(() => !!form.authHeader !== !!form.authValue)
const canSubmit = computed(() => /^[a-z0-9][a-z0-9-]{0,39}$/.test(form.name) && !!form.url && urlValid.value
  && form.owner.trim().length > 0 && form.attestation.trim().length >= 10
  && (form.kind === 'permanent' || !!form.expires) && !authPartial.value && !submitting.value)

function message(err: unknown): string {
  const reason = (err as { data?: { data?: { reason?: unknown } } })?.data?.data?.reason
  if (typeof reason === 'string' && te(`dast.reasons.${reason}`)) return t(`dast.reasons.${reason}`)
  return errorMessage(err)
}

async function submit() {
  submitting.value = true
  formError.value = ''
  const body: Record<string, unknown> = {
    name: form.name, url: form.url, owner: form.owner.trim(), attestation: form.attestation.trim(), kind: form.kind,
    llm_app: form.llm, created_via: props.createdVia,
  }
  if (form.kind === 'ephemeral') body.expires_at = new Date(form.expires).toISOString()
  if (form.project !== NO_PROJECT) body.project_id = form.project
  if (form.authHeader && form.authValue) body.auth = { header: form.authHeader, value: form.authValue }
  // La valeur ne reste pas dans le formulaire, même si l'envoi échoue.
  form.authValue = ''
  try {
    const out = await api<{ target: DastTarget, request_id: string }>('/api/dast/targets', { method: 'POST', body })
    toast.add({ title: t('dast.created', { name: out.target.name }), color: 'success', icon: 'i-lucide-circle-check' })
    open.value = false
    emit('created', out.target)
  }
  catch (err) {
    formError.value = message(err)
  }
  finally {
    submitting.value = false
  }
}
</script>

<template>
  <UModal
    v-model:open="open"
    :title="t('dast.form.title')"
    :dismissible="!submitting"
  >
    <template #body>
      <form
        id="dast-target-form"
        class="grid gap-3"
        data-dast-form
        @submit.prevent="submit"
      >
        <p class="text-sm text-muted">
          {{ t('dast.form.help') }}
        </p>
        <UFormField
          :label="t('dast.form.name')"
          :help="t('dast.form.nameHelp')"
          required
        >
          <UInput
            v-model="form.name"
            class="w-full"
            autocomplete="off"
            placeholder="recette-boutique"
            data-dast-name
          />
        </UFormField>
        <UFormField
          :label="t('dast.form.url')"
          :error="urlValid ? undefined : t('dast.form.urlInvalid')"
          required
        >
          <UInput
            v-model="form.url"
            class="w-full"
            autocomplete="off"
            placeholder="https://recette.exemple.test/"
            data-dast-url
          />
        </UFormField>
        <UAlert
          v-if="insecure"
          color="warning"
          variant="subtle"
          icon="i-lucide-triangle-alert"
          :title="t('dast.form.insecure')"
          data-dast-insecure
        />
        <UFormField
          :label="t('dast.form.owner')"
          required
        >
          <UInput
            v-model="form.owner"
            class="w-full"
            autocomplete="off"
            data-dast-owner
          />
        </UFormField>
        <UFormField
          :label="t('dast.form.attestation')"
          :help="t('dast.form.attestationHelp')"
          required
        >
          <UTextarea
            v-model="form.attestation"
            class="w-full"
            :rows="3"
            data-dast-attestation
          />
        </UFormField>
        <div class="grid gap-3 sm:grid-cols-2">
          <UFormField :label="t('dast.form.kind')">
            <USelect
              v-model="form.kind"
              :items="kindItems"
              class="w-full"
            />
          </UFormField>
          <UFormField
            v-if="form.kind === 'ephemeral'"
            :label="t('dast.form.expires')"
            :help="t('dast.form.expiresHelp')"
            required
          >
            <UInput
              v-model="form.expires"
              type="datetime-local"
              class="w-full"
            />
          </UFormField>
        </div>
        <UFormField :label="t('dast.form.project')">
          <USelect
            v-model="form.project"
            :items="projectItems"
            class="w-full"
          />
        </UFormField>
        <UCheckbox
          v-model="form.llm"
          :label="t('dast.form.llm')"
        />
        <div class="grid gap-3 sm:grid-cols-2">
          <UFormField
            :label="t('dast.form.authHeader')"
            :help="t('dast.form.authHelp')"
          >
            <UInput
              v-model="form.authHeader"
              class="w-full"
              autocomplete="off"
              placeholder="Cookie"
            />
          </UFormField>
          <UFormField :label="t('dast.form.authValue')">
            <UInput
              v-model="form.authValue"
              class="w-full"
              type="password"
              autocomplete="off"
            />
          </UFormField>
        </div>
        <p class="text-xs text-muted">
          {{ t('dast.form.passiveNote') }}
        </p>
        <p
          v-if="formError"
          class="text-sm text-error"
          role="alert"
          data-dast-form-error
        >
          {{ formError }}
        </p>
      </form>
    </template>
    <template #footer>
      <div class="flex w-full justify-end gap-2">
        <UButton
          color="neutral"
          variant="ghost"
          :disabled="submitting"
          :label="t('common.cancel')"
          @click="open = false"
        />
        <UButton
          type="submit"
          form="dast-target-form"
          icon="i-lucide-plus"
          :loading="submitting"
          :disabled="!canSubmit"
          :label="t('dast.form.submit')"
          data-dast-submit
        />
      </div>
    </template>
  </UModal>
</template>
