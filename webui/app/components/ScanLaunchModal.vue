<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Lancement d'une analyse à la demande depuis la page d'un projet (operator).
Défauts déduits : branche par défaut du dépôt (ou première branche suivie)
et profil du projet ; l'utilisateur peut les changer. Une archive téléversée
n'a pas de référence Git. Dépose POST /api/projects/:id/scans puis ouvre
l'analyse. 1.1.40 : quand le profil couvre le DAST, la section ScanLaunchDast
fait choisir la cible et le mode, et demande ce qui manque à chaque module ;
un mode actif pas encore confirmé sur la cible est confirmé juste avant.
-->

<script setup lang="ts">
import type { DastLaunchChoice } from './ScanLaunchDast.vue'

const props = defineProps<{
  projectId: string
  isArchive: boolean
  defaultRef: string
  branches: string[]
  profiles: string[]
  defaultProfile: string
}>()
const open = defineModel<boolean>('open', { default: false })
const { t } = useI18n()
const { api, errorMessage } = useApi()
const toast = useToast()

const form = reactive({ ref: '', profile: '' })
const noDast = (): DastLaunchChoice => ({ targetId: null, targetName: null, targetUrl: null, mode: 'passive', needsConfirm: false, resolved: false, covers: false, loading: false })
const dast = ref<DastLaunchChoice>(noDast())
const submitting = ref(false)
const failed = ref('')
watch(open, (o) => {
  if (!o) return
  form.ref = props.defaultRef
  form.profile = props.defaultProfile
  dast.value = noDast()
  failed.value = ''
}, { immediate: true })

const profileItems = computed(() => props.profiles.map(p => ({ label: p, value: p })))
const otherBranches = computed(() => props.branches.filter(b => b !== form.ref.trim()).slice(0, 8))
const canSubmit = computed(() => !submitting.value && (props.isArchive || form.ref.trim().length > 0)
  && !dast.value.loading
  && !(dast.value.covers && dast.value.targetId && dast.value.mode === 'active' && !dast.value.resolved))
// Mode actif pas encore confirmé sur la cible : modale de confirmation, puis lancement.
const confirmOpen = ref(false)
function launch() {
  if (!canSubmit.value) return
  const d = dast.value
  if (d.covers && d.targetId && d.mode === 'active' && d.needsConfirm) {
    confirmOpen.value = true
    return
  }
  void submit()
}

async function submit() {
  confirmOpen.value = false
  if (!canSubmit.value) return
  submitting.value = true
  failed.value = ''
  try {
    const d = dast.value
    const withDast = d.covers && !!d.targetId
    if (withDast && d.mode === 'active' && d.needsConfirm) {
      // Confirmée par la modale : la cible passe en mode actif (tracé dans l'audit), puis l'analyse part.
      await api(`/api/dast/targets/${encodeURIComponent(d.targetId!)}/active`, { method: 'POST', body: { confirm: true, url: d.targetUrl } })
    }
    const res = await api<{ scan_id: string, number: number, url: string, merged: boolean }>(
      `/api/projects/${encodeURIComponent(props.projectId)}/scans`,
      { method: 'POST', body: {
        ref: props.isArchive ? 'archive' : form.ref.trim(),
        ...(form.profile ? { profile: form.profile } : {}),
        // « Aucune cible » choisie : aucun DAST, même si le profil le couvre.
        ...(withDast ? { dast: { target_id: d.targetId, mode: d.mode } } : d.covers ? { dast: null } : {}),
      } },
    )
    toast.add({ title: t(res.merged ? 'scanLaunch.merged' : 'scanLaunch.queued', { number: res.number }), color: 'success' })
    open.value = false
    await navigateTo(`/scans/${res.scan_id}`)
  }
  catch (err) {
    failed.value = errorMessage(err)
  }
  finally {
    submitting.value = false
  }
}
</script>

<template>
  <UModal
    v-model:open="open"
    :title="t('scanLaunch.title')"
    :description="t('scanLaunch.help')"
  >
    <template #body>
      <form
        id="scan-launch-form"
        class="space-y-4"
        data-scan-launch
        @submit.prevent="launch"
      >
        <UFormField
          v-if="!isArchive"
          :label="t('scanLaunch.ref')"
          :help="t('scanLaunch.refHelp')"
          required
        >
          <UInput
            v-model="form.ref"
            class="w-full font-mono"
            autocomplete="off"
            data-scan-ref
          />
        </UFormField>
        <div
          v-if="!isArchive && otherBranches.length"
          class="flex flex-wrap gap-1"
        >
          <UButton
            v-for="b in otherBranches"
            :key="b"
            size="xs"
            color="neutral"
            variant="soft"
            class="font-mono"
            :label="b"
            @click="form.ref = b"
          />
        </div>
        <p
          v-if="isArchive"
          class="text-sm text-muted"
        >
          {{ t('scanLaunch.archive') }}
        </p>
        <UFormField
          v-if="profileItems.length"
          :label="t('scanLaunch.profile')"
          :help="t('scanLaunch.profileHelp')"
        >
          <USelect
            v-model="form.profile"
            :items="profileItems"
            class="w-full"
            data-scan-profile
          />
        </UFormField>
        <ScanLaunchDast
          v-if="open"
          v-model="dast"
          :project-id="projectId"
          :profile="form.profile"
        />
        <p
          v-if="failed"
          class="text-sm text-error"
          role="alert"
        >
          {{ failed }}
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
          form="scan-launch-form"
          icon="i-lucide-play"
          :loading="submitting"
          :disabled="!canSubmit"
          :label="t('scanLaunch.submit')"
          data-scan-launch-submit
        />
      </div>
    </template>
  </UModal>
  <ConfirmModal
    v-model:open="confirmOpen"
    color="warning"
    :title="t('scanLaunch.dast.confirmTitle', { name: dast.targetName ?? '' })"
    :body="t('scanLaunch.dast.confirmBody', { url: dast.targetUrl ?? '' })"
    :ack="t('scanLaunch.dast.activeConfirm')"
    :confirm-label="t('scanLaunch.dast.confirmLaunch')"
    :loading="submitting"
    @confirm="submit"
  />
</template>
