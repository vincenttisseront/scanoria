<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront

Champs propres aux canaux Mattermost, Teams, Matrix et syslog RFC 5424
(J10, 1.0 chantier D), utilisés par la page Système > Notifications.
-->

<script setup lang="ts">
const props = defineProps<{ kind: string }>()
const model = defineModel<NativeChannelForm>({ required: true })
const { t } = useI18n()

const transportItems = computed(() => ['tls', 'tcp', 'udp'].map(v => ({ label: t(`notify.native.transports.${v}`), value: v })))
const facilityItems = ['local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7', 'auth', 'authpriv', 'daemon', 'user', 'syslog'].map(v => ({ label: v, value: v }))
const severityItems = computed(() => [{ label: t('notify.native.severityAuto'), value: 'auto' }, ...['crit', 'err', 'warning', 'notice', 'info'].map(v => ({ label: v, value: v }))])
const teamsFormatItems = computed(() => [{ label: t('notify.native.adaptiveCard'), value: 'adaptive-card' }, { label: t('notify.native.plainText'), value: 'text' }])
const hookPlaceholder = computed(() => props.kind === 'teams' ? 'https://teams.exemple.test/workflows/…' : 'https://chat.exemple.test/hooks/…')
</script>

<template>
  <template v-if="kind === 'mattermost' || kind === 'teams'">
    <UFormField
      :label="t('notify.native.hookUrl')"
      :help="t('notify.native.hookUrlHelp')"
    >
      <UInput
        v-model="model.hook_url"
        type="password"
        autocomplete="off"
        :placeholder="hookPlaceholder"
        class="w-full"
        data-testid="notify-hook-url"
      />
    </UFormField>
    <UFormField
      v-if="kind === 'mattermost'"
      :label="t('notify.native.mmChannel')"
      :help="t('notify.native.mmChannelHelp')"
    >
      <UInput
        v-model="model.mm_channel"
        placeholder="securite"
        class="w-full"
      />
    </UFormField>
    <UFormField
      v-if="kind === 'teams'"
      :label="t('notify.native.teamsFormat')"
    >
      <USelect
        v-model="model.teams_format"
        :items="teamsFormatItems"
        class="w-full"
      />
    </UFormField>
  </template>
  <template v-if="kind === 'matrix'">
    <UFormField :label="t('notify.native.homeserver')">
      <UInput
        v-model="model.homeserver"
        placeholder="https://matrix.exemple.test"
        class="w-full"
      />
    </UFormField>
    <UFormField
      :label="t('notify.native.roomId')"
      :help="t('notify.native.roomIdHelp')"
    >
      <UInput
        v-model="model.room_id"
        placeholder="!salon:exemple.test"
        class="w-full"
      />
    </UFormField>
    <UFormField
      :label="t('notify.native.matrixToken')"
      :help="t('notify.native.matrixTokenHelp')"
    >
      <UInput
        v-model="model.matrix_token"
        type="password"
        autocomplete="new-password"
        class="w-full"
      />
    </UFormField>
  </template>
  <template v-if="kind === 'syslog'">
    <div class="grid grid-cols-3 gap-2">
      <UFormField
        :label="t('notify.native.syslogHost')"
        class="col-span-2"
      >
        <UInput
          v-model="model.sl_host"
          placeholder="siem.exemple.test"
          class="w-full"
        />
      </UFormField>
      <UFormField
        :label="t('notify.port')"
        :help="t('notify.native.portHelp')"
      >
        <UInputNumber
          v-model="model.sl_port"
          :min="1"
          :max="65535"
        />
      </UFormField>
    </div>
    <UFormField :label="t('notify.native.transport')">
      <USelect
        v-model="model.sl_transport"
        :items="transportItems"
        class="w-full"
      />
    </UFormField>
    <template v-if="model.sl_transport !== 'tls'">
      <UAlert
        color="warning"
        variant="subtle"
        icon="i-lucide-triangle-alert"
        :title="t('notify.native.plaintextWarning')"
      />
      <UCheckbox
        v-model="model.sl_allow_insecure"
        :label="t('notify.native.allowInsecure')"
      />
    </template>
    <div class="grid grid-cols-2 gap-2">
      <UFormField :label="t('notify.native.facility')">
        <USelect
          v-model="model.sl_facility"
          :items="facilityItems"
          class="w-full"
        />
      </UFormField>
      <UFormField :label="t('notify.native.severity')">
        <USelect
          v-model="model.sl_severity"
          :items="severityItems"
          class="w-full"
        />
      </UFormField>
    </div>
    <UCheckbox
      v-model="model.sl_audit"
      :label="t('notify.native.audit')"
      :description="t('notify.native.auditHelp')"
    />
  </template>
</template>
