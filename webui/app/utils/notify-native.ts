// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10 (1.0 chantier D) : champs du formulaire des canaux Mattermost, Teams,
// Matrix et syslog (page Système > Notifications).

export interface NativeChannelForm {
  hook_url: string
  mm_channel: string
  teams_format: string
  homeserver: string
  room_id: string
  matrix_token: string
  sl_host: string
  sl_port: number | null
  sl_transport: string
  sl_allow_insecure: boolean
  sl_facility: string
  sl_severity: string
  sl_audit: boolean
}

/** Défauts sûrs : syslog en TLS, facilité local0, gravité selon l'événement, sans flux d'audit. */
export function emptyNativeForm(): NativeChannelForm {
  return {
    hook_url: '', mm_channel: '', teams_format: 'adaptive-card', homeserver: '', room_id: '', matrix_token: '',
    sl_host: '', sl_port: null, sl_transport: 'tls', sl_allow_insecure: false, sl_facility: 'local0', sl_severity: 'auto', sl_audit: false,
  }
}
