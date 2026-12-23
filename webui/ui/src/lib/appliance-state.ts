// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// État publié par le service root (lecture seule), rafraîchi périodiquement.
// Même contrat que useApplianceState côté Vue (GET /api/state).

import { useCallback, useEffect, useRef, useState } from 'react'
import { useSession } from './session'

export interface ApplianceState {
  generated_at: string
  appliance: { fqdn: string | null, version: string, previous_version?: string | null, cpu_count?: number, memory_mb?: number }
  helper?: { busy: boolean, current?: { type: string, step: string } | null, queue_length?: number }
  update?: {
    alert?: { code: string, message: string, at: string, version?: string } | null
    available?: boolean
    latest_version?: string | null
    last_check_at?: string | null
  }
  tls: {
    mode: 'internal' | 'imported' | 'none'
    subject_alt_names: string[]
    not_before?: string | null
    not_after: string | null
    fingerprint_sha256: string | null
    ca_fingerprint_sha256: string | null
  }
  firewall: { loaded: boolean, admin_networks: string[] }
  /** Unité systemd (clé) et son état (« active », « failed »…). */
  services?: Record<string, string>
  disks?: { mount: string, size_mb: number, avail_mb: number }[]
  selftest?: { status: string, finished_at?: string | null } | null
}

export interface StateResponse {
  available: boolean
  reason?: 'missing' | 'invalid' | 'stale'
  age_seconds?: number
  state: ApplianceState | null
  console_version: string
}

export function useApplianceState(refreshMs = 30_000) {
  const { api } = useSession()
  const [data, setData] = useState<StateResponse | null>(null)
  const [failed, setFailed] = useState(false)
  const alive = useRef(true)

  const refresh = useCallback(async () => {
    try {
      const d = await api<StateResponse>('/api/state')
      if (!alive.current) return
      setData(d)
      setFailed(false)
    }
    catch {
      if (alive.current) setFailed(true)
    }
  }, [api])

  useEffect(() => {
    alive.current = true
    void refresh()
    const timer = setInterval(() => void refresh(), refreshMs)
    return () => {
      alive.current = false
      clearInterval(timer)
    }
  }, [refresh, refreshMs])

  return { data, state: data?.state ?? null, failed, refresh }
}
