// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Dépôt d'une demande au service root puis suivi jusqu'au résultat (même
// contrat que useHelperRequest côté Vue) : indicateur d'attente, étape courante
// traduite, notification finale traduite à partir du code de résultat. Pendant
// une mise à jour la console redémarre : les erreurs réseau sont attendues et
// le suivi continue.

import { useCallback, useEffect, useRef, useState } from 'react'
import { useToast } from '@astryxdesign/core/Toast'
import { errorCode, type Method } from './api'
import { useI18n } from './i18n'
import { useSession } from './session'

const FINAL = new Set(['ok', 'error', 'rejected', 'lost'])

export type HelperStatus = 'pending' | 'running' | 'ok' | 'error' | 'rejected' | 'lost'

export interface HelperRequestStatus {
  id: string
  type: string
  status: HelperStatus
  code: string | null
  message: string | null
  output: Record<string, unknown> | null
  step: string | null
}

export interface RunOptions {
  timeoutMs?: number
  pollMs?: number
  method?: Exclude<Method, 'GET'>
}

/** Attente entre deux interrogations ; remplaçable dans les tests. */
export const pause = { wait: (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)) }

export function useHelperRequest() {
  const { api, errorMessage } = useSession()
  const { t, te } = useI18n()
  const showToast = useToast()
  const [running, setRunning] = useState(false)
  const [status, setStatus] = useState<HelperStatus | null>(null)
  const [step, setStep] = useState<string | null>(null)
  const [restarting, setRestarting] = useState(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const codeMessage = useCallback((code: string | null | undefined) =>
    code && te(`codes.${code}`) ? t(`codes.${code}`) : t('errors.generic'), [t, te])

  let label = ''
  if (restarting) label = t('request.restarting')
  else if (step) label = t('request.stepLabel', { step: te(`steps.${step}`) ? t(`steps.${step}`) : step })
  else if (status) label = t(`request.${status}`)

  const run = useCallback(async (url: string, body: Record<string, unknown> | null, opts: RunOptions = {}): Promise<HelperRequestStatus | null> => {
    setRunning(true)
    setStatus('pending')
    setStep(null)
    setRestarting(false)
    try {
      const submitted = await api<{ request_id: string }>(url, { method: opts.method ?? 'POST', body })
      showToast({ body: t('request.submitted') })
      const deadline = Date.now() + (opts.timeoutMs ?? 40 * 60_000)
      let final: HelperRequestStatus | null = null
      // Le suivi continue après un changement de page : la notification finale
      // est globale et doit refléter le vrai résultat.
      while (Date.now() < deadline) {
        await pause.wait(opts.pollMs ?? 2000)
        try {
          const r = await api<HelperRequestStatus>(`/api/requests/${encodeURIComponent(submitted.request_id)}`)
          if (mounted.current) {
            setRestarting(false)
            setStatus(r.status)
            setStep(r.step)
          }
          if (FINAL.has(r.status)) {
            final = r
            break
          }
        }
        catch (err) {
          const code = errorCode(err)
          if (code === 'E_UNAUTHENTICATED' || code === 'E_FORBIDDEN') throw err
          if (mounted.current) setRestarting(true)
        }
      }
      if (!final) showToast({ body: t('request.lost'), type: 'error' })
      else if (final.status === 'ok') showToast({ body: codeMessage(final.code) })
      else {
        const detail = final.status === 'lost' ? '' : ` ${codeMessage(final.code)}`
        showToast({ body: `${t(`request.${final.status}`)}${detail}`, type: 'error' })
      }
      return final
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
      return null
    }
    finally {
      if (mounted.current) {
        setRunning(false)
        setRestarting(false)
        setStep(null)
      }
    }
  }, [api, errorMessage, showToast, t, codeMessage])

  return { run, running, status, step, restarting, label, codeMessage }
}
