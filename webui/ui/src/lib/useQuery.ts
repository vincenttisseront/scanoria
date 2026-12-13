// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Lecture d'une ressource de l'API : état (attente, donnée, erreur) et relecture.
// Une réponse arrivée après un changement de clé ou un démontage est ignorée.

import { useCallback, useEffect, useRef, useState } from 'react'

export type QueryStatus = 'pending' | 'success' | 'error'

export interface Query<T> {
  data: T | null
  error: unknown
  status: QueryStatus
  reload: () => Promise<void>
}

export function useQuery<T>(key: string | null, load: (signal: AbortSignal) => Promise<T>): Query<T> {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [status, setStatus] = useState<QueryStatus>('pending')
  const loader = useRef(load)
  loader.current = load
  const current = useRef<AbortController | null>(null)

  const run = useCallback(async () => {
    current.current?.abort()
    const ctrl = new AbortController()
    current.current = ctrl
    setStatus('pending')
    try {
      const value = await loader.current(ctrl.signal)
      if (ctrl.signal.aborted) return
      setData(value)
      setError(null)
      setStatus('success')
    }
    catch (err) {
      if (ctrl.signal.aborted) return
      setError(err)
      setStatus('error')
    }
  }, [])

  useEffect(() => {
    if (key === null) return
    void run()
    return () => current.current?.abort()
  }, [key, run])

  return { data, error, status, reload: run }
}
