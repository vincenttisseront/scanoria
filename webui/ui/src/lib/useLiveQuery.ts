// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Lecture d'une ressource qui change toute seule (santé, chiffres du tableau
// de bord) : relue à intervalle régulier tant que l'onglet est visible, et dès
// qu'il le redevient. Après un premier succès, un échec garde la dernière
// valeur et la marque périmée (failed) au lieu de vider l'écran. Seule la
// lecture la plus récente compte : le bouton Actualiser et la minuterie
// peuvent se croiser.

import { useCallback, useEffect, useRef, useState } from 'react'
import { useSession } from './session'

export interface LiveQuery<T> {
  data: T | null
  failed: boolean
  loading: boolean
  reload: () => Promise<void>
}

/** refreshMs = 0 : une lecture au montage, puis seulement sur demande (reload). */
export function useLiveQuery<T>(url: string | null, refreshMs = 60_000): LiveQuery<T> {
  const { api } = useSession()
  const [data, setData] = useState<T | null>(null)
  const [failed, setFailed] = useState(false)
  const [loading, setLoading] = useState(false)
  const seq = useRef(0)
  const alive = useRef(true)

  const reload = useCallback(async () => {
    if (!url) return
    const mine = ++seq.current
    setLoading(true)
    try {
      const out = await api<T>(url)
      if (!alive.current || mine !== seq.current) return
      setData(out)
      setFailed(false)
    }
    catch {
      if (alive.current && mine === seq.current) setFailed(true)
    }
    finally {
      if (alive.current && mine === seq.current) setLoading(false)
    }
  }, [api, url])

  useEffect(() => {
    alive.current = true
    void reload()
    if (!refreshMs) {
      return () => {
        alive.current = false
      }
    }
    const timer = setInterval(() => {
      if (document.visibilityState !== 'hidden') void reload()
    }, refreshMs)
    const onVisible = () => {
      if (document.visibilityState === 'visible') void reload()
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      alive.current = false
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [reload, refreshMs])

  return { data, failed, loading, reload }
}
