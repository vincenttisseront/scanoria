// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Thème (système, clair, sombre) et densité (confortable, compacte) de
// l'application React, mémorisés dans le navigateur (lib/prefs.ts). Le thème
// passe au composant Theme d'Astryx ; la densité est lue par les tables et les
// listes (Table density="compact"), comme le recommande Astryx.

import { createContext, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from 'react'
import { applyDensity, readDensity, readTheme, saveDensity, saveTheme, type Density, type ThemeMode } from '../lib/prefs'

interface Display {
  theme: ThemeMode
  setTheme: (m: ThemeMode) => void
  density: Density
  setDensity: (d: Density) => void
}

const Ctx = createContext<Display | null>(null)

export function DisplayProvider({ children }: { children: (theme: ThemeMode) => ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(readTheme)
  const [density, setDensityState] = useState<Density>(readDensity)
  useLayoutEffect(() => applyDensity(density), [density])
  const value = useMemo<Display>(() => ({
    theme,
    setTheme: (m) => {
      setThemeState(m)
      saveTheme(m)
    },
    density,
    setDensity: (d) => {
      setDensityState(d)
      saveDensity(d)
    },
  }), [theme, density])
  return <Ctx.Provider value={value}>{children(theme)}</Ctx.Provider>
}

export function useDisplay(): Display {
  const v = useContext(Ctx)
  if (!v) throw new Error('useDisplay hors de DisplayProvider')
  return v
}
