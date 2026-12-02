// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Préférences d'affichage propres au navigateur : thème (système, clair,
// sombre, porté par le module color-mode de Nuxt UI) et densité (confortable
// ou compacte). La densité compacte réduit la taille de base du texte, donc
// tous les espacements, d'un huitième. Aucun réglage n'est obligatoire :
// défaut = thème du système, densité confortable.

export type Density = 'comfortable' | 'compact'

const DENSITY_KEY = 'scanoria.density'

function readDensity(): Density {
  try {
    return localStorage.getItem(DENSITY_KEY) === 'compact' ? 'compact' : 'comfortable'
  }
  catch {
    return 'comfortable'
  }
}

/** Classe posée sur <html> : html.density-compact (voir main.css). */
export function applyDensity(value: Density): void {
  if (typeof document === 'undefined') return
  document.documentElement.classList.toggle('density-compact', value === 'compact')
}

export function useDisplayPrefs() {
  const colorMode = useColorMode()
  const density = useState<Density>('scanoria.density', readDensity)

  function setDensity(value: Density) {
    density.value = value
    applyDensity(value)
    try {
      localStorage.setItem(DENSITY_KEY, value)
    }
    catch {
      // mémorisation indisponible (navigation privée…) : sans conséquence
    }
  }

  const theme = computed<'system' | 'light' | 'dark'>({
    get: () => (colorMode.preference === 'light' || colorMode.preference === 'dark' ? colorMode.preference : 'system'),
    set: (value) => {
      colorMode.preference = value
    },
  })

  return { theme, density, setDensity }
}
