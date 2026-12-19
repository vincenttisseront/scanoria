// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
/**
 * 1.3.3 (W3) : identifiants CPE 2.3 des composants d'un SBOM CycloneDX
 * (champ `cpe`, propriétés `syft:cpe23` de Syft). Seuls l'éditeur, le produit
 * et la version servent à la comparaison avec le NVD (findings/nvd.ts).
 */

export const MAX_CPES = 5

export interface Cpe { part: string, vendor: string, product: string, version: string | null }

/** « cpe:2.3:a:vendor:product:version:… » → composants utiles (échappements levés), ou null. */
export function parseCpe(s: string): Cpe | null {
  if (typeof s !== 'string' || !s.startsWith('cpe:2.3:') || s.length > 512) return null
  const parts: string[] = []
  let cur = ''
  let esc = false
  for (const ch of s.slice(8)) {
    if (esc) {
      cur += ch
      esc = false
    }
    else if (ch === '\\') esc = true
    else if (ch === ':') {
      parts.push(cur)
      cur = ''
    }
    else cur += ch
  }
  parts.push(cur)
  if (parts.length !== 11 || esc) return null
  const [part, vendor, product, version] = parts as [string, string, string, string]
  if (!['a', 'o', 'h'].includes(part)) return null
  const v = vendor.toLowerCase()
  const p = product.toLowerCase()
  if (!v || !p || v === '*' || p === '*' || v === '-' || p === '-' || /\s/.test(v + p) || v.length > 100 || p.length > 100) return null
  return { part, vendor: v, product: p, version: version === '*' || version === '-' || !version ? null : version.slice(0, 64) }
}

/** CPE gardés d'un composant CycloneDX : champ `cpe` puis propriétés `syft:cpe23`, valides, sans doublon. */
export function componentCpes(c: Record<string, unknown>): string[] {
  const out: string[] = []
  const add = (v: unknown) => {
    if (typeof v === 'string' && out.length < MAX_CPES && !out.includes(v) && parseCpe(v)) out.push(v)
  }
  add(c.cpe)
  for (const p of Array.isArray(c.properties) ? c.properties : []) {
    const pr = p as { name?: unknown, value?: unknown } | null
    if (pr?.name === 'syft:cpe23') add(pr.value)
  }
  return out
}

/** Clés CPE (éditeur, produit) d'une liste de CPE. */
export function cpeKeys(cpes: string[]): { vendor: string, product: string }[] {
  const out: { vendor: string, product: string }[] = []
  for (const c of cpes) {
    const p = parseCpe(c)
    if (p && !out.some(k => k.vendor === p.vendor && k.product === p.product)) out.push({ vendor: p.vendor, product: p.product })
  }
  return out
}
