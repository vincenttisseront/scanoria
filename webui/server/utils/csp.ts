// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Politique de sécurité du contenu de la console (1.0, chantier E, contrat 59).
// La console est une application monopage : sa page HTML porte trois scripts
// en ligne générés par Nuxt (carte d'import, mode de couleur, configuration
// publique). Ils sont autorisés par leur empreinte SHA-256, calculée sur la page
// réellement servie : aucun 'unsafe-inline' ni 'unsafe-eval' pour les scripts.
// Les styles en ligne restent permis (attributs style de Vue et de Nuxt UI) ;
// aucune ressource ne vient d'ailleurs que de la console elle-même.

import { createHash } from 'node:crypto'

const INLINE_SCRIPT = /<script\b([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi
/** Types de script non exécutés (données) : hors de script-src. */
const DATA_TYPES = /\btype\s*=\s*["']?application\/(?:json|ld\+json)["']?/i

/** Empreintes 'sha256-…' des scripts en ligne exécutables d'une page HTML. */
export function inlineScriptHashes(html: string): string[] {
  const out = new Set<string>()
  for (const m of html.matchAll(INLINE_SCRIPT)) {
    const attrs = m[1] ?? ''
    if (/\bsrc\s*=/i.test(attrs) || DATA_TYPES.test(attrs)) continue
    out.add(`'sha256-${createHash('sha256').update(m[2] ?? '', 'utf8').digest('base64')}'`)
  }
  return [...out].sort((a, b) => a.localeCompare(b))
}

/** En-tête Content-Security-Policy de la page de la console. */
export function consoleCsp(html: string): string {
  return [
    `default-src 'self'`,
    `script-src 'self' ${inlineScriptHashes(html).join(' ')}`.trim(),
    `style-src 'self' 'unsafe-inline'`,
    `img-src 'self' data: blob:`,
    `font-src 'self' data:`,
    `connect-src 'self'`,
    `worker-src 'self' blob:`,
    `manifest-src 'self'`,
    `media-src 'none'`,
    `object-src 'none'`,
    `frame-src 'none'`,
    `base-uri 'none'`,
    `form-action 'self'`,
    `frame-ancestors 'none'`,
  ].join('; ')
}

/** Crochet render:response : pose l'en-tête sur une page HTML, rien sinon. */
export function setCspHeader(response: { body?: unknown, headers?: Record<string, string> }): void {
  if (typeof response.body !== 'string' || !/^\s*<!DOCTYPE html/i.test(response.body) || !response.headers) return
  response.headers['content-security-policy'] = consoleCsp(response.body)
}
