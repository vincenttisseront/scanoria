// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (F15) : clé publique d'entreprise d'un catalogue privé. Ed25519
// seulement, collée en PEM (« PUBLIC KEY ») ou en base64 brut (32 octets) ;
// rangée en PEM canonique. Empreinte = SHA-256 des 32 octets de la clé, comme
// les clés des lots hors ligne (0.6), recalculée par le helper root. Une clé
// privée collée par erreur est refusée et jamais enregistrée.

import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { PUBLIC_KEY_B64_RE } from '#shared/schemas'

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const HEAD = '-----BEGIN PUBLIC KEY-----'
const TAIL = '-----END PUBLIC KEY-----'

export type KeyProblem = 'private-key' | 'not-ed25519' | 'malformed'

export interface EnterpriseKey {
  pem: string
  fingerprint: string
}

function fromRaw(raw: Buffer): EnterpriseKey {
  const der = Buffer.concat([SPKI_PREFIX, raw])
  const b64 = der.toString('base64')
  return { pem: `${HEAD}\n${b64}\n${TAIL}\n`, fingerprint: createHash('sha256').update(raw).digest('hex') }
}

/** Clé normalisée, ou la raison du refus. */
export function parseEnterpriseKey(input: string): EnterpriseKey | { problem: KeyProblem } {
  const text = input.replace(/\r\n/g, '\n').trim()
  if (text.length > 2000) return { problem: 'malformed' }
  if (/PRIVATE KEY/.test(text)) return { problem: 'private-key' }
  if (PUBLIC_KEY_B64_RE.test(text)) {
    const raw = Buffer.from(text, 'base64')
    return raw.length === 32 && raw.toString('base64') === text ? fromRaw(raw) : { problem: 'malformed' }
  }
  const lines = text.split('\n')
  if (lines.length < 3 || lines[0] !== HEAD || lines.at(-1) !== TAIL) return { problem: 'malformed' }
  const body = lines.slice(1, -1).join('')
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return { problem: 'malformed' }
  const der = Buffer.from(body, 'base64')
  if (der.toString('base64') !== body) return { problem: 'malformed' }
  if (der.length !== 44 || !der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)) return { problem: 'not-ed25519' }
  return fromRaw(der.subarray(SPKI_PREFIX.length))
}

export function isKeyProblem(k: EnterpriseKey | { problem: KeyProblem }): k is { problem: KeyProblem } {
  return 'problem' in k
}

/** Empreinte de la clé officielle épinglée (mises à jour et catalogue), ou null si illisible. */
export async function officialFingerprint(file = process.env.NUXT_UPDATE_PUBKEY_FILE || '/etc/scanoria/update-pubkey.pem'): Promise<string | null> {
  try {
    const text = await readFile(file, 'utf8')
    if (text.length > 4096) return null
    const k = parseEnterpriseKey(text)
    return isKeyProblem(k) ? null : k.fingerprint
  }
  catch {
    return null
  }
}
