// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Clé publique d'entreprise d'un catalogue privé (0.10, F15) : PEM ou base64
// brut, empreinte SHA-256 des 32 octets (comme le helper root), clé privée,
// clé non Ed25519 et texte mal formé refusés.

import { createHash, generateKeyPairSync } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { isKeyProblem, officialFingerprint, parseEnterpriseKey } from '../../server/catalog-private/keys'

function ed25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const der = publicKey.export({ type: 'spki', format: 'der' })
  const raw = der.subarray(12)
  return {
    pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    raw,
    fingerprint: createHash('sha256').update(raw).digest('hex'),
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  }
}

describe('parseEnterpriseKey', () => {
  const dirs: string[] = []
  afterAll(async () => {
    for (const d of dirs) await rm(d, { recursive: true, force: true })
  })

  it('PEM : canonique, empreinte des 32 octets', () => {
    const k = ed25519()
    const r = parseEnterpriseKey(`\r\n${k.pem.replace(/\n/g, '\r\n')}  `)
    expect(isKeyProblem(r)).toBe(false)
    if (isKeyProblem(r)) return
    expect(r.fingerprint).toBe(k.fingerprint)
    expect(r.pem).toBe(k.pem)
  })

  it('base64 brut de 32 octets', () => {
    const k = ed25519()
    const r = parseEnterpriseKey(k.raw.toString('base64'))
    expect(r).toEqual({ pem: k.pem, fingerprint: k.fingerprint })
  })

  it('clé privée refusée', () => {
    expect(parseEnterpriseKey(ed25519().privatePem)).toEqual({ problem: 'private-key' })
  })

  it('autre algorithme (EC P-256) refusé', () => {
    const rsa = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' }).toString()
    expect(parseEnterpriseKey(rsa)).toEqual({ problem: 'not-ed25519' })
  })

  it('textes mal formés refusés', () => {
    const k = ed25519()
    const body = k.pem.split('\n')[1]!
    for (const bad of [
      'x'.repeat(2001),
      'pas une clé',
      `-----BEGIN PUBLIC KEY-----\n${body}`,
      `-----BEGIN PUBLIC KEY-----\n${body}!\n-----END PUBLIC KEY-----`,
      `-----BEGIN PUBLIC KEY-----\n${body.slice(0, -1)}B\n-----END PUBLIC KEY-----`,
      Buffer.alloc(31, 1).toString('base64'),
    ]) expect(isKeyProblem(parseEnterpriseKey(bad))).toBe(true)
  })

  it('empreinte de la clé officielle, ou null', async () => {
    const d = await mkdtemp(join(tmpdir(), 'scanoria-keys-'))
    dirs.push(d)
    const k = ed25519()
    await writeFile(join(d, 'ok.pem'), k.pem)
    await writeFile(join(d, 'long.pem'), 'x'.repeat(5000))
    await writeFile(join(d, 'bad.pem'), 'pas une clé')
    expect(await officialFingerprint(join(d, 'ok.pem'))).toBe(k.fingerprint)
    expect(await officialFingerprint(join(d, 'long.pem'))).toBeNull()
    expect(await officialFingerprint(join(d, 'bad.pem'))).toBeNull()
    expect(await officialFingerprint(join(d, 'absent.pem'))).toBeNull()
  })
})
