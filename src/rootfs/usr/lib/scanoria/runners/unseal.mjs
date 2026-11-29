// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Déchiffrement d'un jeton de runner par le helper root (contrat 48) :
//   node unseal.mjs <fichier de clé> <identifiant credentials>  < base64(secret_enc)
// Même format que la console (webui/server/utils/secrets.ts, contrat 2) :
// 0x01 | nonce (12) | chiffré | étiquette (16), AES-256-GCM, données
// associées = identifiant de la ligne. La valeur sort sur la sortie standard,
// sans fin de ligne ; aucune erreur ne contient de donnée secrète.

import { createDecipheriv } from 'node:crypto'
import { readFileSync } from 'node:fs'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/

function fail(message) {
  process.stderr.write(`unseal: ${message}\n`)
  process.exit(1)
}

const [keyFile, aad] = process.argv.slice(2)
if (!keyFile || !aad || !UUID_RE.test(aad)) fail('usage: unseal.mjs <key file> <credential id>')
let key
try {
  key = readFileSync(keyFile)
}
catch {
  fail('key unreadable')
}
if (key.length !== 32) fail('key has a wrong size')
const input = readFileSync(0, 'utf8').replace(/\s+/g, '')
if (!B64_RE.test(input) || input.length > 40_000) fail('input is not base64')
const sealed = Buffer.from(input, 'base64')
if (sealed.length < 1 + 12 + 16 || sealed[0] !== 0x01) fail('unknown format')
try {
  const nonce = sealed.subarray(1, 13)
  const tag = sealed.subarray(sealed.length - 16)
  const d = createDecipheriv('aes-256-gcm', key, nonce)
  d.setAAD(Buffer.from(aad, 'utf8'))
  d.setAuthTag(tag)
  const out = Buffer.concat([d.update(sealed.subarray(13, sealed.length - 16)), d.final()])
  process.stdout.write(out)
}
catch {
  fail('cannot decrypt')
}
