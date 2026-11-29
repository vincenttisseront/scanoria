// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chiffrement du jeton d'API DefectDojo par le helper root (0.10, chantier B) :
//   node seal.mjs <fichier de clé> <identifiant credentials>  < valeur
// Même format que la console (webui/server/utils/secrets.ts, contrat 2) :
// 0x01 | nonce (12) | chiffré | étiquette (16), AES-256-GCM, données
// associées = identifiant de la ligne. Le résultat sort en base64 sur la
// sortie standard ; aucune erreur ne contient de donnée secrète.

import { createCipheriv, randomBytes } from 'node:crypto'
import { readFileSync, readSync } from 'node:fs'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function fail(message) {
  process.stderr.write(`seal: ${message}\n`)
  process.exit(1)
}

const [keyFile, aad] = process.argv.slice(2)
if (!keyFile || !aad || !UUID_RE.test(aad)) fail('usage: seal.mjs <key file> <credential id>')
let key
try {
  key = readFileSync(keyFile)
}
catch {
  fail('key unreadable')
}
if (key.length !== 32) fail('key has a wrong size')
// Lecture bornée de l'entrée standard : jamais plus de 16 Kio + 1 octet en mémoire.
const MAX = 16_384
const buf = Buffer.alloc(MAX + 1)
let len = 0
for (;;) {
  let n
  try {
    n = readSync(0, buf, len, buf.length - len, null)
  }
  catch (e) {
    if (e.code === 'EAGAIN') continue
    fail('value unreadable')
  }
  if (n === 0) break
  len += n
  if (len > MAX) break
}
if (!len || len > MAX) fail('value has a wrong size')
const value = buf.subarray(0, len)
const nonce = randomBytes(12)
const cipher = createCipheriv('aes-256-gcm', key, nonce)
cipher.setAAD(Buffer.from(aad, 'utf8'))
const enc = Buffer.concat([cipher.update(value), cipher.final()])
process.stdout.write(Buffer.concat([Buffer.from([0x01]), nonce, enc, cipher.getAuthTag()]).toString('base64'))
