// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chiffrement authentifié des sauvegardes globales (CLAUDE.md § 10, contrat 57),
// lancé par le helper root :
//   node crypt.mjs encrypt|decrypt|fingerprint <secret.key> <credential id> <fichier scellé>
// <fichier scellé> : base64 de credentials.secret_enc de la clé « backup-key »,
// déchiffré ici par la clé de la console (même format que
// webui/server/utils/secrets.ts : 0x01 | nonce | chiffré | étiquette,
// AES-256-GCM, données associées = identifiant de la ligne). La clé de
// sauvegarde en clair ne quitte jamais ce processus : ni argument, ni fichier,
// ni journal. encrypt et decrypt lisent l'entrée standard et écrivent la
// sortie standard, en flux, sans tout garder en mémoire.
//
// Format (docs/SECURITE.md, « Sauvegardes ») :
//   en-tête  « SCNBKP01 » (8 octets) | sel (32 octets aléatoires)
//   clé du fichier = HKDF-SHA256(clé de sauvegarde, sel, « scanoria-backup v1 »)
//   enregistrements : drapeau (1 : 0 = suite, 1 = dernier) | longueur L (4, gros-
//   boutiste, L ≤ 1 Mio + 16) | AES-256-GCM(bloc) avec son étiquette
//   nonce = 4 octets nuls | numéro d'enregistrement (8, gros-boutiste)
//   données associées = en-tête | drapeau | numéro d'enregistrement
// Le dernier enregistrement est toujours présent (vide au besoin) : une
// troncature, un réordonnancement, un enregistrement altéré, une autre clé ou
// des octets après la fin sont refusés (code de sortie 3, sans sortie partielle
// jugée valable : le helper jette tout ce qui a été écrit).
// fingerprint : empreinte publique de la clé (16 octets hexadécimaux, HKDF à
// part), écrite à côté de chaque archive pour signaler tôt une clé erronée.

import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'

const MAGIC = Buffer.from('SCNBKP01', 'ascii')
const SALT_BYTES = 32
const HEADER_BYTES = MAGIC.length + SALT_BYTES
const CHUNK = 1 << 20
const TAG = 16
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/
const KEY_RE = /^[A-Za-z0-9_-]{43}$/

function fail(message, code = 1) {
  process.stderr.write(`crypt: ${message}\n`)
  process.exit(code)
}

function unsealKey(keyFile, aad, sealedFile) {
  let consoleKey, input
  try {
    consoleKey = readFileSync(keyFile)
    input = readFileSync(sealedFile, 'utf8').replace(/\s+/g, '')
  }
  catch {
    fail('key unreadable')
  }
  if (consoleKey.length !== 32) fail('console key has a wrong size')
  if (!B64_RE.test(input) || input.length > 40_000) fail('sealed key is not base64')
  const sealed = Buffer.from(input, 'base64')
  if (sealed.length < 1 + 12 + TAG || sealed[0] !== 0x01) fail('unknown sealed format')
  let text
  try {
    const d = createDecipheriv('aes-256-gcm', consoleKey, sealed.subarray(1, 13))
    d.setAAD(Buffer.from(aad, 'utf8'))
    d.setAuthTag(sealed.subarray(sealed.length - TAG))
    text = Buffer.concat([d.update(sealed.subarray(13, sealed.length - TAG)), d.final()]).toString('utf8')
  }
  catch {
    fail('backup key cannot be decrypted')
  }
  // Valeur affichée une fois à l'administrateur : 32 octets en base64url sans remplissage.
  if (!KEY_RE.test(text)) fail('backup key has an unexpected form')
  const key = Buffer.from(text, 'base64url')
  if (key.length !== 32) fail('backup key has a wrong size')
  return key
}

function fileKey(key, salt) {
  return Buffer.from(hkdfSync('sha256', key, salt, Buffer.from('scanoria-backup v1', 'ascii'), 32))
}

function nonceOf(index) {
  const n = Buffer.alloc(12)
  n.writeBigUInt64BE(BigInt(index), 4)
  return n
}

function aadOf(header, flag, index) {
  const b = Buffer.alloc(9)
  b[0] = flag
  b.writeBigUInt64BE(BigInt(index), 1)
  return Buffer.concat([header, b])
}

function seal(k, header, index, flag, plain) {
  const c = createCipheriv('aes-256-gcm', k, nonceOf(index))
  c.setAAD(aadOf(header, flag, index))
  const enc = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])
  const head = Buffer.alloc(5)
  head[0] = flag
  head.writeUInt32BE(enc.length, 1)
  return Buffer.concat([head, enc])
}

function write(buf) {
  return new Promise((resolve, reject) => {
    if (process.stdout.write(buf)) resolve()
    else process.stdout.once('drain', resolve).once('error', reject)
  })
}

async function* chunks(size) {
  let pending = Buffer.alloc(0)
  for await (const data of process.stdin) {
    pending = pending.length ? Buffer.concat([pending, data]) : data
    while (pending.length >= size) {
      yield pending.subarray(0, size)
      pending = pending.subarray(size)
    }
  }
  yield pending
}

async function encrypt(key) {
  const salt = randomBytes(SALT_BYTES)
  const header = Buffer.concat([MAGIC, salt])
  const k = fileKey(key, salt)
  await write(header)
  let index = 0
  let held = null
  // Un bloc est retenu jusqu'au suivant : le dernier porte le drapeau final.
  for await (const block of chunks(CHUNK)) {
    if (held !== null) await write(seal(k, header, index++, 0, held))
    held = Buffer.from(block)
  }
  await write(seal(k, header, index, 1, held ?? Buffer.alloc(0)))
}

class Reader {
  constructor() {
    this.buf = Buffer.alloc(0)
    this.it = process.stdin[Symbol.asyncIterator]()
    this.done = false
  }

  async need(n) {
    while (this.buf.length < n && !this.done) {
      const r = await this.it.next()
      if (r.done) this.done = true
      else this.buf = this.buf.length ? Buffer.concat([this.buf, r.value]) : r.value
    }
    return this.buf.length >= n
  }

  take(n) {
    const out = this.buf.subarray(0, n)
    this.buf = this.buf.subarray(n)
    return out
  }
}

async function decrypt(key) {
  const r = new Reader()
  if (!(await r.need(HEADER_BYTES))) fail('archive too short', 3)
  const header = Buffer.from(r.take(HEADER_BYTES))
  if (!header.subarray(0, MAGIC.length).equals(MAGIC)) fail('not a Scanoria backup', 3)
  const k = fileKey(key, header.subarray(MAGIC.length))
  for (let index = 0; ; index++) {
    if (!(await r.need(5))) fail('archive truncated', 3)
    const head = r.take(5)
    const flag = head[0]
    const len = head.readUInt32BE(1)
    if (flag > 1 || len < TAG || len > CHUNK + TAG) fail('archive record malformed', 3)
    if (!(await r.need(len))) fail('archive truncated', 3)
    const enc = r.take(len)
    let plain
    try {
      const d = createDecipheriv('aes-256-gcm', k, nonceOf(index))
      d.setAAD(aadOf(header, flag, index))
      d.setAuthTag(enc.subarray(len - TAG))
      plain = Buffer.concat([d.update(enc.subarray(0, len - TAG)), d.final()])
    }
    catch {
      fail('archive cannot be decrypted (wrong key or altered data)', 3)
    }
    await write(plain)
    if (flag === 1) {
      if (await r.need(1)) fail('data after the end of the archive', 3)
      return
    }
  }
}

function fingerprint(key) {
  const fp = Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), Buffer.from('scanoria-backup fingerprint', 'ascii'), 32))
  process.stdout.write(createHash('sha256').update(fp).digest('hex').slice(0, 32))
}

const [mode, keyFile, aad, sealedFile] = process.argv.slice(2)
if (!['encrypt', 'decrypt', 'fingerprint'].includes(mode) || !keyFile || !sealedFile || !aad || !UUID_RE.test(aad)) {
  fail('usage: crypt.mjs encrypt|decrypt|fingerprint <key file> <credential id> <sealed key file>', 2)
}
const key = unsealKey(keyFile, aad, sealedFile)
process.stdout.on('error', () => fail('output closed'))
try {
  if (mode === 'encrypt') await encrypt(key)
  else if (mode === 'decrypt') await decrypt(key)
  else fingerprint(key)
}
catch {
  fail('stream error')
}
