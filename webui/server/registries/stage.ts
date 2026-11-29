// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// H10 (0.10, chantier B) : dépôt d'une image de registre pour son analyse.
// L'image est lue PAR EMPREINTE (jamais par étiquette), sans être tirée ni
// exécutée : manifeste (ou index, dont on garde la plateforme de l'appliance),
// configuration et couches sont relus en flux, chaque blob vérifié par son
// empreinte et sa taille, puis écrits en archive OCI (oci-layout, index.json,
// blobs/sha256/<hex>) dans images/<id>/image.tar, fichier privé du service.
// Le runner root ne fait que vérifier cette archive et la monter en lecture
// seule dans le conteneur jetable de l'analyse (§ 6.4, sans réseau).

import { createHash, randomUUID } from 'node:crypto'
import { createWriteStream } from 'node:fs'
import { mkdir, rename, rm, statfs } from 'node:fs/promises'
import { join } from 'node:path'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import type { RegistryClient as OciHttp } from '../deploy/registry'
import { checkDigest, MANIFEST_TYPES, RegistryError } from '../deploy/registry'

export const IMAGE_FILE = 'image.tar'
/** Principe 8 : borne fixe ; une image plus grosse est signalée, jamais analysée à moitié. */
export const MAX_IMAGE_BYTES = 4 * 1024 ** 3
const MAX_LAYERS = 256
/** Marge laissée libre sur le disque de l'appliance pendant un dépôt. */
const FREE_MARGIN = 2 * 1024 ** 3
const INDEX_TYPES = new Set<string>([MANIFEST_TYPES[1], MANIFEST_TYPES[3]])
/** Annotation de l'index écrit : empreinte demandée (index multi-architecture compris). */
export const SOURCE_DIGEST_ANNOTATION = 'io.scanoria.image.digest'

export function appliancePlatform(arch: string = process.arch): { os: string, architecture: string } {
  return { os: 'linux', architecture: arch === 'x64' ? 'amd64' : arch === 'arm64' ? 'arm64' : arch }
}

interface Descriptor { mediaType?: unknown, digest?: unknown, size?: unknown, platform?: { os?: unknown, architecture?: unknown } }

/** En-tête ustar d'un fichier régulier (nom ≤ 100 octets ASCII). */
export function tarHeader(name: string, size: number): Buffer {
  if (!/^[\x21-\x7e]{1,100}$/.test(name) || !Number.isSafeInteger(size) || size < 0 || size >= 8 ** 11) throw new RegistryError('E_REGISTRY_TOO_LARGE')
  const h = Buffer.alloc(512, 0)
  h.write(name, 0, 'ascii')
  h.write('0000644\0', 100, 'ascii')
  h.write('0000000\0', 108, 'ascii')
  h.write('0000000\0', 116, 'ascii')
  h.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 'ascii')
  h.write('00000000000\0', 136, 'ascii')
  h.write('        ', 148, 'ascii')
  h.write('0', 156, 'ascii')
  h.write('ustar\0', 257, 'ascii')
  h.write('00', 263, 'ascii')
  let sum = 0
  for (const b of h) sum += b
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii')
  return h
}

function pad(size: number): Buffer {
  const r = size % 512
  return Buffer.alloc(r ? 512 - r : 0, 0)
}

function parseManifest(body: Buffer): { config: Descriptor | null, layers: Descriptor[], manifests: Descriptor[] } {
  try {
    const m = JSON.parse(body.toString('utf8')) as { config?: Descriptor, layers?: Descriptor[], manifests?: Descriptor[] }
    return { config: m.config ?? null, layers: Array.isArray(m.layers) ? m.layers : [], manifests: Array.isArray(m.manifests) ? m.manifests : [] }
  }
  catch {
    throw new RegistryError('E_REGISTRY_RESPONSE')
  }
}

/**
 * Manifeste à analyser pour `digest` : lui-même, ou celui de la plateforme de
 * l'appliance dans un index (sinon le premier manifeste linux).
 */
export async function selectManifest(oci: OciHttp, repo: string, digest: string): Promise<{ mediaType: string, body: Buffer, digest: string }> {
  const top = await oci.manifest(repo, checkDigest(digest))
  if (!INDEX_TYPES.has(top.mediaType)) return top
  const want = appliancePlatform()
  const entries = parseManifest(top.body).manifests.filter(d => typeof d.digest === 'string' && !INDEX_TYPES.has(String(d.mediaType)))
  const pick = entries.find(d => d.platform?.os === want.os && d.platform?.architecture === want.architecture)
    ?? entries.find(d => d.platform?.os === 'linux' && d.platform?.architecture !== 'unknown')
  if (!pick) throw new RegistryError('E_REGISTRY_NOT_FOUND')
  const child = await oci.manifest(repo, checkDigest(pick.digest))
  if (INDEX_TYPES.has(child.mediaType)) throw new RegistryError('E_REGISTRY_RESPONSE')
  return child
}

/** Vérifie à la volée empreinte et taille d'un blob ; lève à la fin s'ils diffèrent. */
function verifier(digest: string, size: number): Transform {
  const h = createHash('sha256')
  let seen = 0
  return new Transform({
    transform(chunk: Buffer, _enc, cb) {
      seen += chunk.length
      if (seen > size) return cb(new RegistryError('E_REGISTRY_DIGEST'))
      h.update(chunk)
      cb(null, chunk)
    },
    flush(cb) {
      if (seen !== size || `sha256:${h.digest('hex')}` !== digest) return cb(new RegistryError('E_REGISTRY_DIGEST'))
      cb()
    },
  })
}

export interface StageResult { path: string, bytes: number, manifestDigest: string }

/**
 * Écrit images/<stageId>/image.tar ; remplace un dépôt précédent seulement
 * quand le nouveau est complet (fichier temporaire puis renommage).
 */
export async function stageImage(oci: OciHttp, repo: string, digest: string, imagesDir: string, stageId: string,
  opts: { maxBytes?: number } = {}): Promise<StageResult> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(stageId)) throw new RegistryError('E_REGISTRY_REF')
  const max = opts.maxBytes ?? MAX_IMAGE_BYTES
  const manifest = await selectManifest(oci, repo, digest)
  const parsed = parseManifest(manifest.body)
  const blobs: { digest: string, size: number }[] = []
  for (const d of [parsed.config, ...parsed.layers]) {
    if (!d) continue
    const size = Number(d.size)
    if (!Number.isSafeInteger(size) || size < 0) throw new RegistryError('E_REGISTRY_RESPONSE')
    blobs.push({ digest: checkDigest(d.digest), size })
  }
  if (!parsed.config || blobs.length > MAX_LAYERS + 1) throw new RegistryError('E_REGISTRY_RESPONSE')
  const unique = [...new Map(blobs.map(b => [b.digest, b])).values()]
  const total = unique.reduce((n, b) => n + b.size, 0) + manifest.body.length
  if (total > max) throw new RegistryError('E_REGISTRY_TOO_LARGE')
  const dir = join(imagesDir, stageId)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  const fs = await statfs(dir).catch(() => null)
  if (fs && fs.bavail * fs.bsize < total * 1.1 + FREE_MARGIN) throw new RegistryError('E_REGISTRY_TOO_LARGE')
  const index = Buffer.from(JSON.stringify({
    schemaVersion: 2,
    mediaType: MANIFEST_TYPES[1],
    manifests: [{
      mediaType: manifest.mediaType,
      digest: manifest.digest,
      size: manifest.body.length,
      annotations: { [SOURCE_DIGEST_ANNOTATION]: digest },
    }],
  }))
  const layout = Buffer.from('{"imageLayoutVersion":"1.0.0"}')
  // Nom unique : une découverte manuelle et une passe planifiée ne partagent jamais le fichier.
  const tmp = join(dir, `${IMAGE_FILE}.${randomUUID()}.part`)
  const out = createWriteStream(tmp, { mode: 0o600, flags: 'w' })
  let bytes = 0
  const write = (b: Buffer) => new Promise<void>((resolve, reject) => {
    bytes += b.length
    out.write(b, e => (e ? reject(e) : resolve()))
  })
  const file = async (name: string, data: Buffer) => {
    await write(tarHeader(name, data.length))
    await write(data)
    await write(pad(data.length))
  }
  try {
    await file('oci-layout', layout)
    await file('index.json', index)
    // Même archive lisible aussi au format « docker save » (Trivy ne lit une
    // disposition OCI qu'en répertoire) : mêmes blobs, aucune copie.
    await file('manifest.json', Buffer.from(JSON.stringify([{
      Config: `blobs/sha256/${checkDigest(parsed.config.digest).slice(7)}`,
      RepoTags: null,
      Layers: parsed.layers.map(l => `blobs/sha256/${checkDigest(l.digest).slice(7)}`),
    }])))
    await file(`blobs/sha256/${manifest.digest.slice(7)}`, manifest.body)
    for (const b of unique) {
      await write(tarHeader(`blobs/sha256/${b.digest.slice(7)}`, b.size))
      const { body, size } = await oci.blobStream(repo, b.digest)
      if (size !== b.size) {
        body.destroy()
        throw new RegistryError('E_REGISTRY_DIGEST')
      }
      await pipeline(body, verifier(b.digest, b.size), async function* (src) {
        for await (const chunk of src) {
          bytes += (chunk as Buffer).length
          yield chunk
        }
      }, out, { end: false })
      await write(pad(b.size))
    }
    await write(Buffer.alloc(1024, 0))
    await new Promise<void>((resolve, reject) => out.end((e?: Error | null) => (e ? reject(e) : resolve())))
    const path = join(dir, IMAGE_FILE)
    await rename(tmp, path)
    return { path, bytes, manifestDigest: manifest.digest }
  }
  catch (e) {
    out.destroy()
    await rm(tmp, { force: true })
    throw e instanceof RegistryError ? e : new RegistryError('E_REGISTRY_UNREACHABLE')
  }
}

/** Retire le dépôt d'une image (analyse terminée, image disparue ou registre supprimé). */
export async function unstageImage(imagesDir: string, stageId: string): Promise<void> {
  if (!/^[0-9a-f-]{36}$/.test(stageId)) return
  await rm(join(imagesDir, stageId), { recursive: true, force: true })
}
