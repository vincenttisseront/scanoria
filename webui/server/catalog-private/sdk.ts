// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// 0.10 (F15) : SDK de scanner téléchargeable depuis la console, versionné avec
// l'appliance (/usr/share/scanoria/sdk, posé par build.sh). Servi en un
// installateur POSIX qui écrit ./scanoria-sdk-<version>/ (texte cité, aucune
// expansion), avec une copie de l'index officiel installé (official-index.json,
// pour « --official »). Aucune clé : ni privée, ni d'entreprise.

import { randomBytes } from 'node:crypto'
import { constants } from 'node:fs'
import { open, readdir, lstat } from 'node:fs/promises'
import { join, relative, sep } from 'node:path'

export const SDK_DIR_DEFAULT = '/usr/share/scanoria/sdk'
const MAX_FILES = 300
const MAX_FILE = 4 * 1024 * 1024
const MAX_TOTAL = 16 * 1024 * 1024
const PATH_RE = /^[A-Za-z0-9._+@-]+(\/[A-Za-z0-9._+@-]+)*$/

export interface SdkFile {
  path: string
  content: string
  executable: boolean
}

async function readText(path: string, max: number): Promise<{ text: string, executable: boolean } | null> {
  const fh = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW).catch(() => null)
  if (!fh) return null
  try {
    const st = await fh.stat()
    if (!st.isFile() || st.size > max) return null
    const buf = await fh.readFile()
    const text = buf.toString('utf8')
    if (Buffer.from(text, 'utf8').compare(buf) !== 0 || text.includes('\0')) return null
    return { text, executable: (st.mode & 0o111) !== 0 }
  }
  finally {
    await fh.close()
  }
}

/** Fichiers texte du SDK (liens et fichiers spéciaux ignorés), triés. */
export async function sdkFiles(dir: string): Promise<SdkFile[]> {
  const out: SdkFile[] = []
  let total = 0
  const walk = async (d: string): Promise<void> => {
    const names = (await readdir(d)).sort((a, b) => a.localeCompare(b))
    for (const n of names) {
      if (n === '__pycache__') continue
      const p = join(d, n)
      const st = await lstat(p)
      if (st.isDirectory()) await walk(p)
      else if (st.isFile()) {
        const rel = relative(dir, p).split(sep).join('/')
        if (!PATH_RE.test(rel) || rel.split('/').includes('..') || /PRIVATE KEY/.test(rel)) continue
        const f = await readText(p, MAX_FILE)
        if (!f || /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(f.text)) continue
        total += f.text.length
        if (out.length >= MAX_FILES || total > MAX_TOTAL) throw new Error('E_SDK_TOO_LARGE')
        out.push({ path: rel, content: f.text, executable: f.executable })
      }
    }
  }
  await walk(dir)
  return out
}

/** Installateur POSIX : écrit chaque fichier sous scanoria-sdk-<version>/, sans rien écraser. */
export function sdkInstaller(files: SdkFile[], version: string): string {
  const safeVersion = /^[0-9A-Za-z.+-]{1,32}$/.test(version) ? version : 'dev'
  const root = `scanoria-sdk-${safeVersion}`
  let delim = ''
  do delim = `SCANORIA_EOF_${randomBytes(8).toString('hex')}`
  while (files.some(f => f.content.split('\n').includes(delim)))
  const out = [
    '#!/bin/sh',
    `# SDK de scanner Scanoria ${safeVersion} (F15) : sh scanoria-sdk.sh, puis ${root}/scanoria-sdk --help.`,
    `# Scanoria scanner SDK: run sh scanoria-sdk.sh, then ${root}/scanoria-sdk --help.`,
    'set -eu',
    'umask 022',
    `if [ -e '${root}' ]; then echo "scanoria: ${root} existe déjà (already exists)." >&2; exit 2; fi`,
  ]
  for (const f of files) {
    if (!PATH_RE.test(f.path) || f.path.split('/').includes('..')) throw new Error('E_SDK_PATH')
    const path = `${root}/${f.path}`
    const dir = path.slice(0, path.lastIndexOf('/'))
    // Une fin de ligne finale manquante est ajoutée (fichiers texte).
    const body = f.content.endsWith('\n') ? f.content.slice(0, -1) : f.content
    out.push(`mkdir -p '${dir}'`, `cat > '${path}' <<'${delim}'`, body, delim)
    if (f.executable) out.push(`chmod 755 '${path}'`)
  }
  out.push(`echo "scanoria: SDK installé dans ${root} (installed). Ensuite (next): ${root}/scanoria-sdk init mon-scanner --id mon-scanner"`, '')
  return out.join('\n')
}
