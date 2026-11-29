// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Vue des catalogues privés publiée par le helper (0.10, F15), lue sans
// confiance, fusion avec l'index officiel, et SDK téléchargeable (installateur
// POSIX rejoué par sh).

import { execFileSync } from 'node:child_process'
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { mergeModules, privateModulesFile, readPrivateView } from '../../server/catalog-private/view'
import { sdkFiles, sdkInstaller } from '../../server/catalog-private/sdk'

const CAT = '7c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f'

describe('catalogues privés : vue publiée', () => {
  let root: string
  let index: string
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'scanoria-privview-'))
    await mkdir(join(root, 'private'))
    index = join(root, 'catalog-index.json')
  })
  afterAll(async () => {
    await rm(root, { recursive: true, force: true })
  })
  const write = (doc: unknown) => writeFile(privateModulesFile(index), typeof doc === 'string' ? doc : JSON.stringify(doc))

  it('fichier à côté de l’index officiel', () => {
    expect(privateModulesFile('/var/lib/scanoria/catalog/catalog-index.json')).toBe('/var/lib/scanoria/catalog/private/modules.json')
  })

  it('absent, illisible ou d’un autre schéma : vide', async () => {
    expect(await readPrivateView(index)).toEqual({ catalogs: [], modules: [] })
    await write('{pas du json')
    expect(await readPrivateView(index)).toEqual({ catalogs: [], modules: [] })
    await write({ schema: 2, catalogs: [], modules: [] })
    expect(await readPrivateView(index)).toEqual({ catalogs: [], modules: [] })
  })

  it('modules gardés seulement avec une origine qui correspond à leur catalogue', async () => {
    await write({
      schema: 1,
      catalogs: [
        { id: CAT, name: 'entreprise', fingerprint: 'a'.repeat(64), version: 2, generated_at: '2026-11-29T08:00:00Z', published_at: '2026-11-29T08:00:00Z', modules: 1 },
        { id: 'pas-un-uuid', name: 'x' },
        { id: CAT, name: 'Majuscules' },
      ],
      modules: [
        { id: 'outil', origin: 'private:entreprise', catalog_id: CAT },
        { id: 'faux', origin: 'private:autre', catalog_id: CAT },
        { id: 'sans-origine', catalog_id: CAT },
        { id: 'Mauvais', origin: 'private:entreprise', catalog_id: CAT },
        { id: 'orphelin', origin: 'private:entreprise', catalog_id: '00000000-0000-4000-8000-000000000000' },
        'chaîne', null, [],
      ],
    })
    const v = await readPrivateView(index)
    expect(v.catalogs).toHaveLength(1)
    expect(v.catalogs[0]).toMatchObject({ name: 'entreprise', version: 2, modules: 1 })
    expect(v.modules.map(m => m.id)).toEqual(['outil'])
  })

  it('champs facultatifs mal formés ramenés à null', async () => {
    await write({ schema: 1, catalogs: [{ id: CAT, name: 'entreprise', fingerprint: 'zz', version: -1, generated_at: 'hier', modules: 'deux' }], modules: [] })
    expect((await readPrivateView(index)).catalogs[0]).toEqual({ id: CAT, name: 'entreprise', fingerprint: null, version: null, generated_at: null, published_at: null, modules: 0 })
  })

  it('fusion : un identifiant officiel n’est jamais remplacé', () => {
    const r = mergeModules([{ id: 'gitleaks', v: 1 }], [{ id: 'trivy', v: 2 }, { id: 'gitleaks', v: 3 }, { id: 'checkov', v: 4 }, { id: 'gitleaks', v: 5 }])
    expect(r.modules).toEqual([{ id: 'gitleaks', v: 1 }, { id: 'trivy', v: 2 }, { id: 'checkov', v: 4 }])
    expect(r.shadowed).toEqual(['gitleaks'])
  })
})

describe('SDK téléchargeable', () => {
  let root: string
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'scanoria-sdk-'))
    const sdk = join(root, 'sdk')
    await mkdir(join(sdk, 'lib/scanoria/__pycache__'), { recursive: true })
    await mkdir(join(sdk, 'schema'))
    await writeFile(join(sdk, 'scanoria-sdk'), '#!/usr/bin/env python3\nprint("ok")\n')
    await chmod(join(sdk, 'scanoria-sdk'), 0o755)
    await writeFile(join(sdk, 'lib/scanoria/common.py'), 'X = "$HOME `id` \\\\ \'q\'"\n')
    await writeFile(join(sdk, 'lib/scanoria/__pycache__/common.pyc'), 'binaire')
    await writeFile(join(sdk, 'schema/module.schema.json'), '{"a": 1}')
    await writeFile(join(sdk, 'README.md'), 'sans fin de ligne')
    await writeFile(join(sdk, 'cle.pem'), '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n')
    await writeFile(join(sdk, 'binaire.bin'), Buffer.from([0xff, 0xfe, 0]))
    await writeFile(join(sdk, 'nom avec espace'), 'x')
    await symlink('/etc/passwd', join(sdk, 'lien'))
  })
  afterAll(async () => {
    await rm(root, { recursive: true, force: true })
  })

  it('fichiers texte seulement, triés, sans lien, cache ni clé privée', async () => {
    const files = await sdkFiles(join(root, 'sdk'))
    expect(files.map(f => f.path)).toEqual(['lib/scanoria/common.py', 'README.md', 'scanoria-sdk', 'schema/module.schema.json'])
    expect(files.find(f => f.path === 'scanoria-sdk')!.executable).toBe(true)
    expect(files.find(f => f.path === 'README.md')!.executable).toBe(false)
  })

  it('installateur rejoué par sh : contenu identique, exécutable conservé, jamais d’écrasement', async () => {
    const files = await sdkFiles(join(root, 'sdk'))
    const sh = sdkInstaller(files, '0.10.0')
    const out = join(root, 'out')
    await mkdir(out)
    await writeFile(join(out, 'install.sh'), sh)
    execFileSync('sh', ['install.sh'], { cwd: out, stdio: 'pipe' })
    for (const f of files) expect(await readFile(join(out, 'scanoria-sdk-0.10.0', f.path), 'utf8')).toBe(f.content.endsWith('\n') ? f.content : `${f.content}\n`)
    expect((await stat(join(out, 'scanoria-sdk-0.10.0/scanoria-sdk'))).mode & 0o111).not.toBe(0)
    expect(() => execFileSync('sh', ['install.sh'], { cwd: out, stdio: 'pipe' })).toThrow()
  })

  it('version douteuse remplacée, chemin piégé refusé', () => {
    expect(sdkInstaller([], '1.0; rm -rf /')).toContain('scanoria-sdk-dev')
    expect(() => sdkInstaller([{ path: '../x', content: '', executable: false }], '0.10.0')).toThrow('E_SDK_PATH')
  })
})
