// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Téléchargement d'un fichier produit par l'API (export des résultats,
// rapport PDF) : la session suit la requête, le nom vient de
// Content-Disposition, une réponse en erreur lève une erreur portant son
// statut et son corps JSON (lue par useScanText().scanError).

export async function downloadFile(url: string, fallbackName: string): Promise<void> {
  const res = await fetch(url, { credentials: 'same-origin' })
  if (!res.ok) {
    let data: unknown = null
    try {
      data = await res.json()
    }
    catch {
      // corps vide
    }
    throw Object.assign(new Error(res.statusText), { status: res.status, data })
  }
  const blob = await res.blob()
  const href = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = href
  a.download = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') ?? '')?.[1] ?? fallbackName
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(href), 1000)
}

export function useFileDownload() {
  return { downloadFile }
}
