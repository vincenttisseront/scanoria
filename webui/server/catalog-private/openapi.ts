// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Chemins et schémas OpenAPI des catalogues privés et du SDK de scanner
// (0.10, F15), repris par server/api/openapi.json.get.ts.

import { z } from 'zod'
import { addSchema, updateSchema } from './http'

type Role = 'public' | 'viewer' | 'operator' | 'admin'
interface Op { summary: string, role: Role, body?: string, status?: number }

export const PRIVATE_CATALOG_OPS: Record<string, Record<string, Op>> = {
  '/api/catalog/private': {
    get: { summary: 'Private catalogs (F15): name, enterprise key fingerprint, index URL, enabled, last refresh and error, published version and modules (origin private:<name>, shadowed when an official id exists), installed modules coming from each catalog, pending helper request. Never a private key', role: 'admin' },
    post: { summary: 'Add a private catalog {name, public_key (Ed25519 PEM or raw base64), fingerprint (SHA-256 of the 32 key bytes, confirmed by the administrator), index_url?}. Refused: private key pasted (E_PRIVCAT_KEY), fingerprint mismatch, official key. With an index URL the helper fetches it (set-private-catalog): 202 {catalog, request_id}; otherwise 201 {catalog}', role: 'admin', body: 'PrivateCatalogCreate', status: 202 },
  },
  '/api/catalog/private/fingerprint': { post: { summary: 'Preview without side effect: SHA-256 fingerprint of a pasted enterprise key {public_key}, to compare with the one given by the key owner. Private key and official key refused (E_PRIVCAT_KEY {reason}). Nothing stored', role: 'admin', body: 'PrivateCatalogKey' } },
  '/api/catalog/private/{id}': {
    patch: { summary: 'Change a private catalog {enabled?, index_url?, public_key? with fingerprint}. Disabling is refused while an installed module comes from it (E_PRIVCAT_IN_USE {modules}); a key change is re-confirmed, raises an appliance.alert and republishes', role: 'admin', body: 'PrivateCatalogUpdate' },
    delete: { summary: 'Remove a private catalog: refused while an installed module comes from it (E_PRIVCAT_IN_USE {modules}); otherwise unpublished by the helper then deleted, 202 {request_id}', role: 'admin', status: 202 },
  },
  '/api/catalog/private/{id}/refresh': { post: { summary: 'Fetch the private index again from its URL and republish it (set-private-catalog); 202 {request_id}', role: 'admin', status: 202 } },
  '/api/catalog/private/{id}/upload': { put: { summary: 'Upload a signed private index (offline): raw body = flat tar of catalog-index.json, SHA256SUMS, SHA256SUMS.sig and testbeds, 512 MiB at most, as produced by scanoria-sdk sign --tar; verified by the helper with the catalog key only; 202 {request_id}', role: 'admin', status: 202 } },
  '/api/catalog/sdk': { get: { summary: 'Scanner SDK (F15) of the installed version: one POSIX sh installer writing scanoria-sdk (init, validate, test, pack, sign), the module schemas, the documentation and a copy of the official index; ?format=json lists the files. No key, ever', role: 'operator' } },
}

const json = (s: z.ZodType) => z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>

export function privateCatalogSchemas(): Record<string, Record<string, unknown>> {
  return {
    PrivateCatalogCreate: json(addSchema),
    PrivateCatalogUpdate: json(updateSchema),
    PrivateCatalogKey: { type: 'object', additionalProperties: false, required: ['public_key'], properties: { public_key: { type: 'string', minLength: 40, maxLength: 2000 } } },
  }
}
