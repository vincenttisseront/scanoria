// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Contrat 44 (0.9, chantier B) : client commun des gestionnaires de tickets
// (H9). Une implémentation par forge (Forgejo, GitHub, GitLab), par le client
// du contrat 30 (forges/tickets.ts), et une pour Jira (tickets/jira.ts).
// - Le texte publié est déjà neutralisé par l'appelant (render.ts) : mentions,
//   images, HTML et liens hors de la console et des références CWE, CVE, OSV ;
//   les implémentations le revalident par leur propre nettoyage avant envoi.
// - Aucune fermeture : l'interface n'en offre pas. Un ticket n'est jamais
//   fermé par l'appliance, seulement créé, complété ou commenté.
// - Délais, tailles et redirections : ceux de forges/http.ts.

export type TrackerKind = 'forgejo' | 'github' | 'gitlab' | 'jira'

/** Ticket distant normalisé. */
export interface RemoteTicket {
  /** Numéro (forge) ou clé (Jira, « SEC-12 »). */
  externalId: string
  /** Lien HTTPS vers le ticket, reconstruit depuis l'adresse du gestionnaire. */
  url: string
  state: 'open' | 'closed'
  title: string
}

/** Contenu d'un ticket à créer ou à mettre à jour, déjà rendu pour ce gestionnaire. */
export interface TicketContent {
  title: string
  body: string
  /** Comptes à qui affecter le ticket (forges seulement, quand la forge le permet). */
  assignees?: string[]
}

export interface TicketClient {
  kind: TrackerKind
  /** Crée un ticket ; une affectation refusée par la forge est retentée sans affectation. */
  create: (content: TicketContent) => Promise<RemoteTicket>
  /** Met à jour le titre et la description (jamais l'état). */
  update: (externalId: string, content: Omit<TicketContent, 'assignees'>) => Promise<void>
  /** Relit un ticket ; null s'il n'existe plus. */
  get: (externalId: string) => Promise<RemoteTicket | null>
  /** Tickets ouverts contenant un repère exact (référence Scanoria : lettres et chiffres seulement). */
  search: (marker: string, max?: number) => Promise<RemoteTicket[]>
  comment: (externalId: string, body: string) => Promise<void>
}

/** Repère de recherche : un seul mot, lettres minuscules et chiffres (aucune syntaxe de requête possible). */
export const MARKER_RE = /^[a-z0-9]{8,64}$/
export const MAX_SEARCH = 10
/** Titre au plus (colonne tickets.title). */
export const MAX_TITLE = 200
/** Description au plus (Jira refuse au-delà de 32 767 caractères). */
export const MAX_BODY = 30_000
/** Affectations au plus. */
export const MAX_ASSIGNEES = 10

/**
 * Titre d'une ligne : caractères de contrôle et bidirectionnels retirés,
 * espaces réduits, borné ; « @ », « # », « ! » et « ~ » suivis d'un gluon
 * (U+2060) : ni mention, ni référence croisée, ni lien Jira.
 */
export function ticketTitle(text: string): string {
  // eslint-disable-next-line no-control-regex
  let s = text.replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g, ' ').replace(/\s+/g, ' ').trim()
  if (s.length > MAX_TITLE) s = `${s.slice(0, MAX_TITLE - 1)}…`
  // Colonne tickets.title : 300 caractères au plus, gluons compris.
  return s ? s.replace(/[@#!~]/g, c => `${c}\u2060`).slice(0, 290) : '-'
}

/** Tickets lisibles d'une liste renvoyée par un gestionnaire ; les éléments invalides sont écartés. */
export function readTickets<T>(items: unknown, limit: number, toTicket: (item: T) => RemoteTicket, keep: (item: T) => boolean = () => true): RemoteTicket[] {
  return (Array.isArray(items) ? items as T[] : []).filter(i => i && keep(i)).slice(0, limit).flatMap((i) => {
    try {
      return [toTicket(i)]
    }
    catch {
      return []
    }
  })
}
