// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Garde réseau des outils Node des modules DAST par IA (0.10, K10 promptfoo),
// chargée par « node --require » avant l'outil. Défense en profondeur : le
// conteneur ne joint déjà que la cible et le relais (réseau target+ai-relay,
// nftables, aucun DNS) ; cette garde refuse en plus, dans le processus, toute
// connexion vers un autre hôte (télémétrie « telemetry disabled » que
// promptfoo envoie même désactivée, partage, génération distante…), et
// compte les refus dans SCANORIA_NETGUARD_LOG (nom d'hôte seulement, jamais
// de contenu). Hôtes permis : SCANORIA_NETGUARD_ALLOW, liste « hôte:port »
// séparée par des virgules.
'use strict'

const net = require('node:net')
const fs = require('node:fs')

const allowed = new Set(String(process.env.SCANORIA_NETGUARD_ALLOW || '')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean))
const logFile = process.env.SCANORIA_NETGUARD_LOG || ''

function record(host, port) {
  if (!logFile) return
  try {
    fs.appendFileSync(logFile, JSON.stringify({ host: String(host).slice(0, 255), port: Number(port) || 0 }) + '\n')
  }
  catch { /* journal facultatif : la connexion reste refusée */ }
}

function target(args) {
  const a = args[0]
  if (Array.isArray(a)) return target(a)
  if (a && typeof a === 'object') return a.path && !a.host && !a.hostname ? { path: a.path } : { host: a.host || a.hostname || 'localhost', port: a.port }
  if (typeof a === 'string' && Number.isNaN(Number(a))) return { path: a }
  return { host: typeof args[1] === 'string' ? args[1] : 'localhost', port: a }
}

function permitted(t) {
  if (t.path && !t.host) return false   // aucun socket Unix : le pont du relais écoute en TCP local
  const host = String(t.host || '').toLowerCase().replace(/^\[|\]$/g, '')
  return allowed.has(`${host}:${Number(t.port) || 0}`)
}

const original = net.Socket.prototype.connect
net.Socket.prototype.connect = function guardedConnect(...args) {
  const t = target(args)
  if (!permitted(t)) {
    record(t.host || t.path || '?', t.port)
    const err = Object.assign(new Error(`scanoria netguard: connection to ${t.host || 'socket'} refused`), { code: 'ECONNREFUSED' })
    process.nextTick(() => this.destroy(err))
    return this
  }
  return original.apply(this, args)
}
