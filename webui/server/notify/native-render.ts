// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// J10, contrat 58 : corps des messages Mattermost, Teams et Matrix, et trames
// syslog des alertes, à partir du rendu neutre du notifier (renderBlocks).
// Sans dépendance hors de render.ts et syslog-format.ts : aussi chargé par
// tests/b54-supervision.sh. Les configurations sont validées par native.ts.

import { escapeHtml, renderBlocks, type NotifyData, type NotifyEvent, type RenderContext, type RenderedBlocks } from './render'
import { SD_ID, formatSyslog, MAX_STREAM_BYTES, MAX_UDP_BYTES, type Facility, type Severity } from './syslog-format'

export interface MattermostView { channel: string | null }
export interface TeamsView { format: 'adaptive-card' | 'text' }
export interface SyslogView { transport: 'tls' | 'tcp' | 'udp', facility: Facility, severity: Severity | null }

/** Échappe le Markdown (Mattermost) : aucun lien, image, titre, tableau ni mise en forme venus d'une donnée. */
export function escapeMarkdown(s: string): string {
  return s.replace(/[\\`*_{}[\]()#+!|<>~]/g, m => `\\${m}`)
}

/**
 * Teams (cartes adaptatives) : le sous-ensemble Markdown des TextBlock
 * n'accepte pas l'échappement par « \ » ; une espace sans chasse casse
 * chaque construction (lien « ](», gras « ** », italique, liste, titre).
 */
export function neutralizeCardText(s: string): string {
  return s.replace(/([[\]()*_~`#>|!<])/g, '$1\u200B')
}

function markdown(r: RenderedBlocks, count: number, esc: (s: string) => string = escapeMarkdown): string {
  const out: string[] = [`**${esc(`Scanoria · ${r.subject}`)}**${count > 1 ? ` (${count})` : ''}`, esc(r.intro)]
  for (const b of r.blocks) {
    out.push('')
    if (b.heading) out.push(`**${esc(b.heading)}**`)
    for (const l of b.lines) out.push(`${l.startsWith('- ') ? '- ' : ''}${esc(l.replace(/^- /, ''))}`)
    if (b.ai) out.push(`> _${esc(`${r.aiLabel} · ${b.ai.model}`)}_ : ${esc(b.ai.text)}`)
    if (b.link) out.push(`[${esc(r.open)}](${b.link})`)
  }
  return out.join('\n')
}

export function mattermostPayload(event: NotifyEvent, group: NotifyData[], ctx: RenderContext, cfg: MattermostView): Record<string, unknown> {
  const r = renderBlocks(event, group, ctx)
  return { username: 'Scanoria', text: markdown(r, group.length), ...(cfg.channel ? { channel: cfg.channel } : {}) }
}

export function teamsPayload(event: NotifyEvent, group: NotifyData[], ctx: RenderContext, cfg: TeamsView): Record<string, unknown> {
  const r = renderBlocks(event, group, ctx)
  if (cfg.format === 'text') return { text: markdown(r, group.length, neutralizeCardText) }
  const body: Record<string, unknown>[] = [
    { type: 'TextBlock', text: neutralizeCardText(`Scanoria · ${r.subject}${group.length > 1 ? ` (${group.length})` : ''}`), weight: 'Bolder', size: 'Medium', wrap: true },
    { type: 'TextBlock', text: neutralizeCardText(r.intro), wrap: true },
  ]
  const actions: Record<string, unknown>[] = []
  for (const b of r.blocks) {
    if (b.heading) body.push({ type: 'TextBlock', text: neutralizeCardText(b.heading), weight: 'Bolder', wrap: true, spacing: 'Medium' })
    for (const l of b.lines) body.push({ type: 'TextBlock', text: neutralizeCardText(l), wrap: true, spacing: 'None' })
    if (b.ai) body.push({ type: 'TextBlock', text: neutralizeCardText(`${r.aiLabel} · ${b.ai.model} : ${b.ai.text}`), wrap: true, isSubtle: true })
    if (b.link && actions.length < 5 && !actions.some(a => a.url === b.link)) actions.push({ type: 'Action.OpenUrl', title: r.open, url: b.link })
  }
  return {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: { type: 'AdaptiveCard', version: '1.4', body: body.slice(0, 120), ...(actions.length ? { actions } : {}) },
    }],
  }
}

export function matrixPayload(event: NotifyEvent, group: NotifyData[], ctx: RenderContext): Record<string, unknown> {
  const r = renderBlocks(event, group, ctx)
  const text: string[] = [`Scanoria · ${r.subject}${group.length > 1 ? ` (${group.length})` : ''}`, r.intro]
  const html: string[] = [`<p><strong>${escapeHtml(`Scanoria · ${r.subject}`)}</strong>${group.length > 1 ? ` (${group.length})` : ''}</p>`, `<p>${escapeHtml(r.intro)}</p>`]
  for (const b of r.blocks) {
    text.push('')
    if (b.heading) {
      text.push(b.heading)
      html.push(`<p><strong>${escapeHtml(b.heading)}</strong></p>`)
    }
    text.push(...b.lines)
    html.push(`<ul>${b.lines.map(l => `<li>${escapeHtml(l.replace(/^- /, ''))}</li>`).join('')}</ul>`)
    if (b.ai) {
      text.push(`${r.aiLabel} · ${b.ai.model} : ${b.ai.text}`)
      html.push(`<blockquote><em>${escapeHtml(`${r.aiLabel} · ${b.ai.model}`)}</em> : ${escapeHtml(b.ai.text)}</blockquote>`)
    }
    if (b.link) {
      text.push(`${r.open} : ${b.link}`)
      html.push(`<p><a href="${escapeHtml(b.link)}">${escapeHtml(r.open)}</a></p>`)
    }
  }
  return { 'msgtype': 'm.notice', 'body': text.join('\n'), 'format': 'org.matrix.custom.html', 'formatted_body': html.join(''), 'm.mentions': {} }
}

/** Gravité syslog par défaut d'un événement. */
export const EVENT_SEVERITY: Record<NotifyEvent, Severity> = {
  'finding.malicious': 'crit',
  'appliance.alert': 'err',
  'secret.new': 'err',
  'finding.kev': 'err',
  'veille.alert': 'err',
  'veille.weekly': 'info',
  'online.changed': 'warning',
  'scan.failed': 'err',
  'deploy.failed': 'err',
  'backup.failed': 'err',
  'module.update-failed': 'err',
  'gate.blocked': 'warning',
  'secret.unrevoked': 'warning',
  'module.vulnerable': 'warning',
  'feed.stale': 'warning',
  'login.failed': 'warning',
  'exception.requested': 'notice',
  'exception.expiring': 'notice',
  'release.verdict': 'notice',
  'remediation.opened': 'info',
  'scan.summary': 'info',
  'report.monthly': 'info',
  'findings.weekly': 'info',
}

/** Une trame par élément du groupe : MSGID = événement, données structurées sans texte libre long. */
export function syslogFrames(event: NotifyEvent, group: NotifyData[], ctx: RenderContext & { deliveryId: string, hostname: string | null, now: Date }, cfg: SyslogView): string[] {
  const max = cfg.transport === 'udp' ? MAX_UDP_BYTES : MAX_STREAM_BYTES
  return group.map((d, i) => {
    const r = renderBlocks(event, [d], ctx)
    const b = r.blocks[0]!
    const params: Record<string, string | number | boolean | null | undefined> = {
      event,
      delivery: ctx.deliveryId,
      index: group.length > 1 ? i + 1 : undefined,
      project: d.project ? b.lines[0]?.replace(/^[^:]*:\s*/, '') : undefined,
      scan: d.scan?.number,
      verdict: d.scan?.verdict ?? undefined,
      url: b.link ?? undefined,
    }
    const msg = [`${r.subject}${b.heading ? ` : ${b.heading}` : ''}`, ...b.lines.map(l => l.replace(/^- /, ''))].join(' · ')
    return formatSyslog({
      facility: cfg.facility,
      severity: cfg.severity ?? EVENT_SEVERITY[event],
      timestamp: ctx.now,
      hostname: ctx.hostname,
      procId: process.pid,
      msgId: event,
      sd: [{ id: SD_ID, params }],
      msg,
    }, max)
  })
}
