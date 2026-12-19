// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// F10 : PDF du rapport mensuel, produit SANS navigateur ni service externe
// par pdf-lib (MIT, épinglée, OPEN-SOURCE.md), avec les polices standard du
// PDF (aucune police embarquée, aucun fichier lu). Le texte IA (I20) est
// placé dans un encadré marqué « proposé par IA » avec le modèle et son
// empreinte ; sans lui, le rapport est complet.

import { PDFDocument, StandardFonts, rgb, type PDFFont, type PDFPage } from 'pdf-lib'
import { SEVERITIES, total, type MonthlyData, type SeverityCounts } from './monthly'

export interface MonthlyComment {
  headline: string
  trends: string
  attention: string[]
  model: string
  digest: string | null
}

const T = {
  fr: {
    title: 'Rapport mensuel de sécurité', global: 'Toute l\'appliance', period: 'Période', generated: 'Produit le',
    trends: 'Tendances par gravité', sev: 'Gravité', new: 'Nouveaux', fixed: 'Corrigés', open: 'Ouverts', prev: 'Mois précédent : {n} nouveaux, {f} corrigés.',
    debt: 'Dette et délais', age: 'Âge des résultats ouverts : moins de 30 jours {a}, 30 à 90 jours {b}, plus de 90 jours {c}.',
    delay: 'Délai de correction (jours) : médiane {m}, 90e centile {p}, sur {n} résultats corrigés.', secrets: 'Secrets encore à révoquer : {n}.',
    exceptions: 'Exceptions', exc: 'Actives : {a}. Échéance dans les 30 jours : {e}. Demandes en attente : {r}.',
    coverage: 'Couverture (G15)', gaps: 'Dernières analyses avec des trous de couverture : {n}.', nogap: 'Aucun trou de couverture signalé.',
    health: 'Santé des analyses (G20)', scans: 'Analyses : {t} (terminées {d}, en échec {e}, annulées {c}). Durée moyenne : {s}.',
    failed: 'Modules en échec le plus souvent', feeds: 'Bases de vulnérabilités', feedLine: '{id} : {status}, mise à jour {at}',
    projects: 'Projets les plus exposés', projLine: '{name} : {open} ouverts ({c} critiques, {h} élevés), {n} nouveaux, {f} corrigés',
    ai: 'Analyse proposée par IA', aiNote: 'Texte proposé par IA ({model}), à vérifier : il ne décide rien.', attention: 'Points d\'attention',
    veille: 'Veille vulnérabilités (W18)', veilleLine: 'Semaine {w} : {n} avis nouveaux ({h} à haut risque), {a} alertes, {f} corrigés, {o} à haut risque encore ouverts{top}', veilleTop: ' ; avis : {list}', veilleStale: 'bases trop anciennes : {list}', veilleAi: 'Résumé proposé par IA ({model}) : {s}',
    none: 'aucune', never: 'jamais', page: 'Page', footer: 'Scanoria · rapport produit par l\'appliance, agrégats seulement (aucun code ni chemin).',
  },
  en: {
    title: 'Monthly security report', global: 'Whole appliance', period: 'Period', generated: 'Generated on',
    trends: 'Trends by severity', sev: 'Severity', new: 'New', fixed: 'Fixed', open: 'Open', prev: 'Previous month: {n} new, {f} fixed.',
    debt: 'Debt and time to fix', age: 'Age of open findings: under 30 days {a}, 30 to 90 days {b}, over 90 days {c}.',
    delay: 'Time to fix (days): median {m}, 90th percentile {p}, over {n} fixed findings.', secrets: 'Secrets still to revoke: {n}.',
    exceptions: 'Exceptions', exc: 'Active: {a}. Expiring within 30 days: {e}. Pending requests: {r}.',
    coverage: 'Coverage (G15)', gaps: 'Latest scans with coverage gaps: {n}.', nogap: 'No coverage gap reported.',
    health: 'Scan health (G20)', scans: 'Scans: {t} (done {d}, failed {e}, cancelled {c}). Average duration: {s}.',
    failed: 'Most frequently failing modules', feeds: 'Vulnerability feeds', feedLine: '{id}: {status}, updated {at}',
    projects: 'Most exposed projects', projLine: '{name}: {open} open ({c} critical, {h} high), {n} new, {f} fixed',
    ai: 'Analysis proposed by AI', aiNote: 'Text proposed by AI ({model}), to be checked: it decides nothing.', attention: 'Points of attention',
    veille: 'Vulnerability watch (W18)', veilleLine: 'Week {w}: {n} new advisories ({h} high risk), {a} alerts, {f} fixed, {o} high risk still open{top}', veilleTop: '; advisories: {list}', veilleStale: 'databases too old: {list}', veilleAi: 'Summary proposed by AI ({model}): {s}',
    none: 'none', never: 'never', page: 'Page', footer: 'Scanoria · report produced by the appliance, aggregates only (no code or path).',
  },
}

export const SEV_COLORS: Record<string, [number, number, number]> = {
  critical: [0.6, 0.11, 0.11], high: [0.86, 0.35, 0.1], medium: [0.85, 0.65, 0.1], low: [0.2, 0.45, 0.75], info: [0.45, 0.45, 0.5],
}

/** Texte limité au jeu WinAnsi des polices standard (sinon pdf-lib refuse le caractère). */
export function winAnsi(s: string): string {
  return s
    .replace(/[\u202F\u2007\u00A0]/g, ' ')
    .replace(/[\u2018\u2019]/g, '\'').replace(/[\u201C\u201D]/g, '"')
    .replace(/[^\x20-\x7E\u00A1-\u00FF\u0152\u0153\u20AC\u2013\u2014\u2022\u2026]/g, '?')
}

function fill(tpl: string, v: Record<string, string | number | null>): string {
  return tpl.replace(/\{(\w+)\}/g, (_m, k: string) => String(v[k] ?? '—'))
}

export class Writer {
  page!: PDFPage
  y = 0
  pages = 0
  readonly margin = 50
  readonly width = 595.28
  readonly height = 841.89
  constructor(private doc: PDFDocument, private font: PDFFont, private bold: PDFFont, private footer: string, private pageWord: string) {
    this.newPage()
  }

  newPage(): void {
    this.page = this.doc.addPage([this.width, this.height])
    this.pages += 1
    this.y = this.height - this.margin
    this.page.drawText(winAnsi(`${this.footer}   ${this.pageWord} ${this.pages}`), { x: this.margin, y: 28, size: 7.5, font: this.font, color: rgb(0.45, 0.45, 0.5) })
  }

  ensure(h: number): void {
    if (this.y - h < this.margin) this.newPage()
  }

  wrap(text: string, size: number, font: PDFFont, maxWidth: number): string[] {
    const out: string[] = []
    for (const para of winAnsi(text).split('\n')) {
      let line = ''
      for (const word of para.split(/\s+/).filter(Boolean)) {
        const next = line ? `${line} ${word}` : word
        if (font.widthOfTextAtSize(next, size) <= maxWidth) line = next
        else {
          if (line) out.push(line)
          line = word
          while (font.widthOfTextAtSize(line, size) > maxWidth && line.length > 1) {
            let cut = line.length - 1
            while (cut > 1 && font.widthOfTextAtSize(line.slice(0, cut), size) > maxWidth) cut--
            out.push(line.slice(0, cut))
            line = line.slice(cut)
          }
        }
      }
      out.push(line)
    }
    return out
  }

  text(s: string, opts: { size?: number, bold?: boolean, indent?: number, color?: [number, number, number] } = {}): void {
    const size = opts.size ?? 10
    const font = opts.bold ? this.bold : this.font
    const x = this.margin + (opts.indent ?? 0)
    for (const line of this.wrap(s, size, font, this.width - x - this.margin)) {
      this.ensure(size + 4)
      this.page.drawText(line, { x, y: this.y - size, size, font, color: rgb(...(opts.color ?? [0.07, 0.09, 0.15])) })
      this.y -= size + 4
    }
  }

  heading(s: string): void {
    this.ensure(40)
    this.y -= 10
    this.text(s, { size: 13, bold: true })
    this.page.drawLine({ start: { x: this.margin, y: this.y + 1 }, end: { x: this.width - this.margin, y: this.y + 1 }, thickness: 0.5, color: rgb(0.8, 0.8, 0.85) })
    this.y -= 6
  }

  /** Tableau des gravités avec barres proportionnelles. */
  severityTable(cols: { label: string, values: SeverityCounts }[], sevLabel: string): void {
    const max = Math.max(1, ...cols.flatMap(c => SEVERITIES.map(s => c.values[s])))
    this.ensure(20 + 16 * SEVERITIES.length)
    const x0 = this.margin
    const colW = 120
    this.page.drawText(winAnsi(sevLabel), { x: x0, y: this.y - 10, size: 9, font: this.bold })
    cols.forEach((c, i) => this.page.drawText(winAnsi(c.label), { x: x0 + 80 + i * colW, y: this.y - 10, size: 9, font: this.bold }))
    this.y -= 18
    for (const s of SEVERITIES) {
      this.page.drawText(s, { x: x0, y: this.y - 9, size: 9, font: this.font })
      cols.forEach((c, i) => {
        const v = c.values[s]
        const bx = x0 + 80 + i * colW
        this.page.drawRectangle({ x: bx, y: this.y - 10, width: Math.max(1, (v / max) * 70), height: 9, color: rgb(...(SEV_COLORS[s] ?? [0.5, 0.5, 0.5])) })
        this.page.drawText(String(v), { x: bx + 76, y: this.y - 9, size: 9, font: this.font })
      })
      this.y -= 15
    }
    this.y -= 4
  }

  box(lines: { s: string, bold?: boolean, size?: number }[]): void {
    const pad = 8
    const inner = this.width - 2 * this.margin - 2 * pad
    const wrapped = lines.map(l => ({ ...l, rows: this.wrap(l.s, l.size ?? 10, l.bold ? this.bold : this.font, inner) }))
    const h = wrapped.reduce((n, l) => n + l.rows.length * ((l.size ?? 10) + 4), 0) + 2 * pad
    this.ensure(Math.min(h, this.height - 2 * this.margin))
    const top = this.y
    this.page.drawRectangle({ x: this.margin, y: top - h, width: this.width - 2 * this.margin, height: h, color: rgb(0.96, 0.94, 1), borderColor: rgb(0.55, 0.36, 0.96), borderWidth: 0.8 })
    let y = top - pad
    for (const l of wrapped) {
      const size = l.size ?? 10
      for (const r of l.rows) {
        this.page.drawText(r, { x: this.margin + pad, y: y - size, size, font: l.bold ? this.bold : this.font, color: rgb(0.2, 0.1, 0.4) })
        y -= size + 4
      }
    }
    this.y = top - h - 8
  }
}

/** PDF du rapport ; `comment` facultatif (I20). Dates figées : même entrée, même document. */
export async function renderMonthlyPdf(d: MonthlyData, comment: MonthlyComment | null, generatedAt: Date): Promise<Uint8Array> {
  const t = T[d.locale]
  const doc = await PDFDocument.create()
  doc.setTitle(winAnsi(`${t.title} ${d.period.slice(0, 7)}`))
  doc.setAuthor('Scanoria')
  doc.setProducer('Scanoria')
  doc.setCreator('Scanoria')
  doc.setCreationDate(generatedAt)
  doc.setModificationDate(generatedAt)
  const font = await doc.embedFont(StandardFonts.Helvetica)
  const bold = await doc.embedFont(StandardFonts.HelveticaBold)
  const w = new Writer(doc, font, bold, t.footer, t.page)

  w.text(t.title, { size: 20, bold: true })
  w.text(d.project ? `${d.project.name} (${d.project.slug})` : t.global, { size: 12 })
  w.text(`${t.period} : ${d.period} – ${d.period_end} · ${t.generated} ${generatedAt.toISOString().slice(0, 10)}`.replace(' : ', d.locale === 'fr' ? ' : ' : ': '), { size: 9, color: [0.4, 0.4, 0.45] })

  if (comment) {
    w.y -= 8
    w.box([
      { s: t.ai, bold: true, size: 11 },
      { s: fill(t.aiNote, { model: `${comment.model}${comment.digest ? ` ${comment.digest.slice(0, 19)}` : ''}` }), size: 8 },
      { s: comment.headline, bold: true },
      { s: comment.trends },
      ...(comment.attention.length ? [{ s: t.attention, bold: true }, ...comment.attention.map(a => ({ s: `• ${a}` }))] : []),
    ])
  }

  w.heading(t.trends)
  w.severityTable([
    { label: t.new, values: d.findings.new_by_severity },
    { label: t.fixed, values: d.findings.fixed_by_severity },
    { label: t.open, values: d.findings.open_by_severity },
  ], t.sev)
  w.text(fill(t.prev, { n: d.findings.previous.new_total, f: d.findings.previous.fixed_total }))
  w.text(`${t.new} : ${total(d.findings.new_by_severity)} · ${t.fixed} : ${total(d.findings.fixed_by_severity)} · ${t.open} : ${total(d.findings.open_by_severity)}`.replace(/ : /g, d.locale === 'fr' ? ' : ' : ': '))

  w.heading(t.debt)
  w.text(fill(t.age, { a: d.findings.open_age.lt30, b: d.findings.open_age.d30_90, c: d.findings.open_age.gt90 }))
  w.text(fill(t.delay, { m: d.fix_delay_days.median, p: d.fix_delay_days.p90, n: d.fix_delay_days.count }))
  w.text(fill(t.secrets, { n: d.findings.secrets_to_revoke }))

  w.heading(t.exceptions)
  w.text(fill(t.exc, { a: d.exceptions.active, e: d.exceptions.expiring_30d, r: d.exceptions.requested }))

  w.heading(t.coverage)
  const kinds = Object.entries(d.coverage.gaps_by_kind)
  w.text(kinds.length ? fill(t.gaps, { n: d.coverage.scans_with_gaps }) : t.nogap)
  for (const [k, n] of kinds) w.text(`• ${k} : ${n}`.replace(' : ', d.locale === 'fr' ? ' : ' : ': '), { indent: 10 })

  w.heading(t.health)
  w.text(fill(t.scans, { t: d.scans.total, d: d.scans.done, e: d.scans.error, c: d.scans.cancelled, s: d.scans.avg_duration_s === null ? '—' : `${d.scans.avg_duration_s} s` }))
  if (d.scans.failed_modules.length) {
    w.text(t.failed, { bold: true })
    for (const m of d.scans.failed_modules) w.text(`• ${m.module} : ${m.count}`.replace(' : ', d.locale === 'fr' ? ' : ' : ': '), { indent: 10 })
  }

  w.heading(t.feeds)
  if (!d.feeds.length) w.text(t.none)
  for (const f of d.feeds) w.text(`• ${fill(t.feedLine, { id: f.id, status: f.status, at: f.updated_at ? f.updated_at.slice(0, 10) : t.never })}`, { indent: 10 })

  if (d.veille?.length) {
    w.heading(t.veille)
    for (const v of d.veille) {
      const top = v.top.length ? fill(t.veilleTop, { list: v.top.join(', ') }) : ''
      w.text(`• ${fill(t.veilleLine, { w: v.week, n: v.advisories_new, h: v.advisories_new_high_risk, a: v.alerts, f: v.fixed, o: v.open_high_risk, top })}`, { indent: 10 })
      if (v.stale_sources.length) w.text(fill(t.veilleStale, { list: v.stale_sources.join(', ') }), { indent: 20, size: 8 })
      if (v.summary) w.text(fill(t.veilleAi, { model: v.summary.model, s: v.summary.headline }), { indent: 20, size: 8 })
    }
  }

  if (d.projects.length) {
    w.heading(t.projects)
    for (const p of d.projects.slice(0, 25)) {
      w.text(`• ${fill(t.projLine, { name: p.name, open: p.open, c: p.open_critical, h: p.open_high, n: p.new, f: p.fixed })}`, { indent: 10 })
    }
  }
  return await doc.save({ useObjectStreams: false })
}
