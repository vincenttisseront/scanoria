// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Petites figures du tableau de bord, dessinées en SVG sans bibliothèque :
// anneau de score, barre segmentée (un tout réparti en parts) et courbe de
// tendance à deux séries. Astryx n'a pas ces figures : ce sont les seuls
// éléments tracés à la main, avec les couleurs du thème (variables --color-*).
// Une figure ne porte jamais seule l'information : chaque appelant affiche les
// valeurs en texte à côté, et la figure a un nom accessible qui les reprend.

import { useState } from 'react'

export type Tone = 'success' | 'warning' | 'error' | 'accent' | 'neutral'

export const TONE_COLOR: Record<Tone, string> = {
  success: 'var(--color-success)',
  warning: 'var(--color-warning)',
  error: 'var(--color-error)',
  accent: 'var(--color-accent)',
  neutral: 'var(--color-border-emphasized)',
}

// Le thème n'a pas d'orange plein (ses oranges sont un fond pâle et un texte sombre) : orange 500 et 400 de la
// même palette que ses autres couleurs d'état.
const ORANGE = 'light-dark(oklch(70.5% 0.213 47.604), oklch(75% 0.183 55.934))'

/** Couleur d'une gravité normalisée, comme SeverityBadge. */
export const SEVERITY_COLOR: Record<string, string> = {
  critical: 'var(--color-error)',
  high: ORANGE,
  medium: 'var(--color-warning)',
  low: 'var(--color-info)',
  info: 'var(--color-border-emphasized)',
}

const RING_R = 30
const RING_C = 2 * Math.PI * RING_R

/** Score sur 100 dans un anneau ; le nombre est écrit au centre. */
export function ScoreRing({ score, tone, label, size = 76 }: { score: number, tone: Tone, label: string, size?: number }) {
  const value = Math.min(100, Math.max(0, score))
  return (
    <svg viewBox="0 0 72 72" width={size} height={size} role="img" aria-label={label} data-testid="score-ring" style={{ flexShrink: 0 }}>
      <circle cx="36" cy="36" r={RING_R} fill="none" strokeWidth="6" style={{ stroke: 'var(--color-background-gray)' }} />
      <circle
        cx="36"
        cy="36"
        r={RING_R}
        fill="none"
        strokeWidth="6"
        strokeLinecap="round"
        strokeDasharray={`${(RING_C * value) / 100} ${RING_C}`}
        transform="rotate(-90 36 36)"
        style={{ stroke: TONE_COLOR[tone], transition: 'stroke-dasharray 400ms ease' }}
      />
      <text
        x="36"
        y="37"
        textAnchor="middle"
        dominantBaseline="middle"
        aria-hidden="true"
        data-testid="health-score"
        style={{ fill: 'var(--color-text-primary)', fontSize: 22, fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}
      >
        {value}
      </text>
    </svg>
  )
}

export interface Segment {
  key: string
  value: number
  color: string
  /** Nom et valeur de la part, lus au survol et par un lecteur d'écran. */
  label: string
}

/**
 * Barre fine d'un tout réparti en parts : largeurs proportionnelles, 2 px de
 * fond entre deux parts, rien pour une part à zéro. Sans valeur, piste vide.
 */
export function SegmentBar({ segments, label, testId }: { segments: Segment[], label: string, testId?: string }) {
  const shown = segments.filter(s => s.value > 0)
  return (
    <span
      role="img"
      aria-label={label}
      data-testid={testId}
      style={{ display: 'flex', gap: 2, height: 8, width: '100%', borderRadius: 'var(--radius-full)', overflow: 'hidden', backgroundColor: shown.length ? 'transparent' : 'var(--color-background-gray)' }}
    >
      {shown.map(s => (
        <span key={s.key} title={s.label} data-segment={s.key} style={{ flexGrow: s.value, flexBasis: 0, minWidth: 4, backgroundColor: s.color }} />
      ))}
    </span>
  )
}

const SPARK_W = 160
const SPARK_H = 36

function sparkPath(values: number[], max: number): string {
  const n = values.length
  return values.map((v, i) => `${i ? 'L' : 'M'}${((SPARK_W * i) / Math.max(1, n - 1)).toFixed(1)},${(SPARK_H - 2 - ((SPARK_H - 4) * v) / max).toFixed(1)}`).join(' ')
}

/**
 * Tendance sur une même échelle : série principale (trait d'accent) et
 * sous-ensemble grave (trait rouge, toujours en dessous). Le survol d'un jour
 * trace un repère et rend son indice à l'appelant, qui affiche les valeurs.
 */
export function Sparkline({ open, severe, label, pointTitle, onHover, width = SPARK_W }: {
  open: number[]
  severe: number[]
  label: string
  pointTitle: (index: number) => string
  onHover?: (index: number | null) => void
  width?: number
}) {
  const [hover, setHover] = useState<number | null>(null)
  const max = Math.max(1, ...open)
  const step = SPARK_W / Math.max(1, open.length - 1)
  const set = (i: number | null) => {
    setHover(i)
    onHover?.(i)
  }
  return (
    <svg
      viewBox={`0 0 ${SPARK_W} ${SPARK_H}`}
      width={width}
      height={SPARK_H}
      preserveAspectRatio="none"
      role="img"
      aria-label={label}
      data-testid="sparkline"
      // Au-dessus du lien étendu d'une ligne cliquable, pour recevoir le survol.
      style={{ overflow: 'visible', flexShrink: 0, position: 'relative', zIndex: 1 }}
      onMouseLeave={() => set(null)}
    >
      <line x1="0" x2={SPARK_W} y1={SPARK_H - 2} y2={SPARK_H - 2} strokeWidth="1" vectorEffect="non-scaling-stroke" style={{ stroke: 'var(--color-border)' }} />
      <path d={sparkPath(open, max)} fill="none" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" style={{ stroke: 'var(--color-accent)' }} />
      {severe.some(n => n > 0) && (
        <path d={sparkPath(severe, max)} fill="none" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" data-series="severe" style={{ stroke: 'var(--color-error)' }} />
      )}
      {hover !== null && (
        <line x1={hover * step} x2={hover * step} y1="0" y2={SPARK_H} strokeWidth="1" vectorEffect="non-scaling-stroke" data-testid="sparkline-cursor" style={{ stroke: 'var(--color-text-secondary)' }} />
      )}
      {open.map((_, i) => (
        <rect key={i} x={i * step - step / 2} y="0" width={step} height={SPARK_H} fill="transparent" data-point={i} onMouseEnter={() => set(i)}>
          <title>{pointTitle(i)}</title>
        </rect>
      ))}
    </svg>
  )
}

/** Repère de légende : un trait de la couleur de la série. */
export function LegendMark({ color }: { color: string }) {
  return <span aria-hidden="true" style={{ display: 'inline-block', width: 16, height: 2, borderRadius: 'var(--radius-full)', backgroundColor: color }} />
}
