// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Erreur d'infrastructure qui justifie de relancer toute l'analyse (G12).
//
// 1.1.10 : un module d'analyse par IA rendu « skipped » par le runner (§ 3.5,
// indisponibilité de l'IA) n'entre jamais dans le verdict ; son erreur, même de
// classe infra (relais mal préparé), ne relance plus une analyse dont tous les
// autres modules ont fini. Le module reste visible en trou de couverture
// (orchestration, « ai-module-failed »). L'erreur retenue nomme le module en
// cause, repris par le journal d'activité de la tentative suivante.
import type { RunnerError, ScanResult } from './contract'

export function infraErrorOf(result: ScanResult): RunnerError | null {
  if (result.error?.class === 'infra') return result.error
  const m = result.modules.find(x => x.error?.class === 'infra' && !(x.ai_relay === true && x.status === 'skipped'))
  if (!m?.error) return null
  const message = `${m.id}: ${m.error.message}`.slice(0, 2000)
  return { ...m.error, message }
}
