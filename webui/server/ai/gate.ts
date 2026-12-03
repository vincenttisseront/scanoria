// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Accès unique au serveur Ollama pour tout le service scanoria-ai (CLAUDE.md
// § 3.5, « concurrence 1 par défaut ») : la file de tâches IA et le relais des
// modules d'analyse par IA (K) passent par ce même guichet. Un serveur sans
// GPU ne traite qu'une requête à la fois : deux appels simultanés doublaient
// l'attente de chacun et faisaient dépasser les délais des deux côtés.
//
// Ordre de service quand plusieurs appels attendent : priorité décroissante,
// puis ordre d'arrivée. La file se sert avec la priorité de sa tâche la plus
// urgente (sonde, banc d'essai, demande d'une personne, précalcul) ; le relais
// avec GATE_PRIORITY_RELAY, entre les demandes des personnes et les précalculs.

/** Relais des modules K : après les demandes des personnes (50), avant les précalculs (10). */
export const GATE_PRIORITY_RELAY = 30

type Waiter = { priority: number, seq: number, tag: string, resolve: () => void }

export class OllamaGate {
  private busy = false
  private seq = 0
  private waiters: Waiter[] = []

  /** Le serveur est-il occupé, ou un appel attend-il déjà ? */
  get idle(): boolean {
    return !this.busy && this.waiters.length === 0
  }

  /** Nombre d'appels en attente portant cette étiquette. */
  waiting(tag: string): number {
    return this.waiters.filter(w => w.tag === tag).length
  }

  /** Priorité la plus haute parmi les appels en attente (null : personne n'attend). */
  topWaiting(): number | null {
    return this.waiters.length ? Math.max(...this.waiters.map(w => w.priority)) : null
  }

  /**
   * Prend le guichet tout de suite s'il est libre et qu'aucun appel plus
   * prioritaire n'attend ; sinon rend false sans attendre.
   */
  tryAcquire(priority: number): boolean {
    if (this.busy) return false
    const top = this.topWaiting()
    if (top !== null && top >= priority) return false
    this.busy = true
    return true
  }

  /** Attend son tour, avec la priorité donnée. */
  acquire(priority: number, tag = ''): Promise<void> {
    if (!this.busy && this.waiters.length === 0) {
      this.busy = true
      return Promise.resolve()
    }
    return new Promise<void>((resolve) => {
      this.waiters.push({ priority, seq: this.seq++, tag, resolve })
    })
  }

  release(): void {
    if (!this.waiters.length) {
      this.busy = false
      return
    }
    this.waiters.sort((a, b) => b.priority - a.priority || a.seq - b.seq)
    const next = this.waiters.shift()!
    next.resolve()
  }

  async run<T>(priority: number, fn: () => Promise<T>, tag = ''): Promise<T> {
    await this.acquire(priority, tag)
    try {
      return await fn()
    }
    finally {
      this.release()
    }
  }
}
