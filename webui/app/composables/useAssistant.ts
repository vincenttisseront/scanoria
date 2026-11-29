// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// I21 (0.9) : état partagé du panneau « Demander à Scanoria » : ouvert ou
// non, et contexte de la page (projet, analyse, résultat) déduit du chemin,
// ou fixé par une page (le détail d'un résultat ouvert dans les Résultats).

export interface AssistantPageContext {
  type: 'project' | 'scan' | 'finding'
  id: string
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

/** Contexte tiré du chemin et des filtres de la page ; null en dehors d'un projet, d'une analyse ou d'un résultat. */
export function contextFromRoute(path: string, query: Record<string, unknown>): AssistantPageContext | null {
  const m = /^\/(projects|scans)\/([^/]+)$/.exec(path)
  if (m && UUID.test(m[2]!)) return { type: m[1] === 'projects' ? 'project' : 'scan', id: m[2]! }
  if (path === '/findings') {
    const pick = (k: string) => (typeof query[k] === 'string' && UUID.test(query[k]) ? query[k] : null)
    const finding = pick('finding')
    if (finding) return { type: 'finding', id: finding }
    const scan = pick('scan_id')
    if (scan) return { type: 'scan', id: scan }
    const project = pick('project_id')
    if (project) return { type: 'project', id: project }
  }
  return null
}

export function useAssistant() {
  const open = useState<boolean>('assistant-open', () => false)
  const override = useState<AssistantPageContext | null>('assistant-page-context', () => null)
  const enabled = useState<boolean>('assistant-enabled', () => false)
  const checkedAt = useState<number>('assistant-enabled-at', () => 0)
  const retentionDays = useState<number>('assistant-retention-days', () => 30)
  const route = useRoute()
  const { api } = useApi()
  const session = useSession()

  const pageContext = computed<AssistantPageContext | null>(() => override.value ?? contextFromRoute(route.path, route.query))

  /** Connecteur IA actif ? Relu au plus toutes les 60 s ; sans connecteur, le panneau est masqué. */
  async function refresh(force = false): Promise<void> {
    if (!force && Date.now() - checkedAt.value < 60_000) return
    checkedAt.value = Date.now()
    // Sans session (page de connexion…), aucun appel : le panneau reste masqué.
    if (!session.can('viewer')) {
      enabled.value = false
      open.value = false
      return
    }
    try {
      const r = await api<{ enabled: boolean, retention_days?: number }>('/api/assistant')
      enabled.value = r.enabled
      if (typeof r.retention_days === 'number') retentionDays.value = r.retention_days
    }
    catch {
      enabled.value = false
    }
    if (!enabled.value) open.value = false
  }

  function setPageContext(ctx: AssistantPageContext | null): void {
    override.value = ctx
  }

  return { open, enabled, retentionDays, pageContext, refresh, setPageContext }
}
