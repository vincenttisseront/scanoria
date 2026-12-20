// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Accès MCP (1.4.0, M2 et M8) : jetons MCP personnels de la personne connectée
// (création, valeur affichée une seule fois, révocation) et ses derniers
// appels ; pour l'administrateur, interrupteur global, jetons de tous les
// utilisateurs et journal des appels (sans contenu).

import { useCallback, useEffect, useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { CodeBlock } from '@astryxdesign/core/CodeBlock'
import { Dialog, DialogHeader } from '@astryxdesign/core/Dialog'
import { Divider } from '@astryxdesign/core/Divider'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { MultiSelector } from '@astryxdesign/core/MultiSelector'
import { NumberInput } from '@astryxdesign/core/NumberInput'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Switch } from '@astryxdesign/core/Switch'
import { Table, type TableColumn } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { Download, KeyRound, Trash2 } from 'lucide-react'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { FormDialog } from '../components/FormDialog'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { PageFrame } from '../shell/PageFrame'

export type McpToken = {
  id: string
  user_id: string
  username: string
  name: string
  prefix: string
  scopes: string[]
  project_ids: string[] | null
  created_at: string
  expires_at: string
  last_used_at: string | null
  revoked_at: string | null
  state: 'active' | 'expired' | 'revoked'
  /** 1.4.4 : jeton créé ici, ou autorisation OAuth accordée à un client. */
  kind?: 'personal' | 'oauth'
  client_id?: string | null
}

export type McpCall = {
  at: string
  username: string | null
  token_prefix: string | null
  method: string
  tool: string | null
  project_slug: string | null
  outcome: 'ok' | 'error' | 'denied'
  error_code: string | null
  duration_ms: number
  response_bytes: number
}

type Mine = {
  items: McpToken[]
  calls: McpCall[]
  enabled: boolean
  endpoint: string
  scopes: string[]
  default_days: number
  max_days: number
  effective_role: 'viewer' | 'operator'
}

type SystemView = { enabled: boolean, tunnel_url: string | null, endpoint: string, tokens: McpToken[], calls: McpCall[], calls_retention_days: number }

type ProjectOption = { id: string, name: string, slug: string, ai_opt_out: boolean }

/** Commande Claude Code prête à coller (transport HTTP, jeton porteur). */
export function claudeCommand(endpoint: string, token: string): string {
  return `claude mcp add --transport http scanoria ${endpoint} --header "Authorization: Bearer ${token}"`
}

/** Commande Claude Code sans jeton : la connexion se fait par OAuth (1.4.4), avec « /mcp » dans Claude Code. */
export function claudeOAuthCommand(endpoint: string): string {
  return `claude mcp add --transport http scanoria ${endpoint}`
}

/** Configuration locale de Claude Desktop : pont stdio scanoria-mcp téléchargé depuis cette page. */
export function claudeDesktopConfig(endpoint: string, token: string): string {
  return JSON.stringify({
    mcpServers: {
      scanoria: {
        command: 'node',
        args: ['/chemin/vers/scanoria-mcp'],
        env: { SCANORIA_MCP_URL: endpoint, SCANORIA_MCP_TOKEN: token, SCANORIA_CA_FILE: '/chemin/vers/scanoria-ca.crt' },
      },
    },
  }, null, 2)
}

/** Adresse de tunnel admise (même règle que le serveur) : HTTPS, nom DNS, chemin /mcp. */
export const TUNNEL_URL_RE = /^https:\/\/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\/mcp$/

/**
 * Valeurs à saisir dans la configuration OAuth du connecteur de Claude
 * Enterprise (tunnel) : émetteur et autorisation sur le nom de l'appliance (le
 * navigateur est sur le réseau de l'entreprise), jeton et enregistrement par
 * le tunnel (appelés par Claude).
 */
export function tunnelOAuthValues(endpoint: string, tunnelUrl: string) {
  const issuer = endpoint.replace(/\/mcp$/, '')
  const tunnel = new URL(tunnelUrl).origin
  return {
    connector: tunnelUrl,
    issuer,
    authorization: `${issuer}/oauth/authorize`,
    token: `${tunnel}/oauth/token`,
    registration: `${tunnel}/oauth/register`,
  }
}

/** Corps de création : nom nettoyé, durée bornée, lecture toujours, actions choisies, restriction facultative. */
export function tokenBody(f: { name: string, days: number | null, projects: string[], scan?: boolean, exception?: boolean }, maxDays: number) {
  const days = Math.min(Math.max(Math.trunc(f.days ?? 0), 1), maxDays)
  return {
    name: f.name.trim(),
    expires_in_days: days,
    scopes: ['read', ...(f.scan ? ['scan'] : []), ...(f.exception ? ['exception:request'] : [])],
    project_ids: f.projects.length ? f.projects : null,
  }
}

const STATE_VARIANT = { active: 'success', expired: 'neutral', revoked: 'neutral' } as const
const OUTCOME_VARIANT = { ok: 'success', error: 'warning', denied: 'error' } as const

export default function McpPage() {
  const { t } = useI18n()
  const session = useSession()
  const { api, errorMessage } = session
  const isAdmin = session.can('admin')
  const fmt = useFormat()
  const showToast = useToast()
  const [mine, setMine] = useState<Mine | null>(null)
  const [system, setSystem] = useState<SystemView | null>(null)
  const [loadError, setLoadError] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [m, s] = await Promise.all([
        api<Mine>('/api/account/mcp-tokens'),
        isAdmin ? api<SystemView>('/api/system/mcp') : Promise.resolve(null),
      ])
      setMine(m)
      setSystem(s)
      setLoadError('')
    }
    catch (err) {
      setLoadError(errorMessage(err))
    }
    finally {
      setLoading(false)
    }
  }, [api, errorMessage, isAdmin])
  useEffect(() => {
    void load()
  }, [load])

  // --- Projets proposés pour la restriction (jamais « aucun envoi à l'IA ») ---
  const [projects, setProjects] = useState<ProjectOption[]>([])
  const loadProjects = useCallback(async () => {
    try {
      const r = await api<{ items: ProjectOption[] }>('/api/projects')
      setProjects(r.items.filter(p => !p.ai_opt_out))
    }
    catch {
      setProjects([])
    }
  }, [api])

  // --- Création : modale d'information au premier jeton, puis formulaire ---
  const [infoOpen, setInfoOpen] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState({ name: '', days: 30 as number | null, projects: [] as string[], scan: false, exception: false })
  const canAct = mine?.effective_role === 'operator'
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<{ token: string, endpoint: string } | null>(null)
  const maxDays = mine?.max_days ?? 90
  const formValid = form.name.trim().length > 0 && form.name.trim().length <= 100
    && form.days !== null && form.days >= 1 && form.days <= maxDays

  function startCreate() {
    setForm({ name: '', days: mine?.default_days ?? 30, projects: [], scan: false, exception: false })
    void loadProjects()
    if (mine && mine.items.length === 0) setInfoOpen(true)
    else setCreateOpen(true)
  }
  async function create() {
    setCreating(true)
    try {
      const r = await api<{ token: string, endpoint: string }>('/api/account/mcp-tokens', {
        method: 'POST',
        body: tokenBody({ ...form, scan: canAct && form.scan, exception: canAct && form.exception }, maxDays),
      })
      setCreateOpen(false)
      setCreated({ token: r.token, endpoint: r.endpoint })
      await load()
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setCreating(false)
    }
  }

  // --- Révocation (la sienne, ou n'importe laquelle pour l'administrateur) ---
  const [revoking, setRevoking] = useState<{ token: McpToken, asAdmin: boolean } | null>(null)
  const [revokeBusy, setRevokeBusy] = useState(false)
  async function doRevoke() {
    if (!revoking) return
    setRevokeBusy(true)
    const id = encodeURIComponent(revoking.token.id)
    try {
      await api(revoking.asAdmin ? `/api/system/mcp/tokens/${id}` : `/api/account/mcp-tokens/${id}`, { method: 'DELETE' })
      showToast({ body: t('mcp.revoked') })
      setRevoking(null)
      await load()
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setRevokeBusy(false)
    }
  }

  // --- Interrupteur global (administrateur) ---
  const [switching, setSwitching] = useState(false)
  async function setEnabled(enabled: boolean) {
    setSwitching(true)
    try {
      await api('/api/system/mcp', { method: 'PATCH', body: { enabled } })
      showToast({ body: t(enabled ? 'mcp.enabledToast' : 'mcp.disabledToast') })
      await load()
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setSwitching(false)
    }
  }

  // --- Tunnel MCP de Claude Enterprise (administrateur) ---
  const [tunnel, setTunnel] = useState('')
  useEffect(() => {
    setTunnel(system?.tunnel_url ?? '')
  }, [system?.tunnel_url])
  const tunnelClean = tunnel.trim().toLowerCase()
  const tunnelValid = tunnelClean === '' || TUNNEL_URL_RE.test(tunnelClean)
  const [savingTunnel, setSavingTunnel] = useState(false)
  async function saveTunnel() {
    setSavingTunnel(true)
    try {
      await api('/api/system/mcp', { method: 'PATCH', body: { tunnel_url: tunnelClean || null } })
      showToast({ body: t('mcp.tunnelSaved') })
      await load()
    }
    catch (err) {
      showToast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setSavingTunnel(false)
    }
  }
  const tunnelValues = system?.tunnel_url ? tunnelOAuthValues(system.endpoint, system.tunnel_url) : null

  const tokenColumns = (asAdmin: boolean): TableColumn<McpToken>[] => [
    ...(asAdmin ? [{ key: 'username', header: t('mcp.owner'), renderCell: (k: McpToken) => <Text>{k.username}</Text> }] : []),
    {
      key: 'name',
      header: t('mcp.tokenName'),
      renderCell: k => (
        <VStack gap={0}>
          <HStack gap={1} vAlign="center" wrap="wrap">
            <Text weight="medium">{k.name}</Text>
            {k.kind === 'oauth' && <Badge variant="info" label={t('mcp.oauthBadge')} />}
          </HStack>
          <Text type="code" color="secondary">{k.kind === 'oauth' ? t('mcp.oauthGrant') : `${k.prefix}…`}</Text>
        </VStack>
      ),
    },
    {
      key: 'scopes',
      header: t('mcp.scopes'),
      renderCell: k => <Text>{k.scopes.map(sc => t(`mcp.scopeNames.${sc === 'exception:request' ? 'exception' : sc}`)).join(', ')}</Text>,
    },
    {
      key: 'projects',
      header: t('mcp.projects'),
      renderCell: k => <Text>{k.project_ids ? t('mcp.projectsCount', { n: String(k.project_ids.length) }) : t('mcp.allProjects')}</Text>,
    },
    { key: 'expires_at', header: t('mcp.expires'), renderCell: k => <Text>{fmt.date(k.expires_at)}</Text> },
    { key: 'last_used_at', header: t('mcp.lastUsed'), renderCell: k => <Text>{fmt.date(k.last_used_at)}</Text> },
    { key: 'state', header: t('mcp.state'), renderCell: k => <Badge variant={STATE_VARIANT[k.state]} label={t(`mcp.states.${k.state}`)} /> },
    {
      key: 'actions',
      header: t('common.actions'),
      align: 'end',
      renderCell: k => k.state === 'active'
        ? <Button label={t('mcp.revoke')} size="sm" variant="ghost" icon={<Icon icon={Trash2} />} onClick={() => setRevoking({ token: k, asAdmin })} />
        : null,
    },
  ]

  const callColumns = (withUser: boolean): TableColumn<McpCall & { key: string }>[] => [
    { key: 'at', header: t('mcp.callAt'), renderCell: c => <Text>{fmt.date(c.at)}</Text> },
    ...(withUser ? [{ key: 'username', header: t('mcp.owner'), renderCell: (c: McpCall) => <Text>{c.username ?? '—'}</Text> }] : []),
    { key: 'tool', header: t('mcp.callTool'), renderCell: c => <Text type="code">{c.tool ?? c.method}</Text> },
    { key: 'project', header: t('mcp.callProject'), renderCell: c => <Text>{c.project_slug ?? '—'}</Text> },
    {
      key: 'outcome',
      header: t('mcp.callOutcome'),
      renderCell: c => (
        <HStack gap={1} wrap="wrap">
          <Badge variant={OUTCOME_VARIANT[c.outcome]} label={t(`mcp.outcomes.${c.outcome}`)} />
          {c.error_code && <Text type="supporting" color="secondary">{c.error_code}</Text>}
        </HStack>
      ),
    },
    { key: 'duration', header: t('mcp.callDuration'), align: 'end', renderCell: c => <Text>{`${c.duration_ms} ms`}</Text> },
  ]
  const keyed = (calls: McpCall[]) => calls.map((c, i) => ({ ...c, key: `${c.at}-${i}` }))
  const empty = (label: string) => loading ? <Spinner label={t('app.loading')} /> : <EmptyState title={label} isCompact />

  return (
    <PageFrame
      title={t('mcp.title')}
      actions={(
        <Button label={t('mcp.create')} variant="primary" icon={<Icon icon={KeyRound} />} isDisabled={!mine?.enabled} onClick={startCreate} />
      )}
    >
      {loadError && <Banner status="error" collapsible={false} title={loadError} />}
      {mine && !mine.enabled && <Banner status="warning" collapsible={false} title={t('mcp.disabledBanner')} />}

      <VStack gap={3}>
        <Text as="p" display="block" color="secondary">{t('mcp.intro')}</Text>
        {mine && (
          <VStack gap={1}>
            <Text as="p" display="block">{t('mcp.endpoint')}</Text>
            <Text type="code" data-testid="mcp-endpoint">{mine.endpoint}</Text>
            <Text as="p" display="block" type="supporting" color="secondary">
              {t('mcp.effectiveRole', { role: t(`roles.${mine.effective_role}`) })}
            </Text>
            <Text as="p" display="block">{t('mcp.oauthHelp')}</Text>
            <CodeBlock code={claudeOAuthCommand(mine.endpoint)} language="bash" width="100%" isWrapped hasCopyButton data-testid="mcp-oauth-command" />
          </VStack>
        )}
      </VStack>

      <VStack gap={3}>
        <Heading level={2}>{t('mcp.mine')}</Heading>
        <Table data={mine?.items ?? []} columns={tokenColumns(false)} idKey="id" emptyState={empty(t('mcp.noTokens'))} data-testid="mcp-mine" />
      </VStack>

      <VStack gap={3}>
        <Heading level={2}>{t('mcp.myCalls')}</Heading>
        <Table data={keyed(mine?.calls ?? [])} columns={callColumns(false)} idKey="key" emptyState={empty(t('mcp.noCalls'))} />
      </VStack>

      {isAdmin && system && (
        <>
          <Divider />
          <VStack gap={3} data-testid="mcp-admin">
            <Heading level={2}>{t('mcp.adminTitle')}</Heading>
            <Switch label={t('mcp.switch')} description={t('mcp.switchHelp')} value={system.enabled} isDisabled={switching} onChange={v => void setEnabled(v)} />
            <Heading level={3}>{t('mcp.tunnelTitle')}</Heading>
            <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.tunnelHelp')}</Text>
            <HStack gap={2} vAlign="end" wrap="wrap">
              <TextInput
                label={t('mcp.tunnelUrl')}
                isOptional
                autoComplete="off"
                placeholder="https://scanoria.abc123.tunnel.exemple.test/mcp"
                value={tunnel}
                onChange={setTunnel}
                status={tunnelValid ? undefined : { type: 'error', message: t('mcp.tunnelInvalid') }}
                width={460}
              />
              <Button label={t('common.save')} isLoading={savingTunnel} isDisabled={!tunnelValid || tunnelClean === (system.tunnel_url ?? '')} onClick={() => void saveTunnel()} />
            </HStack>
            {tunnelValues && (
              <VStack gap={1} data-testid="mcp-tunnel-values">
                <Text as="p" display="block">{t('mcp.tunnelValues')}</Text>
                <CodeBlock
                  code={[
                    `${t('mcp.tunnelConnector')} : ${tunnelValues.connector}`,
                    `Issuer : ${tunnelValues.issuer}`,
                    `Authorization endpoint : ${tunnelValues.authorization}`,
                    `Token endpoint : ${tunnelValues.token}`,
                    `Registration endpoint : ${tunnelValues.registration}`,
                  ].join('\n')}
                  width="100%"
                  isWrapped
                  hasCopyButton
                />
              </VStack>
            )}
            <Heading level={3}>{t('mcp.allTokens')}</Heading>
            <Table data={system.tokens} columns={tokenColumns(true)} idKey="id" emptyState={empty(t('mcp.noTokens'))} data-testid="mcp-all" />
            <Heading level={3}>{t('mcp.journal')}</Heading>
            <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.journalHelp', { days: String(system.calls_retention_days) })}</Text>
            <Table data={keyed(system.calls)} columns={callColumns(true)} idKey="key" emptyState={empty(t('mcp.noCalls'))} />
          </VStack>
        </>
      )}

      <ConfirmDialog
        isOpen={infoOpen}
        onOpenChange={setInfoOpen}
        title={t('mcp.infoTitle')}
        confirmLabel={t('mcp.continue')}
        ack={t('common.understood')}
        onConfirm={() => {
          setInfoOpen(false)
          setCreateOpen(true)
        }}
      >
        <VStack gap={2} data-testid="mcp-info">
          <Text as="p" display="block">{t('mcp.infoReads')}</Text>
          <Text as="p" display="block">{t('mcp.infoLeaves')}</Text>
          <Text as="p" display="block">{t('mcp.infoNever')}</Text>
        </VStack>
      </ConfirmDialog>

      <FormDialog
        isOpen={createOpen}
        onOpenChange={setCreateOpen}
        title={t('mcp.createTitle')}
        submitLabel={t('common.create')}
        isLoading={creating}
        isSubmitDisabled={!formValid}
        onSubmit={() => void create()}
        testId="mcp-create"
      >
        <TextInput label={t('mcp.tokenName')} description={t('mcp.tokenNameHelp')} isRequired autoComplete="off" value={form.name} onChange={v => setForm(f => ({ ...f, name: v }))} />
        <NumberInput
          label={t('mcp.days')}
          description={t('mcp.daysHelp', { max: String(maxDays) })}
          value={form.days}
          min={1}
          max={maxDays}
          isIntegerOnly
          width={160}
          onChange={v => setForm(f => ({ ...f, days: v ?? null }))}
        />
        <MultiSelector
          label={t('mcp.restrict')}
          description={t('mcp.restrictHelp')}
          isOptional
          options={projects.map(p => ({ value: p.id, label: p.name }))}
          value={form.projects}
          placeholder={t('mcp.allProjects')}
          hasSearch
          onChange={v => setForm(f => ({ ...f, projects: v.slice(0, 50) }))}
        />
        <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.scopeRead')}</Text>
        {canAct
          ? (
              <VStack gap={2} data-testid="mcp-scopes">
                <CheckboxInput label={t('mcp.scopeScan')} value={form.scan} onChange={v => setForm(f => ({ ...f, scan: v }))} />
                <CheckboxInput label={t('mcp.scopeException')} value={form.exception} onChange={v => setForm(f => ({ ...f, exception: v }))} />
              </VStack>
            )
          : <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.scopeViewer')}</Text>}
      </FormDialog>

      <Dialog isOpen={created !== null} onOpenChange={open => !open && setCreated(null)} width={640} purpose="form">
        <VStack gap={4} data-testid="mcp-created">
          <DialogHeader title={t('mcp.createdTitle')} onOpenChange={open => !open && setCreated(null)} />
          <Banner status="warning" collapsible={false} title={t('mcp.onceWarning')} />
          {created && (
            <>
              <CodeBlock title={t('mcp.token')} code={created.token} width="100%" isWrapped hasCopyButton />
              <Text as="p" display="block">{t('mcp.commandHelp')}</Text>
              <CodeBlock title="Claude Code" code={claudeCommand(created.endpoint, created.token)} language="bash" width="100%" isWrapped hasCopyButton />
              <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.caHelp')}</Text>
              <CodeBlock code={'export NODE_EXTRA_CA_CERTS="$HOME/scanoria-ca.crt"\n# PowerShell : setx NODE_EXTRA_CA_CERTS "$HOME\\scanoria-ca.crt"'} language="bash" width="100%" isWrapped />
              <Text as="p" display="block">{t('mcp.desktopHelp')}</Text>
              <CodeBlock title="claude_desktop_config.json" code={claudeDesktopConfig(created.endpoint, created.token)} language="json" width="100%" isWrapped hasCopyButton />
            </>
          )}
          <HStack gap={2} hAlign="end">
            <Button label={t('mcp.downloadBridge')} variant="ghost" icon={<Icon icon={Download} />} href="/api/account/mcp-bridge" />
            <Button label={t('mcp.downloadCa')} variant="ghost" icon={<Icon icon={Download} />} href="/api/system/tls/ca" />
            <Button label={t('mcp.done')} variant="primary" onClick={() => setCreated(null)} />
          </HStack>
        </VStack>
      </Dialog>

      <ConfirmDialog
        isOpen={revoking !== null}
        onOpenChange={open => !open && setRevoking(null)}
        title={t('mcp.revokeTitle', { name: revoking?.token.name ?? '' })}
        body={t('mcp.revokeBody')}
        confirmLabel={t('mcp.revoke')}
        isDestructive
        isLoading={revokeBusy}
        onConfirm={() => void doRevoke()}
      />
    </PageFrame>
  )
}
