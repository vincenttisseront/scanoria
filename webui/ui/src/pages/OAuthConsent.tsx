// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Consentement OAuth (1.4.4, M6) : un client MCP (Claude Code, claude.ai…)
// demande l'accès à l'appliance au nom de la personne connectée. La page
// montre le client, l'adresse de retour (avec un avertissement pour un
// programme du poste), ce que Claude lira et ce qui quitte le réseau ; la
// personne choisit les droits, les projets et la durée, puis accepte ou
// refuse. Le navigateur repart ensuite chez le client.

import { useEffect, useState } from 'react'
import { useLocation } from 'react-router'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { Card } from '@astryxdesign/core/Card'
import { Center } from '@astryxdesign/core/Center'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Divider } from '@astryxdesign/core/Divider'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { MultiSelector } from '@astryxdesign/core/MultiSelector'
import { NumberInput } from '@astryxdesign/core/NumberInput'
import { Section } from '@astryxdesign/core/Section'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { errorCode, errorStatus } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { browser } from '../lib/link'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { DisplayPrefs, LocaleSwitch } from '../shell/PageFrame'

export type ConsentRequest = {
  item: {
    id: string
    client_id: string
    client_name: string
    client_kind: 'builtin' | 'cimd' | 'dcr'
    client_host: string | null
    redirect_host: string
    redirect_loopback: boolean
    scopes: string[]
    expires_at: string
  }
  role: 'viewer' | 'operator' | 'admin'
  endpoint: string
  default_days: number
  max_days: number
}

type ProjectOption = { id: string, name: string, ai_opt_out: boolean }

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** Erreurs que /oauth/authorize peut afficher ici (jamais un texte venu du client). */
export const AUTHORIZE_ERRORS = ['E_OAUTH_CLIENT', 'E_OAUTH_REQUEST', 'E_MCP_DISABLED', 'E_RATE_LIMITED'] as const

/** Corps de la décision : lecture toujours, actions seulement pour un opérateur, durée bornée. */
export function consentBody(approve: boolean, f: { days: number | null, projects: string[], scan: boolean, exception: boolean }, canAct: boolean, maxDays: number) {
  return {
    approve,
    scopes: ['read', ...(canAct && f.scan ? ['scan'] : []), ...(canAct && f.exception ? ['exception:request'] : [])],
    project_ids: f.projects.length ? f.projects : null,
    days: Math.min(Math.max(Math.trunc(f.days ?? 0), 1), maxDays),
  }
}

function Frame({ children }: { children: React.ReactNode }) {
  return (
    <Section variant="muted" padding={0} minHeight="100dvh">
      <VStack minHeight="100dvh" vAlign="between" gap={4}>
        <HStack gap={1} vAlign="center" hAlign="end" padding={3}>
          <DisplayPrefs />
          <LocaleSwitch />
        </HStack>
        <Center axis="horizontal" paddingInline={3}>
          <VStack as="main" width="100%" maxWidth={600}>
            <Card padding={8} width="100%" elevation="med">
              {children}
            </Card>
          </VStack>
        </Center>
        <HStack padding={4} />
      </VStack>
    </Section>
  )
}

export default function OAuthConsentPage() {
  const { t } = useI18n()
  const { api, errorMessage, state: sessionState } = useSession()
  const { search } = useLocation()
  const params = new URLSearchParams(search)
  const requestId = params.get('request')
  const rawError = params.get('error')
  const authorizeError = (AUTHORIZE_ERRORS as readonly string[]).includes(rawError ?? '') ? rawError : null
  const validId = requestId && UUID_RE.test(requestId) ? requestId : null

  useEffect(() => {
    document.title = `${t('oauth.title')} · Scanoria`
  }, [t])

  const req = useQuery(validId && !authorizeError ? `oauth-${validId}` : null, signal => api<ConsentRequest>(`/api/oauth/requests/${validId}`, { signal }))
  const [projects, setProjects] = useState<ProjectOption[]>([])
  const [form, setForm] = useState({ days: 30 as number | null, projects: [] as string[], scan: false, exception: false })
  const [busy, setBusy] = useState<'approve' | 'deny' | null>(null)
  const [error, setError] = useState('')
  const [leaving, setLeaving] = useState(false)
  // Client non vérifié (enregistré dynamiquement) : accord confirmé par une case.
  const [ackUnverified, setAckUnverified] = useState(false)

  const data = req.data
  useEffect(() => {
    if (!data) return
    setForm({ days: data.default_days, projects: [], scan: data.item.scopes.includes('scan'), exception: data.item.scopes.includes('exception:request') })
    api<{ items: ProjectOption[] }>('/api/projects')
      .then(r => setProjects(r.items.filter(p => !p.ai_opt_out)))
      .catch(() => setProjects([]))
  }, [data, api])

  if (authorizeError || !validId) {
    return (
      <Frame>
        <VStack gap={4} data-testid="oauth-error">
          <Heading level={1} type="display-3">{t('oauth.title')}</Heading>
          <Banner status="error" collapsible={false} title={t(`oauth.errors.${authorizeError ?? 'E_OAUTH_REQUEST'}`)} />
          <Text as="p" display="block" color="secondary">{t('oauth.retry')}</Text>
        </VStack>
      </Frame>
    )
  }
  if (req.status === 'pending' && !data) {
    return <Frame><Center><Spinner size="lg" label={t('app.loading')} /></Center></Frame>
  }
  if (!data) {
    const gone = errorStatus(req.error) === 404
    const disabled = errorCode(req.error) === 'E_PRECONDITION'
    return (
      <Frame>
        <VStack gap={4} data-testid="oauth-error">
          <Heading level={1} type="display-3">{t('oauth.title')}</Heading>
          <Banner status="error" collapsible={false} title={gone ? t('oauth.gone') : disabled ? t('oauth.errors.E_MCP_DISABLED') : errorMessage(req.error)} />
          <Text as="p" display="block" color="secondary">{t('oauth.retry')}</Text>
        </VStack>
      </Frame>
    )
  }

  const it = data.item
  const canAct = data.role === 'operator' || data.role === 'admin'
  const unverified = it.client_kind === 'dcr'
  const formValid = form.days !== null && form.days >= 1 && form.days <= data.max_days && (!unverified || ackUnverified)

  async function decide(approve: boolean) {
    setBusy(approve ? 'approve' : 'deny')
    setError('')
    try {
      const r = await api<{ redirect: string }>(`/api/oauth/requests/${it.id}/decision`, {
        method: 'POST',
        body: consentBody(approve, form, canAct, data!.max_days),
      })
      setLeaving(true)
      browser.assign(r.redirect)
    }
    catch (err) {
      setError(errorStatus(err) === 404 ? t('oauth.gone') : errorMessage(err))
      setBusy(null)
    }
  }

  if (leaving) {
    return (
      <Frame>
        <VStack gap={3} hAlign="center" data-testid="oauth-leaving">
          <Spinner size="lg" label={t('oauth.leaving', { host: it.redirect_host })} />
          <Text as="p" display="block" color="secondary">{t('oauth.leaving', { host: it.redirect_host })}</Text>
        </VStack>
      </Frame>
    )
  }

  return (
    <Frame>
      <VStack gap={5} data-testid="oauth-consent">
        <VStack gap={2}>
          <Heading level={1} type="display-3">{t('oauth.heading', { client: it.client_name })}</Heading>
          <Text as="p" display="block" color="secondary" data-testid="oauth-client">
            {it.client_host ? t('oauth.clientFrom', { host: it.client_host }) : t('oauth.clientDynamic')}
          </Text>
          <Text as="p" display="block" data-testid="oauth-redirect">{t('oauth.redirect', { host: it.redirect_host })}</Text>
          {sessionState.user && (
            <Text as="p" display="block" weight="medium" data-testid="oauth-account">{t('oauth.account', { user: sessionState.user.username })}</Text>
          )}
          <Text as="p" display="block" type="supporting" color="secondary">{t('oauth.thirdParty')}</Text>
        </VStack>
        {it.redirect_loopback && <Banner status="info" collapsible={false} title={t('oauth.loopback')} data-testid="oauth-loopback" />}
        {!it.redirect_loopback && it.client_kind === 'dcr' && <Banner status="warning" collapsible={false} title={t('oauth.dynamicWarning')} />}

        <VStack gap={2}>
          <Text as="p" display="block">{t('mcp.infoReads')}</Text>
          <Text as="p" display="block">{t('mcp.infoLeaves')}</Text>
          <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.infoNever')}</Text>
        </VStack>

        <Divider />

        <VStack gap={3}>
          <Heading level={2}>{t('oauth.rights')}</Heading>
          <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.scopeRead')}</Text>
          {canAct
            ? (
                <VStack gap={2} data-testid="oauth-scopes">
                  <CheckboxInput label={t('mcp.scopeScan')} value={form.scan} onChange={v => setForm(f => ({ ...f, scan: v }))} />
                  <CheckboxInput label={t('mcp.scopeException')} value={form.exception} onChange={v => setForm(f => ({ ...f, exception: v }))} />
                </VStack>
              )
            : <Text as="p" display="block" type="supporting" color="secondary">{t('mcp.scopeViewer')}</Text>}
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
          <NumberInput
            label={t('oauth.days')}
            description={t('oauth.daysHelp', { max: String(data.max_days) })}
            value={form.days}
            min={1}
            max={data.max_days}
            isIntegerOnly
            width={160}
            onChange={v => setForm(f => ({ ...f, days: v ?? null }))}
          />
        </VStack>

        {unverified && (
          <CheckboxInput label={t('oauth.ackUnverified', { host: it.redirect_host })} value={ackUnverified} onChange={setAckUnverified} data-testid="oauth-ack" />
        )}
        {error && <Banner status="error" collapsible={false} title={error} />}

        <HStack gap={2} hAlign="end">
          <Button label={t('oauth.deny')} variant="ghost" isLoading={busy === 'deny'} isDisabled={busy !== null} onClick={() => void decide(false)} data-testid="oauth-deny" />
          <Button label={t('oauth.approve')} variant="primary" isLoading={busy === 'approve'} isDisabled={busy !== null || !formValid} onClick={() => void decide(true)} data-testid="oauth-approve" />
        </HStack>
      </VStack>
    </Frame>
  )
}
