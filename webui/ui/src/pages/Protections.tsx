// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Fonctions de protection (1.6.5, Q7) : les fonctions d'un projet qui rendent une
// valeur sûre, proposées d'après ses faux positifs, demandées par un opérateur ou
// par .scanoria.yml, validées par un administrateur. Le verdict ne change jamais.

import { useState, type ReactNode } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { IconButton } from '@astryxdesign/core/IconButton'
import { Item } from '@astryxdesign/core/Item'
import { Selector } from '@astryxdesign/core/Selector'
import { Spinner } from '@astryxdesign/core/Spinner'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { TextInput } from '@astryxdesign/core/TextInput'
import { useToast } from '@astryxdesign/core/Toast'
import { VStack } from '@astryxdesign/core/VStack'
import { RefreshCw } from 'lucide-react'
import { useLocation } from 'react-router'
import { SANITIZER_CWES, SANITIZER_LANGUAGES, isSanitizerName, type SanitizerLanguage } from '#shared/sanitizers'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { FormDialog } from '../components/FormDialog'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { useQuery } from '../lib/useQuery'
import { PageFrame } from '../shell/PageFrame'
import { isoDay } from './Reliability'

type Target = { language: SanitizerLanguage, cwe: string, function_name: string }
type Example = { id: string, path: string | null, start_line: number | null, label: 'real' | 'false-positive' | null, reason: string | null }
export type Evidence = { open: number, false_positive: number, real: number, examples: Example[] }
export type Suggestion = Target & Evidence
export type Sanitizer = Target & {
  id: string
  project_id: string
  project_name: string
  status: 'requested' | 'approved'
  reason: string
  expires_on: string
  expired: boolean
  requested_by: string | null
  requested_via: string | null
  requested_at: string
  decided_by: string | null
}
export type Protections = { min_false_positives: number, items: Sanitizer[], suggestions: Suggestion[] }

const ALL = 'all'
const DURATIONS = [90, 180, 365] as const
const targetKey = (x: Target) => `${x.language}:${x.cwe}:${x.function_name}`

export default function ProtectionsPage() {
  const { t, tn } = useI18n()
  const { api, can, errorMessage, state } = useSession()
  const fmt = useFormat()
  const toast = useToast()
  const { search } = useLocation()
  const [projectId, setProjectId] = useState(() => new URLSearchParams(search).get('project_id') ?? ALL)
  const [declaring, setDeclaring] = useState<Target | 'blank' | null>(null)
  const [deciding, setDeciding] = useState<Sanitizer | null>(null)
  const [revoking, setRevoking] = useState<Sanitizer | null>(null)
  const [isRevoking, setIsRevoking] = useState(false)

  const projects = useQuery('projects', signal => api<{ projects: { project_id: string, project_name: string }[] }>('/api/findings/summary', { signal }))
  const list = useQuery(projectId, signal => api<Protections>('/api/sanitizers', { query: { project_id: projectId === ALL ? undefined : projectId }, signal }))
  const data = list.data
  const min = data?.min_false_positives ?? 2
  const requests = (data?.items ?? []).filter(i => i.status === 'requested')
  const active = (data?.items ?? []).filter(i => i.status === 'approved')
  const canAdd = can('operator') && projectId !== ALL

  async function revoke() {
    if (!revoking) return
    setIsRevoking(true)
    try {
      await api(`/api/sanitizers/${revoking.id}`, { method: 'DELETE' })
      toast({ body: t('protections.revoke.done') })
      setRevoking(null)
      await list.reload()
    }
    catch (err) {
      toast({ body: errorMessage(err), type: 'error' })
    }
    finally {
      setIsRevoking(false)
    }
  }

  const describe = (x: Target) => `${t(`protections.languages.${x.language}`)} · ${t(`protections.flaws.${x.cwe}`)}`
  const row = (i: Sanitizer, meta: string, end: ReactNode) => (
    <Item
      key={i.id}
      label={i.function_name}
      description={(
        <VStack gap={1}>
          <Text type="supporting" color="secondary">{projectId === ALL ? `${i.project_name} · ${describe(i)}` : describe(i)}</Text>
          <Text>{i.reason}</Text>
          <Text type="supporting" color="secondary">{meta}</Text>
        </VStack>
      )}
      endContent={end}
      data-testid={`sanitizer-${i.function_name}`}
    />
  )

  return (
    <PageFrame
      title={t('protections.title')}
      actions={(
        <>
          <IconButton label={t('common.refresh')} variant="ghost" icon={<Icon icon={RefreshCw} />} isLoading={list.status === 'pending' && !!data} onClick={() => void list.reload()} />
          {canAdd && <Button label={t('protections.add')} variant="primary" onClick={() => setDeclaring('blank')} />}
        </>
      )}
    >
      <Text as="p" display="block" color="secondary">{t('protections.help')}</Text>
      <Selector
        label={t('findings.filters.project')}
        value={projectId}
        width={280}
        options={[{ value: ALL, label: t('triage.rules.allProjects') }, ...(projects.data?.projects ?? []).map(p => ({ value: p.project_id, label: p.project_name }))]}
        onChange={v => setProjectId(v ?? ALL)}
      />
      {list.status === 'error' && <Banner status="error" collapsible={false} title={errorMessage(list.error)} />}
      {!data && list.status === 'pending' && <Spinner label={t('app.loading')} />}

      {data && requests.length > 0 && (
        <Panel title={t('protections.requests')} help={t('protections.requestsHelp')} testId="protections-requests">
          <VStack gap={2}>
            {requests.map(i => row(
              i,
              t('protections.requestedBy', { user: i.requested_by ?? i.requested_via ?? '—', ago: fmt.ago(i.requested_at) }),
              can('admin')
                ? <Button label={t('protections.decide')} size="sm" onClick={() => setDeciding(i)} data-testid={`decide-${i.function_name}`} />
                : i.requested_by === state.user?.username && <Button label={t('protections.withdraw')} variant="ghost" size="sm" onClick={() => setRevoking(i)} />,
            ))}
          </VStack>
        </Panel>
      )}

      {data && (
        <Panel title={t('protections.suggestions')} help={t('protections.suggestionsHelp', { min })} testId="protections-suggestions">
          {projectId === ALL && <Text color="secondary">{t('protections.chooseProject')}</Text>}
          {projectId !== ALL && !data.suggestions.length && <Text color="secondary">{t('protections.noSuggestion', { min })}</Text>}
          <VStack gap={2}>
            {data.suggestions.map(s => (
              <Item
                key={targetKey(s)}
                label={s.function_name}
                description={<Text type="supporting" color="secondary">{`${describe(s)} · ${tn('protections.fpCount', s.false_positive)} · ${tn('protections.openCount', s.open)}`}</Text>}
                endContent={canAdd ? <Button label={t('protections.declare')} variant="secondary" size="sm" onClick={() => setDeclaring(s)} data-testid={`declare-${s.function_name}`} /> : undefined}
              />
            ))}
          </VStack>
        </Panel>
      )}

      {data && (
        <Panel title={t('protections.active')} help={t('protections.activeHelp')} testId="protections-active">
          {!active.length && <EmptyState title={t('protections.empty.title')} description={t('protections.empty.help')} isCompact />}
          <VStack gap={2}>
            {active.map(i => row(
              i,
              t('protections.until', { until: i.expires_on, user: i.decided_by ?? '—' }),
              <HStack gap={2} vAlign="center">
                {i.expired && <Badge variant="warning" label={t('protections.expired')} />}
                {can('admin') && <Button label={t('protections.withdraw')} variant="ghost" size="sm" onClick={() => setRevoking(i)} />}
              </HStack>,
            ))}
          </VStack>
        </Panel>
      )}

      {declaring && (
        <DeclareDialog
          initial={declaring === 'blank' ? null : declaring}
          projectId={projectId}
          onClose={() => setDeclaring(null)}
          onSaved={async () => {
            setDeclaring(null)
            await list.reload()
          }}
        />
      )}
      {deciding && (
        <DecisionDialog
          item={deciding}
          description={describe(deciding)}
          onClose={() => setDeciding(null)}
          onSaved={async () => {
            setDeciding(null)
            await list.reload()
          }}
        />
      )}
      <ConfirmDialog
        isOpen={revoking !== null}
        onOpenChange={open => !open && setRevoking(null)}
        title={t('protections.revoke.title')}
        body={revoking?.status === 'requested' ? t('protections.revoke.request', { name: revoking.function_name }) : t('protections.revoke.body')}
        confirmLabel={t('protections.withdraw')}
        isLoading={isRevoking}
        onConfirm={() => void revoke()}
      />
    </PageFrame>
  )
}

/** Ce que les résultats connus disent d'une fonction : les vrais défauts d'abord, ils la contredisent. */
function EvidenceView({ projectId, target }: { projectId: string, target: Target }) {
  const { t, tn } = useI18n()
  const { api, errorMessage } = useSession()
  const q = useQuery(targetKey(target), signal => api<Evidence>('/api/sanitizers/evidence', {
    method: 'POST', body: { project_id: projectId, language: target.language, cwe: target.cwe, function_name: target.function_name }, signal,
  }))
  if (q.status === 'error') return <Banner status="error" collapsible={false} title={errorMessage(q.error)} />
  if (q.status === 'pending' || !q.data) return <Spinner label={t('app.loading')} />
  const e = q.data
  return (
    <VStack gap={2} data-testid="sanitizer-evidence">
      {e.real > 0 && <Banner status="warning" collapsible={false} title={tn('protections.evidence.real', e.real)} description={t('protections.evidence.realHelp')} />}
      <Text as="p" display="block">
        {e.examples.length ? tn('protections.evidence.open', e.open) : t('protections.evidence.none')}
        {e.open > 0 && ` ${t('protections.evidence.openHelp')}`}
      </Text>
      {e.examples.slice(0, 5).map(x => (
        <Item
          key={x.id}
          label={`${x.path ?? '—'}${x.start_line ? `:${x.start_line}` : ''}`}
          description={x.reason ?? undefined}
          href={`/findings?finding=${x.id}`}
          endContent={x.label ? <Badge variant={x.label === 'real' ? 'error' : 'neutral'} label={t(x.label === 'real' ? 'reliability.real' : 'reliability.fp')} /> : undefined}
        />
      ))}
    </VStack>
  )
}

function DeclareDialog({ initial, projectId, onClose, onSaved }: { initial: Target | null, projectId: string, onClose: () => void, onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const { api, can, errorMessage } = useSession()
  const toast = useToast()
  const [language, setLanguage] = useState<SanitizerLanguage>(initial?.language ?? 'javascript')
  const [cwe, setCwe] = useState(initial?.cwe ?? 'CWE-78')
  const [name, setName] = useState(initial?.function_name ?? '')
  const [checked, setChecked] = useState<Target | null>(initial)
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('180')
  const [isSaving, setIsSaving] = useState(false)
  const target: Target = { language, cwe, function_name: name.trim() }
  const isValid = isSanitizerName(language, target.function_name)
  // Ce qui passe par la fonction est toujours montré avant de pouvoir valider.
  const isChecked = checked !== null && targetKey(checked) === targetKey(target)

  function chooseLanguage(v: string | null) {
    const next = SANITIZER_LANGUAGES.find(l => l === v) ?? 'javascript'
    setLanguage(next)
    if (!SANITIZER_CWES[next].includes(cwe)) setCwe('CWE-78')
  }
  async function save() {
    setIsSaving(true)
    try {
      const row = await api<{ status: string }>('/api/sanitizers', { method: 'POST', body: { project_id: projectId, ...target, reason: reason.trim(), expires_on: isoDay(Number(days)) } })
      toast({ body: t(row.status === 'approved' ? 'protections.form.approved' : 'protections.form.requested') })
      await onSaved()
    }
    catch (err) {
      toast({ body: errorMessage(err), type: 'error' })
      setIsSaving(false)
    }
  }
  return (
    <FormDialog
      isOpen
      onOpenChange={open => !open && onClose()}
      title={t('protections.form.title')}
      submitLabel={t(can('admin') ? 'protections.form.submitApprove' : 'protections.form.submitRequest')}
      isLoading={isSaving}
      isSubmitDisabled={!isValid || !isChecked || reason.trim().length < 3}
      onSubmit={() => void save()}
      testId="declare-dialog"
    >
      <Selector label={t('protections.form.language')} value={language} options={SANITIZER_LANGUAGES.map(l => ({ value: l, label: t(`protections.languages.${l}`) }))} onChange={chooseLanguage} />
      <Selector label={t('protections.form.flaw')} value={cwe} options={SANITIZER_CWES[language].map(c => ({ value: c, label: t(`protections.flaws.${c}`) }))} onChange={v => setCwe(v ?? 'CWE-78')} />
      <TextInput
        label={t('protections.form.name')}
        description={t('protections.form.nameHelp')}
        value={name}
        onChange={setName}
        status={name.trim() && !isValid ? { type: 'error', message: t('protections.form.nameInvalid') } : undefined}
      />
      {isValid && !isChecked && <Button label={t('protections.form.check')} variant="secondary" onClick={() => setChecked(target)} />}
      {isValid && isChecked && <EvidenceView key={targetKey(target)} projectId={projectId} target={target} />}
      <TextArea label={t('protections.form.reason')} rows={3} value={reason} maxLength={2000} onChange={setReason} />
      <Selector label={t('protections.form.duration')} value={days} options={DURATIONS.map(d => ({ value: String(d), label: t('protections.form.days', { count: d }) }))} onChange={v => setDays(v ?? '180')} />
    </FormDialog>
  )
}

function DecisionDialog({ item, description, onClose, onSaved }: { item: Sanitizer, description: string, onClose: () => void, onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const { api, errorMessage } = useSession()
  const toast = useToast()
  const [reason, setReason] = useState('')
  const [saving, setSaving] = useState<'approved' | 'refused' | null>(null)
  async function decide(decision: 'approved' | 'refused') {
    setSaving(decision)
    try {
      await api(`/api/sanitizers/${item.id}/decision`, { method: 'POST', body: { decision, reason: reason.trim() } })
      toast({ body: t(decision === 'approved' ? 'protections.form.approved' : 'protections.decision.refused') })
      await onSaved()
    }
    catch (err) {
      toast({ body: errorMessage(err), type: 'error' })
      setSaving(null)
    }
  }
  const isReady = reason.trim().length >= 3
  return (
    <FormDialog
      isOpen
      onOpenChange={open => !open && onClose()}
      title={t('protections.decision.title')}
      submitLabel={t('protections.decision.approve')}
      isLoading={saving === 'approved'}
      isSubmitDisabled={!isReady || item.expired || saving !== null}
      onSubmit={() => void decide('approved')}
      testId="decision-dialog"
    >
      <VStack gap={1}>
        <Text type="code">{item.function_name}</Text>
        <Text type="supporting" color="secondary">{`${item.project_name} · ${description}`}</Text>
      </VStack>
      <Text as="p" display="block">{t('protections.decision.why', { reason: item.reason })}</Text>
      <EvidenceView projectId={item.project_id} target={item} />
      <TextArea label={t('protections.decision.reason')} rows={2} value={reason} maxLength={2000} onChange={setReason} />
      <HStack>
        <Button label={t('protections.decision.refuse')} variant="ghost" isLoading={saving === 'refused'} isDisabled={!isReady || saving !== null} onClick={() => void decide('refused')} />
      </HStack>
    </FormDialog>
  )
}
