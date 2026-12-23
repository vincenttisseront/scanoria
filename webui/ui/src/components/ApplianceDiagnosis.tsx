// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Diagnostic IA de l'appliance (I16, équivalent de ai/ApplianceDiagnosis.vue) :
// cause probable, explication en clair et une action proposée parmi celles de
// la console, sous forme de lien vers la page qui porte le bouton. Rien n'est
// fait automatiquement. Administrateurs seulement ; rien sans connecteur.

import { useCallback, useEffect, useState } from 'react'
import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { HStack } from '@astryxdesign/core/HStack'
import { Icon } from '@astryxdesign/core/Icon'
import { Text } from '@astryxdesign/core/Text'
import { VStack } from '@astryxdesign/core/VStack'
import { Stethoscope } from 'lucide-react'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { AiTaskPanel } from './AiTaskPanel'

const ACTION_PAGES: Record<string, (module: string | null) => string | null> = {
  'rerun-selftest': () => '/',
  'check-update': () => '/updates',
  'retry-update': () => '/updates',
  'rollback-update': () => '/updates',
  'import-update': () => '/updates',
  'retry-install': m => (m ? `/catalog/${encodeURIComponent(m)}` : null),
  'update-module': m => (m ? `/catalog/${encodeURIComponent(m)}` : null),
  'uninstall-module': m => (m ? `/catalog/${encodeURIComponent(m)}` : null),
  'renew-certificate': () => '/system/tls',
  'check-dns': () => '/catalog/dns',
  'check-admin-networks': () => '/system',
  'check-ai-connector': () => '/system/ai',
  'view-scan-health': () => '/scans/health',
}

/** Page qui porte l'action proposée ; null quand il n'y en a pas. */
export function actionLink(output: Record<string, unknown>): string | null {
  const action = typeof output.action === 'string' ? output.action : 'none'
  const module = typeof output.module === 'string' ? output.module : null
  return ACTION_PAGES[action]?.(module) ?? null
}

/** Sujets de l'appliance qu'un diagnostic IA peut expliquer (administrateurs ; vide sans connecteur). */
export function useApplianceDiagnosis() {
  const { api, can } = useSession()
  const isAdmin = can('admin')
  const [state, setState] = useState<{ enabled: boolean, subjects: string[] }>({ enabled: false, subjects: [] })
  const refresh = useCallback(async () => {
    if (!isAdmin) return
    try {
      setState(await api<{ enabled: boolean, subjects: string[] }>('/api/ai/appliance/subjects'))
    }
    catch {
      setState({ enabled: false, subjects: [] })
    }
  }, [api, isAdmin])
  useEffect(() => {
    void refresh()
  }, [refresh])
  return {
    alerts: state.enabled ? state.subjects.filter(s => s.startsWith('alert:')) : [],
    has: (subject: string) => state.enabled && state.subjects.includes(subject),
    refresh,
  }
}

export function ApplianceDiagnosis({ subjectId }: { subjectId: string }) {
  const { t, te } = useI18n()
  const { can } = useSession()
  if (!can('admin')) return null

  const [kind, ...rest] = subjectId.split(':')
  const key = rest.join(':')
  let what = ''
  if (kind === 'alert' && key === 'update-rollback') what = t('ai.appliance.subjects.updateRollback')
  else if (kind === 'alert' && key === 'tls-expiry') what = t('ai.appliance.subjects.tlsExpiry')
  else if (kind === 'alert' && key.startsWith('service:')) what = t('ai.appliance.subjects.service', { name: key.slice(8) })
  else if (kind === 'alert' && key.startsWith('disk:')) what = t('ai.appliance.subjects.disk', { mount: key.slice(5) === 'root' ? '/' : `/${key.slice(5)}` })
  else if (kind === 'selftest') what = t('ai.appliance.subjects.selftest')
  else if (kind === 'update') what = t('ai.appliance.subjects.update', { id: key })
  else if (kind === 'install') what = t('ai.appliance.subjects.install', { module: key })
  const title = what ? `${t('ai.appliance.title')} : ${what}` : t('ai.appliance.title')
  const label = (group: 'causes' | 'actions', value: unknown) => {
    const k = `ai.appliance.${group}.${String(value)}`
    return te(k) ? t(k) : String(value)
  }

  return (
    <AiTaskPanel
      kind="diagnose-appliance"
      apiPath="/api/ai/appliance/diagnosis"
      subjectId={subjectId}
      title={title}
      askLabel={t('ai.appliance.ask')}
      icon={<Icon icon={Stethoscope} size="sm" />}
    >
      {(output) => {
        const steps = Array.isArray(output.steps) ? output.steps.map(String) : []
        const link = actionLink(output)
        const hasAction = typeof output.action === 'string' && output.action !== 'none'
        return (
          <VStack gap={2} data-testid="ai-appliance-diagnosis">
            <HStack gap={2} vAlign="center" wrap="wrap">
              <Text color="secondary">{t('ai.appliance.cause')}</Text>
              <Badge variant="warning" label={label('causes', output.cause)} />
            </HStack>
            <Text as="p" display="block">{String(output.summary ?? '')}</Text>
            <Text as="p" display="block" color="secondary">{String(output.explanation ?? '')}</Text>
            {steps.length > 0 && (
              <VStack gap={1}>
                <Text type="label" color="secondary">{t('ai.appliance.steps')}</Text>
                <VStack as="ol" gap={0.5}>
                  {steps.map((s, i) => <Text key={i} as="div" display="block">{`${i + 1}. ${s}`}</Text>)}
                </VStack>
              </VStack>
            )}
            {hasAction && (
              <HStack gap={2} vAlign="center" wrap="wrap" data-testid="ai-appliance-action">
                <Text>{t('ai.appliance.proposed', { action: label('actions', output.action) })}</Text>
                {typeof output.action_reason === 'string' && <Text color="secondary">{output.action_reason}</Text>}
                {link && <Button label={t('ai.appliance.goTo')} href={link} size="sm" />}
              </HStack>
            )}
            <Text type="supporting" color="secondary">{t('ai.appliance.noAutomaticAction')}</Text>
          </VStack>
        )
      }}
    </AiTaskPanel>
  )
}
