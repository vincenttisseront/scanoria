// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Vincent Tisseront
//
// Système : nom de l'appliance et réseaux d'administration (demandes au
// service root). Lecture pour tous les rôles connectés, écriture pour admin.

import { useEffect, useState } from 'react'
import { Banner } from '@astryxdesign/core/Banner'
import { Button } from '@astryxdesign/core/Button'
import { CheckboxInput } from '@astryxdesign/core/CheckboxInput'
import { Divider } from '@astryxdesign/core/Divider'
import { Heading } from '@astryxdesign/core/Heading'
import { HStack } from '@astryxdesign/core/HStack'
import { Text } from '@astryxdesign/core/Text'
import { TextArea } from '@astryxdesign/core/TextArea'
import { TextInput } from '@astryxdesign/core/TextInput'
import { VStack } from '@astryxdesign/core/VStack'
import { CIDR_RE, fqdnSchema } from '#shared/schemas'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { RequestProgress } from '../components/RequestProgress'
import { StateAlert } from '../components/StateAlert'
import { useApplianceState } from '../lib/appliance-state'
import { useHelperRequest } from '../lib/helper-request'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { PageFrame } from '../shell/PageFrame'

export function parseNetworks(text: string): string[] {
  return text.split(/[\s,]+/).map(n => n.trim().toLowerCase()).filter(Boolean)
}

export function networksValid(networks: string[]): boolean {
  return networks.length >= 1 && networks.length <= 64
    && networks.every(n => CIDR_RE.test(n)) && new Set(networks).size === networks.length
}

export default function SystemPage() {
  const { t } = useI18n()
  const session = useSession()
  const isAdmin = session.can('admin')
  const { data, state, failed, refresh } = useApplianceState()

  // --- Nom ---
  const [fqdn, setFqdn] = useState('')
  const [fqdnTouched, setFqdnTouched] = useState(false)
  const currentFqdn = state?.appliance.fqdn ?? null
  useEffect(() => {
    if (state && !fqdnTouched) setFqdn(state.appliance.fqdn ?? '')
  }, [state, fqdnTouched])
  const fqdnValue = fqdn.trim().toLowerCase()
  const fqdnValid = fqdnSchema.safeParse(fqdnValue).success
  const [hostnameOpen, setHostnameOpen] = useState(false)
  const hostnameReq = useHelperRequest()

  async function applyHostname() {
    const r = await hostnameReq.run('/api/system/hostname', { fqdn: fqdnValue })
    setHostnameOpen(false)
    setFqdnTouched(false)
    if (r) await refresh()
  }

  // --- Réseaux ---
  const [networksText, setNetworksText] = useState('')
  const [networksTouched, setNetworksTouched] = useState(false)
  const [allowLockout, setAllowLockout] = useState(false)
  useEffect(() => {
    if (state && !networksTouched) setNetworksText(state.firewall.admin_networks.join('\n'))
  }, [state, networksTouched])
  const networks = parseNetworks(networksText)
  const invalid = networks.filter(n => !CIDR_RE.test(n))
  const valid = networksValid(networks)
  const [networksOpen, setNetworksOpen] = useState(false)
  const networksReq = useHelperRequest()

  async function applyNetworks() {
    const r = await networksReq.run('/api/system/admin-networks', {
      networks,
      ...(allowLockout ? { allow_self_lockout: true } : {}),
    })
    setNetworksOpen(false)
    setNetworksTouched(false)
    if (r) await refresh()
  }

  return (
    <PageFrame title={t('system.title')}>
      <StateAlert data={data} failed={failed} />

      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={2}>{t('system.hostname.title')}</Heading>
          <Text as="p" display="block" color="secondary">{t('system.hostname.help')}</Text>
        </VStack>
        {currentFqdn && <Text as="p" display="block">{t('system.hostname.current', { fqdn: currentFqdn })}</Text>}
        <TextInput
          label={t('system.hostname.label')}
          value={fqdn}
          placeholder="analyse.exemple.test"
          width={448}
          isDisabled={!isAdmin || hostnameReq.running}
          status={fqdn && !fqdnValid ? { type: 'error', message: t('errors.E_VALIDATION') } : undefined}
          onChange={(v) => {
            setFqdn(v)
            setFqdnTouched(true)
          }}
        />
        {fqdnValid && <Text as="p" display="block" type="supporting" color="secondary">{t('system.hostname.dnsHint', { fqdn: fqdnValue })}</Text>}
        <HStack gap={4} vAlign="center">
          {isAdmin && (
            <Button
              label={t('system.hostname.submit')}
              variant="primary"
              isDisabled={!fqdnValid || fqdnValue === currentFqdn}
              isLoading={hostnameReq.running}
              onClick={() => setHostnameOpen(true)}
            />
          )}
          <RequestProgress active={hostnameReq.running} label={hostnameReq.label} />
        </HStack>
      </VStack>

      <Divider />

      <VStack gap={3}>
        <VStack gap={1}>
          <Heading level={2}>{t('system.networks.title')}</Heading>
          <Text as="p" display="block" color="secondary">{t('system.networks.help')}</Text>
        </VStack>
        {session.state.address && <Text as="p" display="block">{t('system.networks.yourAddress', { address: session.state.address })}</Text>}
        <TextArea
          label={t('system.networks.label')}
          value={networksText}
          rows={5}
          width={448}
          placeholder={'192.0.2.0/24\n2001:db8::/32'}
          hasSpellCheck={false}
          isDisabled={!isAdmin || networksReq.running}
          status={invalid.length ? { type: 'error', message: t('system.networks.invalid', { value: invalid[0] }) } : undefined}
          onChange={(v) => {
            setNetworksText(v)
            setNetworksTouched(true)
          }}
        />
        {isAdmin && (
          <CheckboxInput label={t('system.networks.allowLockout')} value={allowLockout} onChange={setAllowLockout} isDisabled={networksReq.running} />
        )}
        <HStack gap={4} vAlign="center">
          {isAdmin && (
            <Button
              label={t('system.networks.submit')}
              variant="primary"
              isDisabled={!valid}
              isLoading={networksReq.running}
              onClick={() => setNetworksOpen(true)}
            />
          )}
          <RequestProgress active={networksReq.running} label={networksReq.label} />
        </HStack>
        {!isAdmin && <Text as="p" display="block" color="secondary">{t('common.adminOnly')}</Text>}
      </VStack>

      <ConfirmDialog
        isOpen={hostnameOpen}
        onOpenChange={setHostnameOpen}
        title={t('system.hostname.confirmTitle')}
        body={t('system.hostname.confirmBody')}
        ack={t('common.understood')}
        isLoading={hostnameReq.running}
        onConfirm={() => void applyHostname()}
      >
        <RequestProgress active={hostnameReq.running} label={hostnameReq.label} />
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={networksOpen}
        onOpenChange={setNetworksOpen}
        title={t('system.networks.confirmTitle')}
        body={t('system.networks.confirmBody')}
        isDestructive={allowLockout}
        isLoading={networksReq.running}
        onConfirm={() => void applyNetworks()}
      >
        <VStack gap={1} data-testid="networks-list">
          {networks.map(n => <Text key={n} type="code">{n}</Text>)}
        </VStack>
        {allowLockout && <Banner status="error" collapsible={false} title={t('system.networks.lockoutWarning')} />}
        <RequestProgress active={networksReq.running} label={networksReq.label} />
      </ConfirmDialog>
    </PageFrame>
  )
}
