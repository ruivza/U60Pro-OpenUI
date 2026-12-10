import { useEffect, useState } from 'react'
import { api } from '../../data/api'
import { ApiError } from '../../data/client'
import type { ClashDnsMode, ClashDnsPolicy, ClashLogLevel, ClashStack, DnsDohStatus } from '../../types'
import { Field, Select } from '../../ui/controls'
import { toast, toastError } from '../../ui/feedback'
import { Card } from '../../ui/primitives'
import { useClash } from './ClashContext'
import CoreCard from './CoreCard'
import { t, tm } from '../../i18n'

export default function AdvancedTab() {
  const { status, busy, update } = useClash()
  const [doh, setDoh] = useState<DnsDohStatus | null>(null)
  const [dohBusy, setDohBusy] = useState(false)

  useEffect(() => {
    let alive = true
    api
      .dnsDoh()
      .then((s) => {
        if (alive) setDoh(s)
      })
      .catch(() => {})
    return () => {
      alive = false
    }
  }, [])

  async function setDnsPolicy(clash_dns_policy: ClashDnsPolicy) {
    if (!doh) return
    setDohBusy(true)
    try {
      const next = await api.dnsDohSet({ expected_revision: doh.revision, clash_dns_policy })
      setDoh(next)
      if (next.warning) {
        toast(tm(next.warning), 'err')
      } else {
        toast(t('Clash DNS policy updated'))
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        api.dnsDoh().then(setDoh).catch(() => {})
      }
      toastError(e, t('Unable to change Clash DNS policy'))
    } finally {
      setDohBusy(false)
    }
  }

  if (!status) return <p className="text-sm text-ink2">{t('Loading…')}</p>

  return (
    <div className="space-y-4">
      <Card title={t('Advanced')}>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field label={t('TUN stack')} hint={t('System is fastest; gVisor is more compatible. Applying briefly pauses proxy traffic.')}>
            <Select aria-label={t('TUN stack')} value={status.stack} disabled={busy} onChange={e => void update({ stack: e.target.value as ClashStack }, t('Unable to change TUN stack'))}>
              <option value="system">{t('System')}</option>
              <option value="gvisor">{t('gVisor')}</option>
              <option value="mixed">{t('Mixed (TCP system, UDP gVisor)')}</option>
            </Select>
          </Field>
          <Field label={t('DNS mode')} hint={t('Fake-IP avoids DNS leaks and is recommended. Applying briefly pauses proxy traffic.')}>
            <Select aria-label={t('DNS mode')} value={status.dns_mode} disabled={busy} onChange={e => void update({ dns_mode: e.target.value as ClashDnsMode }, t('Unable to change DNS mode'))}>
              <option value="fake-ip">{t('Fake-IP')}</option>
              <option value="redir-host">{t('Redir-host')}</option>
            </Select>
          </Field>
          <Field label={t('Log level')} hint={t('Info or debug shows each connection in Logs.')}>
            <Select aria-label={t('Log level')} value={status.log_level} disabled={busy} onChange={e => void update({ log_level: e.target.value as ClashLogLevel }, t('Unable to change log level'))}>
              <option value="silent">{t('Silent')}</option>
              <option value="error">{t('Error')}</option>
              <option value="warning">{t('Warning')}</option>
              <option value="info">{t('Info')}</option>
              <option value="debug">{t('Debug')}</option>
            </Select>
          </Field>
        </div>
        {doh && (
          <div className="mt-4 border-t border-line/10 pt-3">
            <Field
              label={t('Clash DNS policy')}
              hint={t('Managed mode routes Rule (CN Local / Proxy Remote), Global (Remote), and Direct (Local) automatically. Configure upstream DoH servers under Network → Router.')}
            >
              <Select
                aria-label={t('Clash DNS policy')}
                value={doh.clash_dns_policy}
                disabled={busy || dohBusy}
                onChange={e => void setDnsPolicy(e.target.value as ClashDnsPolicy)}
              >
                <option value="profile">{t('Use subscription profile DNS')}</option>
                <option value="managed">{t('Managed Local + Remote DoH')}</option>
              </Select>
            </Field>
          </div>
        )}
        <p className="mt-3 text-xs text-ink3">{t('IPv6 internet and IPv6 DNS are blocked for proxy devices so nothing bypasses the core. Router management always stays reachable.')}</p>
      </Card>
      <CoreCard />
    </div>
  )
}
