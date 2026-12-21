import { useCallback, useEffect, useState } from 'react'
import { useHome } from '../../app/HomeContext'
import { api } from '../../data/api'
import { apnLabel, serviceLabel, type AutoSim } from '../../data/cellular'
import { usePoll } from '../../data/poll'
import { t, N_ } from '../../i18n'
import type { ApnProfile } from '../../types'
import { Button, Field, Input, Select, Toggle } from '../../ui/controls'
import { toast, toastError, confirm } from '../../ui/feedback'
import { Card, Chip, Empty, Skeleton } from '../../ui/primitives'

const PDP_LABELS: Record<number, string> = { 1: 'IPv4', 2: 'IPv6', 3: 'IPv4v6' }
const AUTH_LABELS: Record<number, string> = { 0: N_('None'), 1: 'PAP', 2: 'CHAP', 3: 'PAP/CHAP' }

// ── APN mode ──────────────────────────────────────────────────────────────────

interface InUse { profilename: string; wanapn: string; profileId: string }

function ApnMode({ mode, inUse, onChanged }: { mode: number | null; inUse: InUse | null; onChanged: () => void }) {
  const [busy, setBusy] = useState(false)

  async function apply(newMode: number) {
    if (!await confirm({ title: t('Change firmware APN mode?'), body: t('This can interrupt mobile data. To switch by SIM, use the separate switch above.') })) return
    setBusy(true)
    try {
      await api.apnModeSet({ apn_mode: newMode })
      toast(newMode === 0 ? t('APN set to automatic') : t('APN set to manual'))
    } catch (e) {
      toastError(e)
    } finally {
      setBusy(false)
      onChanged()
    }
  }

  return (
    <Card title={t('Firmware APN mode')}>
      <p className="mb-3 text-[12px] text-ink2">
        {t('Independent of SIM switching. A manual choice takes priority for this SIM and is remembered once connected.')}
      </p>
      <div className="flex gap-1.5">
        <button
          onClick={() => apply(0)}
          disabled={busy || mode === 0}
          className={`rounded-lg px-3.5 py-1.5 text-[13px] font-semibold transition-colors disabled:opacity-45 ${
            mode === 0 ? 'bg-ok/12 text-ok' : 'bg-surface2 text-ink2 hover:bg-line/10'
          }`}
        >
          {t('Automatic')}
        </button>
        <button
          onClick={() => apply(1)}
          disabled={busy || mode === 1}
          className={`rounded-lg px-3.5 py-1.5 text-[13px] font-semibold transition-colors disabled:opacity-45 ${
            mode === 1 ? 'bg-accent text-white' : 'bg-surface2 text-ink2 hover:bg-line/10'
          }`}
        >
          {t('Manual')}
        </button>
      </div>
      <p className="tnum mt-3 text-[12px] text-ink2">
        {t('In use')}:{' '}
        {inUse ? (
          <span className="font-semibold text-ink">
            {inUse.profilename || inUse.wanapn} ({inUse.wanapn})
          </span>
        ) : (
          t('Not connected')
        )}
      </p>
    </Card>
  )
}

// ── Profiles ──────────────────────────────────────────────────────────────────

function Profiles({ mode, onChanged, activeId }: { mode: number | null; onChanged: () => void; activeId?: string }) {
  const [profiles, setProfiles] = useState<ApnProfile[]>([])
  const [loading, setLoading] = useState(true)
  const [adding, setAdding] = useState(false)
  const [busy, setBusy] = useState(false)
  const [form, setForm] = useState({ name: '', apn: '', user: '', pass: '', auth: 0, pdp: 3 })

  const fetchProfiles = useCallback(async () => {
    try {
      const data = await api.apnProfiles()
      const list = data?.apnListArray
      setProfiles(
        Array.isArray(list)
          ? (list as Record<string, unknown>[]).map((profile) => ({
              ...profile,
              profileId: String(profile.profileId),
              pdpType: Number(profile.pdpType),
              pppAuthMode: Number(profile.pppAuthMode),
              isEnable: profile.isEnable === true || profile.isEnable === 1 || profile.isEnable === '1',
            })) as ApnProfile[]
          : [],
      )
    } catch {
      setProfiles([])
    }
    setLoading(false)
  }, [])

  useEffect(() => {
    fetchProfiles()
  }, [fetchProfiles, activeId, mode])

  async function addProfile() {
    setBusy(true)
    try {
      await api.apnAdd({
        profilename: form.name,
        wanapn: form.apn,
        username: form.user,
        password: form.pass,
        pppAuthMode: form.auth,
        pdpType: form.pdp,
      })
      toast(t('APN profile added'))
      setAdding(false)
      setForm({ name: '', apn: '', user: '', pass: '', auth: 0, pdp: 3 })
      fetchProfiles()
    } catch (e) {
      toastError(e, t('Failed to add profile'))
    } finally {
      setBusy(false)
    }
  }

  async function activateProfile(profile: ApnProfile) {
    if (busy || !await confirm({
      title: t('Use {apn} for this SIM?', { apn: profile.wanapn }),
      body: t('Mobile data may disconnect. This manual choice takes priority while the card stays inserted.'),
      confirmLabel: t('Activate'),
    })) return
    setBusy(true)
    try {
      await api.apnActivate({ profileId: profile.profileId })
      toast(t('APN activated — connection may briefly drop'))
      await fetchProfiles()
      onChanged()
    } catch (e) {
      toastError(e)
    } finally {
      setBusy(false)
    }
  }

  async function deleteProfile(id: string) {
    const ok = await confirm({ title: t('Delete this APN profile?'), confirmLabel: t('Delete'), danger: true })
    if (!ok) return
    try {
      await api.apnDelete({ profileId: id })
      toast(t('Profile deleted'))
      fetchProfiles()
    } catch (e) {
      toastError(e)
    }
  }

  return (
    <>
      <Card title={t('APN profiles')}>
        {loading ? (
          <Skeleton className="h-20" />
        ) : profiles.length === 0 ? (
          <Empty title={t('No manual APN profiles')} body={t('Add the exact settings supplied by your carrier.')} />
        ) : (
          <div className="space-y-2">
            {profiles.map((p) => (
              <div
                key={p.profileId}
                className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 ${
                  p.isEnable && mode === 1 ? 'border-accent/30 bg-accent/4' : 'border-line/8'
                }`}
              >
                <div className="min-w-0">
                  <p className="flex items-center gap-2 text-[13px] font-semibold text-ink">
                    <span className="truncate">{p.profilename}</span>
                    {/* isEnable is only the Manual-mode choice; in Automatic mode the SIM's APN is used. */}
                    {p.isEnable && (mode === 1 ? <Chip tone="ok">{t('Active')}</Chip> : <Chip>{t('Manual mode choice')}</Chip>)}
                  </p>
                  <p className="tnum mt-0.5 truncate text-[12px] text-ink2">
                    {p.wanapn} — {PDP_LABELS[p.pdpType] ?? '?'} / {t(AUTH_LABELS[p.pppAuthMode] ?? '?')}
                    {p.username ? ` — ${p.username}` : ''}
                  </p>
                </div>
                <div className="flex shrink-0 gap-1.5">
                  {!(p.isEnable && mode === 1) && (
                    <Button size="sm" variant="primary" disabled={busy || mode == null} onClick={() => activateProfile(p)}>
                      {t('Activate')}
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" disabled={p.isEnable} onClick={() => deleteProfile(p.profileId)} title={p.isEnable ? t('Switch to another APN before deleting this profile') : undefined}>
                    {t('Delete')}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {adding ? (
        <Card title={t('Add APN profile')}>
          <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-2">
            <Field label={t('Profile name')}>
              <Input value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder={t('My Carrier')} />
            </Field>
            <Field label="APN">
              <Input value={form.apn} onChange={(e) => setForm((f) => ({ ...f, apn: e.target.value }))} placeholder="internet" /* i18n-ignore: APN name example */ />
            </Field>
            <Field label={t('Username')}>
              <Input value={form.user} onChange={(e) => setForm((f) => ({ ...f, user: e.target.value }))} placeholder={t('(optional)')} />
            </Field>
            <Field label={t('Password')}>
              <Input type="password" autoComplete="new-password" value={form.pass} onChange={(e) => setForm((f) => ({ ...f, pass: e.target.value }))} placeholder={t('(optional)')} />
            </Field>
            <Field label={t('Authentication')}>
              <Select value={form.auth} onChange={(e) => setForm((f) => ({ ...f, auth: parseInt(e.target.value) }))}>
                <option value={0}>{t('None')}</option>
                <option value={1}>PAP</option>
                <option value={2}>CHAP</option>
                <option value={3}>PAP/CHAP</option>
              </Select>
            </Field>
            <Field label={t('PDP type')}>
              <Select value={form.pdp} onChange={(e) => setForm((f) => ({ ...f, pdp: parseInt(e.target.value) }))}>
                <option value={3}>IPv4v6</option>
                <option value={1}>IPv4</option>
                <option value={2}>IPv6</option>
              </Select>
            </Field>
          </div>
          <div className="mt-3 flex gap-2">
            <Button variant="primary" onClick={addProfile} loading={busy} disabled={!form.name || !form.apn}>
              {t('Add profile')}
            </Button>
            <Button variant="ghost" onClick={() => setAdding(false)}>
              {t('Cancel')}
            </Button>
          </div>
        </Card>
      ) : (
        <Button variant="primary" onClick={() => setAdding(true)}>
          {t('Add APN profile')}
        </Button>
      )}
    </>
  )
}

function SimSwitch({ auto, disabled, refresh }: { auto: AutoSim; disabled: boolean; refresh: () => void }) {
  const [busy, setBusy] = useState(false)
  const { data, error } = useHome()
  const status = !error && !disabled && !data?.sources?.signal?.stale ? serviceLabel(data?.signal) : ''
  const signal = status ? data?.signal : undefined
  const link = signal?.mobile_link ?? auto.link
  const dataOff = link === 'disabled'
  const ready = signal?.sim_status === 'ready'
  const hint = signal?.no_sim ? t('Power off, reseat the SIM following the tray diagram, then restart. APN changes cannot fix an unread card.')
    : signal?.service === 'pin' || signal?.service === 'puk' ? t('Unlock the SIM first. Do not guess the code.')
    : signal?.service === 'limited' || signal?.service === 'search' ? t('Check coverage, carrier access and band locks before changing APNs.')
    : dataOff ? t('Data must be enabled to test the APN.')
    : signal?.service === 'offline' ? t('Check the data plan and the APN supplied by your carrier.') : ''

  async function change(next: boolean) {
    if (!await confirm({ title: next ? t('Enable SIM switching?') : t('Disable SIM switching?') })) return
    setBusy(true)
    try {
      await api.autoSimSet(next)
    } catch (e) {
      toastError(e)
    } finally {
      refresh()
      setBusy(false)
    }
  }

  return (
    <Card title={t('Switch APN with SIM')} action={<Toggle checked={auto.enabled} label={t('Switch APN with SIM')} disabled={busy || disabled} onChange={change} />}>
      <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-ink2">
        {status && <Chip tone={data?.signal?.service === 'online' ? 'ok' : 'warn'}>{status}</Chip>}
        {status && dataOff && signal?.service !== 'disabled' && <Chip tone="warn">{t('Mobile data off')}</Chip>}
        {status && ready && auto.home && <span>{t('Home network')} · {auto.home}</span>}
        <span>{t('Saved SIMs: {n}', { n: auto.count })}</span>
      </div>
      {status && hint && (
        <div className="mb-3 rounded-xl border border-line/20 bg-surface2 p-3 text-[13px] leading-5">
          <p>{hint}</p>
        </div>
      )}
      <p role="status" className="text-[13px] font-medium">{apnLabel(disabled ? 'error' : auto.status)}</p>
      <p className="mt-1.5 text-xs leading-5 text-ink2">{t('Keep working connections. If disconnected, try the saved choice for this SIM, then a unique carrier profile. Revert a failed switch after about two minutes.')}</p>
    </Card>
  )
}

export default function ApnTab() {
  const { data, error, refresh } = usePoll('apn-mode', api.apnModeGet, 6000)
  const mode = data?.apn_mode != null ? Number(data.apn_mode) : null
  const auto = data?.auto_sim as AutoSim | undefined
  const u = data?.in_use as InUse | null | undefined
  const inUse = u && typeof u.wanapn === 'string' && u.wanapn ? u : null
  return (
    <div className="space-y-3">
      {auto && <SimSwitch auto={auto} disabled={!!error} refresh={refresh} />}
      <ApnMode mode={mode} inUse={inUse} onChanged={refresh} />
      <Profiles mode={mode} onChanged={refresh} activeId={inUse?.profileId} />
    </div>
  )
}
