import { useCallback, useEffect, useRef, useState } from 'react'
import { powerAction } from '../../app/power'
import { api } from '../../data/api'
import { API_BASE } from '../../data/client'
import { formatUptime } from '../../format'
import { t, tm, N_ } from '../../i18n'
import type { DeviceInfo, SimInfo, SystemTimezone, UsbStatus } from '../../types'
import { ILogout, IPower, IRefresh, IRestart } from '../../icons'
import { Button, Field, Input, Select, Toggle } from '../../ui/controls'
import { confirm, toast, toastError } from '../../ui/feedback'
import { Card, Chip, Row } from '../../ui/primitives'
import FirmwareLockSection from './FirmwareLockSection'
import ServiceAccessSection from './ServiceAccessSection'

// ── USB mode + powerbank ──────────────────────────────────────────────────────

type UsbModeKey = 'rndis' | 'ecm' | 'ncm'

const USB_MODE_INFO: Record<UsbModeKey, { label: string; description: string; warning?: string }> = {
  rndis: {
    label: 'RNDIS',
    description: N_("Microsoft's USB networking. Native on Windows; needs unmaintained drivers on macOS."),
  },
  ecm: {
    label: 'ECM',
    description: N_('CDC-ECM USB Ethernet. Driver-free on macOS, Linux and modern Windows. Best supported mode.'),
  },
  ncm: {
    label: 'NCM',
    description:
      N_('CDC-NCM USB Ethernet. Higher throughput in theory. Experimental — ZTE does not wire ncm.0 into the normal USB switch.'),
    warning: N_('Experimental'),
  },
}

/** How long to follow a scheduled switch: the firmware script takes about 8 s. */
const USB_SWITCH_WAIT_MS = 30_000
const USB_POLL_MS = 1500

function UsbSection() {
  const [status, setStatus] = useState<UsbStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [switching, setSwitching] = useState<UsbModeKey | null>(null)
  const [powerbank, setPowerbank] = useState<boolean | null>(null)

  const fetchStatus = useCallback(async () => {
    try {
      setStatus(await api.usbStatus())
    } catch {
      /* ignore */
    }
    try {
      const charger = await api.chargerInfo()
      setPowerbank(Number(charger.otg_powerbank_state ?? 0) === 1)
    } catch {
      setPowerbank(null)
    }
  }, [])

  useEffect(() => {
    fetchStatus()
  }, [fetchStatus])

  async function setMode(mode: UsbModeKey) {
    const capability = status?.mode_capabilities?.find((c) => c.mode === mode)
    const isSupported =
      capability?.supported || status?.supported_modes?.includes(mode)
    if (!isSupported) {
      toast(t('{mode} is not available on this firmware', { mode: t(USB_MODE_INFO[mode].label) }), 'err')
      return
    }
    const isExperimentalNcm = mode === 'ncm'
    if (isExperimentalNcm) {
      const ok = await confirm({
        title: t('Switch to experimental NCM?'),
        body: t('USB will disconnect and re-enumerate. Keep a Wi-Fi management path open.'),
        confirmLabel: t('Switch'),
      })
      if (!ok) return
    }

    setBusy(true)
    try {
      const reply = (await api.usbMode(mode, isExperimentalNcm ? { confirm_experimental: true } : undefined)) as { status?: string } | undefined
      if (reply?.status === 'scheduled') await follow(mode)
      else if (reply?.status === 'unchanged') {
        toast(t('USB is already in {mode}', { mode: mode.toUpperCase() }))
        fetchStatus()
      } else {
        toast(t('USB mode set to {mode} — reboot to apply', { mode: mode.toUpperCase() }))
        fetchStatus()
      }
    } catch (e) {
      toastError(e, t('Failed to set USB mode'))
    } finally {
      setBusy(false)
    }
  }

  // The agent replies before it switches (the reply may itself travel over USB), so
  // follow the status until the new mode shows instead of reading it once at once.
  async function follow(mode: UsbModeKey) {
    setSwitching(mode)
    const until = Date.now() + USB_SWITCH_WAIT_MS
    let last: UsbStatus | null = null
    for (let polls = 1; Date.now() < until; polls++) {
      await new Promise((r) => window.setTimeout(r, USB_POLL_MS))
      try {
        last = await api.usbStatus()
      } catch {
        continue // USB, and with it this page's link, may be down for a few seconds
      }
      setStatus(last)
      if (last.active_mode === mode && !last.switching) break
      // The script finished without reaching the mode.
      if (last.switching === null && polls >= 2 && last.ncm_last_error) break
    }
    setSwitching(null)
    if (last?.active_mode === mode) toast(t('USB mode is now {mode}', { mode: mode.toUpperCase() }))
    else toast(t('USB did not switch to {mode}. Try again, or reconnect the cable.', { mode: mode.toUpperCase() }), 'err')
  }

  async function setNcmDefault(enabled: boolean) {
    if (enabled) {
      const ok = await confirm({
        title: t('Persist NCM after boot?'),
        body: t('NCM will be re-applied automatically after each boot. Keep Wi-Fi management available.'),
        confirmLabel: t('Enable'),
      })
      if (!ok) return
    }
    setBusy(true)
    try {
      await api.usbDefaultMode(enabled ? 'ncm' : 'ecm', enabled ? { confirm_experimental: true } : undefined)
      toast(enabled ? t('NCM will be applied automatically after boot') : t('USB boot default returned to ECM'))
      fetchStatus()
    } catch (e) {
      toastError(e, t('Failed to set USB boot default'))
    } finally {
      setBusy(false)
    }
  }

  async function togglePowerbank(on: boolean) {
    try {
      await api.usbPowerbank(on)
      setPowerbank(on)
      toast(on ? t('Powerbank (OTG) enabled') : t('Powerbank disabled'))
    } catch (e) {
      toastError(e, t('Failed to set powerbank'))
    }
  }

  const activeMode = status?.active_mode ?? null
  const ncmDefaultEnabled = status?.ncm_persist_on_boot ?? status?.default_mode === 'ncm'
  const supported = new Set(status?.supported_modes ?? ['rndis', 'ecm'])
  const modes: UsbModeKey[] = ['rndis', 'ecm', 'ncm']

  return (
    <Card title={t('USB mode')}>
      <div className="space-y-3">
        <p className="text-[12px] text-ink2">
          {t('Switch USB operating mode. Most changes need a reboot to take effect.')}
          {activeMode && (
            <>
              {' '}{t('Active:')} <span className="font-bold text-ink">{activeMode.toUpperCase()}</span>{t('.')}
            </>
          )}
        </p>
        {switching && <p role="status" className="text-[12px] text-warn">{t('Switching to {mode}… USB disconnects for a few seconds.', { mode: switching.toUpperCase() })}</p>}
        {status?.ncm_last_error && <p className="text-[12px] text-danger">{t('Last NCM attempt: {error}', { error: tm(status.ncm_last_error) })}</p>}

        <div className="flex flex-wrap gap-1.5">
          {modes.map((mode) => {
            const info = USB_MODE_INFO[mode]
            const isActive = activeMode === mode
            const capability = status?.mode_capabilities?.find((c) => c.mode === mode)
            const isSupported = capability?.supported || supported.has(mode)
            return (
              <button
                key={mode}
                onClick={() => setMode(mode)}
                disabled={busy || !!switching || !isSupported}
                title={t(info.description)}
                className={`rounded-lg border px-3 py-1.5 text-[12px] font-bold transition-colors disabled:opacity-40 ${
                  isActive
                    ? 'border-ok/30 bg-ok/10 text-ok'
                    : !isSupported
                      ? 'border-line/8 bg-surface2/50 text-ink3'
                      : 'border-line/10 bg-surface text-ink2 hover:bg-surface2'
                }`}
              >
                {t(info.label)}
                {!isSupported && ` · ${t('n/a')}`}
                {switching === mode && ' …'}
              </button>
            )
          })}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/8 pt-3">
          <div>
            <p className="text-[13px] font-semibold text-ink">{t('NCM after boot')}</p>
            <p className="text-[12px] text-ink2">{t('Applies NCM after the stock USB stack settles.')}</p>
          </div>
          <Toggle checked={ncmDefaultEnabled} disabled={busy} onChange={setNcmDefault} label={t('NCM after boot')} />
        </div>

        {powerbank !== null && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/8 pt-3">
            <div>
              <p className="text-[13px] font-semibold text-ink">{t('Powerbank / OTG')}</p>
              <p className="text-[12px] text-ink2">{t('Drive the USB-C port as a power output.')}</p>
            </div>
            <Toggle checked={powerbank} onChange={togglePowerbank} label={t('Powerbank')} />
          </div>
        )}
      </div>
    </Card>
  )
}

// ── Clock & timezone ──────────────────────────────────────────────────────────

const TIMEZONE_PRESETS: { label: string; posix: string; iana?: string[] }[] = [
  { label: N_('Australia — Sydney / Melbourne (AEST/AEDT)'), posix: 'AEST-10AEDT,M10.1.0,M4.1.0/3', iana: ['Australia/Sydney', 'Australia/Melbourne', 'Australia/Hobart', 'Australia/Canberra'] },
  { label: N_('Australia — Brisbane (AEST)'), posix: 'AEST-10', iana: ['Australia/Brisbane', 'Australia/Lindeman'] },
  { label: N_('Australia — Adelaide (ACST/ACDT)'), posix: 'ACST-9:30ACDT,M10.1.0,M4.1.0/3', iana: ['Australia/Adelaide', 'Australia/Broken_Hill'] },
  { label: N_('Australia — Perth (AWST)'), posix: 'AWST-8', iana: ['Australia/Perth'] },
  { label: N_('New Zealand — Auckland (NZST/NZDT)'), posix: 'NZST-12NZDT,M9.5.0,M4.1.0/3', iana: ['Pacific/Auckland'] },
  { label: N_('China / Hong Kong / Singapore / Taipei (UTC+8)'), posix: 'CST-8', iana: ['Asia/Shanghai', 'Asia/Hong_Kong', 'Asia/Singapore', 'Asia/Taipei', 'Asia/Chongqing', 'Asia/Macau'] },
  { label: N_('Japan / Korea (UTC+9)'), posix: 'JST-9', iana: ['Asia/Tokyo', 'Asia/Seoul'] },
  { label: N_('United Kingdom — London (GMT/BST)'), posix: 'GMT0BST,M3.5.0/1,M10.5.0', iana: ['Europe/London'] },
  { label: N_('Central Europe — Berlin / Paris (CET/CEST)'), posix: 'CET-1CEST,M3.5.0,M10.5.0/3', iana: ['Europe/Berlin', 'Europe/Paris', 'Europe/Rome', 'Europe/Madrid', 'Europe/Amsterdam', 'Europe/Zurich', 'Europe/Vienna'] },
  { label: N_('US — Eastern (EST/EDT)'), posix: 'EST5EDT,M3.2.0,M11.1.0', iana: ['America/New_York', 'America/Toronto', 'America/Detroit'] },
  { label: N_('US — Central (CST/CDT)'), posix: 'CST6CDT,M3.2.0,M11.1.0', iana: ['America/Chicago', 'America/Winnipeg'] },
  { label: N_('US — Mountain (MST/MDT)'), posix: 'MST7MDT,M3.2.0,M11.1.0', iana: ['America/Denver', 'America/Edmonton'] },
  { label: N_('US — Pacific (PST/PDT)'), posix: 'PST8PDT,M3.2.0,M11.1.0', iana: ['America/Los_Angeles', 'America/Vancouver'] },
  { label: N_('UTC (UTC+0)'), posix: 'UTC0', iana: ['UTC', 'Etc/UTC'] },
]

function detectBrowserPosixTz(): { posix: string; label: string } {
  try {
    const iana = Intl.DateTimeFormat().resolvedOptions().timeZone
    const matched = TIMEZONE_PRESETS.find((p) => p.iana?.includes(iana))
    if (matched) return { posix: matched.posix, label: iana }
    const offsetMins = new Date().getTimezoneOffset() // minutes west of UTC (matches POSIX sign!)
    const sign = offsetMins >= 0 ? '+' : '-'
    const abs = Math.abs(offsetMins)
    const h = Math.floor(abs / 60)
    const m = abs % 60
    const posix = m === 0 ? `UTC${sign}${h}` : `UTC${sign}${h}:${String(m).padStart(2, '0')}`
    return { posix, label: iana || posix }
  } catch {
    return { posix: 'UTC0', label: 'UTC' }
  }
}

function TimezoneSection() {
  const [tz, setTz] = useState<SystemTimezone | null>(null)
  const [posix, setPosix] = useState('')
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const dirtyRef = useRef(false)
  const mountedRef = useRef(true)
  const syncTimerRef = useRef<number | null>(null)

  const load = useCallback(async (forceDraft = false) => {
    try {
      const data = await api.systemTimezone()
      if (!mountedRef.current) return
      setTz(data)
      if (forceDraft || !dirtyRef.current) {
        setPosix(data.posix_tz)
        setLabel(data.label)
      }
    } catch {
      /* ignore */
    }
  }, [])

  useEffect(() => {
    mountedRef.current = true
    void load(true)
    return () => {
      mountedRef.current = false
      if (syncTimerRef.current != null) window.clearTimeout(syncTimerRef.current)
    }
  }, [load])

  const presetMatch = TIMEZONE_PRESETS.find((p) => p.posix === posix)?.posix ?? '__custom__'

  async function save(nextPosix = posix, nextLabel = label) {
    const trimmed = nextPosix.trim()
    if (!trimmed) return
    setBusy(true)
    try {
      const updated = await api.systemTimezoneSet({ posix_tz: trimmed, label: nextLabel.trim() || trimmed })
      if (!mountedRef.current) return
      dirtyRef.current = false
      setTz(updated)
      setPosix(updated.posix_tz)
      setLabel(updated.label)
      toast(t('Timezone saved'))
    } catch (e) {
      toastError(e, t('Failed to save timezone'))
    } finally {
      if (mountedRef.current) setBusy(false)
    }
  }

  async function syncNow() {
    setBusy(true)
    try {
      const updated = await api.systemTimezoneSet({ sync_now: true })
      if (!mountedRef.current) return
      setTz(updated)
      toast(t('Clock sync triggered'))
      if (syncTimerRef.current != null) window.clearTimeout(syncTimerRef.current)
      syncTimerRef.current = window.setTimeout(() => void load(false), 2500)
    } catch (e) {
      toastError(e, t('Failed to trigger clock sync'))
    } finally {
      if (mountedRef.current) setBusy(false)
    }
  }

  return (
    <Card
      title={t('Clock & timezone')}
      action={
        tz ? (
          <Chip tone={tz.synced ? 'ok' : tz.clock_plausible ? 'default' : 'warn'}>
            {tz.synced ? t('Clock synced') : tz.clock_plausible ? t('Plausible') : t('Unsynced')}
          </Chip>
        ) : undefined
      }
    >
      <div className="space-y-3">
        <p className="text-[12px] text-ink2">
          {t('Sets the local timezone for the touchscreen clock, SMS timestamps, and system tools. System time stays in UTC and syncs automatically over TLS.')}
        </p>

        {tz && (
          <div className="grid grid-cols-1 gap-2 rounded-lg bg-surface2/50 px-3 py-2 text-[12px] sm:grid-cols-2">
            <div>
              <span className="text-ink3">{t('Active timezone')}: </span>
              <span className="font-mono font-medium text-ink">{tz.posix_tz}</span>
            </div>
            <div>
              <span className="text-ink3">{t('Device UTC clock')}: </span>
              <span className="tnum font-medium text-ink">
                {tz.clock_plausible ? new Date(tz.utc_epoch * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z' : t('Waiting for sync')}
              </span>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-2">
          <Field label={t('Region preset')}>
            <Select
              aria-label={t('Region preset')}
              value={presetMatch}
              disabled={busy}
              onChange={(e) => {
                const chosen = TIMEZONE_PRESETS.find((p) => p.posix === e.target.value)
                if (chosen) {
                  dirtyRef.current = true
                  setPosix(chosen.posix)
                  setLabel(chosen.iana?.[0] ?? chosen.posix)
                }
              }}
            >
              {TIMEZONE_PRESETS.map((p) => (
                <option key={p.posix} value={p.posix}>{t(p.label)}</option>
              ))}
              <option value="__custom__">{t('Custom POSIX TZ')}</option>
            </Select>
          </Field>
          <Field label={t('POSIX TZ string')} hint={t('POSIX sign is inverted: UTC+10 is AEST-10, UTC-5 is EST5.')}>
            <Input
              value={posix}
              disabled={busy}
              onChange={(e) => {
                dirtyRef.current = true
                setPosix(e.target.value)
                setLabel(e.target.value)
              }}
              placeholder="AEST-10AEDT,M10.1.0,M4.1.0/3"
              className="font-mono"
            />
          </Field>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" loading={busy} disabled={!posix.trim()} onClick={() => void save()}>
            {t('Save timezone')}
          </Button>
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => {
              const detected = detectBrowserPosixTz()
              setPosix(detected.posix)
              setLabel(detected.label)
              void save(detected.posix, detected.label)
            }}
          >
            {t('Use browser timezone')}
          </Button>
          <Button variant="ghost" disabled={busy} onClick={() => void syncNow()}>
            <IRefresh size={14} /> {t('Sync clock now')}
          </Button>
        </div>
      </div>
    </Card>
  )
}

// ── Settings tab ──────────────────────────────────────────────────────────────

export default function SettingsTab({ onLogout }: { onLogout: () => void }) {
  const [device, setDevice] = useState<DeviceInfo | null>(null)
  const [sim, setSim] = useState<SimInfo | null>(null)
  const [imei, setImei] = useState('')
  const [busy, setBusy] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    void Promise.allSettled([api.device(), api.simInfo(), api.simImei()]).then(([d, s, i]) => {
      if (!live) return
      if (d.status === 'fulfilled') setDevice(d.value)
      if (s.status === 'fulfilled') setSim(s.value)
      if (i.status === 'fulfilled' && i.value) setImei((i.value as { imei?: string }).imei ?? '')
    })
    return () => {
      live = false
    }
  }, [])

  async function restartAgent() {
    setBusy('restart')
    try {
      await api.restartAgent()
      toast(t('Agent restarting — reloading in a few seconds'))
      setTimeout(() => window.location.reload(), 5000)
    } catch (e) {
      toastError(e, t('Failed to restart agent'))
      setBusy(null)
    }
  }

  async function runPowerAction(action: 'reboot' | 'shutdown') {
    setBusy(action)
    await powerAction(action)
    setBusy(null)
  }

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card title={t('Device')}>
          <Row label={t('Model')} value={device?.model ?? '\u2014'} mono />
          <Row label={t('Firmware')} value={device?.firmware ?? '\u2014'} mono />
          <Row label={t('Uptime')} value={formatUptime(device?.uptime_secs)} />
          <Row label={t('Load average')} value={device?.load_avg?.map((v) => v.toFixed(2)).join(', ') ?? '\u2014'} mono />
          <Row label="IMEI" value={imei || '\u2014'} mono />
        </Card>

        <Card title={t('SIM card')}>
          <Row label={t('Status')} value={sim?.state ?? '\u2014'} />
          <Row label="ICCID" value={sim?.iccid ?? '\u2014'} mono />
          <Row label="IMSI" value={sim?.imsi ?? '\u2014'} mono />
          <Row label="MCC/MNC" value={sim?.mcc && sim?.mnc ? `${sim.mcc}/${sim.mnc}` : '\u2014'} mono />
        </Card>
      </div>

      <TimezoneSection />
      <UsbSection />
      <ServiceAccessSection />
      <FirmwareLockSection />

      <Card title={t('Service controls')}>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" onClick={restartAgent} loading={busy === 'restart'}>
            <IRefresh size={14} /> {t('Restart agent')}
          </Button>
          <Button
            variant="outline"
            onClick={() => {
              toast(t('Reloading dashboard…'))
              setTimeout(() => window.location.reload(), 400)
            }}
          >
            <IRestart size={14} /> {t('Reload dashboard')}
          </Button>
          <Button variant="danger" onClick={() => runPowerAction('reboot')} loading={busy === 'reboot'}>
            <IRestart size={14} /> {t('Reboot')}
          </Button>
          <Button variant="danger" onClick={() => runPowerAction('shutdown')} loading={busy === 'shutdown'}>
            <IPower size={14} /> {t('Shut down')}
          </Button>
        </div>
        <p className="mt-2.5 text-[12px] text-ink3">
          {t('Restart agent briefly interrupts the backend. Reboot and shut down interrupt all connections.')}
        </p>
      </Card>

      <Card title={t('Connection')}>
        <Row label="API" value={API_BASE} mono />
        <Row label={t('Dashboard')} value={window.location.origin} mono />
        <div className="mt-3 border-t border-line/8 pt-3">
          <Button variant="ghost" onClick={onLogout}>
            <ILogout size={14} /> {t('Sign out')}
          </Button>
        </div>
      </Card>
    </div>
  )
}
