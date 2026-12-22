import { useEffect, useRef, useState } from 'react'
import { api } from '../../data/api'
import type { DevUILockStatus, DevUIPageId, DevUISettings, ScreenStatus } from '../../types'
import { Button, Input, Select, Toggle } from '../../ui/controls'
import { Card, Chip, PageHeader, SquircleIcon } from '../../ui/primitives'
import { confirm } from '../../ui/feedback'
import { IClock, IEyeOff, ILock, IMonitor, IPin, IPower, ISun, ISwipe, IUnlock } from '../../icons'
import { N_, t, tm } from '../../i18n'

const pages: { id: DevUIPageId; title: string; description: string }[] = [
  { id: 'overview', title: N_('Overview'), description: N_('Battery, temperature, uptime and system load') },
  { id: 'proxy', title: N_('Proxy'), description: N_('Choose Off, WireGuard, Clash or Tailscale and run diagnostics') },
  { id: 'wireguard', title: N_('WireGuard'), description: N_('Tunnel status, traffic and on / off control') },
  { id: 'clash', title: N_('Clash'), description: N_('Status, proxy mode, nodes and delay tests, subscriptions, core and geo data') },
  { id: 'tailscale', title: N_('Tailscale'), description: N_('Status, connect / disconnect and online exit selection; enrollment is separate') },
  { id: 'esim', title: N_('eSIM'), description: N_('Profiles on a removable eUICC: switch, or restart after a switch') },
  { id: 'uplink', title: N_('Wi-Fi relay'), description: N_('Upstream Wi-Fi status, signal and traffic, with on / off control') },
  { id: 'wifi', title: N_('Wi-Fi'), description: N_('2.4 GHz & 5 GHz radio switches, SSID and connected client count') },
  { id: 'signal', title: N_('Signal'), description: N_('Live RSRP / SINR / band metrics and 5G SA / NSA / 4G mode switch') },
  { id: 'usb', title: N_('USB & TTL'), description: N_('RNDIS / NCM / ECM USB mode and TTL presets or a custom value') },
  { id: 'power', title: N_('Battery & Charge'), description: N_('Real-time voltage / current / health, direct power and charge limits') },
  { id: 'booster', title: N_('Booster'), description: N_('One-tap ZTE bloatware cleanup and Linux pagecache drop for lower load') },
  { id: 'profiles', title: N_('Saved profiles'), description: N_('Switch between your saved VPN profiles') },
  { id: 'devices', title: N_('Device routing'), description: N_('Choose which devices use WireGuard') },
]
/** Up to 14 features fit cleanly across swipeable Controls pages (8 per page + Status Home). */
const MAX_MENU_ITEMS = 14
const TWO_PAGE_PRESET: DevUIPageId[] = ['proxy', 'clash', 'esim', 'uplink', 'wifi', 'signal', 'power']
const THREE_PAGE_PRESET: DevUIPageId[] = ['overview', 'proxy', 'clash', 'esim', 'uplink', 'wifi', 'signal', 'usb', 'power', 'booster', 'wireguard', 'tailscale']
const CLASSIC_PRESET: DevUIPageId[] = ['overview', 'proxy', 'clash', 'esim']
// i18n-ignore: each language is named in its own language
const LANGUAGES = { zh: '中文', en: 'English' }
const labels: Record<string, string> = {
  idle: N_('Stock UI'),
  starting: N_('Opening'),
  active: N_('DevUI active'),
  restoring: N_('Restoring'),
  error: N_('Recovery needs attention'),
}

export default function DevUIPage() {
  const [status, setStatus] = useState<ScreenStatus | null>(null)
  const [settings, setSettings] = useState<DevUISettings | null>(null)
  const [draft, setDraft] = useState<DevUISettings | null>(null)
  const [lock, setLock] = useState<DevUILockStatus | null>(null)
  const [pinDraft, setPinDraft] = useState('')
  const [pinEditing, setPinEditing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [lockBusy, setLockBusy] = useState(false)
  const [error, setError] = useState('')
  const [loadError, setLoadError] = useState('')
  const [message, setMessage] = useState('')
  const mutating = useRef(0)
  const editing = useRef(false)
  const mounted = useRef(false)
  const generation = useRef(0)

  useEffect(() => {
    mounted.current = true
    let reading = false
    const refresh = async () => {
      if (reading || mutating.current > 0 || document.hidden) return
      reading = true
      const current = generation.current
      try {
        const [s, c, l] = await Promise.all([
          api.screen(),
          api.screenSettings(),
          api.screenLock().catch(() => null),
        ])
        if (mounted.current && current === generation.current) {
          setStatus(s)
          setSettings(c)
          if (l) setLock(l)
          setLoadError('')
          if (!editing.current) setDraft(c)
        }
      } catch (e) {
        if (mounted.current && current === generation.current) setLoadError(e instanceof Error ? e.message : t('Unable to read DevUI settings'))
      } finally {
        reading = false
      }
    }
    void refresh()
    const timer = window.setInterval(() => void refresh(), 2000)
    return () => {
      mounted.current = false
      window.clearInterval(timer)
    }
  }, [])

  function edit(patch: Partial<DevUISettings>) {
    editing.current = true
    setMessage('')
    setDraft((d) => (d ? { ...d, ...patch } : d))
  }

  async function save() {
    if (!draft || mutating.current > 0) return
    mutating.current++
    setBusy(true)
    setError('')
    setMessage('')
    generation.current++
    try {
      const { revision, ...values } = draft
      const saved = await api.screenSettingsSet({ ...values, expected_revision: revision })
      if (mounted.current) {
        editing.current = false
        setDraft(saved)
        setSettings(saved)
        setMessage(t('Saved. Display and menu changes apply within two seconds. The startup page applies next time DevUI opens.'))
      }
    } catch (e) {
      if (mounted.current) setError(e instanceof Error ? e.message : t('Unable to save DevUI settings'))
    } finally {
      generation.current++
      mutating.current--
      if (mounted.current) setBusy(false)
    }
  }

  async function reload() {
    if (mutating.current > 0) return
    if (editing.current && !(await confirm({ title: t('Discard unsaved DevUI settings?'), body: t('Reload the settings saved on the device.'), confirmLabel: t('Reload') }))) return
    if (mutating.current > 0) return
    mutating.current++
    setBusy(true)
    generation.current++
    setError('')
    try {
      const [c, l] = await Promise.all([api.screenSettings(), api.screenLock().catch(() => null)])
      if (mounted.current) {
        editing.current = false
        setDraft(c)
        setSettings(c)
        if (l) setLock(l)
        setMessage(t('Settings reloaded.'))
      }
    } catch (e) {
      if (mounted.current) setError(e instanceof Error ? e.message : t('Unable to reload settings'))
    } finally {
      generation.current++
      mutating.current--
      if (mounted.current) setBusy(false)
    }
  }

  async function change(open: boolean) {
    if (mutating.current > 0) return
    mutating.current++
    setBusy(true)
    setError('')
    generation.current++
    try {
      await (open ? api.screenOpen() : api.screenClose())
      if (mounted.current) setStatus((s) => (s ? { ...s, running: true, state: open ? 'starting' : 'restoring' } : s))
    } catch (e) {
      if (mounted.current) setError(e instanceof Error ? e.message : t('Screen action failed'))
    } finally {
      generation.current++
      mutating.current--
      if (mounted.current) setBusy(false)
    }
  }

  async function updateLock(patch: { enabled?: boolean; pin?: string; clear_pin?: boolean; timeout_seconds?: number; hide_sensitive?: boolean }, okText: string) {
    if (!lock || mutating.current > 0) return
    mutating.current++
    generation.current++
    setLockBusy(true)
    setError('')
    setMessage('')
    try {
      const saved = await api.screenLockSet({ expected_revision: lock.revision, ...patch })
      if (mounted.current) {
        setLock(saved)
        setPinDraft('')
        setPinEditing(false)
        setMessage(okText)
      }
    } catch (e) {
      if (mounted.current) setError(e instanceof Error ? e.message : t('Unable to update DevUI lock'))
    } finally {
      generation.current++
      mutating.current--
      if (mounted.current) setLockBusy(false)
    }
  }

  async function setLockAction(action: 'lock' | 'unlock') {
    if (mutating.current > 0) return
    mutating.current++
    generation.current++
    setLockBusy(true)
    setError('')
    setMessage('')
    try {
      const saved = await api.screenLockState(action)
      if (mounted.current) {
        setLock(saved)
        setMessage(action === 'lock' ? t('Touchscreen locked.') : t('Touchscreen unlocked and lockout cleared.'))
      }
    } catch (e) {
      if (mounted.current) setError(e instanceof Error ? e.message : t('Unable to update DevUI lock'))
    } finally {
      generation.current++
      mutating.current--
      if (mounted.current) setLockBusy(false)
    }
  }

  const stale = draft && settings && draft.revision !== settings.revision
  // Page 2 always includes the fixed Stock UI tile alongside selected features.
  const slideCount = ((draft?.menu_items.length ?? 0) + 1) > 8 ? 3 : 2

  return (
    <div className="space-y-4">
      <PageHeader title="DevUI" sub={t('Device screen, ways to open it and live menu settings')} />

      {(error || loadError) && (
        <p role="alert" className="rounded-2xl bg-danger/10 px-4 py-3 text-sm font-medium text-danger">
          {tm(error || loadError)}
        </p>
      )}
      {message && (
        <p role="status" className="rounded-2xl bg-accent/10 px-4 py-3 text-sm font-medium text-ink">
          {message}
        </p>
      )}

      {/* Visual Device Screen Hero Preview Card */}
      <section className="rounded-3xl bg-surface p-5 shadow-card dark:ring-1 dark:ring-inset dark:ring-white/[0.06]">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center">
          {/* Sleek miniature 320×480 OLED bezel preview */}
          <div
            className="mx-auto flex h-[116px] w-[76px] shrink-0 flex-col items-center justify-between rounded-[16px] bg-gradient-to-b from-[#171B26] to-[#080A0F] px-2 py-2.5 shadow-[0_8px_20px_rgba(0,0,0,0.22)] ring-1 ring-inset ring-white/15 sm:mx-0"
            aria-hidden="true"
          >
            <span className="tnum text-[11px] font-bold tracking-tight text-white">09:41</span>
            <span className={`flex h-7 w-7 items-center justify-center rounded-full ${lock?.enabled ? 'bg-ok/20 text-ok' : 'bg-accent/20 text-accent'}`}>
              {lock?.enabled ? <ILock size={15} filled /> : <IMonitor size={15} filled />}
            </span>
            <div className="flex items-center gap-1">
              <span className={`h-1.5 w-1.5 rounded-full ${lock?.locked ? 'bg-white' : 'bg-white/60'}`} />
              <span className={`h-1.5 w-1.5 rounded-full ${lock?.locked ? 'bg-white' : 'bg-white/30'}`} />
              <span className="h-1.5 w-1.5 rounded-full bg-white/25" />
              <span className="h-1.5 w-1.5 rounded-full bg-white/25" />
            </div>
            <span className="h-[3px] w-6 rounded-full bg-white/30" />
          </div>

          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[17px] font-bold tracking-tight text-ink">{t('320×480 touchscreen')}</h2>
              <Chip tone={status?.state === 'error' ? 'warn' : status?.running ? 'ok' : 'default'}>
                {status ? t(labels[status.state] ?? status.state) : t('Loading')}
              </Chip>
              {lock?.enabled && (
                <Chip tone={lock.lockout_remaining_secs > 0 ? 'danger' : lock.locked ? 'warn' : 'ok'}>
                  {lock.lockout_remaining_secs > 0
                    ? t('Lockout {n}s', { n: lock.lockout_remaining_secs })
                    : lock.locked ? t('Locked') : t('PIN protected')}
                </Chip>
              )}
            </div>
            <p className="text-[13px] leading-relaxed text-ink2">
              {t('Open the touchscreen menu on your U60 Pro. Short-press the power button to sleep or wake the display; hold it to shut down or restart. Returning to the stock UI keeps your proxy settings and network connection.')}
            </p>
            {status && (!status.available || !status.verified) && (
              <p className="text-xs text-warn">
                {t('The screen component must be installed and pass device recovery verification before it can open.')}
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" disabled={busy || !status?.available || !status.verified || status.running} onClick={() => void change(true)}>
                {t('Open DevUI screen')}
              </Button>
              <Button variant="outline" disabled={busy || !status?.available || (!status.running && status.state !== 'error')} onClick={() => void change(false)}>
                {t('Restore stock UI')}
              </Button>
              {lock?.enabled && (
                lock.locked || lock.lockout_remaining_secs > 0 ? (
                  <Button variant="subtle" disabled={lockBusy} onClick={() => void setLockAction('unlock')}>
                    <IUnlock size={15} filled /> {t('Unlock screen now')}
                  </Button>
                ) : (
                  <Button variant="subtle" disabled={lockBusy} onClick={() => void setLockAction('lock')}>
                    <ILock size={15} filled /> {t('Lock screen now')}
                  </Button>
                )
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Touchscreen PIN Lock Card */}
      <Card title={t('Touchscreen PIN lock')}>
        {lock ? (
          <div className="divide-y divide-line/8">
            <div className="flex items-center justify-between gap-4 pb-3.5">
              <div className="flex min-w-0 items-center gap-3.5">
                <SquircleIcon tone="green" size="sm"><ILock size={18} filled /></SquircleIcon>
                <div className="min-w-0">
                  <p className="text-[14.5px] font-semibold text-ink">{t('Enable 4-digit PIN lock')}</p>
                  <p className="text-[12px] text-ink3">
                    {t('Requires a 4-digit PIN to access controls or power menu; 5 failed tries trigger a 5-minute backoff.')}
                  </p>
                </div>
              </div>
              <Toggle
                label={t('Enable 4-digit PIN lock')}
                checked={lock.enabled}
                disabled={lockBusy}
                onChange={(v) => {
                  if (v && !lock.has_pin) {
                    setPinEditing(true)
                    return
                  }
                  void updateLock({ enabled: v }, v ? t('Touchscreen PIN lock enabled.') : t('Touchscreen PIN lock disabled.'))
                }}
              />
            </div>

            <div className="py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-3.5">
                  <SquircleIcon tone="indigo" size="sm"><IPin size={18} filled /></SquircleIcon>
                  <div className="min-w-0">
                    <p className="text-[14.5px] font-semibold text-ink">{t('4-digit PIN code')}</p>
                    <p className="text-[12px] text-ink3">
                      {lock.has_pin ? t('PIN configured (stored as salted SHA-256 hash)') : t('No PIN configured yet')}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button size="sm" variant="subtle" disabled={lockBusy} onClick={() => { setPinEditing((v) => !v); setPinDraft('') }}>
                    {pinEditing ? t('Cancel') : lock.has_pin ? t('Change PIN') : t('Set PIN')}
                  </Button>
                  {lock.has_pin && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={lockBusy}
                      onClick={() => void updateLock({ clear_pin: true }, t('Touchscreen PIN cleared.'))}
                    >
                      {t('Clear PIN')}
                    </Button>
                  )}
                </div>
              </div>
              {pinEditing && (
                <div className="mt-3 flex flex-wrap items-center gap-2 pl-[46px]">
                  <Input
                    type="password"
                    inputMode="numeric"
                    maxLength={4}
                    pattern="[0-9]{4}"
                    placeholder={t('Enter 4 digits')}
                    value={pinDraft}
                    disabled={lockBusy}
                    onChange={(e) => setPinDraft(e.target.value.replace(/\D/g, '').slice(0, 4))}
                    className="tnum w-40 tracking-[0.3em]"
                  />
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={lockBusy || pinDraft.length !== 4}
                    onClick={() => void updateLock({ pin: pinDraft, enabled: true }, t('PIN saved and screen lock enabled.'))}
                  >
                    {t('Save PIN')}
                  </Button>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 py-3.5">
              <div className="flex min-w-0 items-center gap-3.5">
                <SquircleIcon tone="blue" size="sm"><IClock size={18} filled /></SquircleIcon>
                <div className="min-w-0">
                  <p className="text-[14.5px] font-semibold text-ink">{t('Auto-lock timer')}</p>
                  <p className="text-[12px] text-ink3">{t('Automatically locks DevUI after touch inactivity')}</p>
                </div>
              </div>
              <div className="w-40">
                <Select
                  aria-label={t('Auto-lock timer')}
                  value={lock.timeout_seconds}
                  disabled={lockBusy}
                  onChange={(e) => void updateLock({ timeout_seconds: Number(e.target.value) }, t('Auto-lock timer updated.'))}
                >
                  <option value={30}>{t('{n} seconds', { n: 30 })}</option>
                  <option value={60}>{t('{n} minute', { n: 1 })}</option>
                  <option value={120}>{t('{n} minutes', { n: 2 })}</option>
                  <option value={300}>{t('{n} minutes', { n: 5 })}</option>
                  <option value={600}>{t('{n} minutes', { n: 10 })}</option>
                  <option value={0}>{t('Manual / wake only')}</option>
                </Select>
              </div>
            </div>

            <div className="flex items-center justify-between gap-4 pt-3.5">
              <div className="flex min-w-0 items-center gap-3.5">
                <SquircleIcon tone="teal" size="sm"><IEyeOff size={18} filled /></SquircleIcon>
                <div className="min-w-0">
                  <p className="text-[14.5px] font-semibold text-ink">{t('Hide sensitive info while locked')}</p>
                  <p className="text-[12px] text-ink3">{t('Only show clock, lock status and battery until unlocked')}</p>
                </div>
              </div>
              <Toggle
                label={t('Hide sensitive info while locked')}
                checked={lock.hide_sensitive}
                disabled={lockBusy}
                onChange={(v) => void updateLock({ hide_sensitive: v }, t('Lock display preference saved.'))}
              />
            </div>
          </div>
        ) : (
          <p className="text-sm text-ink3">{t('Loading lock settings…')}</p>
        )}
      </Card>

      {/* Ways to open DevUI */}
      <Card title={t('Ways to open DevUI')}>
        <div className="divide-y divide-line/8">
          <div className="flex items-start justify-between gap-4 pb-3.5">
            <div className="flex min-w-0 items-start gap-3.5">
              <SquircleIcon tone="orange" size="sm"><ISwipe size={18} filled /></SquircleIcon>
              <div>
                <p className="text-[14.5px] font-semibold text-ink">{t('Open DevUI at startup')}</p>
                <p className="mt-0.5 text-xs leading-relaxed text-ink2">
                  {t('After the device starts, DevUI opens once the stock UI has finished starting. It does not open while the device charges switched off.')}
                </p>
              </div>
            </div>
            <Toggle label={t('Enable opening at startup')} checked={draft?.open_at_boot ?? false} disabled={busy || !draft} onChange={(v) => edit({ open_at_boot: v })} />
          </div>
          <div className="flex items-start justify-between gap-4 pt-3.5">
            <div className="flex min-w-0 items-start gap-3.5">
              <SquircleIcon tone="slate" size="sm"><IPower size={18} filled /></SquircleIcon>
              <div>
                <p className="text-[14.5px] font-semibold text-ink">{t('Press four times to open DevUI')}</p>
                <p className="mt-0.5 text-xs leading-relaxed text-ink2">
                  {t('From the stock UI, make four short presses within 2.5 seconds, with no more than 0.7 seconds between presses. Long presses keep their factory behavior.')}
                </p>
                <p className="mt-1 text-xs text-ink3">
                  {status?.shortcut?.available ? tm(status.shortcut.message) : t('Power-key listener is not available on this device.')} {t('The stock display may turn on and off as you press.')}
                </p>
              </div>
            </div>
            <Toggle label={t('Enable four-press shortcut')} checked={draft?.shortcut_enabled ?? false} disabled={busy || !draft} onChange={(v) => edit({ shortcut_enabled: v })} />
          </div>
        </div>
      </Card>

      {/* Display preferences */}
      <Card title={t('Display preferences')}>
        {draft ? (
          <div className="grid gap-5 sm:grid-cols-2">
            <label className="block text-[13.5px] font-medium text-ink">
              <span className="flex items-center justify-between">
                <span className="inline-flex items-center gap-2"><ISun size={16} className="text-warn" filled />{t('Brightness')}</span>
                <span className="tnum font-semibold text-ink">{Math.round((draft.brightness / 255) * 100)}%</span>
              </span>
              <input
                aria-label={t('DevUI brightness')}
                className="mt-3 w-full accent-accent"
                type="range"
                min="20"
                max="255"
                value={draft.brightness}
                disabled={busy}
                onChange={(e) => edit({ brightness: Number(e.target.value) })}
              />
              <span className="mt-1 block text-xs font-normal text-ink3">
                {t('Applied live; changing brightness does not wake a sleeping screen.')}
              </span>
            </label>
            <label className="block text-[13.5px] font-medium text-ink">
              {t('Idle time')}
              <Select aria-label={t('DevUI idle timeout')} className="mt-2 w-full" value={draft.idle_seconds} disabled={busy} onChange={(e) => edit({ idle_seconds: Number(e.target.value) })}>
                {Array.from(new Set([30, 60, 120, 300, 600, draft.idle_seconds]))
                  .sort((a, b) => a - b)
                  .map((n) => (
                    <option key={n} value={n}>
                      {n < 60 ? t('{n} seconds', { n }) : n === 60 ? t('{n} minute', { n: 1 }) : t('{n} minutes', { n: n / 60 })}
                    </option>
                  ))}
              </Select>
            </label>
            <label className="block text-[13.5px] font-medium text-ink">
              {t('When idle')}
              <Select aria-label={t('DevUI idle action')} className="mt-2 w-full" value={draft.idle_sleep ? 'sleep' : 'stock'} disabled={busy} onChange={(e) => edit({ idle_sleep: e.target.value === 'sleep' })}>
                <option value="sleep">{t('Turn the screen off, stay in DevUI')}</option>
                <option value="stock">{t('Return to the stock UI')}</option>
              </Select>
              <span className="mt-2 block text-xs font-normal text-ink3">
                {draft.idle_sleep ? t('A short power press wakes the screen.') : t('Unsaved device routing choices are discarded on idle return.')}
              </span>
            </label>
            <label className="block text-[13.5px] font-medium text-ink">
              {t('Startup page')}
              <Select aria-label={t('DevUI startup page')} className="mt-2 w-full" value={draft.home_page} disabled={busy} onChange={(e) => edit({ home_page: e.target.value as DevUISettings['home_page'] })}>
                <option value="menu">{t('Main menu')}</option>
                {pages.filter((p) => draft.menu_items.includes(p.id)).map((p) => (
                  <option key={p.id} value={p.id}>{t(p.title)}</option>
                ))}
              </Select>
            </label>
            <div className="block text-[13.5px] font-medium text-ink">
              {t('Screen language')}
              <span className="float-right font-semibold">{LANGUAGES[draft.language ?? 'zh']}</span>
              <span className="mt-2 block text-xs font-normal text-ink3">{t('Follows the language switch of this panel.')}</span>
            </div>
            <div className="block text-[13.5px] font-medium text-ink">
              {t('Swipe carousel layout')}
              <span className="float-right font-semibold text-accent">{t('{n} pages', { n: slideCount })}</span>
              <span className="mt-2 block text-xs font-normal text-ink3">
                {t('Page 1 shows key live status; swipe for 2×4 control cards (splits into 3 pages when over 7 items plus Stock UI).')}
              </span>
            </div>
          </div>
        ) : (
          <p className="text-sm text-ink2">{t('Loading display preferences…')}</p>
        )}
      </Card>

      {/* Menu features */}
      <Card
        title={t('Menu features')}
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            <Button size="sm" variant="outline" disabled={busy || !draft} onClick={() => edit({ menu_items: TWO_PAGE_PRESET, home_page: 'menu' })}>
              {t('2-page preset')}
            </Button>
            <Button size="sm" variant="outline" disabled={busy || !draft} onClick={() => edit({ menu_items: THREE_PAGE_PRESET, home_page: 'menu' })}>
              {t('3-page preset')}
            </Button>
            <Button size="sm" variant="outline" disabled={busy || !draft} onClick={() => edit({ menu_items: CLASSIC_PRESET, home_page: 'menu' })}>
              {t('Classic 4-row preset')}
            </Button>
          </div>
        }
      >
        <p className="mb-3 text-xs leading-relaxed text-ink2">
          {t('Choose the controls shown on the device. Hiding a menu item does not disable its network feature. Stock UI and Back remain available.')}{' '}
          {t('Up to 7 features (+ Stock UI) fit on Page 2; choosing 8–14 items automatically adds Page 3. Saved profiles and Device routing stay reachable from the WireGuard page.')}
        </p>
        <div className="divide-y divide-line/8">
          {pages.map((p) => (
            <label key={p.id} className="flex cursor-pointer items-center gap-3 py-3">
              <input
                type="checkbox"
                className="h-4 w-4 rounded accent-accent"
                checked={draft?.menu_items.includes(p.id) ?? false}
                disabled={busy || !draft || (!draft.menu_items.includes(p.id) && draft.menu_items.length >= MAX_MENU_ITEMS)}
                onChange={(e) => {
                  if (!draft) return
                  const items = e.target.checked ? [...draft.menu_items, p.id] : draft.menu_items.filter((id) => id !== p.id)
                  edit({
                    menu_items: items,
                    home_page: draft.home_page !== 'menu' && !items.includes(draft.home_page) ? 'menu' : draft.home_page,
                  })
                }}
              />
              <span>
                <span className="block text-[13.5px] font-semibold text-ink">{t(p.title)}</span>
                <span className="text-xs text-ink2">{t(p.description)}</span>
              </span>
            </label>
          ))}
        </div>
      </Card>

      <div className="sticky bottom-2 rounded-2xl bg-surface/95 p-3.5 shadow-float backdrop-blur-md dark:ring-1 dark:ring-white/10">
        {stale && <p role="alert" className="mb-2 text-xs text-danger">{t('Settings changed in another session. Reload before saving.')}</p>}
        {draft?.menu_items.length === 0 && <p role="alert" className="mb-2 text-xs text-danger">{t('Keep at least one menu feature enabled.')}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" disabled={busy || !editing.current || !draft?.menu_items.length || !!stale} onClick={() => void save()}>
            {busy ? t('Working…') : t('Save DevUI settings')}
          </Button>
          <Button variant="outline" disabled={busy} onClick={() => void reload()}>
            {t('Reload settings')}
          </Button>
          <span className="text-xs text-ink3">{editing.current ? t('Unsaved changes') : t('Settings saved on device')}</span>
        </div>
      </div>
    </div>
  )
}
