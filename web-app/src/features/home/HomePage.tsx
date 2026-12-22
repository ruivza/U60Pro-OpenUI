import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { useHome, useSpeedHistory } from '../../app/HomeContext'
import { api } from '../../data/api'
import {
  formatBandwidthMHz, formatBytes, formatSpeed, formatUptime, modemMode, qualityLabel, qualityText, rsrpQuality, sumBandwidthMHz,
} from '../../format'
import { t, tm } from '../../i18n'
import {
  IBattery, IBolt, IChevronRight, IDownload, IHub, IMonitor, IShield, ISignal, ISim, IUpload, IWifi, IWifiTether,
} from '../../icons'
import type { ChargeControlState, DevUILockStatus, DnsDohStatus, ProxyStatus, TtlStatus, UplinkStatus, UsbLanState } from '../../types'
import type { Group } from '../../app/Shell'
import { Button, Segmented } from '../../ui/controls'
import { confirm, toast } from '../../ui/feedback'
import { Card, Chip, Meter, PageHeader, Row, SignalBars, Skeleton, SpeedSparkline, SquircleIcon, type SquircleTone } from '../../ui/primitives'

function PageSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-8 w-48" />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.58fr_1fr]">
        <Skeleton className="h-72 rounded-3xl" />
        <Skeleton className="h-72 rounded-3xl" />
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Skeleton className="h-60 rounded-2xl" />
        <Skeleton className="h-60 rounded-2xl" />
      </div>
    </div>
  )
}

// The firmware's net_select values (agent/src/cell.rs NETWORK_MODES).
const NET_MODES = [
  { value: 'WL_AND_5G', label: () => t('5G Auto') },
  { value: 'Only_5G', label: () => '5G SA' },
  { value: 'LTE_AND_5G', label: () => '5G NSA' },
  { value: 'Only_LTE', label: () => '4G' },
]

/** State the quick controls show besides the home poll: read once, and after each change. */
function useControlState() {
  const [ttl, setTtl] = useState<TtlStatus | null>(null)
  const [charge, setCharge] = useState<ChargeControlState | null>(null)
  const [proxy, setProxy] = useState<ProxyStatus | null>(null)
  const [usbLan, setUsbLan] = useState<UsbLanState | null>(null)
  const [doh, setDoh] = useState<DnsDohStatus | null>(null)
  const [uplink, setUplink] = useState<UplinkStatus | null>(null)
  const [screenLock, setScreenLock] = useState<DevUILockStatus | null>(null)
  const [version, setVersion] = useState(0)

  useEffect(() => {
    let live = true
    void Promise.allSettled([
      api.ttlStatus(),
      api.chargeControl(),
      api.proxy(),
      api.usbLan(),
      api.dnsDoh(),
      api.uplink(),
      api.screenLock(),
    ]).then(([a, b, c, d, e, f, g]) => {
      if (!live) return
      if (a.status === 'fulfilled') setTtl(a.value)
      if (b.status === 'fulfilled') setCharge(b.value)
      if (c.status === 'fulfilled') setProxy(c.value)
      if (d.status === 'fulfilled') setUsbLan(d.value)
      if (e.status === 'fulfilled') setDoh(e.value)
      if (f.status === 'fulfilled') setUplink(f.value)
      if (g.status === 'fulfilled') setScreenLock(g.value)
    })
    return () => {
      live = false
    }
  }, [version])

  const reload = useCallback(() => setVersion((v) => v + 1), [])
  return { ttl, charge, proxy, usbLan, doh, uplink, screenLock, reload }
}

/** What USB LAN is doing now, for the control's status line. */
function usbLanNow(s: UsbLanState | null): string | undefined {
  if (!s) return undefined
  if (!s.enabled) return t('Not shared over USB')
  if (!s.interface) return t('No USB network adapter')
  if (!s.active) return t('{iface} not up yet', { iface: s.interface })
  return s.linked ? t('{iface} connected', { iface: s.interface }) : t('Waiting for a USB device')
}

function splitSpeed(bps: number | undefined): { value: string; unit: string } {
  if (bps == null) return { value: '—', unit: '' }
  const text = formatSpeed(bps)
  const idx = text.indexOf(' ')
  if (idx < 0) return { value: text, unit: '' }
  return { value: text.slice(0, idx), unit: text.slice(idx + 1) }
}

/** iOS Control Center quick tile (mobile 2×2 grid). */
function QuickTile({
  tone,
  icon,
  title,
  sub,
  active,
  offLabel,
  onClick,
}: {
  tone: SquircleTone
  icon: ReactNode
  title: string
  sub: string
  active: boolean
  offLabel?: string
  onClick: () => void
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex h-[94px] flex-col justify-between rounded-2xl p-3.5 text-left transition-transform active:scale-[0.98] ${
        active
          ? 'bg-surface shadow-card dark:ring-1 dark:ring-inset dark:ring-white/[0.06]'
          : 'bg-surface/75 shadow-card/50 ring-1 ring-inset ring-line/[0.05] dark:bg-surface/65 dark:ring-white/[0.05]'
      }`}
    >
      <div className="flex items-center justify-between">
        <SquircleIcon tone={active ? tone : 'muted'} size="sm">{icon}</SquircleIcon>
        {active ? (
          <span className="h-2 w-2 rounded-full bg-ok shadow-[0_0_0_3px_rgb(var(--ok)/0.18)]" />
        ) : (
          <span className="text-[11px] font-semibold text-ink3">{offLabel ?? t('Off')}</span>
        )}
      </div>
      <div className="min-w-0">
        <p className={`truncate text-[14px] font-semibold ${active ? 'text-ink' : 'text-ink2'}`}>{title}</p>
        <p className="truncate text-[11.5px] text-ink3">{sub}</p>
      </div>
    </button>
  )
}

/** Apple Settings style row inside grouped control cards. */
function SettingRow({
  tone,
  icon,
  title,
  desc,
  right,
  divider = true,
}: {
  tone: SquircleTone
  icon: ReactNode
  title: string
  desc?: ReactNode
  right: ReactNode
  divider?: boolean
}) {
  return (
    <div className={`relative flex flex-wrap items-center justify-between gap-3 py-3.5 ${divider ? 'before:absolute before:left-[48px] before:right-0 before:top-0 before:h-px before:bg-line/8' : ''}`}>
      <div className="flex min-w-0 items-center gap-3.5">
        <SquircleIcon tone={tone} size="sm">{icon}</SquircleIcon>
        <div className="min-w-0">
          <p className="truncate text-[14.5px] font-semibold text-ink">{title}</p>
          {desc != null && <p className="truncate text-[12px] text-ink3">{desc}</p>}
        </div>
      </div>
      <div className="shrink-0">{right}</div>
    </div>
  )
}

export default function HomePage({ onNavigate }: { onNavigate?: (g: Group) => void }) {
  const { data, error, refresh } = useHome()
  const speedHistory = useSpeedHistory()
  const controls = useControlState()
  const [busy, setBusy] = useState(false)

  async function run(fn: () => Promise<unknown>, okMsg: string) {
    setBusy(true)
    try {
      await fn()
      toast(okMsg, 'ok')
      refresh()
      controls.reload()
    } catch (e) {
      toast(tm(e instanceof Error ? e.message : String(e)), 'err')
    } finally {
      setBusy(false)
    }
  }

  if (!data && !error) return <PageSkeleton />

  const signal = data?.signal ?? null
  const battery = data?.battery ?? null
  const speed = data?.speed ?? null
  const device = data?.device ?? null
  const wan = data?.wan ?? null
  const wan6 = data?.wan6 ?? null
  const cpu = data?.cpu ?? null
  const mem = data?.memory ?? null
  const usage = data?.usage ?? null

  const primary = signal?.nr_carriers?.[0] || signal?.lte_carriers?.[0]
  const pccRsrp = primary?.rsrp ?? signal?.rsrp
  const quality = rsrpQuality(pccRsrp)
  const mode = modemMode(signal?.type)
  const lteBw = signal ? sumBandwidthMHz(signal.lte_carriers) : 0
  const nrBw = signal ? sumBandwidthMHz(signal.nr_carriers) : 0
  const carrierCount = (signal?.lte_carriers.length ?? 0) + (signal?.nr_carriers.length ?? 0)

  const ttlValue = controls.ttl ? (controls.ttl.active ? String(controls.ttl.ttl_value ?? '') : '0') : ''
  const chargeMode = controls.charge?.mode ?? (controls.charge?.charge_limit_enabled ? 'limit' : 'normal')
  const limit = controls.charge
    ? chargeMode === 'direct'
      ? 'direct'
      : chargeMode === 'limit'
        ? String(controls.charge.charge_limit)
        : '100'
    : ''
  const active = controls.proxy?.active
  const proxyActive = active === 'wireguard' || active === 'clash' || active === 'tailscale'
  const proxyName = active === 'wireguard' ? 'WireGuard' : active === 'clash' ? 'Clash' : active === 'tailscale' ? t('Tailscale') : active === 'off' ? t('Off') : '—'
  const dohActive = !!(controls.doh?.local_active || controls.doh?.enabled || controls.doh?.wg_remote_active || controls.doh?.clash_managed_active)
  const uplinkActive = !!(controls.uplink?.enabled && controls.uplink?.state === 'online')
  const lockEnabled = !!controls.screenLock?.enabled
  const usbLan = controls.usbLan
  const usbLanValue = usbLan ? (usbLan.enabled ? 'on' : 'off') : ''

  const liveDirectPower = Boolean(controls.charge?.direct_power_active) && battery?.status !== 'Discharging'
  const dl = splitSpeed(speed?.rx_bps)
  const ul = splitSpeed(speed?.tx_bps)

  async function setUsbLan(enabled: boolean) {
    if (!enabled) {
      const ok = await confirm({
        title: t('Turn off USB LAN?'),
        body: t('Devices connected over USB lose their network, including this page if it is open over USB. ADB is not affected.'),
        confirmLabel: t('Turn off'),
        danger: true,
      })
      if (!ok) return
    }
    await run(() => api.usbLanSet(enabled), enabled ? t('USB LAN turned on') : t('USB LAN turned off'))
  }

  return (
    <div className="space-y-4">
      <div className="hidden lg:block">
        <PageHeader
          title={t('Overview')}
          sub={[signal?.carrier, device?.model].filter(Boolean).join(' · ') || t('Mobile broadband status')}
        />
      </div>

      {error && !data && (
        <Card>
          <p className="text-[13px] text-danger">{tm(error)}</p>
        </Card>
      )}

      {/* Primary Asymmetric Hero Row (Desktop 2-col, Mobile stacked Hero first) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.58fr_1fr]">
        {/* Connection & Speed Hero Card */}
        <section className="flex flex-col justify-between rounded-3xl bg-surface p-5 shadow-card sm:p-6 dark:ring-1 dark:ring-inset dark:ring-white/[0.06]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${signal?.no_sim ? 'bg-warn' : 'bg-ok shadow-[0_0_0_4px_rgb(var(--ok)/0.16)]'}`} />
              <span className="truncate text-[15.5px] font-semibold tracking-tight text-ink">
                {signal?.no_sim ? t('No SIM') : (signal?.carrier || device?.model || t('Mobile broadband status'))}
              </span>
              <span className="tnum shrink-0 rounded-full bg-accent/12 px-2.5 py-0.5 text-[11.5px] font-semibold text-accent">
                {mode}{primary?.band ? ` · ${primary.band}` : ''}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {proxyActive && (
                <button
                  type="button"
                  onClick={() => onNavigate?.('proxy')}
                  className="inline-flex items-center gap-1 rounded-full bg-ok/12 px-2.5 py-1 text-[11.5px] font-semibold text-ok transition-opacity hover:opacity-85"
                >
                  <IHub size={13} filled />
                  {proxyName}
                </button>
              )}
              {dohActive && (
                <button
                  type="button"
                  onClick={() => onNavigate?.('network')}
                  className="inline-flex items-center gap-1 rounded-full bg-accent/12 px-2.5 py-1 text-[11.5px] font-semibold text-accent transition-opacity hover:opacity-85"
                >
                  <IShield size={13} filled />
                  {t('DoH encrypted')}
                </button>
              )}
            </div>
          </div>

          {/* Single-line crisp throughput */}
          <div className="mt-4 flex flex-wrap items-end justify-between gap-3">
            <div className="flex items-baseline gap-5 sm:gap-7">
              <div className="flex items-baseline gap-2 whitespace-nowrap">
                <span className="inline-flex h-6 w-6 -translate-y-1 items-center justify-center rounded-full bg-accent/12 text-accent">
                  <IDownload size={14} />
                </span>
                <span className="tnum text-[34px] font-bold leading-none tracking-[-0.035em] text-ink sm:text-[42px]">
                  {dl.value}
                </span>
                {dl.unit && <span className="text-[13px] font-medium text-ink3 sm:text-[14px]">{dl.unit}</span>}
              </div>
              <div className="flex items-baseline gap-1.5 whitespace-nowrap">
                <span className="inline-flex h-5 w-5 -translate-y-0.5 items-center justify-center rounded-full bg-ok/12 text-ok">
                  <IUpload size={13} />
                </span>
                <span className="tnum text-[19px] font-semibold leading-none tracking-tight text-ink sm:text-[24px]">
                  {ul.value}
                </span>
                {ul.unit && <span className="text-[12px] font-medium text-ink3">{ul.unit}</span>}
              </div>
            </div>
            <span className="tnum rounded-full bg-surface2 px-3 py-1 text-[11.5px] font-medium text-ink3">
              {t('Peak {speed} down', { speed: speed && speed.max_rx_bps > 0 ? formatSpeed(speed.max_rx_bps) : '—' })}
            </span>
          </div>

          {/* Silky Apple-style live area sparkline */}
          <div className="my-3">
            <SpeedSparkline samples={speedHistory} height={74} />
          </div>

          {/* 3 Rounded Inset RF & Traffic Summary Pills */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div className="flex items-center justify-between rounded-2xl bg-surface2/90 px-3.5 py-2.5">
              <div className="min-w-0">
                <p className="text-[11px] font-medium text-ink3">{t('Signal strength')}</p>
                <p className={`tnum mt-0.5 truncate text-[14px] font-semibold ${qualityText(quality)}`}>
                  {pccRsrp != null ? `${pccRsrp} dBm` : '—'} · {qualityLabel(quality)}
                </p>
              </div>
              <SignalBars bars={signal?.no_sim ? 0 : signal?.signal_bars} large />
            </div>

            <div className="flex items-center justify-between gap-2 rounded-2xl bg-surface2/90 px-3 py-2.5">
              <div className="min-w-0">
                <p className="text-[11px] font-medium text-ink3">{t('Modem mode')}</p>
                <p className="tnum mt-0.5 truncate text-[13px] font-semibold text-ink">
                  {nrBw + lteBw > 0
                    ? (nrBw > 0 && lteBw > 0
                      ? `NR ${nrBw} + LTE ${formatBandwidthMHz(lteBw)}`
                      : nrBw > 0 ? `NR ${formatBandwidthMHz(nrBw)}` : `LTE ${formatBandwidthMHz(lteBw)}`)
                    : (carrierCount === 1 ? t('1 carrier active') : t('{n} carriers active', { n: carrierCount }))}
                </p>
              </div>
              <ISignal size={18} className="shrink-0 text-ink3" />
            </div>

            <div className="flex items-center justify-between rounded-2xl bg-surface2/90 px-3.5 py-2.5">
              <div className="min-w-0">
                <p className="text-[11px] font-medium text-ink3">{t('Today')}{primary?.pci ? ` · PCI ${primary.pci}` : ''}</p>
                <p className="tnum mt-0.5 truncate text-[14px] font-semibold text-ink">
                  {usage ? formatBytes(usage.day.rx_bytes + usage.day.tx_bytes) : '—'}
                </p>
              </div>
              <ISim size={19} className="shrink-0 text-ink3" />
            </div>
          </div>
        </section>

        {/* Secondary Hardware & Battery Card */}
        <section className="hidden flex-col justify-between rounded-3xl bg-surface p-6 shadow-card lg:flex dark:ring-1 dark:ring-inset dark:ring-white/[0.06]">
          <div>
            <div className="flex items-center justify-between">
              <h2 className="text-[15.5px] font-semibold tracking-tight text-ink">{t('Power & hardware')}</h2>
              <span className="tnum text-[12px] font-medium text-ink3">
                {battery?.voltage_mv ? `${(battery.voltage_mv / 1000).toFixed(2)} V` : '—'}
              </span>
            </div>

            <div className="mt-4">
              <div className="flex items-baseline justify-between gap-2">
                <span className="tnum text-[38px] font-bold leading-none tracking-[-0.03em] text-ink">
                  {battery?.percent != null ? `${battery.percent}%` : '—'}
                </span>
                <span className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11.5px] font-semibold ${
                  liveDirectPower ? 'bg-ok/12 text-ok' : battery?.charging ? 'bg-ok/12 text-ok' : 'bg-surface2 text-ink2'
                }`}>
                  {battery?.charging || liveDirectPower ? <IBolt size={13} filled className={battery?.charging ? 'charge-breathe' : ''} /> : <IBattery size={13} />}
                  {liveDirectPower ? t('Direct power')
                    : battery?.charging ? t('Charging')
                      : battery?.status === 'Not charging' ? t('Charging stopped')
                        : battery?.status === 'Full' ? t('Full') : t('On battery')}
                </span>
              </div>
              <Meter
                pct={battery?.percent ?? 0}
                tone={(battery?.percent ?? 100) <= 20 && !battery?.charging ? 'bg-danger' : 'bg-ok'}
                className="mt-3 h-2.5"
                charging={!!battery?.charging}
              />
              <div className="mt-2 flex justify-between text-[12px] text-ink3">
                <span>
                  {chargeMode === 'direct'
                    ? t('Direct power')
                    : chargeMode === 'limit' && controls.charge
                      ? `${t('Charge limit')} ${controls.charge.charge_limit}%`
                      : t('Charge limit')}
                </span>
                <span className="tnum">{battery?.temperature_c != null ? `${battery.temperature_c.toFixed(1)}°C` : '—'}</span>
              </div>
            </div>

            <div className="my-4 h-px bg-line/8" />

            <button
              type="button"
              onClick={() => onNavigate?.('devui')}
              className="flex w-full items-center justify-between rounded-2xl bg-surface2/75 px-3.5 py-3 text-left transition-colors hover:bg-surface2"
            >
              <div className="flex min-w-0 items-center gap-3">
                <SquircleIcon tone="slate" size="sm"><IMonitor size={17} filled /></SquircleIcon>
                <div className="min-w-0">
                  <p className="truncate text-[14px] font-semibold text-ink">{t('Device screen')}</p>
                  <p className="truncate text-[12px] text-ink3">
                    {lockEnabled
                      ? (controls.screenLock?.locked ? t('PIN lock active · Locked') : t('PIN lock active'))
                      : t('DevUI settings')}
                  </p>
                </div>
              </div>
              <IChevronRight size={18} className="shrink-0 text-ink3" />
            </button>
          </div>

          <div className="mt-4 grid grid-cols-3 gap-2.5">
            <div className="rounded-2xl bg-surface2/90 px-3 py-2.5 text-center">
              <p className="text-[11px] font-medium text-ink3">CPU</p>
              <p className="tnum mt-0.5 text-[15px] font-semibold text-ink">{cpu ? `${cpu.overall.toFixed(0)}%` : '—'}</p>
            </div>
            <div className="rounded-2xl bg-surface2/90 px-3 py-2.5 text-center">
              <p className="text-[11px] font-medium text-ink3">{t('Memory')}</p>
              <p className="tnum mt-0.5 text-[15px] font-semibold text-ink">{mem ? `${mem.usage_pct.toFixed(0)}%` : '—'}</p>
            </div>
            <div className="rounded-2xl bg-surface2/90 px-3 py-2.5 text-center">
              <p className="text-[11px] font-medium text-ink3">{t('Temperature')}</p>
              <p className="tnum mt-0.5 text-[15px] font-semibold text-ink">
                {data?.thermal?.cpu_temp_c != null ? `${data.thermal.cpu_temp_c.toFixed(0)}°C` : battery?.temperature_c != null ? `${battery.temperature_c.toFixed(0)}°C` : '—'}
              </p>
            </div>
          </div>
        </section>
      </div>

      {/* Mobile iOS Control Center 2×2 Quick Tiles */}
      <div className="grid grid-cols-2 gap-3 lg:hidden">
        <QuickTile
          tone="indigo"
          icon={<IHub size={18} filled />}
          title={t('Proxy')}
          sub={proxyActive ? proxyName : t('Open proxy settings')}
          active={proxyActive}
          onClick={() => onNavigate?.('proxy')}
        />
        <QuickTile
          tone="blue"
          icon={<IShield size={18} filled />}
          title={t('Encrypted DNS')}
          sub={dohActive ? t('DoH encrypted') : t('Standard DNS')}
          active={dohActive}
          onClick={() => onNavigate?.('network')}
        />
        <QuickTile
          tone="teal"
          icon={<IWifiTether size={18} filled />}
          title={t('Wi-Fi repeater')}
          sub={uplinkActive ? (controls.uplink?.ssid ?? t('Connected')) : t('Manage upstream Wi-Fi networks')}
          active={uplinkActive}
          onClick={() => onNavigate?.('uplink')}
        />
        <QuickTile
          tone="slate"
          icon={<IMonitor size={18} filled />}
          title={t('Device screen')}
          sub={lockEnabled ? t('PIN lock active') : t('DevUI settings')}
          active={lockEnabled}
          onClick={() => onNavigate?.('devui')}
        />
      </div>

      {/* Grouped Apple Settings Quick Controls */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card
          title={t('Quick controls')}
          action={
            <div className="flex items-center gap-1.5">
              <Button
                size="sm"
                variant="primary"
                disabled={busy}
                onClick={() => void run(() => api.screenOpen(), t('Switched small screen to DevUI'))}
              >
                <IMonitor size={14} filled /> {t('Open DevUI')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => void run(() => api.screenClose(), t('Restored stock ZTE UI on small screen'))}
              >
                {t('Restore stock UI')}
              </Button>
            </div>
          }
        >
          <SettingRow
            divider={false}
            tone="green"
            icon={<ISignal size={18} filled />}
            title={t('Network mode')}
            desc={mode}
            right={
              <Segmented
                value={signal?.net_select ?? ''}
                disabled={busy}
                options={NET_MODES.map((m) => ({ value: m.value, label: m.label() }))}
                onChange={(v) => v !== signal?.net_select && void run(() => api.networkModeSet(v), t('Network mode updated'))}
              />
            }
          />
          <SettingRow
            tone="blue"
            icon={<IWifi size={18} filled />}
            title={t('USB LAN')}
            desc={usbLanNow(usbLan)}
            right={
              <Segmented
                value={usbLanValue}
                disabled={busy || !usbLan}
                options={[
                  { value: 'on', label: t('On') },
                  { value: 'off', label: t('Off') },
                ]}
                onChange={(v) => v !== usbLanValue && void setUsbLan(v === 'on')}
              />
            }
          />
          <SettingRow
            tone="orange"
            icon={<IBattery size={18} filled />}
            title={t('Charge & direct power')}
            desc={
              battery
                ? [
                    liveDirectPower ? t('Direct power') : null,
                    `${battery.percent}%`,
                    battery.temperature_c != null ? `${battery.temperature_c.toFixed(1)}°C` : '—',
                  ].filter(Boolean).join(' · ')
                : undefined
            }
            right={
              <Segmented
                value={limit}
                disabled={busy}
                options={[
                  { value: 'direct', label: t('Direct power') },
                  { value: '80', label: '80%' },
                  { value: '90', label: '90%' },
                  { value: '100', label: '100%' },
                ]}
                onChange={(v) =>
                  v !== limit && void run(
                    () =>
                      api.chargeControlSet(
                        v === 'direct'
                          ? { mode: 'direct' }
                          : v === '100'
                            ? { mode: 'normal' }
                            : { mode: 'limit', charge_limit: Number(v) },
                      ),
                    t('Charge limit updated'),
                  )
                }
              />
            }
          />
        </Card>

        <Card title={t('Routing & maintenance')}>
          <SettingRow
            divider={false}
            tone="indigo"
            icon={<IHub size={18} filled />}
            title={t('Proxy')}
            desc={proxyName}
            right={
              <Button size="sm" variant="subtle" onClick={() => onNavigate?.('proxy')}>
                {t('Open proxy settings')} <IChevronRight size={15} />
              </Button>
            }
          />
          <SettingRow
            tone="teal"
            icon={<IWifiTether size={18} filled />}
            title={t('Wi-Fi repeater')}
            desc={uplinkActive ? (controls.uplink?.ssid ?? t('Connected')) : t('Manage upstream Wi-Fi networks')}
            right={
              <Button size="sm" variant="subtle" onClick={() => onNavigate?.('uplink')}>
                {t('Manage')} <IChevronRight size={15} />
              </Button>
            }
          />
          <SettingRow
            tone="slate"
            icon={<IShield size={18} filled />}
            title={t('TTL mangle')}
            desc={ttlValue === '0' ? t('Off') : ttlValue ? `TTL ${ttlValue}` : undefined}
            right={
              <Segmented
                value={ttlValue}
                disabled={busy}
                options={[
                  { value: '0', label: t('Off') },
                  { value: '64', label: '64' },
                  { value: '65', label: '65' },
                  { value: '128', label: '128' },
                ]}
                onChange={(v) =>
                  v !== ttlValue && void run(() => (v === '0' ? api.ttlClear() : api.ttlSet(Number(v))), t('TTL setting applied'))
                }
              />
            }
          />
          <SettingRow
            tone="orange"
            icon={<IBolt size={18} filled />}
            title={t('System booster')}
            desc={mem ? `${t('Memory')} ${mem.usage_pct.toFixed(0)}%` : undefined}
            right={
              <div className="flex flex-wrap gap-1.5">
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(() => api.killBloat(), t('Killed ZTE bloatware & freed memory'))}>
                  {t('Kill ZTE bloatware')}
                </Button>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(() => api.dropCaches(), t('Kernel caches dropped'))}>
                  {t('Drop caches')}
                </Button>
              </div>
            }
          />
        </Card>
      </div>

      {/* Carriers */}
      {signal && (signal.lte_carriers.length > 0 || signal.nr_carriers.length > 0) && (
        <Card title={t('Carriers')}>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <p className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-accent">LTE</p>
              {signal.lte_carriers.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {signal.lte_carriers.map((c, i) => (
                    <Chip key={i} tone="lte">
                      {c.label} · {c.band}
                      {c.rsrp != null ? ` · ${c.rsrp} dBm` : ''}
                    </Chip>
                  ))}
                </div>
              ) : (
                <p className="text-[13px] text-ink3">{t('No active LTE carrier')}</p>
              )}
            </div>
            <div>
              <p className="mb-1.5 text-[11px] font-bold uppercase tracking-wider text-violet-600 dark:text-violet-400">
                5G NR
              </p>
              {signal.nr_carriers.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {signal.nr_carriers.map((c, i) => (
                    <Chip key={i} tone="nr">
                      {c.label} · {c.band}
                      {c.rsrp != null ? ` · ${c.rsrp} dBm` : ''}
                    </Chip>
                  ))}
                </div>
              ) : (
                <p className="text-[13px] text-ink3">{t('No active NR carrier')}</p>
              )}
            </div>
          </div>
        </Card>
      )}

      {/* Details */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card title={t('Connection')}>
          <Row label={t('Operator')} value={signal?.carrier ?? '—'} />
          <Row label="IPv4" value={wan?.ipv4 ?? '—'} mono />
          <Row label={t('Gateway')} value={wan?.gateway ?? '—'} mono />
          <Row label="IPv6" value={wan6?.ipv6 ?? '—'} mono wrap />
          {wan6?.prefix && <Row label={t('IPv6 prefix')} value={wan6.prefix} mono wrap />}
          {wan?.dns && wan.dns.length > 0 && (
            <Row label="DNS" value={wan.dns.filter((d) => !d.includes(':')).join(', ') || '—'} mono wrap />
          )}
        </Card>

        <Card title={t('Device')}>
          <Row label={t('Model')} value={device?.model ?? '—'} />
          <Row label={t('Firmware')} value={device?.firmware ?? '—'} />
          <Row label={t('Uptime')} value={formatUptime(device?.uptime_secs)} />
          <div className="mt-2.5 space-y-2 border-t border-line/8 pt-2.5">
            <div>
              <div className="mb-1 flex justify-between text-[11px]">
                <span className="font-medium text-ink2">CPU</span>
                <span className="tnum text-ink2">{cpu ? `${cpu.overall.toFixed(0)}%` : '—'}</span>
              </div>
              <Meter pct={cpu?.overall ?? 0} />
            </div>
            <div>
              <div className="mb-1 flex justify-between text-[11px]">
                <span className="font-medium text-ink2">{t('Memory')}</span>
                <span className="tnum text-ink2">{mem ? `${mem.usage_pct.toFixed(0)}%` : '—'}</span>
              </div>
              <Meter pct={mem?.usage_pct ?? 0} tone="bg-warn" />
            </div>
          </div>
        </Card>

        <Card title={t('Data usage')}>
          {usage ? (
            <div className="space-y-2.5">
              {[
                { label: t('Today'), period: usage.day },
                { label: t('This month'), period: usage.month },
                { label: t('Total'), period: usage.total },
              ].map(({ label, period }) => (
                <div key={label}>
                  <p className="text-[11px] font-semibold text-ink3">{label}</p>
                  <div className="tnum mt-0.5 flex gap-3 text-[13px] font-medium">
                    <span className="flex items-center gap-1 text-ok">
                      <IDownload size={13} /> {formatBytes(period.rx_bytes)}
                    </span>
                    <span className="flex items-center gap-1 text-accent">
                      <IUpload size={13} /> {formatBytes(period.tx_bytes)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-[13px] text-ink3">{t('Not available')}</p>
          )}
        </Card>
      </div>
    </div>
  )
}
