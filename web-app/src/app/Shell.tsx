/* eslint-disable react-refresh/only-export-components */
import { Suspense, useEffect, useRef, useState, type ReactNode } from 'react'
import { useAlerts, useHome } from './HomeContext'
import {
  IBattery, IBolt, ICpu, IGauge, IGlobe, IHome, IHub, IMoon, IPower, IRestart, IRouter, ISignal, ISim, ISun, IThermo, IWifiTether, IMonitor, IX,
} from '../icons'
import { SignalBars, Spinner, SquircleIcon } from '../ui/primitives'
import { powerAction } from './power'
import { formatSpeed } from '../format'
import { N_, t, type Lang } from '../i18n'

export type Group = 'home' | 'uplink' | 'signal' | 'network' | 'proxy' | 'modem' | 'devui' | 'system'

type NavIcon = (p: { size?: number; filled?: boolean; className?: string }) => ReactNode

export const NAV: { id: Group; label: string; hint: string; section: 'net' | 'dev'; icon: NavIcon }[] = [
  { id: 'home', label: N_('Home'), hint: N_('Status at a glance'), section: 'net', icon: (p) => <IHome {...p} /> },
  { id: 'proxy', label: N_('Proxy'), hint: N_('WireGuard and Clash'), section: 'net', icon: (p) => <IHub {...p} /> },
  { id: 'uplink', label: N_('Wi-Fi repeater'), hint: N_('Manage upstream Wi-Fi networks'), section: 'net', icon: (p) => <IWifiTether {...p} /> },
  { id: 'network', label: N_('Network'), hint: N_('Clients, Wi-Fi and relay'), section: 'net', icon: (p) => <IGlobe {...p} /> },
  { id: 'signal', label: N_('Signal'), hint: N_('Radio metrics and locking'), section: 'net', icon: (p) => <ISignal {...p} /> },
  { id: 'modem', label: N_('Modem'), hint: N_('APN, eSIM, data, TTL and SMS'), section: 'dev', icon: (p) => <ISim {...p} /> },
  { id: 'devui', label: N_('DevUI'), hint: N_('The device screen'), section: 'dev', icon: (p) => <IMonitor {...p} /> },
  { id: 'system', label: N_('System'), hint: N_('Metrics, tools and settings'), section: 'dev', icon: (p) => <IGauge {...p} /> },
]

/** Floating capsule mobile bottom bar: Home, Proxy, Network, DevUI + More sheet. */
const PRIMARY: Group[] = ['home', 'proxy', 'network', 'devui']

// ── Alert banner (fed by the home poll — zero extra requests) ─────────────────

function AlertBanner() {
  const alerts = useAlerts()
  const [dismissed, setDismissed] = useState<Set<string>>(new Set())

  const visible = alerts.filter((a) => !dismissed.has(a.message))
  if (visible.length === 0) return null

  return (
    <div className="mb-4 space-y-2">
      {visible.map((a) => (
        <div
          key={a.message}
          className={`flex items-center gap-2.5 rounded-2xl px-4 py-2.5 text-[13px] font-medium shadow-card ${
            a.level === 'error'
              ? 'bg-danger/10 text-danger'
              : 'bg-warn/10 text-warn'
          }`}
          role="alert"
        >
          <span className="min-w-0 flex-1">{a.message}</span>
          <button
            onClick={() => setDismissed((prev) => new Set(prev).add(a.message))}
            className="shrink-0 opacity-60 transition-opacity hover:opacity-100"
            aria-label={t('Dismiss')}
          >
            <IX size={15} />
          </button>
        </div>
      ))}
    </div>
  )
}

// ── Status capsule (fed by HomeContext — zero extra requests) ────────────────

function StatusCapsule({ onNavigate, className = '' }: { onNavigate: (g: Group) => void; className?: string }) {
  const { data } = useHome()
  if (!data) return null
  const sig = data.signal
  const batt = data.battery
  const spd = data.speed
  const cpu = data.cpu
  const temp = data.thermal?.cpu_temp_c
  const rsrp = sig?.nr_carriers?.[0]?.rsrp ?? sig?.lte_carriers?.[0]?.rsrp ?? sig?.rsrp

  return (
    <div className={`no-scrollbar inline-flex min-w-0 items-center gap-3 overflow-x-auto rounded-full bg-surface px-4 py-1.5 text-[12.5px] font-medium text-ink2 shadow-card dark:ring-1 dark:ring-inset dark:ring-white/[0.06] ${className}`}>
      <button
        onClick={() => onNavigate('signal')}
        title={t('Signal')}
        className="flex shrink-0 items-center gap-2 transition-colors hover:text-ink"
      >
        <SignalBars bars={sig?.no_sim ? 0 : sig?.signal_bars} />
        <span className="font-semibold text-ink">{sig?.no_sim ? t('No SIM') : sig?.type ?? '—'}</span>
        {rsrp != null && !sig?.no_sim && <span className="tnum text-ink2">{rsrp} dBm</span>}
      </button>
      {spd && (
        <>
          <span className="h-3.5 w-px shrink-0 bg-line/10" />
          <span className="tnum flex shrink-0 items-center gap-2" title={t('Throughput')}>
            <span className="font-semibold text-accent">↓ {formatSpeed(spd.rx_bps)}</span>
            <span className="text-ok">↑ {formatSpeed(spd.tx_bps)}</span>
          </span>
        </>
      )}
      {batt && (
        <>
          <span className="h-3.5 w-px shrink-0 bg-line/10" />
          <button
            onClick={() => onNavigate('system')}
            title={t('Battery')}
            className="flex shrink-0 items-center gap-1 transition-colors hover:text-ink"
          >
            {batt.charging ? <IBolt size={15} filled className="charge-breathe text-ok" /> : <IBattery size={15} className="text-ok" />}
            <span className="tnum font-semibold text-ink">{batt.percent}%</span>
          </button>
        </>
      )}
      {(cpu || temp != null) && (
        <>
          <span className="h-3.5 w-px shrink-0 bg-line/10" />
          <button
            onClick={() => onNavigate('system')}
            title={t('System')}
            className="flex shrink-0 items-center gap-2 transition-colors hover:text-ink"
          >
            {cpu && (
              <span className="tnum inline-flex items-center gap-1">
                <ICpu size={14} className="text-ink3" />
                {cpu.overall.toFixed(0)}%
              </span>
            )}
            {temp != null && (
              <span className={`tnum inline-flex items-center gap-0.5 ${temp >= 75 ? 'text-danger' : ''}`}>
                <IThermo size={14} className={temp >= 75 ? 'text-danger' : 'text-ink3'} />
                {temp.toFixed(0)}°C
              </span>
            )}
          </button>
        </>
      )}
    </div>
  )
}

// ── Power menu ────────────────────────────────────────────────────────────────

function PowerMenu() {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    window.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDown)
      window.removeEventListener('keydown', onKey)
    }
  }, [open])

  const item = (action: 'reboot' | 'shutdown', icon: ReactNode, label: string) => (
    <button
      role="menuitem"
      onClick={() => {
        setOpen(false)
        void powerAction(action)
      }}
      className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-[13px] font-medium text-ink transition-colors hover:bg-surface2"
    >
      <span className="text-danger">{icon}</span>
      {label}
    </button>
  )

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={t('Power menu')}
        title={t('Power menu')}
        className={`flex h-9 w-9 items-center justify-center rounded-full shadow-card transition-colors dark:ring-1 dark:ring-inset dark:ring-white/[0.06] ${
          open ? 'bg-danger/12 text-danger' : 'bg-surface text-ink2 hover:text-danger'
        }`}
      >
        <IPower size={18} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 top-11 z-40 w-48 rounded-2xl bg-surface p-1.5 shadow-pop dark:ring-1 dark:ring-white/10">
          {item('reboot', <IRestart size={17} />, t('Reboot device'))}
          {item('shutdown', <IPower size={17} />, t('Shut down'))}
        </div>
      )}
    </div>
  )
}

// ── Language and theme ────────────────────────────────────────────────────────

/** Shows the language it switches to, in that language. */
export function LangButton({ lang, onToggle }: { lang: Lang; onToggle: () => void }) {
  return (
    <button
      onClick={onToggle}
      className="flex h-9 items-center rounded-full bg-surface px-3 text-[12px] font-semibold text-ink2 shadow-card transition-colors hover:text-ink dark:ring-1 dark:ring-inset dark:ring-white/[0.06]"
      // i18n-ignore: named in the language it switches to
      aria-label={lang === 'zh' ? 'Switch to English' : '切换到中文'}
      lang={lang === 'zh' ? 'en' : 'zh-CN'}
    >
      {lang === 'zh' ? 'EN' : '中文'}
    </button>
  )
}

function ThemeButton({ theme, onToggle }: { theme: 'light' | 'dark'; onToggle: () => void }) {
  return (
    <button
      onClick={onToggle}
      className="flex h-9 w-9 items-center justify-center rounded-full bg-surface text-ink2 shadow-card transition-colors hover:text-ink dark:ring-1 dark:ring-inset dark:ring-white/[0.06]"
      aria-label={t('Toggle theme')}
      title={theme === 'dark' ? t('Light mode') : t('Dark mode')}
    >
      {theme === 'dark' ? <ISun size={18} filled /> : <IMoon size={18} />}
    </button>
  )
}

// ── "More" sheet on phones ────────────────────────────────────────────────────

function MoreSheet({
  group,
  onNavigate,
  onClose,
}: {
  group: Group
  onNavigate: (g: Group) => void
  onClose: () => void
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[2px] lg:hidden" onClick={onClose}>
      <div
        className="absolute inset-x-3 bottom-3 rounded-3xl bg-surface p-3.5 shadow-pop dark:ring-1 dark:ring-white/10"
        style={{ paddingBottom: 'calc(env(safe-area-inset-bottom) + 14px)' }}
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label={t('More')}
      >
        <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-line/15" />
        <nav className="space-y-1">
          {NAV.filter((n) => !PRIMARY.includes(n.id)).map((item) => (
            <button
              key={item.id}
              onClick={() => {
                onNavigate(item.id)
                onClose()
              }}
              className={`flex w-full items-center gap-3 rounded-2xl px-3 py-2.5 text-left transition-colors ${
                group === item.id ? 'bg-accent/12 text-accent' : 'text-ink hover:bg-surface2'
              }`}
            >
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-surface2">
                {item.icon({ size: 20, filled: group === item.id })}
              </span>
              <span className="min-w-0">
                <span className="block text-[14px] font-semibold">{t(item.label)}</span>
                <span className="block truncate text-[12px] text-ink3">{t(item.hint)}</span>
              </span>
            </button>
          ))}
        </nav>
      </div>
    </div>
  )
}

// ── Shell ─────────────────────────────────────────────────────────────────────

export default function Shell({
  group,
  onNavigate,
  theme,
  onToggleTheme,
  lang,
  onToggleLang,
  children,
}: {
  group: Group
  onNavigate: (g: Group) => void
  theme: 'light' | 'dark'
  onToggleTheme: () => void
  lang: Lang
  onToggleLang: () => void
  children: ReactNode
}) {
  const [more, setMore] = useState(false)
  const mainRef = useRef<HTMLElement>(null)
  const { data } = useHome()

  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0 })
  }, [group])

  const netItems = NAV.filter((n) => n.section === 'net')
  const devItems = NAV.filter((n) => n.section === 'dev')

  const renderNavBtn = (item: (typeof NAV)[number]) => {
    const active = group === item.id
    return (
      <button
        key={item.id}
        onClick={() => onNavigate(item.id)}
        className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-[13.5px] transition-colors ${
          active
            ? 'bg-accent/12 font-semibold text-accent'
            : 'font-medium text-ink2 hover:bg-surface2 hover:text-ink'
        }`}
        aria-current={active ? 'page' : undefined}
      >
        {item.icon({ size: 20, filled: active })}
        <span className="truncate">{t(item.label)}</span>
      </button>
    )
  }

  return (
    <div className="flex h-full bg-bg">
      {/* macOS Sequoia style Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-line/8 bg-surface/80 backdrop-blur-xl lg:flex">
        <div className="flex items-center gap-3 px-5 pb-5 pt-6">
          <SquircleIcon tone="blue">
            <IRouter size={21} filled />
          </SquircleIcon>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <p className="truncate text-[15px] font-bold tracking-tight text-ink">U60 Pro</p>
              <span className="rounded-full bg-accent/12 px-1.5 py-0.5 text-[10px] font-semibold text-accent">OpenUI</span>
            </div>
            <p className="tnum truncate text-[11.5px] text-ink3">{window.location.hostname}</p>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-3.5 pb-4">
          <div className="space-y-0.5">{netItems.map(renderNavBtn)}</div>
          <div className="my-3 h-px bg-line/8" />
          <div className="space-y-0.5">{devItems.map(renderNavBtn)}</div>
        </nav>

        <div className="space-y-2.5 border-t border-line/8 px-3.5 py-3.5">
          <div className="grid grid-cols-2 gap-1 rounded-xl bg-surface2 p-1">
            <button
              type="button"
              onClick={() => theme === 'dark' && onToggleTheme()}
              className={`flex h-7 items-center justify-center gap-1.5 rounded-lg text-[12px] font-semibold transition-colors ${
                theme === 'light' ? 'bg-raised text-ink shadow-card' : 'text-ink2 hover:text-ink'
              }`}
            >
              <ISun size={15} filled={theme === 'light'} />
              {t('Light mode')}
            </button>
            <button
              type="button"
              onClick={() => theme === 'light' && onToggleTheme()}
              className={`flex h-7 items-center justify-center gap-1.5 rounded-lg text-[12px] font-semibold transition-colors ${
                theme === 'dark' ? 'bg-raised text-ink shadow-card' : 'text-ink2 hover:text-ink'
              }`}
            >
              <IMoon size={15} filled={theme === 'dark'} />
              {t('Dark mode')}
            </button>
          </div>
          <div className="flex items-center justify-between px-1">
            <span className="text-[11.5px] text-ink3">{t('Advanced admin')}</span>
            <button
              onClick={onToggleLang}
              className="text-[12px] font-semibold text-ink2 transition-colors hover:text-accent"
              // i18n-ignore: named in the language it switches to
              aria-label={lang === 'zh' ? 'Switch to English' : '切换到中文'}
              lang={lang === 'zh' ? 'en' : 'zh-CN'}
            >
              {lang === 'zh' ? '中 / EN' : 'EN / 中文'}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <main ref={mainRef} className="min-h-0 flex-1 overflow-y-auto">
          <header
            className="sticky top-0 z-30 bg-bg/85 backdrop-blur-xl"
            style={{ paddingTop: 'env(safe-area-inset-top)' }}
          >
            <div className="mx-auto flex h-16 w-full max-w-shell items-center gap-3 px-4 lg:px-8">
              <div className="flex shrink-0 items-center gap-2.5 lg:hidden">
                <span className="text-[22px] font-bold tracking-tight text-ink">U60 Pro</span>
                {data?.signal && (
                  <span className="tnum inline-flex items-center gap-1.5 rounded-full bg-ok/12 px-2.5 py-0.5 text-[11.5px] font-semibold text-ok md:hidden">
                    <span className="h-1.5 w-1.5 rounded-full bg-ok" />
                    {data.signal.no_sim ? t('No SIM') : data.signal.type ?? '5G'}
                    {data.battery ? ` · ${data.battery.percent}%` : ''}
                  </span>
                )}
              </div>
              <StatusCapsule onNavigate={onNavigate} className="hidden md:inline-flex" />
              <div className="ml-auto flex shrink-0 items-center gap-2">
                <div className="flex items-center gap-1.5 lg:hidden">
                  <LangButton lang={lang} onToggle={onToggleLang} />
                  <ThemeButton theme={theme} onToggle={onToggleTheme} />
                </div>
                <PowerMenu />
              </div>
            </div>
          </header>

          <div className="mx-auto w-full max-w-shell px-4 pb-28 pt-2 lg:px-8 lg:pb-10 lg:pt-3">
            {import.meta.env.MODE === 'demo' && (
              <p className="mb-4 rounded-2xl bg-warn/12 px-4 py-2 text-xs font-semibold text-warn">
                {t('Demo data · No device connected')}
              </p>
            )}
            <AlertBanner />
            <Suspense
              fallback={
                <div className="flex justify-center py-20 text-ink3">
                  <Spinner size={22} />
                </div>
              }
            >
              {children}
            </Suspense>
          </div>
        </main>

        {/* Floating Glass Capsule Mobile Tab Bar */}
        <nav
          className="pointer-events-none fixed inset-x-0 bottom-0 z-30 px-4 pb-4 lg:hidden"
          style={{ paddingBottom: 'calc(env(safe-area-inset-bottom) + 12px)' }}
        >
          <div className="pointer-events-auto mx-auto grid max-w-md grid-cols-5 gap-1 rounded-full bg-surface/92 p-1.5 shadow-float backdrop-blur-xl dark:ring-1 dark:ring-white/10">
            {NAV.filter((n) => PRIMARY.includes(n.id)).map((item) => {
              const active = group === item.id
              return (
                <button
                  key={item.id}
                  onClick={() => onNavigate(item.id)}
                  className={`flex flex-col items-center justify-center gap-0.5 rounded-full py-1.5 text-[10.5px] font-semibold transition-colors ${
                    active ? 'bg-accent/12 text-accent' : 'text-ink3 hover:text-ink2'
                  }`}
                  aria-current={active ? 'page' : undefined}
                >
                  {item.icon({ size: 21, filled: active })}
                  <span className="truncate">{t(item.label)}</span>
                </button>
              )
            })}
            <button
              onClick={() => setMore(true)}
              className={`flex flex-col items-center justify-center gap-0.5 rounded-full py-1.5 text-[10.5px] font-semibold transition-colors ${
                !PRIMARY.includes(group) ? 'bg-accent/12 text-accent' : 'text-ink3 hover:text-ink2'
              }`}
              aria-haspopup="dialog"
            >
              <MoreIcon />
              <span>{t('More')}</span>
            </button>
          </div>
        </nav>
        {more && <MoreSheet group={group} onNavigate={onNavigate} onClose={() => setMore(false)} />}
      </div>
    </div>
  )
}

function MoreIcon() {
  return (
    <svg width={21} height={21} viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <circle cx={5} cy={12} r={2} />
      <circle cx={12} cy={12} r={2} />
      <circle cx={19} cy={12} r={2} />
    </svg>
  )
}
