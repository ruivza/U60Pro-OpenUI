import type { ReactNode } from 'react'
import { t } from '../i18n'

// ── Card ──────────────────────────────────────────────────────────────────────

export function Card({
  title,
  action,
  children,
  className = '',
  pad = true,
}: {
  title?: ReactNode
  action?: ReactNode
  children: ReactNode
  className?: string
  pad?: boolean
}) {
  return (
    <section className={`rounded-2xl bg-surface shadow-card dark:ring-1 dark:ring-inset dark:ring-white/[0.06] ${className}`}>
      {title != null && (
        <header className="flex min-h-12 items-center justify-between gap-2 px-5 pt-3.5">
          <h2 className="text-[15px] font-semibold tracking-tight text-ink">{title}</h2>
          {action}
        </header>
      )}
      <div className={pad ? (title != null ? 'px-5 pb-5 pt-2' : 'p-5') : ''}>{children}</div>
    </section>
  )
}

/** Page heading: title, one line of description and optional actions on the right. */
export function PageHeader({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-[22px] font-bold tracking-tight text-ink">{title}</h1>
        {sub != null && <p className="mt-0.5 text-[13px] text-ink2">{sub}</p>}
      </div>
      {actions}
    </div>
  )
}

// ── Stat / Row / Chip ─────────────────────────────────────────────────────────

export function Stat({
  label,
  value,
  sub,
  tone = 'text-ink',
}: {
  label: string
  value: ReactNode
  sub?: ReactNode
  tone?: string
}) {
  return (
    <div className="min-w-0">
      <p className="text-[10px] font-semibold uppercase tracking-wider text-ink3">{label}</p>
      <p className={`tnum mt-0.5 truncate text-xl font-semibold ${tone}`}>{value}</p>
      {sub != null && <p className="mt-0.5 truncate text-[11px] text-ink3">{sub}</p>}
    </div>
  )
}

export function Row({
  label,
  value,
  mono = false,
  wrap = false,
}: {
  label: string
  value: ReactNode
  mono?: boolean
  wrap?: boolean
}) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-0.5 text-[13px]">
      <span className="shrink-0 text-ink2">{label}</span>
      <span
        className={`min-w-0 text-right font-medium text-ink ${mono ? 'font-mono text-[12px]' : ''} ${
          wrap ? 'break-all' : 'truncate'
        }`}
      >
        {value}
      </span>
    </div>
  )
}

export type ChipTone = 'default' | 'lte' | 'nr' | 'ok' | 'warn' | 'danger' | 'accent'

const CHIP_TONES: Record<ChipTone, string> = {
  default: 'border-line/10 bg-surface2 text-ink2',
  lte: 'border-accent/25 bg-accent/10 text-accent',
  nr: 'border-violet-500/25 bg-violet-500/10 text-violet-600 dark:text-violet-400',
  ok: 'border-ok/25 bg-ok/10 text-ok',
  warn: 'border-warn/25 bg-warn/10 text-warn',
  danger: 'border-danger/25 bg-danger/10 text-danger',
  accent: 'border-accent/25 bg-accent/10 text-accent',
}

export function Chip({ children, tone = 'default' }: { children: ReactNode; tone?: ChipTone }) {
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${CHIP_TONES[tone]}`}
    >
      {children}
    </span>
  )
}

export type SquircleTone = 'blue' | 'green' | 'indigo' | 'teal' | 'orange' | 'slate' | 'muted'

// i18n-ignore: Tailwind class map
const SQUIRCLE_TONES: Record<SquircleTone, string> = {
  blue: 'bg-gradient-to-b from-[#3b9bff] to-[#007aff] text-white',
  green: 'bg-gradient-to-b from-[#4cd964] to-[#28cd41] text-white',
  indigo: 'bg-gradient-to-b from-[#7472f5] to-[#5856d6] text-white',
  teal: 'bg-gradient-to-b from-[#5ac8fa] to-[#30b0c7] text-white',
  orange: 'bg-gradient-to-b from-[#ffb340] to-[#ff9500] text-white',
  slate: 'bg-gradient-to-b from-[#787880] to-[#48484a] text-white',
  muted: 'bg-surface2 text-ink2 shadow-none dark:bg-white/[0.08] dark:text-ink2',
}

/** Apple Settings style rounded squircle icon container. */
export function SquircleIcon({
  tone = 'blue',
  size = 'md',
  children,
}: {
  tone?: SquircleTone
  size?: 'sm' | 'md'
  children: ReactNode
}) {
  const dim = size === 'sm' ? 'h-8 w-8 rounded-[9px]' : 'h-9 w-9 rounded-[11px]'
  return (
    <span className={`inline-flex shrink-0 items-center justify-center shadow-sm ${dim} ${SQUIRCLE_TONES[tone]}`}>
      {children}
    </span>
  )
}

/** Smooth cubic-Bezier area sparkline for live download / upload speed. */
export function SpeedSparkline({
  samples,
  height = 76,
  className = '',
}: {
  samples: { rx: number; tx: number }[]
  height?: number
  className?: string
}) {
  const pts = samples.length >= 2
    ? samples
    : samples.length === 1
      ? [samples[0], samples[0]]
      : [{ rx: 0, tx: 0 }, { rx: 0, tx: 0 }]
  const maxVal = Math.max(1_000_000, ...pts.map((p) => Math.max(p.rx, p.tx))) * 1.15
  const w = 600
  const h = 92
  const toCoords = (vals: number[]) =>
    vals.map((v, i) => ({
      x: (i / Math.max(1, vals.length - 1)) * (w - 8) + 2,
      y: h - 6 - (Math.max(0, v) / maxVal) * (h - 18),
    }))
  const smoothPath = (coords: { x: number; y: number }[]) => {
    if (coords.length < 2) return ''
    let d = `M${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`
    for (let i = 0; i < coords.length - 1; i++) {
      const p0 = coords[i]
      const p1 = coords[i + 1]
      const mx = ((p0.x + p1.x) / 2).toFixed(1)
      d += ` C${mx} ${p0.y.toFixed(1)}, ${mx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`
    }
    return d
  }
  const dlCoords = toCoords(pts.map((p) => p.rx))
  const ulCoords = toCoords(pts.map((p) => p.tx))
  const dlLine = smoothPath(dlCoords)
  const ulLine = smoothPath(ulCoords)
  const last = dlCoords[dlCoords.length - 1]
  const area = `${dlLine} L${last.x.toFixed(1)} ${h} L${dlCoords[0].x.toFixed(1)} ${h} Z`

  return (
    <svg
      width="100%"
      height={height}
      viewBox={`0 0 ${w} ${h}`}
      // i18n-ignore: SVG attribute
      preserveAspectRatio="none"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="openui-dl-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="rgb(var(--accent))" stopOpacity="0.22" />
          <stop offset="100%" stopColor="rgb(var(--accent))" stopOpacity="0" />
        </linearGradient>
      </defs>
      <line x1="0" y1="24" x2={w} y2="24" stroke="rgb(var(--line))" strokeOpacity="0.07" strokeWidth="1" strokeDasharray="3 4" />
      <line x1="0" y1="58" x2={w} y2="58" stroke="rgb(var(--line))" strokeOpacity="0.07" strokeWidth="1" strokeDasharray="3 4" />
      <path d={area} fill="url(#openui-dl-fill)" />
      <path d={dlLine} fill="none" stroke="rgb(var(--accent))" strokeWidth="2.6" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
      <path d={ulLine} fill="none" stroke="rgb(var(--ok))" strokeWidth="1.9" strokeLinecap="round" strokeOpacity="0.82" vectorEffect="non-scaling-stroke" />
      <circle cx={last.x} cy={last.y} r="6" fill="rgb(var(--accent))" fillOpacity="0.2" />
      <circle cx={last.x} cy={last.y} r="3.2" fill="rgb(var(--accent))" />
    </svg>
  )
}

// ── Loading / empty states ────────────────────────────────────────────────────

export function Spinner({ size = 16, className = '' }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      className={`animate-spin ${className}`}
      aria-hidden="true"
    >
      <circle cx={12} cy={12} r={9} stroke="currentColor" strokeOpacity={0.2} strokeWidth={2.5} />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth={2.5} strokeLinecap="round" />
    </svg>
  )
}

export function Skeleton({ className = '' }: { className?: string }) {
  return <div className={`animate-pulse rounded-lg bg-surface2 ${className}`} />
}

export function Empty({ icon, title, body }: { icon?: ReactNode; title: string; body?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1.5 py-10 text-center">
      {icon && <div className="mb-1 text-ink3">{icon}</div>}
      <p className="text-sm font-medium text-ink2">{title}</p>
      {body && <p className="max-w-xs text-xs text-ink3">{body}</p>}
    </div>
  )
}

// ── Progress / meters ─────────────────────────────────────────────────────────

export function Meter({
  pct,
  tone = 'bg-accent',
  className = '',
  charging = false,
}: {
  pct: number
  tone?: string
  className?: string
  /** Animates the empty part filling towards full (battery meters). */
  charging?: boolean
}) {
  const clamped = Math.max(0, Math.min(100, pct))
  return (
    <div className={`flex h-1.5 overflow-hidden rounded-full bg-surface2 ${className}`}>
      <div
        className={`h-full shrink-0 rounded-full transition-[width] duration-500 ${tone}`}
        style={{ width: `${clamped}%` }}
      />
      {charging && clamped < 100 && <div className={`charge-climb h-full flex-1 rounded-full ${tone}`} />}
    </div>
  )
}

/** Smooth rounded capsule 5-bar cellular signal meter. */
export function SignalBars({ bars, large = false }: { bars?: number; large?: boolean }) {
  const n = Math.max(0, Math.min(5, bars ?? 0))
  const tone = n >= 4 ? 'rgb(var(--ok))' : n >= 2 ? 'rgb(var(--warn))' : 'rgb(var(--danger))'
  const w = large ? 28 : 22
  const h = large ? 20 : 15
  const barW = large ? 4 : 3.1
  const gap = large ? 2 : 1.6
  const heights = large ? [6.5, 9.8, 13.2, 16.6, 20] : [4.6, 7.2, 9.8, 12.4, 15]
  return (
    <svg
      width={w}
      height={h}
      viewBox={`0 0 ${w} ${h}`}
      fill="none"
      className="shrink-0"
      role="img"
      aria-label={t('{n} of 5 bars', { n })}
    >
      {heights.map((bh, i) => (
        <rect
          key={i}
          x={i * (barW + gap)}
          y={h - bh}
          width={barW}
          height={bh}
          rx={barW / 2}
          fill={i < n ? tone : 'rgb(var(--line) / 0.16)'}
        />
      ))}
    </svg>
  )
}
