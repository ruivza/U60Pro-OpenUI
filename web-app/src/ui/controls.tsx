import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react'
import { IChevronDown } from '../icons'
import { Spinner } from './primitives'

// ── Buttons ───────────────────────────────────────────────────────────────────

type ButtonVariant = 'primary' | 'subtle' | 'ghost' | 'danger' | 'outline'

const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  primary: 'bg-accent text-white hover:brightness-110 active:brightness-95',
  subtle: 'bg-surface2 text-ink hover:bg-line/10 active:bg-line/15',
  ghost: 'text-ink2 hover:bg-surface2 hover:text-ink',
  danger: 'bg-danger text-white hover:brightness-110 active:brightness-95',
  outline: 'border border-line/15 bg-surface text-ink hover:bg-surface2',
}

export function Button({
  variant = 'subtle',
  size = 'md',
  loading = false,
  className = '',
  children,
  disabled,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant
  size?: 'sm' | 'md'
  loading?: boolean
}) {
  const sizing = size === 'sm' ? 'h-8 px-3.5 text-xs' : 'h-9 px-4 text-[13px]'
  return (
    <button
      className={`inline-flex items-center justify-center gap-1.5 rounded-full font-semibold transition-[background-color,filter,opacity,transform] active:scale-[0.98] disabled:pointer-events-none disabled:opacity-45 ${sizing} ${BUTTON_VARIANTS[variant]} ${className}`}
      disabled={disabled || loading}
      {...props}
    >
      {loading && <Spinner size={13} />}
      {children}
    </button>
  )
}

// ── Toggle (switch) ───────────────────────────────────────────────────────────

export function Toggle({
  checked,
  onChange,
  disabled = false,
  label,
}: {
  checked: boolean
  onChange: (next: boolean) => void
  disabled?: boolean
  label?: string
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[28px] w-[48px] shrink-0 items-center rounded-full transition-colors duration-200 disabled:opacity-40 ${
        checked ? 'bg-ok' : 'bg-line/15 dark:bg-white/15'
      }`}
    >
      <span
        className={`inline-block h-[24px] w-[24px] transform rounded-full bg-white shadow-[0_2px_6px_rgba(0,0,0,0.2)] transition-transform duration-200 ${
          checked ? 'translate-x-[22px]' : 'translate-x-[2px]'
        }`}
      />
    </button>
  )
}

// ── Form fields ───────────────────────────────────────────────────────────────

const CONTROL_CLS =
  'h-9 w-full rounded-xl border border-line/10 bg-surface2/70 px-3 text-[13px] text-ink outline-none transition-colors placeholder:text-ink3 focus:border-accent/60 focus:bg-surface disabled:opacity-50'

export function Input(props: InputHTMLAttributes<HTMLInputElement>) {
  const { className = '', ...rest } = props
  return <input className={`${CONTROL_CLS} ${className}`} {...rest} />
}

export function Select(props: SelectHTMLAttributes<HTMLSelectElement>) {
  const { className = '', ...rest } = props
  return (
    <span className="relative block w-full">
      <select className={`${CONTROL_CLS} appearance-none pr-8 ${className}`} {...rest} />
      <IChevronDown
        size={14}
        className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-ink3"
      />
    </span>
  )
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-ink3">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-ink3">{hint}</span>}
    </label>
  )
}

// ── Segmented control ─────────────────────────────────────────────────────────

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  disabled = false,
}: {
  options: { value: T; label: string; disabled?: boolean }[]
  value: T
  onChange: (v: T) => void
  disabled?: boolean
}) {
  return (
    <div className={`inline-flex rounded-full bg-surface2 p-1 ${disabled ? 'opacity-50' : ''}`}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          disabled={disabled || o.disabled}
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={`rounded-full px-3.5 py-1.5 text-[12px] font-semibold transition-colors ${
            value === o.value ? 'bg-raised text-ink shadow-card dark:ring-1 dark:ring-inset dark:ring-white/[0.06]' : o.disabled ? 'cursor-not-allowed text-ink3 opacity-60' : 'text-ink2 hover:text-ink'
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}
