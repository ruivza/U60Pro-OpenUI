/* eslint-disable react-refresh/only-export-components */
import { createContext, useContext, useMemo, useState, type ReactNode } from 'react'
import { api } from '../data/api'
import { usePoll, type PollResult } from '../data/poll'
import type { HomeData } from '../types'
import { N_, t, tm } from '../i18n'

export interface SpeedSample {
  rx: number
  tx: number
}

const MAX_SPEED_SAMPLES = 24
const HomeContext = createContext<PollResult<HomeData> | null>(null)
const SpeedHistoryContext = createContext<SpeedSample[]>([])

export function HomeProvider({ fast, children }: { fast: boolean; children: ReactNode }) {
  const poll = usePoll('home', api.home, fast ? 3000 : 15000)
  const [tracked, setTracked] = useState<{ src: HomeData | null; samples: SpeedSample[] }>({
    src: null,
    samples: [],
  })

  if (poll.data && poll.data !== tracked.src && poll.data.speed) {
    const next = [...tracked.samples, { rx: poll.data.speed.rx_bps, tx: poll.data.speed.tx_bps }]
    setTracked({
      src: poll.data,
      samples: next.length > MAX_SPEED_SAMPLES ? next.slice(next.length - MAX_SPEED_SAMPLES) : next,
    })
  }

  return (
    <HomeContext.Provider value={poll}>
      <SpeedHistoryContext.Provider value={tracked.samples}>{children}</SpeedHistoryContext.Provider>
    </HomeContext.Provider>
  )
}

export function useHome(): PollResult<HomeData> {
  const ctx = useContext(HomeContext)
  if (!ctx) throw new Error('useHome outside HomeProvider') // i18n-ignore: programming error
  return ctx
}

export function useSpeedHistory(): SpeedSample[] {
  return useContext(SpeedHistoryContext)
}

// ── Alerts derived from the home poll (no extra requests) ─────────────────────

export interface Alert {
  level: 'warning' | 'error'
  message: string
}

const SOURCES: Record<string, string> = {
  signal: N_('Signal'), wan: N_('WAN'), wan6: N_('WAN IPv6'), thermal: N_('Thermal'), data_usage: N_('Data usage'),
}

export function deriveAlerts(data: HomeData | null): Alert[] {
  if (!data) return []
  const alerts: Alert[] = []
  const { battery, thermal } = data
  for (const [source, freshness] of Object.entries(data.sources ?? {})) {
    if (freshness.stale) {
      const age = freshness.age_ms == null ? t('no successful reading') : t('last reading {n}s ago', { n: Math.floor(freshness.age_ms / 1000) })
      const message = t('{source} unavailable: {age}', { source: t(SOURCES[source] ?? source.replaceAll('_', ' ')), age })
      alerts.push({ level: 'warning', message: freshness.error ? `${message}${t('. ')}${tm(freshness.error)}` : message })
    }
  }
  if (data.charge_control_error) alerts.push({ level: 'error', message: t('Charge control: {error}', { error: tm(data.charge_control_error) }) })

  if (battery) {
    const temp = battery.temperature_c
    if (temp != null && temp >= 50) {
      alerts.push({ level: 'error', message: t('Battery temperature critically high ({temp}°C)', { temp: temp.toFixed(0) }) })
    } else if (temp != null && temp >= 45) {
      alerts.push({ level: 'warning', message: t('Battery temperature high ({temp}°C)', { temp: temp.toFixed(0) }) })
    }
    if (!battery.charging) {
      if (battery.percent <= 5) {
        alerts.push({ level: 'error', message: t('Battery critically low ({percent}%)', { percent: battery.percent }) })
      } else if (battery.percent <= 15) {
        alerts.push({ level: 'warning', message: t('Battery low ({percent}%)', { percent: battery.percent }) })
      }
    }
  }

  if (thermal?.cpu_temp_c != null) {
    if (thermal.cpu_temp_c >= 90) {
      alerts.push({ level: 'error', message: t('CPU temperature critically high ({temp}°C)', { temp: thermal.cpu_temp_c }) })
    } else if (thermal.cpu_temp_c >= 75) {
      alerts.push({ level: 'warning', message: t('CPU temperature elevated ({temp}°C)', { temp: thermal.cpu_temp_c }) })
    }
  }

  return alerts
}

export function useAlerts(): Alert[] {
  const { data, error } = useHome()
  return useMemo(() => [
    ...(error ? [{ level: 'error' as const, message: t('Dashboard refresh failed; displayed readings may be old. {error}', { error: tm(error) }) }] : []),
    ...deriveAlerts(data),
  ], [data, error])
}
