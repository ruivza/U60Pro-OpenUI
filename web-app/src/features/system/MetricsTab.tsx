import { useEffect, useState } from 'react'
import { api } from '../../data/api'
import { usePoll } from '../../data/poll'
import { tempColorClass } from '../../format'
import type { BatteryBspInfo, BatteryDetail, ChargeControlState, ChargeMode, CpuInfo, MemInfo, ThermalAll } from '../../types'
import { formatBytes } from '../../format'
import { t, tm, N_ } from '../../i18n'
import { Button, Segmented, Select } from '../../ui/controls'
import { toastError } from '../../ui/feedback'
import { Card, Chip, Meter, Skeleton } from '../../ui/primitives'

interface MetricsData {
  thermal: ThermalAll | null
  battery: BatteryDetail | null
  batteryInfo: BatteryBspInfo | null
  cpu: CpuInfo | null
  mem: MemInfo | null
}

// Linux power_supply values as the device reports them; known ones are shown translated.
const SUPPLY_VALUES = new Set([
  N_('Charging'), N_('Discharging'), N_('Not charging'), N_('Full'), N_('Unknown'),
  N_('Good'), N_('Overheat'), N_('Cold'), N_('Dead'), N_('Over voltage'),
  N_('Fast'), N_('Trickle'), N_('Standard'),
])

function supplyValue(value: string | null) {
  if (value == null) return t('Unavailable')
  return SUPPLY_VALUES.has(value) ? t(value) : value
}

function ThermalBar({ label, value }: { label: string; value?: number | null }) {
  if (value == null) {
    return (
      <div className="flex justify-between text-[12px]">
        <span className="text-ink2">{t(label)}</span>
        <span className="font-medium text-ink3">{t('Unavailable')}</span>
      </div>
    )
  }
  const pct = Math.min((value / 100) * 100, 100)
  const tone = value > 80 ? 'bg-danger' : value > 60 ? 'bg-warn' : 'bg-ok'
  return (
    <div>
      <div className="mb-0.5 flex justify-between text-[12px]">
        <span className="text-ink2">{t(label)}</span>
        <span className={`tnum font-semibold ${tempColorClass(value)}`}>{value.toFixed(1)}°C</span>
      </div>
      <Meter pct={pct} tone={tone} />
    </div>
  )
}

// ── Charge control ────────────────────────────────────────────────────────────

// i18n-ignore: keyboard event key names
const SLIDER_KEYS = new Set(['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End', 'PageUp', 'PageDown'])

function ChargeControlCard() {
  const { data: cc, mutate } = usePoll('charge-control', api.chargeControl, 10000)
  const [busy, setBusy] = useState(false)
  const [limit, setLimit] = useState<number | null>(null)
  const [dragging, setDragging] = useState(false)

  useEffect(() => {
    if (!dragging && cc) setLimit(cc.charge_limit)
  }, [cc, dragging])

  async function apply(body: Partial<ChargeControlState>) {
    setBusy(true)
    try {
      // The PUT returns the authoritative new state — publish it rather than
      // spending a second request re-reading what we were just handed.
      mutate(await api.chargeControlSet(body))
    } catch (e) {
      toastError(e, t('Charge control failed'))
    } finally {
      setBusy(false)
    }
  }

  if (!cc) return null

  const mode: ChargeMode = cc.mode ?? (cc.charge_limit_enabled ? 'limit' : 'normal')
  const directFloor = cc.direct_floor ?? 15
  const directActive = Boolean(cc.direct_power_active)
  const batteryStatus = cc.battery_status != null ? supplyValue(cc.battery_status) : t('Battery data unavailable')
  const charge = cc.capacity != null ? t('{status} at {capacity}%', { status: batteryStatus, capacity: cc.capacity }) : batteryStatus

  return (
    <Card
      title={t('Charge & direct power')}
      action={directActive ? <Chip tone="ok">{t('Direct power active')}</Chip> : undefined}
    >
      <div className="space-y-3">
        {cc.last_error && <p role="alert" className="text-[12px] text-danger">{tm(cc.last_error)}</p>}
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <p className="text-[13px] font-medium text-ink">{t('Charger')}</p>
            <p className="truncate text-[12px] text-ink2">
              {cc.manual_override ? t('{status} · manual override', { status: charge }) : charge}
            </p>
          </div>
          <Button
            size="sm"
            variant={cc.charging_stopped ? 'primary' : 'outline'}
            loading={busy}
            disabled={!cc.charger_available}
            onClick={() => apply({ charging_stopped: !cc.charging_stopped })}
          >
            {cc.charging_stopped ? t('Resume charging') : t('Stop charging')}
          </Button>
        </div>

        <div className="border-t border-line/8 pt-3 space-y-2.5">
          <div>
            <p className="text-[13px] font-medium text-ink">{t('Power supply mode')}</p>
            <p className="text-[12px] text-ink2">
              {mode === 'direct'
                ? t('Runs directly from USB-C without charging the battery (recharges if below {floor}%).', { floor: directFloor })
                : mode === 'limit'
                  ? t('Charges to {limit}%, then switches to USB-C direct power (resumes {n}% below).', { limit: cc.charge_limit, n: cc.hysteresis })
                  : t('Standard charging up to 100%.')}
            </p>
          </div>
          <Segmented<ChargeMode>
            value={mode}
            disabled={busy || !cc.battery_available || !cc.charger_available}
            options={[
              { value: 'normal', label: t('Standard') },
              { value: 'limit', label: t('Limit → Direct') },
              { value: 'direct', label: t('Direct power') },
            ]}
            onChange={(next) => (next !== mode || cc.manual_override) && void apply({ mode: next })}
          />

          {mode === 'limit' && (
            <div className="space-y-2.5 pt-1">
              <div className="flex items-center gap-3">
                <input
                  type="range"
                  min={50}
                  max={100}
                  step={5}
                  value={limit ?? cc.charge_limit}
                  disabled={busy || !cc.battery_available}
                  onChange={(e) => setLimit(Number(e.target.value))}
                  onPointerDown={(e) => {
                    setDragging(true)
                    try {
                      e.currentTarget.setPointerCapture(e.pointerId)
                    } catch {
                      /* synthetic/unsupported pointer */
                    }
                  }}
                  onPointerUp={(e) => {
                    setDragging(false)
                    apply({ charge_limit: Number(e.currentTarget.value) })
                  }}
                  onPointerCancel={() => setDragging(false)}
                  onKeyUp={(e) => {
                    if (SLIDER_KEYS.has(e.key)) apply({ charge_limit: Number(e.currentTarget.value) })
                  }}
                  className="w-full accent-[rgb(var(--accent))] disabled:opacity-40"
                />
                <span className="tnum w-12 text-right text-[13px] font-semibold text-ink">
                  {limit ?? cc.charge_limit}%
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] text-ink2">{t('Resume hysteresis')}</span>
                <div className="w-28">
                  <Select
                    aria-label={t('Resume hysteresis')}
                    value={cc.hysteresis}
                    disabled={busy || !cc.battery_available}
                    onChange={(e) => apply({ hysteresis: Number(e.target.value) })}
                  >
                    {Array.from(new Set([1, 3, 5, 10, 15, 20, cc.hysteresis]))
                      .sort((a, b) => a - b)
                      .map((h) => (
                        <option key={h} value={h}>{h}%</option>
                      ))}
                  </Select>
                </div>
              </div>
            </div>
          )}

          {mode === 'direct' && (
            <div className="flex items-center justify-between gap-2 pt-1">
              <div>
                <p className="text-[12px] font-medium text-ink">{t('Low-battery safety floor')}</p>
                <p className="text-[11px] text-ink3">{t('Auto-recharges +5% if battery drops below this threshold')}</p>
              </div>
              <div className="w-28">
                <Select
                  aria-label={t('Low-battery safety floor')}
                  value={directFloor}
                  disabled={busy || !cc.battery_available}
                  onChange={(e) => apply({ direct_floor: Number(e.target.value) })}
                >
                  {Array.from(new Set([10, 15, 20, 30, 40, directFloor]))
                    .sort((a, b) => a - b)
                    .map((f) => (
                      <option key={f} value={f}>{f}%</option>
                    ))}
                </Select>
              </div>
            </div>
          )}
        </div>

        <p className="text-[11px] leading-snug text-ink3">
          {t('Keep the battery installed for peak 5G bursts and seamless 0 ms failover: unplugging USB-C automatically switches back to battery power without rebooting.')}
        </p>
        {!cc.available && <p className="text-[12px] font-medium text-warn">{t('Battery and charger hardware data are unavailable; controls are disabled.')}</p>}
      </div>
    </Card>
  )
}

// ── Tab ───────────────────────────────────────────────────────────────────────

export default function MetricsTab() {
  const { data } = usePoll<MetricsData>(
    'metrics',
    async () => {
      const [t, b, bi, c, m] = await Promise.allSettled([
        api.thermalAll(),
        api.batteryDetail(),
        api.batteryInfoUbus(),
        api.cpu(),
        api.memory(),
      ])
      return {
        thermal: t.status === 'fulfilled' ? t.value : null,
        battery: b.status === 'fulfilled' ? b.value : null,
        batteryInfo: bi.status === 'fulfilled' ? bi.value : null,
        cpu: c.status === 'fulfilled' ? c.value : null,
        mem: m.status === 'fulfilled' ? m.value : null,
      }
    },
    5000,
  )

  if (!data) {
    return (
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Skeleton className="h-64" />
        <Skeleton className="h-64" />
        <Skeleton className="h-48" />
        <Skeleton className="h-48" />
      </div>
    )
  }

  const { thermal, battery, batteryInfo, cpu, mem } = data

  const cpuAvg =
    thermal?.available && thermal.cpu_0 != null
      ? [thermal.cpu_0, thermal.cpu_1, thermal.cpu_2, thermal.cpu_3]
          .filter((v): v is number => v != null)
          .reduce((a, b) => a + b, 0) /
        [thermal.cpu_0, thermal.cpu_1, thermal.cpu_2, thermal.cpu_3].filter((v) => v != null).length
      : undefined

  const batteryHealth =
    battery?.available && battery.charge_full_design_mah != null && battery.charge_full_design_mah > 0 && battery.charge_full_mah != null
      ? Math.round((battery.charge_full_mah / battery.charge_full_design_mah) * 100)
      : undefined

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
      <Card title={t('Temperatures')}>
        {thermal?.available ? (
          <div className="space-y-2.5">
            <ThermalBar label={N_('CPU (avg)')} value={cpuAvg} />
            <ThermalBar label={N_('Modem (Q6 DSP)')} value={thermal.modem} />
            <ThermalBar label={N_('Modem SS')} value={thermal.modem_ss0} />
            <ThermalBar label={N_('PA (power amplifier)')} value={thermal.pa} />
            <ThermalBar label={N_('SDR (radio)')} value={thermal.sdr} />
            <ThermalBar label={N_('Battery')} value={thermal.battery} />
            <ThermalBar label="USB" value={thermal.usb} />
            <ThermalBar label={N_('Ethernet PHY')} value={thermal.eth_phy} />
            <ThermalBar label="PMIC" value={thermal.pmic} />
            <ThermalBar label={N_('Board (XO)')} value={thermal.xo_therm} />
          </div>
        ) : (
          <div className="space-y-2.5">
            <p className="text-[12px] font-medium text-warn">{t('Thermal sensors are unavailable.')}</p>
            {[N_('CPU (avg)'), N_('Modem (Q6 DSP)'), N_('Modem SS'), N_('PA (power amplifier)'), N_('SDR (radio)'), N_('Battery'), 'USB', N_('Ethernet PHY'), 'PMIC', N_('Board (XO)')].map((label) => <ThermalBar key={label} label={label} />)}
          </div>
        )}
      </Card>

      <div className="space-y-3">
        <Card title={t('CPU usage')}>
          {cpu ? (
            <div className="space-y-3">
              <div>
                <div className="mb-1 flex justify-between text-[13px]">
                  <span className="font-medium text-ink">{t('Overall')}</span>
                  <span className="tnum text-ink2">{cpu.overall.toFixed(1)}%</span>
                </div>
                <Meter pct={cpu.overall} />
              </div>
              {cpu.cores.length > 0 && (
                <div className="space-y-1.5 border-t border-line/8 pt-2.5">
                  {cpu.cores.map((pct, i) => (
                    <div key={i}>
                      <div className="mb-0.5 flex justify-between text-[11px]">
                        <span className="text-ink3">{t('Core {n}', { n: i })}</span>
                        <span className="tnum text-ink2">{pct.toFixed(1)}%</span>
                      </div>
                      <Meter pct={pct} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <p className="text-[13px] text-ink3">{t('No CPU data')}</p>
          )}
        </Card>

        <Card title={t('Memory')}>
          {mem ? (
            <div>
              <div className="mb-1 flex justify-between text-[13px]">
                <span className="text-ink2">{t('Usage')}</span>
                <span className="tnum text-ink">
                  {formatBytes(mem.used_kb * 1024)} / {formatBytes(mem.total_kb * 1024)} ({mem.usage_pct.toFixed(0)}%)
                </span>
              </div>
              <Meter pct={mem.usage_pct} tone="bg-warn" />
            </div>
          ) : (
            <p className="text-[13px] text-ink3">{t('No memory data')}</p>
          )}
        </Card>
      </div>

      <Card title={t('Battery')}>
        {battery?.available ? (
          <div className="space-y-3">
            <div>
              <div className="mb-1 flex justify-between text-[13px]">
                <span className="tnum font-semibold text-ink">{battery.capacity != null ? `${battery.capacity}%` : t('Unavailable')}</span>
                <span className="text-ink2">{supplyValue(battery.status)}</span>
              </div>
              {battery.capacity != null && <Meter pct={battery.capacity} tone={battery.capacity > 20 ? 'bg-ok' : 'bg-danger'} />}
            </div>
            <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-[13px]">
              <Info label={t('Power')} value={formatMeasure(battery.power_mw, (value) => `${(value / 1000).toFixed(2)} W`)} />
              <Info label={t('Voltage')} value={formatMeasure(battery.voltage_mv, (value) => `${(value / 1000).toFixed(3)} V`)} />
              <Info label={t('Current')} value={formatMeasure(battery.current_ma, (value) => `${value} mA`)} />
              <Info label={t('Charge type')} value={supplyValue(battery.charge_type)} />
              <Info label={t('Temperature')} value={formatMeasure(battery.temperature_c, (value) => `${value.toFixed(1)}°C`)} cls={battery.temperature_c != null ? tempColorClass(battery.temperature_c) : 'text-ink3'} />
              <Info
                label={battery.status === 'Charging' ? t('Time to full') : t('Time to empty')}
                value={formatClock(battery.status === 'Charging' ? battery.time_to_full_secs : battery.time_to_empty_secs)}
              />
              <Info label={t('Charge counter')} value={formatMeasure(battery.charge_counter_mah, (value) => `${value.toLocaleString()} mAh`)} />
              <Info label={t('Cycles')} value={formatMeasure(battery.cycle_count, String)} />
              <Info label={t('Fuel gauge')} value={batteryInfo?.available && batteryInfo.using_hw_fg_chip != null ? (batteryInfo.using_hw_fg_chip ? t('Hardware') : t('Software')) : t('Unavailable')} />
              <Info label={t('Battery online')} value={batteryInfo?.available && batteryInfo.online != null ? (batteryInfo.online ? t('Yes') : t('No')) : t('Unavailable')} />
            </div>
          </div>
        ) : (
          <p className="text-[13px] font-medium text-warn">{t('Battery hardware data are unavailable.')}</p>
        )}
      </Card>

      <div className="space-y-3">
        <Card title={t('Battery health')}>
          {battery?.available ? (
            <div className="space-y-1.5 text-[13px]">
              <KV k={t('Health')} v={supplyValue(battery.health)} />
              <KV k={t('Capacity')} v={battery.charge_full_mah != null && battery.charge_full_design_mah != null ? `${battery.charge_full_mah.toLocaleString()} / ${battery.charge_full_design_mah.toLocaleString()} mAh` : t('Unavailable')} />
              {batteryHealth != null && (
                <div className="flex justify-between">
                  <span className="text-ink2">{t('Capacity retention')}</span>
                  <span className={`tnum font-semibold ${batteryHealth > 80 ? 'text-ok' : 'text-warn'}`}>{batteryHealth}%</span>
                </div>
              )}
              <KV k="OCV" v={formatMeasure(battery.voltage_ocv_mv, (value) => `${(value / 1000).toFixed(3)} V`)} />
            </div>
          ) : (
          <p className="text-[13px] font-medium text-warn">{t('Battery health measures are unavailable.')}</p>
          )}
        </Card>

        <ChargeControlCard />
      </div>
    </div>
  )
}

function Info({ label, value, cls = 'text-ink' }: { label: string; value: string; cls?: string }) {
  return (
    <div className="min-w-0">
      <p className="text-[10px] font-semibold uppercase tracking-wider text-ink3">{label}</p>
      <p className={`tnum truncate font-medium ${cls}` /* i18n-ignore: class names */}>{value}</p>
    </div>
  )
}

function KV({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex justify-between">
      <span className="text-ink2">{k}</span>
      <span className="tnum font-medium text-ink">{v}</span>
    </div>
  )
}

function formatMeasure(value: number | null, format: (value: number) => string) {
  return value == null ? t('Unavailable') : format(value)
}

function formatClock(secs: number | null) {
  if (secs == null || secs <= 0) return t('Unavailable')
  const h = Math.floor(secs / 3600)
  const m = Math.floor((secs % 3600) / 60)
  return h > 0 ? t('{h}h {m}m', { h, m }) : t('{n}m', { n: m })
}
