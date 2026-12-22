import { readCsv } from './client'
import { parseAdminServices } from './adminServices'
// Agent API bindings + response mappers.
//
// The mappers encode hard-won knowledge of the firmware's response shapes
// (netinfo carrier strings, CA formats, band-lock bitmasks) — treat with care.

import { get, post, put, req, upload } from './client'
import type {
  AtSendResult,
  AdminServiceUpdate,
  FirmwareLock,
  ProxyStatus,
  ProxySwitch,
  TailscaleStatus,
  TailscaleUpdate,
  WireGuardStatus,
  ScreenStatus,
  DevUILockStatus,
  DevUILockUpdate,
  DevUISettings,
  WireGuardUpdate,
  ClashConnections,
  ClashCore,
  ClashCoreAction,
  EsimAction,
  EsimStatus,
  ClashCfOpt,
  ClashCfOptUpdate,
  ClashDiagnostics,
  ClashProxies,
  ClashStatus,
  ClashUpdate,
  BatteryBspInfo,
  BatteryDetail,
  BatteryInfo,
  CarrierComponent,
  ChargeControlState,
  Client,
  CpuInfo,
  DataUsage,
  DeviceInfo,
  DnsConfig,
  DnsDohStatus,
  DnsDohTestResult,
  SystemTimezone,
  SystemTimezoneUpdate,
  DnsDohUpdate,
  HomeData,
  KillBloatResult,
  LanConfig,
  LoggerStatus,
  MemInfo,
  ModemCapabilities,
  ProcessListResult,
  SignalInfo,
  SimInfo,
  SmsMessage,
  SmsCapabilities,
  SpeedInfo,
  ThermalAll,
  ThermalInfo,
  TtlStatus,
  UsagePeriod,
  UsbLanState,
  UsbMode,
  UsbStatus,
  UplinkSeen,
  UplinkStatus,
  UplinkUpdate,
  Wan6Info,
  WanInfo,
  WifiAll,
  WifiBlocklist,
  SystemLogs,
} from '../types'

// ── EARFCN / NR-ARFCN to frequency ──────────────────────────────────────────

const LTE_BANDS: Record<number, { fdl_low: number; noffs_dl: number }> = {
  1: { fdl_low: 2110, noffs_dl: 0 },
  2: { fdl_low: 1930, noffs_dl: 600 },
  3: { fdl_low: 1805, noffs_dl: 1200 },
  4: { fdl_low: 2110, noffs_dl: 1950 },
  5: { fdl_low: 869, noffs_dl: 2400 },
  7: { fdl_low: 2620, noffs_dl: 2750 },
  8: { fdl_low: 925, noffs_dl: 3450 },
  12: { fdl_low: 729, noffs_dl: 5010 },
  13: { fdl_low: 746, noffs_dl: 5180 },
  14: { fdl_low: 758, noffs_dl: 5280 },
  17: { fdl_low: 734, noffs_dl: 5730 },
  18: { fdl_low: 860, noffs_dl: 5850 },
  19: { fdl_low: 875, noffs_dl: 6000 },
  20: { fdl_low: 791, noffs_dl: 6150 },
  25: { fdl_low: 1930, noffs_dl: 8040 },
  26: { fdl_low: 859, noffs_dl: 8690 },
  28: { fdl_low: 758, noffs_dl: 9210 },
  29: { fdl_low: 717, noffs_dl: 9660 },
  30: { fdl_low: 2350, noffs_dl: 9770 },
  32: { fdl_low: 1452, noffs_dl: 9920 },
  34: { fdl_low: 2010, noffs_dl: 36200 },
  38: { fdl_low: 2570, noffs_dl: 37750 },
  39: { fdl_low: 1880, noffs_dl: 38250 },
  40: { fdl_low: 2300, noffs_dl: 38650 },
  41: { fdl_low: 2496, noffs_dl: 39650 },
  42: { fdl_low: 3400, noffs_dl: 41590 },
  43: { fdl_low: 3600, noffs_dl: 43590 },
  48: { fdl_low: 3550, noffs_dl: 55240 },
  66: { fdl_low: 2110, noffs_dl: 66436 },
  71: { fdl_low: 617, noffs_dl: 68586 },
}

// Some B31 LTE reports truncate extended DL channels to 16 bits. Recover
// the missing high bit only if the result belongs to the reported band.
// Keep the original channel for matching lteca and all cell-lock requests.
function lteFrequency(earfcn: number, bandNum: number) {
  const band = LTE_BANDS[bandNum]
  if (!band || !Number.isInteger(earfcn) || earfcn <= 0) return {}
  const last = bandNum === 66 ? 67335 : bandNum === 71 ? 68935 : 65535
  const truncated = band.noffs_dl >= 65536 && earfcn < 65536
  const channel = truncated ? earfcn + 65536 : earfcn
  if (channel < band.noffs_dl || channel > last) return {}
  return { freq: band.fdl_low + 0.1 * (channel - band.noffs_dl), freqInferred: truncated }
}

function nrarfcnToFreq(arfcn: number): number | undefined {
  if (arfcn <= 599999) return 0.005 * arfcn
  if (arfcn <= 2016666) return 3000 + 0.015 * (arfcn - 600000)
  if (arfcn <= 3279165) return 24250 + 0.06 * (arfcn - 2016667)
  return undefined
}

// ── Parse helpers ─────────────────────────────────────────────────────────────

function parseNum(v: unknown): number | undefined {
  if (typeof v === 'number') return v
  if (typeof v === 'string') {
    const t = v.trim()
    if (!t || t === '--' || t === 'N/A') return undefined
    const n = parseFloat(t)
    return isNaN(n) ? undefined : n
  }
  return undefined
}

function formatCellId(id?: number | string | null): string | undefined {
  if (id == null) return undefined
  const num = typeof id === 'string' ? parseInt(id, 10) : id
  if (isNaN(num) || num <= 0) return undefined
  const nodeId = num >>> 8
  const sectorId = num & 0xff
  return `${nodeId.toString(16).toUpperCase()}|${sectorId.toString(16).toUpperCase()}`
}

/** Parse lteca entries, returning SCCs only (excluding PCC by PCI+EARFCN match). */
function parseLteCa(ltecaStr: string, pccPci?: number, pccEarfcn?: number) {
  const sccs: { pci: string; band: string; earfcn: string; bw: string }[] = []
  let pccFound = false
  for (const seg of ltecaStr.split(';')) {
    if (!seg.trim()) continue
    const p = seg.split(',')
    if (p.length < 5) continue
    const entryPci = parseInt(p[0]) || 0
    const entryEarfcn = parseInt(p[3]) || 0
    if (!pccFound && entryPci === pccPci && entryEarfcn === pccEarfcn) {
      pccFound = true
      continue
    }
    sccs.push({ pci: p[0], band: p[1], earfcn: p[3], bw: p[4] })
  }
  return sccs
}

/** Extract PCC bandwidth from lteca string. */
function extractPccBw(ltecaStr: string | undefined, pccPci?: number, pccEarfcn?: number): string | undefined {
  if (!ltecaStr) return undefined
  for (const seg of ltecaStr.split(';')) {
    if (!seg.trim()) continue
    const p = seg.split(',')
    if (p.length < 5) continue
    if ((parseInt(p[0]) || 0) === pccPci && (parseInt(p[3]) || 0) === pccEarfcn) return p[4]
  }
  return undefined
}

/** Parse ltecasig / nrcasig: "rsrp,rsrq,sinr,rssi,ul_configured,active;..." */
function parseCaSig(sigStr: string) {
  const sigs: { rsrp?: number; rsrq?: number; sinr?: number; rssi?: number; ul_configured?: boolean; active?: boolean }[] = []
  for (const seg of sigStr.split(';')) {
    if (!seg.trim()) continue
    const p = seg.split(',')
    if (p.length < 4) continue
    sigs.push({
      rsrp: parseNum(p[0]),
      rsrq: parseNum(p[1]),
      sinr: parseNum(p[2]),
      rssi: parseNum(p[3]),
      ul_configured: p.length > 4 ? p[4].trim() === '1' : undefined,
      active: p.length > 5 ? p[5].trim() === '2' : undefined,
    })
  }
  return sigs
}

// ── Mappers ───────────────────────────────────────────────────────────────────

export function mapSignal(d: Record<string, unknown>): SignalInfo {
  const pccPci = d.lte_pci as number | undefined
  const pccEarfcn = d.wan_active_channel as number | undefined
  const pccBandStr = (d.wan_active_band as string) ?? ''
  const pccBandNum = parseInt(pccBandStr.replace(/\D/g, '')) || 0
  const pccBw = extractPccBw(d.lteca as string | undefined, pccPci, pccEarfcn)
  const snr = d.lte_snr as string | undefined

  // Build LTE PCC — skip ghost carriers (e.g. in 5G SA mode)
  const lteCarriers: CarrierComponent[] = []
  const validRsrp = (raw: unknown) => {
    const n = parseNum(raw)
    return n != null && n >= -160 && n <= -20 ? n : undefined
  }
  const lteRsrp = validRsrp(d.lte_rsrp)
  const lteHasValidData =
    pccBandStr && pccBandStr !== '0' && pccBandStr !== 'B' && pccBandStr !== 'B0' && pccEarfcn != null && pccEarfcn > 0

  if (lteRsrp != null && lteHasValidData) {
    lteCarriers.push({
      label: 'PCC',
      band: pccBandNum ? `B${pccBandNum}` : pccBandStr,
      pci: pccPci ?? 0,
      earfcn: pccEarfcn,
      bandwidth: pccBw ? `${pccBw} MHz` : '—',
      ...lteFrequency(pccEarfcn, pccBandNum),
      rsrp: lteRsrp,
      rsrq: parseNum(d.lte_rsrq),
      sinr: parseNum(snr),
      rssi: parseNum(d.lte_rssi),
      ul_configured: true,
      active: true,
    })

    const ltecaStr = (d.lteca as string) ?? ''
    const ltecasigStr = (d.ltecasig as string) ?? ''
    const ltecaEntries = parseLteCa(ltecaStr, pccPci, pccEarfcn)
    const ltecaSigs = parseCaSig(ltecasigStr)

    for (let i = 0; i < ltecaEntries.length; i++) {
      const e = ltecaEntries[i]
      const sig = i < ltecaSigs.length ? ltecaSigs[i] : undefined
      const bandNum = parseInt(e.band) || 0
      lteCarriers.push({
        label: `SCC${i}`,
        band: `B${e.band}`,
        pci: parseInt(e.pci) || 0,
        earfcn: parseInt(e.earfcn) || 0,
        bandwidth: `${e.bw} MHz`,
        ...lteFrequency(parseInt(e.earfcn) || 0, bandNum),
        rsrp: sig?.rsrp === 0 ? undefined : sig?.rsrp,
        rsrq: sig?.rsrq === 0 ? undefined : sig?.rsrq,
        sinr: sig?.sinr,
        rssi: sig?.rssi === 0 ? undefined : sig?.rssi,
        ul_configured: sig?.ul_configured,
        active: sig?.active,
      })
    }
  }

  // Build NR primary — skip ghost carriers (no valid band or ARFCN, e.g. 4G-only)
  const nrCarriers: CarrierComponent[] = []
  const nrRsrp = validRsrp(d.nr5g_rsrp)
  const nrBand = (d.nr5g_action_band as string) ?? ''
  const nrArfcn = (d.nr5g_action_channel as number) ?? 0
  const nrHasValidData = nrBand && nrBand !== '0' && nrBand !== 'n' && nrBand !== 'n0' && nrArfcn > 0
  if (nrRsrp != null && nrHasValidData) {
    const nrBwRaw = (d.nr5g_bandwidth as string) ?? ''
    nrCarriers.push({
      label: 'PCC',
      band: nrBand.startsWith('n') ? nrBand : `n${nrBand}`,
      pci: (d.nr5g_pci as number) ?? 0,
      earfcn: nrArfcn,
      bandwidth: nrBwRaw ? `${nrBwRaw} MHz` : '—',
      freq: nrArfcn ? nrarfcnToFreq(nrArfcn) : undefined,
      rsrp: nrRsrp,
      rsrq: parseNum(d.nr5g_rsrq),
      sinr: parseNum(d.nr5g_snr),
      rssi: parseNum(d.nr5g_rssi),
      ul_configured: true,
      active: true,
    })

    // nrca SCCs — format: index,pci,?,band,arfcn,bw,...,rsrp,rsrq,sinr,rssi
    const nrcaStr = (d.nrca as string) ?? ''
    const nrPccPci = d.nr5g_pci as number | undefined
    const nrPccArfcn = nrArfcn
    for (const seg of nrcaStr.split(';')) {
      if (!seg.trim()) continue
      const parts = seg.split(',')
      if (parts.length < 6) continue
      const sPci = parseInt(parts[1]) || 0
      const sArfcn = parseInt(parts[4]) || 0
      if (sPci === nrPccPci && sArfcn === nrPccArfcn) continue
      const sBand = parseInt(parts[3]) || 0
      const sBw = parts[5]
      nrCarriers.push({
        label: `SCC${nrCarriers.length - 1}`,
        band: `n${sBand}`,
        pci: sPci,
        earfcn: sArfcn,
        bandwidth: `${sBw} MHz`,
        freq: sArfcn ? nrarfcnToFreq(sArfcn) : undefined,
        rsrp: parts.length >= 8 ? parseNum(parts[7]) : undefined,
        rsrq: parts.length >= 9 ? parseNum(parts[8]) : undefined,
        sinr: parts.length >= 10 ? parseNum(parts[9]) : undefined,
        rssi: parts.length >= 11 ? parseNum(parts[10]) : undefined,
        ul_configured: parts.length > 0 ? parts[0].trim() === '1' : undefined,
        active: parts.length > 2 ? parts[2].trim() === '2' : undefined,
      })
    }
  }

  // Parse current band locks from device
  let lte_band_lock: number[] | undefined
  const lteLockStr = d.lte_band_lock as string | undefined
  if (lteLockStr && lteLockStr !== '0') {
    try {
      const mask = BigInt(lteLockStr)
      const bands: number[] = []
      for (let b = 1; b <= 71; b++) {
        if ((mask >> BigInt(b - 1)) & BigInt(1)) bands.push(b)
      }
      if (bands.length > 0) lte_band_lock = bands
    } catch {
      /* ignore parse errors */
    }
  }

  let nr_band_lock: number[] | undefined
  const nrSaStr = (d.nr5g_sa_band_lock as string) ?? ''
  const nrNsaStr = (d.nr5g_nsa_band_lock as string) ?? ''
  const nrLockStr = nrSaStr || nrNsaStr
  if (nrLockStr) {
    const bands = nrLockStr
      .split(',')
      .map((s) => parseInt(s.trim()))
      .filter((n) => n > 0)
    if (bands.length > 0) nr_band_lock = bands
  }

  const raw = typeof d.network_type === 'string' ? d.network_type : ''
  const netType = /^(LTE-NSA|NSA|ENDC)$/i.test(raw) && nrRsrp == null && lteRsrp != null ? 'LTE' : raw
  const is4g = netType === '4G' || netType === 'LTE' || netType === 'NSA' || netType === 'ENDC'
  const rawCellId = is4g && d.cell_id ? d.cell_id : d.nr5g_cell_id || d.cell_id

  const info: SignalInfo = {
    service: typeof d.service === 'string' ? d.service : undefined,
    sim_status: typeof d.sim_status === 'string' ? d.sim_status : undefined,
    mobile_link: typeof d.mobile_link === 'string' ? d.mobile_link : undefined,
    apn_state: typeof d.apn_state === 'string' ? d.apn_state : undefined,
    type: netType || undefined,
    carrier: (d.network_provider_fullname || d.network_provider) as string | undefined,
    signal_bars: d.signalbar ? parseInt(d.signalbar as string) : undefined,
    cell_id: formatCellId(rawCellId as number | string | undefined),
    lte_carriers: lteCarriers,
    nr_carriers: nrCarriers,
    net_select: d.net_select as string | undefined,
    lte_band_lock,
    nr_band_lock,
    raw_lte_band_lock: String(d.lte_band_lock ?? ''),
    raw_nr_band_lock: `SA=${String(d.nr5g_sa_band_lock ?? '')} NSA=${String(d.nr5g_nsa_band_lock ?? '')}`,
    rsrp: lteRsrp ?? nrRsrp,
    band: pccBandStr,
  }
  // Without a SIM or registered service, the modem may still camp on an emergency cell;
  // that level is not a usable signal, so none is shown.
  const absent = d.sim_absent === true || info.service === 'absent'
  if (!absent && !['pin', 'puk', 'limited', 'search'].includes(info.service ?? '')) return info
  return {
    ...info,
    type: undefined,
    carrier: undefined,
    signal_bars: 0,
    cell_id: undefined,
    lte_carriers: [],
    nr_carriers: [],
    rsrp: undefined,
    band: undefined,
    no_sim: absent,
  }
}

function finiteNum(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined
}

function mapBattery(d: Record<string, unknown>): BatteryInfo {
  const voltageUv = finiteNum(d.voltage_uv)
  const tempTenths = finiteNum(d.temperature)
  const currentUa = finiteNum(d.current_ua)
  return {
    percent: d.capacity as number,
    charging: d.status === 'Charging',
    status: typeof d.status === 'string' ? d.status : undefined,
    voltage_mv: voltageUv != null ? Math.round(voltageUv / 1000) : undefined,
    temperature_c: tempTenths != null ? tempTenths / 10 : undefined,
    current_ma: currentUa != null ? Math.round(currentUa / 1000) : undefined,
  }
}

/**
 * Map the agent's `SpeedSnapshot` (agent/src/system.rs) — sysfs rmnet counters
 * sampled once a second into a rolling window. Rates are bytes/sec.
 */
function mapSpeed(d: Record<string, unknown>): SpeedInfo {
  return {
    rx_bps: (d.rx_speed as number) || 0,
    tx_bps: (d.tx_speed as number) || 0,
    max_rx_bps: (d.max_rx_speed as number) || 0,
    max_tx_bps: (d.max_tx_speed as number) || 0,
  }
}

function mapDevice(d: Record<string, unknown>): DeviceInfo {
  const kernel = d.kernel as string | undefined
  const ver = kernel?.match(/Linux version (\S+)/)?.[1]
  return {
    model: 'ZTE U60 Pro',
    firmware: ver,
    uptime_secs: d.uptime_secs as number | undefined,
    load_avg: d.load_avg as number[] | undefined,
  }
}

function mapWan(d: Record<string, unknown>): WanInfo {
  const addrs = d['ipv4-address'] as Array<{ address: string }> | undefined
  const v6addrs = d['ipv6-address'] as Array<{ address: string }> | undefined
  const routes = d.route as Array<{ nexthop: string }> | undefined
  return {
    connected: d.up as boolean,
    ipv4: addrs?.[0]?.address,
    ipv6: v6addrs?.[0]?.address,
    gateway: routes?.[0]?.nexthop,
    dns: d['dns-server'] as string[] | undefined,
    apn: d.proto as string | undefined,
  }
}

function mapWan6(d: Record<string, unknown>): Wan6Info {
  const v6addrs = d['ipv6-address'] as Array<{ address: string; mask?: number }> | undefined
  const v6prefix = d['ipv6-prefix'] as Array<{ address: string; mask?: number }> | undefined
  return {
    connected: d.up as boolean,
    ipv6: v6addrs?.[0]?.address,
    prefix: v6prefix?.[0] ? `${v6prefix[0].address}/${v6prefix[0].mask}` : undefined,
    dns: d['dns-server'] as string[] | undefined,
  }
}

function mapClients(d: Record<string, unknown>): Client[] {
  const clients = d.clients as Array<Record<string, unknown>> | undefined
  if (clients) {
    return clients.map((c) => ({
      mac: c.mac as string,
      ip: c.ip as string | undefined,
      hostname: c.hostname as string | undefined,
      medium: c.medium as Client['medium'],
      medium_detail: c.medium_detail as Client['medium_detail'],
      interface: c.interface as string | undefined,
      wifi_band: c.wifi_band as string | undefined,
      signal_dbm: c.signal_dbm as number | undefined,
      tx_bitrate_mbps: c.tx_bitrate_mbps as number | undefined,
      rx_bitrate_mbps: c.rx_bitrate_mbps as number | undefined,
      expected_throughput_mbps: c.expected_throughput_mbps as number | undefined,
      connected_secs: c.connected_secs as number | undefined,
      wired_link_mbps: c.wired_link_mbps as number | undefined,
    }))
  }
  const leases = d.dhcp_leases as Array<{ macaddr: string; ipaddr: string; hostname: string }> | undefined
  if (!leases) return []
  return leases.map((l) => ({ mac: l.macaddr, ip: l.ipaddr, hostname: l.hostname }))
}

function mapCpu(d: Record<string, unknown>): CpuInfo {
  return { overall: d.overall as number, cores: d.cores as number[] }
}

function mapMemory(d: Record<string, unknown>): MemInfo {
  return {
    total_kb: d.total_kb as number,
    used_kb: d.used_kb as number,
    free_kb: d.free_kb as number,
    usage_pct: d.usage_pct as number,
  }
}

function mapWifi(d: Record<string, unknown>): WifiAll {
  const parseBoolLike = (value: unknown, fallback: boolean): boolean => {
    if (typeof value === 'boolean') return value
    if (typeof value === 'number') return value !== 0
    if (typeof value === 'string') {
      const normalized = value.trim().toLowerCase()
      if (['1', 'true', 'on', 'yes', 'enabled'].includes(normalized)) return true
      if (['0', 'false', 'off', 'no', 'disabled'].includes(normalized)) return false
    }
    return fallback
  }
  const parseChannelNumber = (value: unknown): number | undefined => {
    const raw = String(value ?? '')
    const n = parseInt(raw, 10)
    return Number.isFinite(n) ? n : undefined
  }
  const masterSupported = parseBoolLike(d.wifi_onoff_supported, Object.prototype.hasOwnProperty.call(d, 'wifi_onoff'))
  const masterEnabled = parseBoolLike(d.wifi_onoff, true)
  const wifi6Supported = parseBoolLike(d.wifi6_supported, Object.prototype.hasOwnProperty.call(d, 'wifi6_switch'))
  const wifi6Enabled = wifi6Supported ? parseBoolLike(d.wifi6_switch, false) : undefined
  const configuredChannel2g = String(d.channel_2g ?? 'auto') || 'auto'
  const configuredChannel5g = String(d.channel_5g ?? 'auto') || 'auto'
  const actualChannel2g = parseChannelNumber(d.actual_channel_2g)
  const actualChannel5g = parseChannelNumber(d.actual_channel_5g)
  const actualBw2g = d.actual_bw_2g as string | undefined
  const actualBw5g = d.actual_bw_5g as string | undefined
  return {
    band_2g: {
      ssid: d.ssid_2g as string | undefined,
      enabled: d.radio2_disabled !== '1',
      channel: actualChannel2g,
      bandwidth: actualBw2g,
      configuredChannel: configuredChannel2g === '0' ? 'auto' : configuredChannel2g,
      configuredBandwidth: d.htmode_2g as string | undefined,
      bandwidthOptions: d.bandwidth_options_2g as string[] | undefined,
      supportedStandards: d.supported_standards_2g as string | undefined,
      actualChannel: actualChannel2g,
      actualBandwidth: actualBw2g,
      password: (d.key_2g as string) || (d.has_key_2g ? '••••••••' : undefined),
      security: d.encryption_2g as string | undefined,
      hidden: d.hidden_2g === '1',
      clients: d.clients_2g as number | undefined,
    },
    band_5g: {
      ssid: d.ssid_5g as string | undefined,
      enabled: d.radio5_disabled !== '1',
      channel: actualChannel5g,
      bandwidth: actualBw5g,
      configuredChannel: configuredChannel5g === '0' ? 'auto' : configuredChannel5g,
      configuredBandwidth: d.htmode_5g as string | undefined,
      bandwidthOptions: d.bandwidth_options_5g as string[] | undefined,
      supportedStandards: d.supported_standards_5g as string | undefined,
      actualChannel: actualChannel5g,
      actualBandwidth: actualBw5g,
      password: (d.key_5g as string) || (d.has_key_5g ? '••••••••' : undefined),
      security: d.encryption_5g as string | undefined,
      hidden: d.hidden_5g === '1',
      clients: d.clients_5g as number | undefined,
    },
    guest_ssid: d.guest_ssid as string | undefined,
    master_supported: masterSupported,
    master_enabled: masterEnabled,
    wifi6_supported: wifi6Supported,
    wifi6_enabled: wifi6Enabled,
    wifi7_supported: parseBoolLike(d.wifi7_supported, false),
  }
}

function mapDns(d: Record<string, unknown>): DnsConfig {
  return {
    primary: (d.prefer_dns_manual as string) || '',
    secondary: (d.standby_dns_manual as string) || '',
    ipv6_primary: d.ipv6_wan_prefer_dns_manual as string | undefined,
    ipv6_secondary: d.ipv6_wan_standby_dns_manual as string | undefined,
  }
}

function mapLan(d: Record<string, unknown>): LanConfig {
  return {
    ipaddr: (d.ipaddr as string) || '',
    netmask: (d.netmask as string) || '',
    dhcp_enabled: d.dhcp_enabled === true,
    dhcp_start: (d.dhcp_start as string) || '',
    dhcp_end: (d.dhcp_end as string) || '',
    lease_seconds: Number(d.lease_seconds) || 0,
  }
}

function mapSim(d: Record<string, unknown>): SimInfo {
  return {
    iccid: d.sim_iccid as string | undefined,
    imsi: d.sim_imsi as string | undefined,
    state: d.sim_states as string | undefined,
    mcc: d.mdm_mcc as string | undefined,
    mnc: d.mdm_mnc as string | undefined,
  }
}

function mapDataUsage(d: Record<string, unknown>): DataUsage {
  const p = (v: Record<string, unknown>): UsagePeriod => ({
    rx_bytes: Number(v.rx_bytes ?? 0),
    tx_bytes: Number(v.tx_bytes ?? 0),
    time_secs: Number(v.time_secs ?? 0),
  })
  const cycle = d.cycle as Record<string, unknown> | undefined
  const sincePowerOn = d.since_power_on as Record<string, unknown> | undefined
  return {
    day: p(d.day as Record<string, unknown>),
    month: p(d.month as Record<string, unknown>),
    cycle: cycle ? p(cycle) : undefined,
    since_power_on: sincePowerOn ? p(sincePowerOn) : undefined,
    total: p(d.total as Record<string, unknown>),
    reset_day: d.reset_day != null ? Number(d.reset_day) : undefined,
    reset_enabled: d.reset_enabled === true || Number(d.reset_enabled) === 1,
    clear_date_record: d.clear_date_record as string | undefined,
    next_clear_date: d.next_clear_date as string | undefined,
  }
}

/**
 * Map the raw `zte_libwms_get_sms_data` response. The firmware returns
 * `{messages: [{id, number, content, date, tag, mem_store}, ...]}`; UCS-2
 * hex-encoded content/numbers are decoded.
 */
function mapSmsList(d: unknown): SmsMessage[] {
  const raw: Record<string, unknown>[] = Array.isArray(d)
    ? (d as Record<string, unknown>[])
    : isObj(d) && Array.isArray(d.messages)
      ? (d.messages as Record<string, unknown>[])
      : []
  return raw.map((m) => {
    const number = String(m.number ?? '')
    const content = String(m.content ?? '')
    const encodeType = typeof m.encode_type === 'string' ? m.encode_type : undefined
    return {
      id: Number(m.id ?? 0),
      number: isUcs2PhoneHex(number) ? decodeUcs2Hex(number) : number,
      content: shouldDecodeUcs2Content(content, encodeType) ? decodeUcs2Hex(content) : content,
      date: m.date != null ? String(m.date) : undefined,
      tag: Number(m.tag ?? 0),
      mem_store: m.mem_store != null ? Number(m.mem_store) : undefined,
    }
  })
}

function isUcs2PhoneHex(s: string): boolean {
  if (s.length < 4 || s.length % 4 !== 0 || !/^[0-9A-Fa-f]+$/.test(s)) {
    return false
  }
  // Pure-digit UCS-2 encoded numbers ("10086" -> "00310030003000380036") AND
  // pure-digit UCS-2 alphanumeric sender IDs ("Test" -> "0054006500730074",
  // "Visa" -> "0056006900730061", "UPS" -> "005500500053") consist solely of
  // decimal digits when every character's ASCII hex code is 0x0020-0x007E with
  // no A-F digits. Detect them explicitly by requiring >= 2 code units and every
  // 4-hex unit to be printable ASCII (0x0020-0x007E), while keeping plain numbers
  // ("10086", "9558", "+61412345678", "003161234567", "0041") untouched.
  if (/^[0-9]+$/.test(s)) {
    if (s.length < 8) return false
    for (let i = 0; i < s.length; i += 4) {
      const unit = parseInt(s.substring(i, i + 4), 16)
      if (unit < 0x20 || unit > 0x7e) return false
    }
    return true
  }
  return isUcs2Hex(s, true)
}

function shouldDecodeUcs2Content(s: string, encodeType?: string): boolean {
  // ZTE WMS stores and returns GSM7_default messages as UCS-2/UTF-16BE hex too
  // (matching sms.rs sending encode_type="GSM7_default" with UTF-16BE hex body),
  // so never short-circuit GSM7 to plain text. Only treat explicit UNICODE/UCS2
  // as an extra positive hint when the string is valid UTF-16BE hex.
  if (encodeType) {
    const upper = encodeType.toUpperCase()
    if (upper.includes('UNICODE') || upper.includes('UCS2')) {
      return isValidUtf16BeHex(s)
    }
  }
  return isUcs2Hex(s, false)
}

function isValidUtf16BeHex(s: string): boolean {
  if (s.length === 0 || s.length % 4 !== 0 || !/^[0-9A-Fa-f]+$/.test(s)) {
    return false
  }
  for (let i = 0; i < s.length; i += 4) {
    const unit = parseInt(s.substring(i, i + 4), 16)
    if ((unit < 0x20 && unit !== 0x09 && unit !== 0x0a && unit !== 0x0d) || (unit >= 0x7f && unit <= 0x9f) || unit >= 0xfffe) {
      return false
    }
    if (unit >= 0xd800 && unit <= 0xdbff) {
      if (i + 4 >= s.length) return false
      const low = parseInt(s.substring(i + 4, i + 8), 16)
      if (low < 0xdc00 || low > 0xdfff) return false
      i += 4
      continue
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false
    }
  }
  return true
}

function isUcs2Hex(s: string, requireZeroByteForShort: boolean): boolean {
  if (!isValidUtf16BeHex(s)) {
    return false
  }
  // Inspect code units without rejecting legitimate Unicode symbols (e.g. ℃, €, →, ①, ★, ✓).
  let hasAsciiBe = false
  for (let i = 0; i < s.length; i += 4) {
    const unit = parseInt(s.substring(i, i + 4), 16)
    // Reject Private Use Area (U+E000..U+F8FF) which often arises from random hex noise
    if (unit >= 0xe000 && unit <= 0xf8ff) {
      return false
    }
    if (unit >= 0x20 && unit <= 0x7e) {
      hasAsciiBe = true
    } else if (unit >= 0xd800 && unit <= 0xdbff) {
      i += 4
    }
  }
  // Pure decimal strings without 00XX ASCII units ("1234", "9558", "20261209") are OTPs/dates/numbers.
  if (/^[0-9]+$/.test(s) && !hasAsciiBe) {
    return false
  }
  // Short 4- or 8-char pure hex-letter words without 00XX ASCII units ("CAFE", "FACE", "BEEF", "CAFEBABE"):
  // - 1–2 char pure [A-Fa-f] words are English hex words, not rare Hangul syllables.
  // - For sender numbers, require at least one 00XX ASCII unit on <=8-char strings.
  if (s.length <= 8 && /^[A-Fa-f]+$/.test(s)) {
    return false
  }
  if (requireZeroByteForShort && s.length <= 8 && !hasAsciiBe) {
    return false
  }
  return true
}

function decodeUcs2Hex(hex: string): string {
  try {
    const units: number[] = []
    for (let i = 0; i < hex.length; i += 4) {
      units.push(parseInt(hex.substring(i, i + 4), 16))
    }
    return String.fromCharCode(...units)
  } catch {
    return hex
  }
}

function mapThermal(d: Record<string, unknown>): ThermalInfo {
  return { cpu_temp_c: d.cpuss_temp as number | undefined }
}

function mapBatteryBspInfo(d: Record<string, unknown>): BatteryBspInfo {
  return {
    available: d.available === true,
    online: typeof d.online === 'boolean' ? d.online : null,
    low_power: typeof d.low_power === 'boolean' ? d.low_power : null,
    using_hw_fg_chip: typeof d.using_hw_fg_chip === 'boolean' ? d.using_hw_fg_chip : null,
    time_to_full_mins: typeof d.time_to_full_mins === 'number' ? d.time_to_full_mins : null,
    time_to_empty_mins: typeof d.time_to_empty_mins === 'number' ? d.time_to_empty_mins : null,
  }
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/** Map the /api/dashboard batch response into the Home screen shape. */
function mapHome(d: Record<string, unknown>): HomeData {
  return {
    signal: isObj(d.signal) && Object.keys(d.signal).length > 0 ? mapSignal(d.signal) : null,
    battery: isObj(d.battery) && Object.keys(d.battery).length > 0 ? mapBattery(d.battery) : null,
    speed: isObj(d.speed) ? mapSpeed(d.speed) : null,
    device: isObj(d.device) ? mapDevice(d.device) : null,
    wan: isObj(d.wan) && Object.keys(d.wan).length > 0 ? mapWan(d.wan) : null,
    wan6: isObj(d.wan6) && Object.keys(d.wan6).length > 0 ? mapWan6(d.wan6) : null,
    cpu: isObj(d.cpu) ? mapCpu(d.cpu) : null,
    memory: isObj(d.memory) ? mapMemory(d.memory) : null,
    usage: isObj(d.data_usage) && !('error' in d.data_usage) ? mapDataUsage(d.data_usage) : null,
    thermal: isObj(d.thermal) ? mapThermal(d.thermal) : null,
    sources: isObj(d.sources) ? d.sources as unknown as HomeData['sources'] : {},
    charge_control_error: typeof d.charge_control_error === 'string' ? d.charge_control_error : null,
  }
}

// ── API surface ───────────────────────────────────────────────────────────────

export const api = {
  adminServices: () => get('/api/admin/services').then(parseAdminServices),
  adminServiceSet: (body: AdminServiceUpdate) => req('PUT', '/api/admin/services', body).then(parseAdminServices),
  firmwareLock: () => get('/api/firmware/lock').then(d => d as unknown as FirmwareLock),
  firmwareLockSet: (body: { revision: number; enabled: boolean }) => put('/api/firmware/lock', body).then(d => d as unknown as FirmwareLock),
  screenSettings: () => get('/api/screen/settings').then(d => d as unknown as DevUISettings),
  screenSettingsSet: (body: Omit<DevUISettings, 'revision'> & { expected_revision: number }) => req('PUT', '/api/screen/settings', body).then(d => d as unknown as DevUISettings),
  screenLanguageSet: (language: 'zh' | 'en') => req('PUT', '/api/screen/language', { language }).then(d => d as unknown as DevUISettings),
  screenLock: () => get('/api/screen/lock').then(d => d as unknown as DevUILockStatus),
  screenLockSet: (body: DevUILockUpdate) => req('PUT', '/api/screen/lock', body).then(d => d as unknown as DevUILockStatus),
  screenLockState: (action: 'lock' | 'unlock') => post('/api/screen/lock/state', { action }).then(d => d as unknown as DevUILockStatus),
  screen: () => get('/api/screen').then(d => d as unknown as ScreenStatus),
  screenOpen: () => req('POST', '/api/screen', {}),
  screenClose: () => req('DELETE', '/api/screen'),
  // The active backend; a switch rebuilds both policies and can take up to ~2 minutes.
  proxy: () => get('/api/proxy').then(d => d as unknown as ProxyStatus),
  proxySet: (body: ProxySwitch) => req('PUT', '/api/proxy', body, undefined, 180_000).then(d => d as unknown as ProxyStatus),
  tailscale: () => get('/api/tailscale').then(d => d as unknown as TailscaleStatus),
  tailscaleSet: (body: TailscaleUpdate) => req('PUT', '/api/tailscale', body, undefined, 120_000).then(d => d as unknown as TailscaleStatus),
  wireguard: () => get('/api/wireguard').then(d => d as unknown as WireGuardStatus),
  wireguardSet: (body: WireGuardUpdate) => req('PUT', '/api/wireguard', body, undefined, 120_000).then(d => d as unknown as WireGuardStatus),
  // Clash — downloads and core restarts can take a while
  clash: () => get('/api/clash').then(d => d as unknown as ClashStatus),
  clashSet: (body: ClashUpdate) => req('PUT', '/api/clash', body, undefined, 180_000).then(d => d as unknown as ClashStatus),
  clashRefresh: (id: number) => req('POST', '/api/clash/subscription/refresh', { id }, undefined, 120_000).then(d => d as unknown as ClashStatus),
  clashProxies: () => get('/api/clash/proxies').then(d => d as unknown as ClashProxies),
  clashSelect: (group: string, name: string) => req('PUT', '/api/clash/proxies', { group, name }).then(d => d as unknown as ClashProxies),
  clashDelay: (name: string, group = false) => req('POST', '/api/clash/delay', { name, group }, undefined, 30_000).then(d => d as unknown as Record<string, number>),
  clashConnections: () => get('/api/clash/connections').then(d => d as unknown as ClashConnections),
  clashCloseConnections: () => req('DELETE', '/api/clash/connections'),
  clashLogs: () => get('/api/clash/logs').then(d => d as unknown as { lines: string[] }),
  // The run itself takes up to ~40 s in the background; the POST answers at once.
  clashDiagnostics: () => get('/api/clash/diagnostics').then(d => d as unknown as ClashDiagnostics),
  clashDiagnose: () => req('POST', '/api/clash/diagnostics', undefined, undefined, 10_000).then(d => d as unknown as ClashDiagnostics),
  // Cloudflare IP optimization: a run takes about a minute in the background; the POST answers at once.
  clashCfOpt: () => get('/api/clash/cfopt').then(d => d as unknown as ClashCfOpt),
  clashCfOptSet: (body: ClashCfOptUpdate) => req('PUT', '/api/clash/cfopt', body, undefined, 90_000).then(d => d as unknown as ClashCfOpt),
  clashCfOptRun: () => req('POST', '/api/clash/cfopt/run', undefined, undefined, 10_000).then(d => d as unknown as ClashCfOpt),
  // Core and geo data updates: each action answers at once and runs as a job that
  // clashCore() reports; an upload streams the file (up to 64 MiB), then installs as one.
  // eSIM on a removable eUICC: each action answers at once and runs as a job that esim() reports.
  esim: () => get('/api/esim').then(d => d as unknown as EsimStatus),
  esimAction: (body: EsimAction) => req('POST', '/api/esim', body).then(d => d as unknown as EsimStatus),
  esimDelete: (iccid: string) =>
    req('POST', '/api/esim/delete', { iccid }, { 'X-Confirm': 'true' }).then(d => d as unknown as EsimStatus),
  clashCore: () => get('/api/clash/core').then(d => d as unknown as ClashCore),
  clashCoreAction: (body: ClashCoreAction) => req('POST', '/api/clash/core', body).then(d => d as unknown as ClashCore),
  clashCoreUpload: (file: Blob, onProgress?: (sent: number, total: number) => void) =>
    upload('/api/clash/core/upload', file, onProgress, 600_000, { 'X-Confirm': 'true' }).then(d => d as unknown as ClashCore),
  // Home — single batched request
  home: () => get('/api/dashboard').then(mapHome),

  // Device
  device: () => get('/api/device').then(mapDevice),
  cpu: () => get('/api/cpu').then(mapCpu),
  memory: () => get('/api/memory').then(mapMemory),
  reboot: () => post('/api/device/reboot', undefined, { 'X-Confirm': 'true' }),
  shutdown: () => post('/api/device/shutdown', undefined, { 'X-Confirm': 'true' }),

  // Network
  clients: () => get('/api/network/clients').then(mapClients),
  dataUsageResetDaySet: (reset_day: number) => put('/api/data-usage/reset-day', { reset_day }).then(mapDataUsage),

  // Modem / SIM
  simInfo: () => get('/api/sim/info').then(mapSim),
  simImei: () => get('/api/sim/imei'),
  modemCapabilities: () => get('/api/modem/capabilities').then((d) => d as unknown as ModemCapabilities),
  networkModeSet: (net_select: string) => put('/api/modem/network-mode', { net_select }),

  // WiFi
  wifiStatus: () => get('/api/wifi/status').then(mapWifi),
  wifiSet: (body: Record<string, unknown>) => put('/api/wifi/settings', body),
  // Wi-Fi relay: saves answer at once and the agent applies them in the background; a scan
  // with the client running waits for its results (~5 s), else sweeps from the hotspot.
  uplink: () => get('/api/wifi/uplink').then(d => d as unknown as UplinkStatus),
  uplinkSave: (body: UplinkUpdate) => put('/api/wifi/uplink', body).then(d => d as unknown as UplinkStatus),
  uplinkLogin: (enabled: boolean) => req('POST', '/api/wifi/uplink/login', { enabled }).then(d => d as unknown as UplinkStatus),
  uplinkScan: () =>
    req('POST', '/api/wifi/uplink/scan', undefined, undefined, 60_000).then(d => (d as unknown as { networks: UplinkSeen[] }).networks ?? []),

  // Router
  dnsGet: () => get('/api/router/dns').then(mapDns),
  dnsSet: (body: Record<string, unknown>) => put('/api/router/dns', body),
  dnsDoh: () => get('/api/dns/doh').then((d) => d as unknown as DnsDohStatus),
  dnsDohSet: (body: DnsDohUpdate) =>
    req('PUT', '/api/dns/doh', body, undefined, 60_000).then((d) => d as unknown as DnsDohStatus),
  dnsDohTest: () =>
    req('POST', '/api/dns/doh/test', undefined, undefined, 20_000).then((d) => d as unknown as DnsDohTestResult),
  lanGet: () => get('/api/router/lan').then(mapLan),
  lanSet: (body: Record<string, unknown>) => put('/api/router/lan', body),

  // Thermal / charger / power
  thermalAll: () => get('/api/device/thermal/all').then((d) => d as unknown as ThermalAll),
  batteryInfoUbus: () => get('/api/device/battery-info').then(mapBatteryBspInfo),
  batteryDetail: () => get('/api/device/battery/detail').then((d) => d as unknown as BatteryDetail),
  chargerInfo: () => get('/api/device/charger'),
  chargeControl: () => get('/api/device/charge-control').then((d) => d as unknown as ChargeControlState),
  // The agent answers the PUT with the full updated state (device_ext.rs ends
  // in charge_control_get), so re-fetching it would be a wasted round trip.
  chargeControlSet: (body: Partial<ChargeControlState>) =>
    put('/api/device/charge-control', body).then((d) => d as unknown as ChargeControlState),

  // APN
  apnModeGet: () => get('/api/router/apn/mode'),
  autoSimSet: (enabled: boolean) => put('/api/router/apn/auto', { enabled }),
  apnModeSet: (body: Record<string, unknown>) => put('/api/router/apn/mode', body),
  apnProfiles: () => get('/api/router/apn/profiles'),
  apnAdd: (body: Record<string, unknown>) => post('/api/router/apn/profiles', body),
  apnDelete: (body: Record<string, unknown>) => post('/api/router/apn/profiles/delete', body),
  apnActivate: (body: Record<string, unknown>) => post('/api/router/apn/profiles/activate', body),

  // SMS: the agent owns translation to ZTE's legacy WMS payloads.
  smsCapabilities: () => get('/api/sms/capabilities').then((d) => d as unknown as SmsCapabilities),
  smsList: () => post('/api/sms/list', { page: 0, per_page: 500 }).then(mapSmsList),
  smsSend: (number: string, message: string) => post('/api/sms/send', { number, message }),
  smsDelete: (ids: number[]) => post('/api/sms/delete', { ids }),
  smsRead: (ids: number[]) => post('/api/sms/read', { ids }),

  // System
  top: () => get('/api/system/top').then((d) => d as unknown as ProcessListResult),
  systemTimezone: () => get('/api/system/timezone').then((d) => d as unknown as SystemTimezone),
  systemTimezoneSet: (body: SystemTimezoneUpdate) =>
    put('/api/system/timezone', body).then((d) => d as unknown as SystemTimezone),
  killBloat: () =>
    post('/api/system/kill-bloat', { all: true }, { 'X-Confirm': 'true' }).then(
      (d) => d as unknown as KillBloatResult,
    ),
  restartAgent: () => post('/api/system/restart-agent', {}),

  // USB
  usbMode: (mode: string, options?: { confirm_experimental?: boolean }) =>
    put('/api/usb/mode', { mode, ...(options ?? {}) }),
  usbDefaultMode: (mode: UsbMode, options?: { confirm_experimental?: boolean }) =>
    put('/api/usb/default', { mode, ...(options ?? {}) }),
  usbStatus: () => get('/api/usb/status').then((d) => d as unknown as UsbStatus),
  usbPowerbank: (on: boolean) => put('/api/usb/powerbank', { state: on ? 1 : 0 }),
  systemLogs: () => get('/api/system/logs').then((d) => d as unknown as SystemLogs),
  wifiBlocked: () => get('/api/wifi/blocked').then((d) => d as unknown as WifiBlocklist),
  wifiBlockSet: (mac: string, blocked: boolean, name?: string) =>
    // The firmware applies the list in the background; the agent waits up to 10 s for it.
    req('PUT', '/api/wifi/blocked', { mac, blocked, ...(name ? { name } : {}) }, undefined, 30_000).then((d) => d as unknown as WifiBlocklist),
  usbLan: () => get('/api/usb/lan').then((d) => d as unknown as UsbLanState),
  usbLanSet: (enabled: boolean) => put('/api/usb/lan', { enabled }).then((d) => d as unknown as UsbLanState),

  // TTL
  ttlStatus: () => get('/api/ttl/status').then((d) => d as unknown as TtlStatus),
  dropCaches: () => req('POST', '/api/system/drop-caches'),
  ttlSet: (ttl: number) => put('/api/ttl/set', { ttl }),
  ttlClear: () => req('DELETE', '/api/ttl/clear'),

  // Signal logger
  loggerSignalStart: (duration_secs: number, interval_secs: number) =>
    post('/api/logger/signal/start', { duration_secs, interval_secs }),
  loggerSignalStop: () => post('/api/logger/signal/stop', {}),
  loggerSignalStatus: () => get('/api/logger/signal/status').then((d) => d as unknown as LoggerStatus),
  loggerSignalDownload: () => readCsv('/api/logger/signal/download'),

  // Connection logger
  loggerConnectionStart: (duration_secs: number, interval_secs: number) =>
    post('/api/logger/connection/start', { duration_secs, interval_secs }),
  loggerConnectionStop: () => post('/api/logger/connection/stop', {}),
  loggerConnectionStatus: () => get('/api/logger/connection/status').then((d) => d as unknown as LoggerStatus),
  loggerConnectionDownload: () =>
    readCsv('/api/logger/connection/download'),

  // AT console
  atSend: (command: string, timeout?: number) =>
    post('/api/at/send', { command, timeout }).then((d) => d as unknown as AtSendResult),
  atPort: () => get('/api/at/port').then((d) => d as unknown as { port: string | null; available: boolean }),

  // Band lock
  // NR: per ZTE-script-NG, nr5g_type "SA" is the only working type. "NSA won't work here."
  bandLockNr: (bands: string) => post('/api/cell/band/nr', { nr5g_type: 'SA', nr5g_band: bands }),
  // LTE: lte_band_mask must be a decimal bitmask string (band N = bit N-1)
  bandLockLte: (bandNumbers: number[]) => {
    let mask = BigInt(0)
    for (const b of bandNumbers) mask |= BigInt(1) << BigInt(b - 1)
    return post('/api/cell/band/lte', {
      is_lte_band: '1',
      lte_band_mask: mask.toString(),
      is_gw_band: '0',
      gw_band_mask: '0',
    })
  },
  bandLockReset: () => post('/api/cell/band/reset'),

  // Cell lock — param names must match ZTE ubus method signatures
  cellLockNr: (pci: string, earfcn: string, band: string) =>
    post('/api/cell/lock/nr', { lock_nr_pci: pci, lock_nr_earfcn: earfcn, lock_nr_cell_band: band }),
  cellLockLte: (pci: string, earfcn: string) =>
    post('/api/cell/lock/lte', { lock_lte_pci: pci, lock_lte_earfcn: earfcn }),
  cellLockReset: () => post('/api/cell/lock/reset'),
}
