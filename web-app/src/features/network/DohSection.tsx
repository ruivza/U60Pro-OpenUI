import { useEffect, useState } from 'react'
import { api } from '../../data/api'
import { ApiError } from '../../data/client'
import type { ClashDnsPolicy, DnsDohProbe, DnsDohStatus, DnsDohSuppressedReason, DnsDohTestResult } from '../../types'
import { Button, Field, Input, Select, Toggle } from '../../ui/controls'
import { toast, toastError } from '../../ui/feedback'
import { Card, Chip } from '../../ui/primitives'
import { N_, t, tm } from '../../i18n'

const LOCAL_PRESETS: { label: string; servers: string[]; bootstrap: string[] }[] = [
  {
    label: N_('Global Balanced (CN + Global IP)'),
    servers: [
      'https://223.5.5.5/dns-query',
      'https://1.12.12.12/dns-query',
      'https://1.1.1.1/dns-query',
      'https://8.8.8.8/dns-query',
    ],
    bootstrap: ['223.5.5.5', '119.29.29.29'],
  },
  {
    label: N_('AliDNS + DNSPod (IP)'),
    servers: ['https://223.5.5.5/dns-query', 'https://1.12.12.12/dns-query'],
    bootstrap: ['223.5.5.5', '119.29.29.29'],
  },
  {
    label: N_('AliDNS + DNSPod (Domain)'),
    servers: ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
    bootstrap: ['223.5.5.5', '119.29.29.29'],
  },
]

const REMOTE_PRESETS: { label: string; servers: string[] }[] = [
  {
    label: N_('Cloudflare + Google (IP)'),
    servers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
  },
  {
    label: N_('Cloudflare + Quad9 (Domain)'),
    servers: ['https://cloudflare-dns.com/dns-query', 'https://dns.quad9.net/dns-query'],
  },
]

const SUPPRESSED_LABELS: Record<DnsDohSuppressedReason, string> = {
  binary_missing: N_('SmartDNS binary is not installed (/data/bin/smartdns)'),
  tailscale_exit_node: N_('Paused while Tailscale Exit Node is active to prevent DNS leaks'),
  wifi_portal_login: N_('Paused during Wi-Fi captive portal login'),
  clock_not_synced: N_('Waiting for device clock sync before enabling TLS verification'),
  probe_failed: N_('Local DoH health probe failed; temporarily fell back to plaintext DNS'),
}

const PROBE_VIA_LABELS: Record<string, string> = {
  'smartdns-local': N_('Local SmartDNS'),
  'smartdns-wireguard': N_('WireGuard Remote SmartDNS'),
  'clash-managed': N_('Clash Managed DoH'),
  'clash-profile': N_('Clash Profile DNS'),
  'clash-core': N_('Clash Core'),
  none: N_('Inactive'),
}

const TEXTAREA_CLS =
  'w-full rounded-lg border border-line/12 bg-surface2/50 px-3 py-2 font-mono text-[12px] text-ink outline-none transition-colors placeholder:text-ink3 focus:border-accent/60 focus:bg-surface disabled:opacity-50'
const EXAMPLE_FAKE_IP_FILTER = '+.corp.lan, *.example.internal' // i18n-ignore: domain pattern example

interface Draft {
  enabled: boolean
  localText: string
  remoteText: string
  bootstrapText: string
  clash_dns_policy: ClashDnsPolicy
  intercept_all_lan_dns: boolean
  intercept_host_dns: boolean
  block_lan_ipv6_dns: boolean
  wireguard_remote_doh: boolean
  extraFilterText: string
}

function toDraft(s: DnsDohStatus): Draft {
  return {
    enabled: s.enabled,
    localText: s.local_servers.join('\n'),
    remoteText: s.remote_servers.join('\n'),
    bootstrapText: s.bootstrap_servers.join(', '),
    clash_dns_policy: s.clash_dns_policy,
    intercept_all_lan_dns: s.intercept_all_lan_dns,
    intercept_host_dns: s.intercept_host_dns,
    block_lan_ipv6_dns: s.block_lan_ipv6_dns,
    wireguard_remote_doh: s.wireguard_remote_doh,
    extraFilterText: s.extra_fake_ip_filter.join(', '),
  }
}

function splitLines(text: string): string[] {
  return text
    .split(/[\r\n,]+/)
    .map((v) => v.trim())
    .filter(Boolean)
}

function formatMib(kib: number): string {
  return `${(kib / 1024).toFixed(1)} MiB`
}

function ProbeRow({ title, probe }: { title: string; probe: DnsDohProbe }) {
  const viaLabel = PROBE_VIA_LABELS[probe.via] ? t(PROBE_VIA_LABELS[probe.via]) : probe.via
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line/10 bg-surface2/40 px-3 py-2 text-xs">
      <div className="flex items-center gap-2">
        <span className="font-semibold text-ink">{title}</span>
        <Chip tone={probe.ok ? 'ok' : 'warn'}>{probe.ok ? t('Pass') : t('Failed')}</Chip>
        <span className="text-ink3">{viaLabel}</span>
      </div>
      <div className="font-mono text-[11px] text-ink2">
        {probe.ok
          ? `${probe.latency_ms ?? 0} ms · ${probe.ips.slice(0, 3).join(', ')}`
          : probe.error
            ? tm(probe.error)
            : t('Failed')}
      </div>
    </div>
  )
}

export default function DohSection() {
  const [status, setStatus] = useState<DnsDohStatus | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [unsupported, setUnsupported] = useState(false)
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<DnsDohTestResult | null>(null)

  useEffect(() => {
    let alive = true
    api
      .dnsDoh()
      .then((s) => {
        if (!alive) return
        setStatus(s)
        setDraft(toDraft(s))
        setUnsupported(false)
      })
      .catch((e) => {
        if (!alive) return
        if (e instanceof ApiError && e.status === 404) {
          setUnsupported(true)
        }
      })
    return () => {
      alive = false
    }
  }, [])

  async function reload(resetDraft = true) {
    try {
      const s = await api.dnsDoh()
      setStatus(s)
      if (resetDraft) setDraft(toDraft(s))
      setUnsupported(false)
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) {
        setUnsupported(true)
      } else {
        toastError(e, t('Unable to load encrypted DNS settings'))
      }
    }
  }

  async function save() {
    if (!status || !draft) return
    setBusy(true)
    try {
      const next = await api.dnsDohSet({
        expected_revision: status.revision,
        enabled: draft.enabled,
        local_servers: splitLines(draft.localText),
        remote_servers: splitLines(draft.remoteText),
        bootstrap_servers: splitLines(draft.bootstrapText),
        clash_dns_policy: draft.clash_dns_policy,
        intercept_all_lan_dns: draft.intercept_all_lan_dns,
        intercept_host_dns: draft.intercept_host_dns,
        block_lan_ipv6_dns: draft.block_lan_ipv6_dns,
        wireguard_remote_doh: draft.wireguard_remote_doh,
        extra_fake_ip_filter: splitLines(draft.extraFilterText),
      })
      setStatus(next)
      setDraft(toDraft(next))
      if (next.warning) {
        toast(tm(next.warning), 'err')
      } else {
        toast(t('Encrypted DNS settings saved'))
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        void reload(true)
      }
      toastError(e, t('Failed to save encrypted DNS settings'))
    } finally {
      setBusy(false)
    }
  }

  async function runTest() {
    setTesting(true)
    try {
      const res = await api.dnsDohTest()
      setTestResult(res)
    } catch (e) {
      toastError(e, t('Encrypted DNS test failed'))
    } finally {
      setTesting(false)
    }
  }

  if (unsupported) {
    return (
      <Card title={t('Encrypted DNS (DoH)')}>
        <p className="text-xs text-ink3">{t('This agent does not support Encrypted DNS (DoH); deploy the latest agent.')}</p>
      </Card>
    )
  }

  if (!status || !draft) {
    return (
      <Card title={t('Encrypted DNS (DoH)')}>
        <p className="text-xs text-ink3">{t('Loading…')}</p>
      </Card>
    )
  }

  const badge = !status.installed
    ? { tone: 'warn' as const, label: t('Not installed') }
    : !status.enabled
      ? { tone: 'default' as const, label: t('Off') }
      : status.local_active
        ? { tone: 'ok' as const, label: t('Running') }
        : status.suppressed_reason
          ? { tone: 'warn' as const, label: t('Paused') }
          : { tone: 'accent' as const, label: t('Starting') }

  return (
    <Card
      title={t('Encrypted DNS (DoH)')}
      action={
        <div className="flex items-center gap-2">
          <Chip tone={badge.tone}>{badge.label}</Chip>
          <Button variant="ghost" size="sm" onClick={() => void reload(true)} disabled={busy}>
            {t('Refresh')}
          </Button>
        </div>
      }
    >
      <p className="mb-3 text-xs text-ink3">
        {t(
          'Local DNS (DoH) encrypts router and direct LAN queries at runtime without modifying stock firmware files. Remote DNS (DoH) serves Clash managed mode and optional WireGuard remote DNS.',
        )}
      </p>

      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        <Chip tone={status.installed ? 'ok' : 'warn'}>
          {status.installed ? t('SmartDNS ready') : t('SmartDNS missing')}
        </Chip>
        {status.local_running && (
          <Chip tone={status.local_healthy ? 'ok' : 'warn'}>
            {t('Local :{port} · {mem}', { port: status.local_port, mem: formatMib(status.local_memory_kib) })}
          </Chip>
        )}
        {(status.wg_remote_running || status.wg_remote_active) && (
          <Chip tone={status.wg_remote_active && (status.wg_remote_healthy ?? true) ? 'accent' : 'warn'}>
            {t('WireGuard DoH :{port} · {mem}', { port: status.wg_remote_port, mem: formatMib(status.wg_remote_memory_kib) })}
          </Chip>
        )}
        {status.clash_managed_active && (
          <Chip tone="accent">
            {t('Clash managed ({mode})', { mode: status.clash_proxy_mode })}
          </Chip>
        )}
        {status.host_active && <Chip tone="ok">{t('Host DNS encrypted')}</Chip>}
        {status.ipv6_blocked && <Chip tone="default">{t('IPv6 DNS guarded')}</Chip>}
      </div>

      {status.suppressed_reason && (
        <div className="mb-3 rounded-lg border border-warn/25 bg-warn/10 px-3 py-2 text-xs text-warn">
          {t(SUPPRESSED_LABELS[status.suppressed_reason])}
        </div>
      )}
      {status.error && (
        <div className="mb-3 rounded-lg border border-danger/25 bg-danger/10 px-3 py-2 text-xs text-danger">
          {tm(status.error)}
        </div>
      )}
      {status.wg_remote_error && (
        <div
          className={
            status.wg_remote_running && !status.wg_remote_active
              ? 'mb-3 rounded-lg border border-warn/25 bg-warn/10 px-3 py-2 text-xs text-warn'
              : 'mb-3 rounded-lg border border-danger/25 bg-danger/10 px-3 py-2 text-xs text-danger'
          }
        >
          {tm(status.wg_remote_error)}
        </div>
      )}

      <div className="mb-3 flex items-center justify-between rounded-lg bg-surface2/60 px-3 py-2.5">
        <div>
          <p className="text-[13px] font-semibold text-ink">{t('Enable Local DNS (DoH)')}</p>
          <p className="text-[11px] text-ink3">
            {t('Runs local SmartDNS with automatic fail-open if upstream DoH becomes unreachable.')}
          </p>
        </div>
        <Toggle
          checked={draft.enabled}
          disabled={!status.installed || busy}
          onChange={(enabled) => setDraft((d) => (d ? { ...d, enabled } : d))}
          label={t('Enable Local DNS (DoH)')}
        />
      </div>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div>
          <Field
            label={t('Local DNS servers (Direct / Domestic)')}
            hint={t('One URL per line: https://, h3://, tls://, or quic:// (1–6 servers).')}
          >
            <textarea
              rows={3}
              className={TEXTAREA_CLS}
              value={draft.localText}
              onChange={(e) => setDraft((d) => (d ? { ...d, localText: e.target.value } : d))}
              placeholder="https://223.5.5.5/dns-query"
              spellCheck={false}
            />
          </Field>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {LOCAL_PRESETS.map((p) => (
              <Button
                key={p.label}
                variant="ghost"
                size="sm"
                onClick={() =>
                  setDraft((d) =>
                    d
                      ? {
                          ...d,
                          localText: p.servers.join('\n'),
                          bootstrapText: p.bootstrap.join(', '),
                        }
                      : d,
                  )
                }
              >
                {t(p.label)}
              </Button>
            ))}
          </div>
        </div>

        <div>
          <Field
            label={t('Remote DNS servers (Proxy / Overseas)')}
            hint={t('Used by Clash in Managed mode and optional WireGuard Remote DoH (1–6 servers).')}
          >
            <textarea
              rows={3}
              className={TEXTAREA_CLS}
              value={draft.remoteText}
              onChange={(e) => setDraft((d) => (d ? { ...d, remoteText: e.target.value } : d))}
              placeholder="https://1.1.1.1/dns-query"
              spellCheck={false}
            />
          </Field>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {REMOTE_PRESETS.map((p) => (
              <Button
                key={p.label}
                variant="ghost"
                size="sm"
                onClick={() => setDraft((d) => (d ? { ...d, remoteText: p.servers.join('\n') } : d))}
              >
                {t(p.label)}
              </Button>
            ))}
          </div>
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Field
          label={t('Bootstrap DNS (IPv4)')}
          hint={t('Plain IPv4 servers (comma-separated, 1–4) used only to resolve DoH hostnames and proxy nodes.')}
        >
          <Input
            value={draft.bootstrapText}
            onChange={(e) => setDraft((d) => (d ? { ...d, bootstrapText: e.target.value } : d))}
            placeholder="223.5.5.5, 119.29.29.29"
          />
        </Field>

        <Field
          label={t('Clash DNS policy')}
          hint={t('Managed mode routes Rule (CN Local / Proxy Remote), Global (Remote), and Direct (Local) automatically.')}
        >
          <Select
            aria-label={t('Clash DNS policy')}
            value={draft.clash_dns_policy}
            onChange={(e) =>
              setDraft((d) => (d ? { ...d, clash_dns_policy: e.target.value as ClashDnsPolicy } : d))
            }
          >
            <option value="profile">{t('Use subscription profile DNS')}</option>
            <option value="managed">{t('Managed Local + Remote DoH')}</option>
          </Select>
        </Field>
      </div>

      {draft.clash_dns_policy === 'managed' && (
        <div className="mt-3">
          <Field
            label={t('Extra Fake-IP filter domains')}
            hint={t('Optional comma-separated domains excluded from Clash Fake-IP (LAN, NTP, and Tailscale are always exempt).')}
          >
            <Input
              value={draft.extraFilterText}
              onChange={(e) => setDraft((d) => (d ? { ...d, extraFilterText: e.target.value } : d))}
              placeholder={EXAMPLE_FAKE_IP_FILTER}
            />
          </Field>
        </div>
      )}

      <div className="mt-3 space-y-2">
        <div className="flex items-center justify-between rounded-lg bg-surface2/60 px-3 py-2.5">
          <div>
            <p className="text-[13px] font-semibold text-ink">{t('Intercept all LAN port-53 DNS')}</p>
            <p className="text-[11px] text-ink3">
              {t('Also redirects clients with hardcoded DNS servers (such as 8.8.8.8) to Local DoH.')}
            </p>
          </div>
          <Toggle
            checked={draft.intercept_all_lan_dns}
            onChange={(intercept_all_lan_dns) => setDraft((d) => (d ? { ...d, intercept_all_lan_dns } : d))}
            label={t('Intercept all LAN port-53 DNS')}
          />
        </div>

        <div className="flex items-center justify-between rounded-lg bg-surface2/60 px-3 py-2.5">
          <div>
            <p className="text-[13px] font-semibold text-ink">{t('Encrypt router host DNS')}</p>
            <p className="text-[11px] text-ink3">
              {t('Redirects the router’s own DNS lookups to Local DoH while keeping Tailscale MagicDNS exempt.')}
            </p>
          </div>
          <Toggle
            checked={draft.intercept_host_dns}
            onChange={(intercept_host_dns) => setDraft((d) => (d ? { ...d, intercept_host_dns } : d))}
            label={t('Encrypt router host DNS')}
          />
        </div>

        <div className="flex items-center justify-between rounded-lg bg-surface2/60 px-3 py-2.5">
          <div>
            <p className="text-[13px] font-semibold text-ink">{t('Block direct LAN IPv6 DNS')}</p>
            <p className="text-[11px] text-ink3">
              {t('Stops dual-stack clients from bypassing DoH via carrier IPv6 DNS; AAAA records still resolve over IPv4 DoH.')}
            </p>
          </div>
          <Toggle
            checked={draft.block_lan_ipv6_dns}
            onChange={(block_lan_ipv6_dns) => setDraft((d) => (d ? { ...d, block_lan_ipv6_dns } : d))}
            label={t('Block direct LAN IPv6 DNS')}
          />
        </div>

        <div className="flex items-center justify-between rounded-lg bg-surface2/60 px-3 py-2.5">
          <div>
            <p className="text-[13px] font-semibold text-ink">{t('WireGuard Remote DoH')}</p>
            <p className="text-[11px] text-ink3">
              {t('Routes WireGuard tunnel devices’ DNS through Remote DoH inside the tunnel instead of plaintext tunnel DNS.')}
            </p>
          </div>
          <Toggle
            checked={draft.wireguard_remote_doh}
            disabled={!status.installed || busy}
            onChange={(wireguard_remote_doh) => setDraft((d) => (d ? { ...d, wireguard_remote_doh } : d))}
            label={t('WireGuard Remote DoH')}
          />
        </div>
      </div>

      <div className="mt-3.5 flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={() => void save()} loading={busy}>
          {t('Apply')}
        </Button>
        <Button variant="outline" onClick={() => void runTest()} loading={testing} disabled={busy}>
          {t('Test DoH')}
        </Button>
      </div>

      {testResult && (
        <div className="mt-3 space-y-2">
          <ProbeRow title={t('Local DoH')} probe={testResult.local} />
          <ProbeRow title={t('Remote DoH')} probe={testResult.remote} />
        </div>
      )}
    </Card>
  )
}
