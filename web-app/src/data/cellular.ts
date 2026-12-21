import { N_, t } from '../i18n'
import type { SignalInfo } from '../types'

export interface AutoSim {
  enabled: boolean
  status: string
  link: string
  home: string | null
  remembered: boolean
  count: number
}

const services: Record<string, string> = {
  absent: N_('SIM not detected'),
  pin: N_('SIM PIN required'),
  puk: N_('SIM PUK required'),
  limited: N_('Emergency service only'),
  search: N_('Searching for service'),
  disabled: N_('Mobile data off'),
  offline: N_('Mobile data disconnected'),
  online: N_('Cellular online'),
}

const states: Record<string, string> = {
  registration: N_('Waiting for carrier registration'),
  off: N_('Automatic switching off'),
  waiting: N_('Waiting for a ready SIM'),
  checking: N_('Checking the connection'),
  learned: N_('Working APN saved for this SIM'),
  verifying: N_('Testing the selected APN'),
  manual: N_('Using your manual choice'),
  disabled: N_('Mobile data off'),
  offline: N_('Check coverage and your data plan'),
  error: N_('Could not verify APN settings'),
  review: N_('Connection failed. Check APN and coverage.'),
  unmatched: N_('No unique match. Select the APN supplied by your carrier once.'),
}

export function serviceLabel(signal?: SignalInfo | null) {
  const label = services[signal?.no_sim ? 'absent' : signal?.service ?? '']
  return label ? t(label) : ''
}

export function apnLabel(status: string) {
  return t(states[status] ?? N_('Checking the connection'))
}
