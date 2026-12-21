const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const ts = require('typescript')

function bindings(client) {
  const context = { exports: {}, require: name => name === './client' ? client : {} }
  const source = fs.readFileSync(path.join(__dirname, '../src/data/api.ts'), 'utf8')
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
  } }).outputText, context)
  return context.exports
}

const lte = { network_type: 'LTE-NSA', lte_rsrp: -116, lte_snr: 0, lte_pci: 0, nr5g_rsrp: 0, wan_active_channel: 1250, wan_active_band: 'LTE BAND 66' }

test('separate cell service from APN and do not show emergency readings', () => {
  const { mapSignal } = bindings({})
  const s = mapSignal({ ...lte, service: 'online', apn_state: 'learned' })
  assert.equal(s.type, 'LTE')
  assert.equal(s.lte_carriers[0].band, 'B66')
  assert.equal(s.lte_carriers[0].sinr, 0)
  assert.equal(s.nr_carriers.length, 0)
  assert.equal(s.apn_state, 'learned')
  for (const service of ['limited', 'absent', 'search', 'pin', 'puk']) {
    const v = mapSignal({ ...lte, service })
    assert.equal(v.service, service)
    assert.equal(v.no_sim, service === 'absent')
    assert.equal(v.rsrp, undefined)
    assert.equal(v.lte_carriers.length, 0)
    assert.equal(v.type, undefined)
  }
  assert.equal(mapSignal({ ...lte, service: 'offline' }).rsrp, -116)
  assert.equal(mapSignal({ ...lte, nr5g_rsrp: -98 }).type, 'LTE-NSA')
  assert.equal(mapSignal({ ...lte, sim_absent: true }).type, undefined)
})

test('B31 truncated B66 channel is usable for display, never rewritten for locking', () => {
  const { mapSignal } = bindings({})
  const [pcc, scc] = mapSignal({ ...lte, lteca: '0,66,0,1250,20;81,66,0,66786,10;' }).lte_carriers
  assert.equal(pcc.earfcn, 1250)
  assert.equal(pcc.freq, 2145)
  assert.equal(pcc.freqInferred, true)
  assert.equal(pcc.bandwidth, '20 MHz')
  assert.equal(scc.freq, 2145)
  assert.equal(scc.freqInferred, false)
  for (const wan_active_channel of [11, 8899, 68935]) {
    assert.equal(mapSignal({ ...lte, wan_active_channel }).lte_carriers[0].freq, undefined)
  }
})

test('SIM automation does not overwrite firmware APN mode', async () => {
  const requests = []
  const { api } = bindings({ put: async (url, body) => requests.push([url, body.enabled]) })
  await api.autoSimSet(true)
  await api.autoSimSet(false)
  assert.deepEqual(requests, [['/api/router/apn/auto', true], ['/api/router/apn/auto', false]])
})
