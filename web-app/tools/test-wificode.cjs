const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const ts = require('typescript')

function loadWifiCode() {
  const context = { exports: {} }
  const source = fs.readFileSync(path.join(__dirname, '../src/features/network/wifiCode.ts'), 'utf8')
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: {
    module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
  } }).outputText, context)
  return context.exports
}

test('parseWifiCode parses WPA, WPA2, SAE/WPA3, open, hidden and escaped credentials', () => {
  const { parseWifiCode } = loadWifiCode()
  const parse = (raw) => ({ ...parseWifiCode(raw) })
  assert.deepEqual(
    parse('WIFI:T:WPA;S:Hotel\\;Guest\\:5G;P:pass\\,word\\\\123;H:true;;'),
    { ssid: 'Hotel;Guest:5G', password: 'pass,word\\123', security: 'wpa2_wpa3', hidden: true },
  )
  assert.deepEqual(
    parse('WIFI:T:SAE;S:Cafe5G;P:secretpass;;'),
    { ssid: 'Cafe5G', password: 'secretpass', security: 'wpa3', hidden: false },
  )
  assert.deepEqual(
    parse('WIFI:T:WPA2;S:Office;P:12345678;H:1;;'),
    { ssid: 'Office', password: '12345678', security: 'wpa2', hidden: true },
  )
  assert.deepEqual(
    parse('WIFI:T:nopass;S:AirportFree;;'),
    { ssid: 'AirportFree', password: '', security: 'open', hidden: false },
  )
})

test('parseWifiCode rejects URLs, malformed payloads, WEP, mismatched passwords and oversized strings', () => {
  const { parseWifiCode } = loadWifiCode()
  for (const bad of [
    'https://evil.example/wifi',
    'WIFI:T:WEP;S:Old;P:12345;;',
    'WIFI:T:nopass;S:Open;P:unexpected;;',
    'WIFI:T:WPA;S:NoPass;;',
    'WIFI:T:WPA;S:;P:12345678;;',
    'WIFI:T:WPA;S:Dup;S:Dup2;P:12345678;;',
    'WIFI:T:WPA;S:BadEsc\\n;P:12345678;;',
    'WIFI:T:WPA;S:NoTail;P:12345678',
    `WIFI:T:WPA;S:${'a'.repeat(1020)};P:12345678;;`,
  ]) {
    assert.equal(parseWifiCode(bad), null, `expected null for: ${bad}`)
  }
})
