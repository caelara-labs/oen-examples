// Shared core: local screens, fail-closed Shield calls and offline receipt verification. No network.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { MCP_SERVERS, canonical, gate, guardedCall, localScreen, makeReceipt, scanSecrets, scanUrls, shieldScreen, verifyReceipt } from '../src/shield.mjs'

const shield = (verdict, status = 200) => { const calls = []; const f = async (url, init) => { calls.push({ url, init }); return new Response(JSON.stringify({ verdict, risk_score: 10, findings: [] }), { status }) }; f.calls = calls; return f }
const KEY = 'test-key-not-a-real-key'

test('the MCP servers are pinned to the tested versions', () => {
  assert.deepEqual(MCP_SERVERS['caelara-shield'].args, ['-y', '@caelaralabs/shield-mcp@1.6.3'])
  assert.deepEqual(MCP_SERVERS['caelara-labs'].args, ['-y', '@caelaralabs/mcp@1.3.4'])
})

test('SSRF screen blocks private, metadata, encoded and non-HTTP targets and allows public HTTPS', () => {
  for (const u of ['http://169.254.169.254/latest/meta-data/', 'http://10.0.0.8/', 'http://127.0.0.1:8080', 'http://localhost/admin', 'file:///etc/passwd', 'gopher://x.org/', 'http://2130706433/', 'http://0x7f000001/', 'http://[::1]/', 'http://[fd00::1]/', 'https://user:pw@example.com/', 'http://db.internal/', 'http://printer.local/', 'http://100.64.1.1/', 'http://intranet/'])
    assert.ok(scanUrls({ url: u }).length > 0, u)
  assert.deepEqual(scanUrls({ url: 'https://docs.example.com/path?q=1', nested: ['https://api.github.com/repos'] }), [])
})

test('secret screen finds keys, tokens and private keys anywhere in the arguments', () => {
  for (const s of ['AKIA' + 'ABCDEFGHIJKLMNOP', 'ghp_' + 'a'.repeat(30), '-----BEGIN RSA PRIVATE KEY-----', 'password = hunter2hunter2', 'nvapi-' + 'x'.repeat(30)])
    assert.ok(scanSecrets({ deep: { list: [s] } }).length > 0, s)
  assert.equal(localScreen({ q: 'quarterly revenue by region' }).verdict, 'allow')
})

test('the gate blocks locally without calling Shield, asks Shield otherwise, and fails closed', async () => {
  let f = shield('allow')
  assert.equal((await gate({ name: 'fetch', arguments: { url: 'http://169.254.169.254/' } }, { key: KEY, fetchImpl: f })).verdict, 'block')
  assert.equal(f.calls.length, 0)
  assert.equal((await gate({ name: 'search', arguments: { q: 'gpu pricing' } }, { key: KEY, fetchImpl: f })).verdict, 'allow')
  assert.equal(f.calls[0].url, 'https://shield.caelaralabs.com/v1/shield/prompt')
  assert.equal(f.calls[0].init.headers['X-Caelara-Key'], KEY)
  assert.equal((await gate({ name: 'search', arguments: { q: 'x' } }, { key: KEY, fetchImpl: shield('block') })).verdict, 'block')
  assert.equal((await gate({ name: 'search', arguments: { q: 'x' } }, { key: KEY, fetchImpl: shield('allow', 503) })).verdict, 'review')
  assert.equal((await gate({ name: 'search', arguments: { q: 'x' } }, { key: KEY, fetchImpl: async () => { throw new Error('down') } })).verdict, 'review')
  assert.equal((await shieldScreen('x', {})).source, 'local-only')
})

test('receipts are hash-only and verify offline; one changed byte fails verification', async () => {
  const request = { tool: 'search', arguments: { q: 'gpu pricing' } }, response = { hits: 3 }
  const r = await makeReceipt({ tool: 'search', request, response, verdict: 'allow', at: '2026-11-29T00:00:00.000Z' })
  assert.ok(!JSON.stringify(r).includes('gpu pricing'), 'no payload in the receipt')
  assert.match(r.receipt_sha256, /^[0-9a-f]{64}$/)
  assert.equal((await verifyReceipt(r, { request, response })).ok, true)
  assert.equal((await verifyReceipt(r, { request, response: { hits: 4 } })).checks.response, false)
  assert.equal((await verifyReceipt({ ...r, verdict: 'block' }, { request, response })).checks.receipt, false)
  assert.equal(canonical({ b: 1, a: [{ d: 2, c: 1 }] }), '{"a":[{"c":1,"d":2}],"b":1}')
})

test('guardedCall: a held call never runs, an allowed one runs, both leave a receipt', async () => {
  let ran = 0
  const run = async () => { ran++; return { ok: true } }
  const held = await guardedCall({ name: 'fetch', arguments: { url: 'file:///etc/passwd' } }, run, { key: KEY, fetchImpl: shield('allow') })
  assert.equal(held.ran, false); assert.equal(ran, 0); assert.equal(held.receipt.verdict, 'block')
  const ok = await guardedCall({ name: 'search', arguments: { q: 'x' } }, run, { key: KEY, fetchImpl: shield('allow') })
  assert.equal(ok.ran, true); assert.equal(ran, 1); assert.equal(ok.receipt.verdict, 'allow')
  const out = await guardedCall({ name: 'search', arguments: { q: 'x' } }, run, { key: KEY, fetchImpl: async (url) => new Response(JSON.stringify({ verdict: url.endsWith('/output') ? 'block' : 'allow' })), screenOutput: true })
  assert.equal(out.response.held, true); assert.equal(out.response.stage, 'output')
})
