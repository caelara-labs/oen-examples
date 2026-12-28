// node --test test/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { handleVault, MAX_OUTPUT, vaultRecord } from '../functions/api/vault.js'
import { merkleRoot, oenReceipt, sha256Hex } from '../lib/receipt.js'
import { onRequestGet as config } from '../functions/api/config.js'

const KEY = 'ck_test_value'
const SECRET_TEXT = 'Here is the customer record: jane@example.org, card ending 4242, token sk_live_abcdefghijklmnop'
const same = { 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json' }
const post = (body, headers = same) => new Request('https://vault.example-site.com/api/vault', { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) })
const j = (o, status = 200) => new Response(JSON.stringify(o), { status })
const HASH = 'a'.repeat(64)
const answer = { verdict: 'review', risk_score: 64, findings: [{ id: 'pii-email', category: 'leak', severity: 'medium', detail: 'Email address' }], redacted_output: 'Here is the customer record: [EMAIL], card ending [REDACTED]', audit_receipt: { hash: HASH }, partial: false }
const kv = () => { const puts = []; return { puts, put: async (k, v, o) => { puts.push({ k, v, o }) } } }

test('an answer goes to the Shield output endpoint with redaction on, and the redacted copy comes back', async () => {
  const calls = []
  const f = async (url, init) => { calls.push({ url: String(url), key: init.headers['X-Caelara-Key'], body: JSON.parse(init.body) }); return j(answer) }
  const r = await handleVault(post({ output: SECRET_TEXT }), { CAELARA_API_KEY: KEY, VAULT_LOG: kv() }, f)
  const b = await r.json()
  assert.equal(r.status, 200); assert.equal(b.verdict, 'review'); assert.match(b.redacted_output, /\[EMAIL\]/)
  assert.equal(calls.length, 1); assert.equal(calls[0].url, 'https://shield.caelaralabs.com/v1/shield/output'); assert.equal(calls[0].key, KEY); assert.equal(calls[0].body.redact, true)
  assert.ok(!JSON.stringify(b).includes(KEY), 'the key never appears in a response')
})

test('zero retention: the vault keeps SHA-256 digests only, never the text', async () => {
  const store = kv()
  const r = await handleVault(post({ output: SECRET_TEXT }), { CAELARA_API_KEY: KEY, VAULT_LOG: store, VAULT_RETENTION_DAYS: '7' }, async () => j(answer))
  const b = await r.json()
  assert.equal(store.puts.length, 1)
  const { k, v, o } = store.puts[0]
  assert.equal(o.expirationTtl, 7 * 86400)
  const rec = JSON.parse(v)
  assert.equal(k, `oen:${rec.merkle_root}`)
  assert.equal(rec.format, 'oen-receipt/1'); assert.equal(rec.req, 'POST /v1/shield/output')
  assert.equal(rec.output_sha256, await sha256Hex(SECRET_TEXT)); assert.equal(rec.shield_receipt_hash, HASH)
  for (const piece of ['jane@example.org', '4242', 'sk_live', 'customer record', '[EMAIL]']) assert.ok(!v.includes(piece), `record leaks ${piece}`)
  for (const [name, val] of Object.entries(rec)) if (/sha256|merkle_root|hash/.test(name) && val) assert.match(val, /^[0-9a-f]{64}$/, name)
  assert.equal(b.vault.stored, 'kv'); assert.deepEqual(b.vault.record, rec)
})

test('without a KV binding the record is written to the log as digests only', async () => {
  const lines = [], orig = console.log
  console.log = (l) => lines.push(String(l))
  try {
    const b = await (await handleVault(post({ output: SECRET_TEXT }), { CAELARA_API_KEY: KEY }, async () => j(answer))).json()
    assert.equal(b.vault.stored, 'log')
  } finally { console.log = orig }
  assert.equal(lines.length, 1); assert.ok(!lines[0].includes('jane@example.org')); assert.match(lines[0], /"format":"oen-receipt\/1"/)
})

test('oen-receipt/1: the Merkle root is reproducible from the six leaves', async () => {
  const ts = '2026-11-26T12:00:00Z'
  const a = await oenReceipt({ method: 'post', path: '/v1/shield/output', status: 200, type: 'application/json', body: '{"verdict":"allow"}', ts })
  const again = await merkleRoot(['oen.v=1', 'req=POST /v1/shield/output', 'status=200', 'type=application/json', `body=${await sha256Hex('{"verdict":"allow"}')}`, `ts=${ts}`])
  assert.equal(a.merkle_root, again); assert.equal(a.ts, ts)
  const rec = await vaultRecord('x', { verdict: 'nonsense', audit_receipt: { hash: 'not-a-hash' } }, ts)
  assert.equal(rec.verdict, 'review'); assert.equal(rec.shield_receipt_hash, null); assert.equal(rec.verify_url, null)
})

test('a blocked answer returns no redacted copy, and input is validated before any paid call', async () => {
  const b = await (await handleVault(post({ output: 'x' }), { CAELARA_API_KEY: KEY, VAULT_LOG: kv() }, async () => j({ ...answer, verdict: 'block' }))).json()
  assert.equal(b.verdict, 'block'); assert.equal(b.redacted_output, null)
  const calls = []
  const f = async (...a) => { calls.push(a); return j(answer) }
  for (const body of [{}, { output: '' }, { output: '  ' }, { output: 5 }, { output: 'x'.repeat(MAX_OUTPUT + 1) }, { output: 'ok', system_prompt: 7 }, '{ nope', '[]']) {
    assert.equal((await handleVault(post(body), { CAELARA_API_KEY: KEY }, f)).status, 400)
  }
  assert.equal(calls.length, 0)
})

test('only the site itself may call, a key must be set, errors are readable, and the config carries the brand', async () => {
  const f = async () => j(answer)
  assert.equal((await handleVault(post({ output: 'hi' }, { 'Content-Type': 'application/json' }), { CAELARA_API_KEY: KEY }, f)).status, 403)
  assert.equal((await handleVault(post({ output: 'hi' }), {}, f)).status, 503)
  const get = await handleVault(new Request('https://vault.example-site.com/api/vault', { headers: same }), { CAELARA_API_KEY: KEY }, f)
  assert.equal(get.status, 405); assert.equal(get.headers.get('Allow'), 'POST')
  const paid = await handleVault(post({ output: 'hi' }), { CAELARA_API_KEY: KEY }, async () => j({ error: 'x' }, 402))
  assert.equal(paid.status, 503)
  const c = await (await config({ env: { NEXT_PUBLIC_BRAND_NAME: 'Acme Vault' } })).json()
  assert.equal(c.brand, 'Acme Vault'); assert.equal(c.path, '/api/vault'); assert.ok(!JSON.stringify(c).includes(KEY))
})
