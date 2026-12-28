// node --test test/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { handleClear, parseClear, worst, fromSpend } from '../functions/api/clear.js'
import { onRequestGet as config } from '../functions/api/config.js'

const KEY = 'ck_test_value'
const TOKEN = '0x' + 'ab'.repeat(20)
const DEST = '0x' + 'cd'.repeat(20)
const same = { 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json' }
const post = (body, headers = same) => new Request('https://pass.example-site.com/api/clear', { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) })
const j = (o, status = 200) => new Response(JSON.stringify(o), { status })
const txAnswer = { verdict: 'allow', risk_score: 8, findings: [], audit_receipt: { hash: 'b'.repeat(64) } }
const spendAnswer = { verdict: 'allow', reasons: [], spend_clearance_receipt: 'eyJhbGciOiJFZERTQSJ9.e30.sig', receipt_hash: 'c'.repeat(64), jwks_uri: 'https://api.caelaralabs.com/.well-known/jwks.json', expires_at: 1900000000 }
const router = (tx = txAnswer, sp = spendAnswer, calls = []) => async (url, init) => {
  calls.push({ url: String(url), key: init.headers['X-Caelara-Key'], body: JSON.parse(init.body) })
  return j(String(url).includes('/v1/shield/tx') ? tx : sp)
}

test('both checks run: Shield screens the token and destination, the spend check sees only a destination digest', async () => {
  const calls = []
  const r = await handleClear(post({ token: TOKEN, chain: 'base', destination: DEST, amount: 25, currency: 'usdc', rules: { max_per_tx: 100 } }), { CAELARA_API_KEY: KEY }, router(txAnswer, spendAnswer, calls))
  const b = await r.json()
  assert.equal(r.status, 200); assert.equal(b.verdict, 'allow')
  const tx = calls.find((c) => c.url === 'https://shield.caelaralabs.com/v1/shield/tx')
  const sp = calls.find((c) => c.url === 'https://api.caelaralabs.com/v1/guard/spend-check')
  assert.ok(tx && sp); assert.equal(tx.key, KEY); assert.equal(sp.key, KEY)
  assert.deepEqual(tx.body, { chain: 'base', token: TOKEN, destination: DEST })
  assert.match(sp.body.destination_hash, /^[0-9a-f]{64}$/); assert.ok(!JSON.stringify(sp.body).includes(DEST), 'raw destination never reaches the spend check')
  assert.equal(sp.body.currency, 'USDC'); assert.equal(sp.body.initiator, 'agent')
  assert.equal(b.policy.clearance_receipt, spendAnswer.spend_clearance_receipt); assert.equal(b.screen.receipt_hash, txAnswer.audit_receipt.hash)
  assert.ok(!JSON.stringify(b).includes(KEY))
})

test('the strictest verdict wins: escalate becomes review, any block blocks', async () => {
  assert.equal(worst('allow', 'review'), 'review'); assert.equal(worst('review', 'block'), 'block'); assert.equal(worst(null, 'allow'), 'allow')
  assert.equal(fromSpend('escalate'), 'review'); assert.equal(fromSpend('weird'), 'review')
  const esc = await (await handleClear(post({ token: TOKEN, amount: 900, currency: 'USD', merchant_domain: 'shop.example.com' }), { CAELARA_API_KEY: KEY }, router(txAnswer, { ...spendAnswer, verdict: 'escalate', approval: { url: 'https://caelaralabs.com/approve/x' } }))).json()
  assert.equal(esc.verdict, 'review'); assert.equal(esc.policy.approval.url, 'https://caelaralabs.com/approve/x')
  const blk = await (await handleClear(post({ token: TOKEN }), { CAELARA_API_KEY: KEY }, router({ ...txAnswer, verdict: 'block' }))).json()
  assert.equal(blk.verdict, 'block'); assert.equal(blk.policy, null)
})

test('only the needed checks are called', async () => {
  const a = []
  await handleClear(post({ token: TOKEN }), { CAELARA_API_KEY: KEY }, router(txAnswer, spendAnswer, a))
  assert.deepEqual(a.map((c) => c.url), ['https://shield.caelaralabs.com/v1/shield/tx'])
  const b = []
  await handleClear(post({ amount: 5, currency: 'USD', merchant_domain: 'shop.example.com' }), { CAELARA_API_KEY: KEY }, router(txAnswer, spendAnswer, b))
  assert.deepEqual(b.map((c) => c.url), ['https://api.caelaralabs.com/v1/guard/spend-check']); assert.equal(b[0].body.merchant_domain, 'shop.example.com')
})

test('input is validated before any paid call', async () => {
  const calls = []
  const f = async (...x) => { calls.push(x); return j(txAnswer) }
  for (const body of [{}, { chain: 'moon', token: TOKEN }, { amount: -1, currency: 'USD', merchant_domain: 'a.com' }, { amount: 5, currency: 'USD' }, { amount: 5, currency: '$', merchant_domain: 'a.com' }, { amount: 5, currency: 'USD', merchant_domain: 'a.com', rules: { custody: true } }, '{ nope', '[]']) {
    assert.equal((await handleClear(post(body), { CAELARA_API_KEY: KEY }, f)).status, 400, JSON.stringify(body))
  }
  assert.equal(calls.length, 0)
  assert.ok(parseClear({ hash: '0x' + '1'.repeat(64) }).hash)
})

test('only the site itself may call, a key must be set, upstream errors are readable, and the config carries the brand', async () => {
  const f = router()
  assert.equal((await handleClear(post({ token: TOKEN }, { 'Content-Type': 'application/json' }), { CAELARA_API_KEY: KEY }, f)).status, 403)
  assert.equal((await handleClear(post({ token: TOKEN }), {}, f)).status, 503)
  const get = await handleClear(new Request('https://pass.example-site.com/api/clear', { headers: same }), { CAELARA_API_KEY: KEY }, f)
  assert.equal(get.status, 405)
  assert.equal((await handleClear(post({ token: TOKEN }), { CAELARA_API_KEY: KEY }, async () => j({ error: 'x' }, 402))).status, 503)
  const c = await (await config({ env: { NEXT_PUBLIC_BRAND_NAME: 'Acme Pass' } })).json()
  assert.equal(c.brand, 'Acme Pass'); assert.equal(c.path, '/api/clear')
})
