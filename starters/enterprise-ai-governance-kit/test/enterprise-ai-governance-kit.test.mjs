// node --test test/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { verifyReceipt, loadKeys } from '../lib/receipt.js'
import { govern, validate } from '../lib/pipeline.js'
import { handleGovern } from '../functions/api/govern.js'
import { handleVerify } from '../functions/api/verify.js'

const FIX = JSON.parse(readFileSync(new URL('./fixtures.json', import.meta.url), 'utf8'))
const KEY = ['ck', 'edge', 'f'.repeat(24)].join('_')
const b64u = (u) => Buffer.from(u).toString('base64url')
async function signer(kid = 'test-1') {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid, alg: 'EdDSA' }
  const sign = async (claims, header = { alg: 'EdDSA', typ: 'JWT', kid }) => {
    const h = b64u(JSON.stringify(header)), p = b64u(JSON.stringify(claims))
    return `${h}.${p}.${b64u(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, new TextEncoder().encode(`${h}.${p}`)))}`
  }
  return { jwk, sign }
}

test('offline verification: a real network-signed receipt verifies against the published key set', async () => {
  const r = await verifyReceipt(FIX.receipt, FIX.jwks.keys)
  assert.equal(r.valid, true, JSON.stringify(r)); assert.equal(r.claims.kind, 'execution_receipt')
  const [h, p, s] = FIX.receipt.split('.')
  assert.equal((await verifyReceipt(`${h}.${p.slice(0, -1)}${p.endsWith('A') ? 'B' : 'A'}.${s}`, FIX.jwks.keys)).valid, false, 'one changed character is rejected')
})

test('offline verification: valid, tampered, unknown key, wrong algorithm, expired and malformed', async () => {
  const k = await signer()
  const keys = [k.jwk]
  const good = await k.sign({ sub: 'x', exp: Math.floor(Date.now() / 1000) + 60 })
  assert.equal((await verifyReceipt(good, keys)).valid, true)
  const [h, p, s] = good.split('.')
  assert.equal((await verifyReceipt(`${h}.${b64u(JSON.stringify({ sub: 'y' }))}.${s}`, keys)).reason, 'bad_signature')
  assert.equal((await verifyReceipt(good, [(await signer('other')).jwk])).reason, 'unknown_key')
  assert.equal((await verifyReceipt(await k.sign({ sub: 'x' }, { alg: 'none', kid: 'test-1' }), keys)).reason, 'unsupported_alg')
  assert.equal((await verifyReceipt(await k.sign({ sub: 'x', exp: 1 }), keys)).reason, 'expired')
  for (const bad of ['', 'a.b', 'x.y.z', null]) assert.equal((await verifyReceipt(bad, keys)).valid, false)
  assert.deepEqual(await loadKeys({ JWKS_JSON: JSON.stringify({ keys }) }, async () => { throw new Error('no network needed when pinned') }), keys)
})

const j = (o, status = 200) => new Response(JSON.stringify(o), { status })
function upstream(answers) {
  const calls = []
  const f = async (url, init) => {
    const u = String(url), body = init?.body ? JSON.parse(init.body) : null
    calls.push({ u, body, key: init?.headers?.['X-Caelara-Key'] })
    if (u.endsWith('/v1/shield/prompt')) return j(answers.prompt ?? { verdict: 'allow', findings: [], audit_receipt: { hash: 'a'.repeat(64) } })
    if (u.endsWith('/v1/guard/eval')) return j(answers.guard ?? { verdict: 'allow', signed_pass: 'h.p.s', receipt_hash: 'b'.repeat(64) })
    if (u.endsWith('/v1/hitl/escalate')) return j({ escalation_id: 'esc_' + '1'.repeat(24), status: 'pending', changes_sha256: 'c'.repeat(64) })
    if (u.endsWith('/v1/shield/output')) return j(answers.output ?? { verdict: 'review', redacted_output: 'Mail [EMAIL]', audit_receipt: { hash: 'd'.repeat(64) } })
    return j({}, 404)
  }
  return { f, calls }
}
const ACTION = { prompt: 'Summarise the ticket', action_type: 'ticket.update', payload: 'customer secret payload', output: 'Mail jane@example.org' }

test('pipeline: all four steps in order; the payload leaves only as its SHA-256; the cap is bound into the guard call', async () => {
  const { f, calls } = upstream({ output: { verdict: 'allow', redacted_output: 'ok', audit_receipt: { hash: 'd'.repeat(64) } } })
  const r = await govern(ACTION, { CAELARA_API_KEY: KEY, SPEND_CAP_EGU: '50' }, f)
  assert.equal(r.verdict, 'allow'); assert.deepEqual(r.steps.map((s) => s.step), [1, 2, 4])
  const guard = calls.find((c) => c.u.endsWith('/v1/guard/eval'))
  assert.equal(guard.body.payload_sha256, createHash('sha256').update(ACTION.payload).digest('hex')); assert.equal(guard.body.spend_cap_egu, 50)
  assert.ok(!calls.some((c) => JSON.stringify(c.body).includes(ACTION.payload)), 'the payload itself is never sent')
  assert.ok(calls.every((c) => c.key === KEY))
})

test('pipeline: stops at the first block, and review goes to a person with the before and after rows', async () => {
  const blocked = upstream({ prompt: { verdict: 'block', findings: [{}], audit_receipt: { hash: 'a'.repeat(64) } } })
  const b = await govern(ACTION, { CAELARA_API_KEY: KEY }, blocked.f)
  assert.equal(b.verdict, 'block'); assert.equal(blocked.calls.length, 1, 'nothing runs after a block')
  const changes = [{ field: 'status', before: 'open', after: 'closed' }]
  const rv = upstream({ guard: { verdict: 'review', signed_pass: 'h.p.s', receipt_hash: 'b'.repeat(64) } })
  const r = await govern({ ...ACTION, changes }, { CAELARA_API_KEY: KEY, APPROVAL_WEBHOOK_URL: 'https://approvals.example.org/hook' }, rv.f)
  assert.equal(r.verdict, 'review'); assert.equal(r.steps.at(-1).status, 'pending')
  const esc = rv.calls.find((c) => c.u.endsWith('/v1/hitl/escalate'))
  assert.deepEqual(esc.body.changes, changes); assert.equal(esc.body.channel, 'webhook')
  assert.ok(!rv.calls.some((c) => c.u.endsWith('/v1/shield/output')), 'output is not released while a person decides')
  const nw = upstream({ guard: { verdict: 'review' } })
  assert.equal((await govern(ACTION, { CAELARA_API_KEY: KEY }, nw.f)).steps.at(-1).status, 'not_configured')
  const out = await govern(ACTION, { CAELARA_API_KEY: KEY }, upstream({}).f)
  assert.equal(out.verdict, 'review', 'a review on the output holds the answer'); assert.equal(out.steps.at(-1).redacted_output, 'Mail [EMAIL]')
})

test('handlers: input is validated before any call, only the site may call govern, and verify needs no key', async () => {
  for (const bad of [{}, { ...ACTION, prompt: '' }, { ...ACTION, action_type: 'bad type!' }, { ...ACTION, changes: [] }]) assert.ok(validate(bad), JSON.stringify(bad))
  const same = { 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json' }
  const req = (path, body, headers = same) => new Request('https://gov.example.org' + path, { method: 'POST', headers, body: JSON.stringify(body) })
  const { f, calls } = upstream({})
  assert.equal((await handleGovern(req('/api/govern', {}), { CAELARA_API_KEY: KEY }, f)).status, 400); assert.equal(calls.length, 0)
  assert.equal((await handleGovern(req('/api/govern', ACTION, { 'Content-Type': 'application/json' }), { CAELARA_API_KEY: KEY }, f)).status, 403)
  const ok = await (await handleGovern(req('/api/govern', ACTION), { CAELARA_API_KEY: KEY }, f)).json()
  assert.ok(!JSON.stringify(ok).includes(KEY), 'the key never appears in a response')
  const v = await (await handleVerify(req('/api/verify', { receipt: FIX.receipt }), { JWKS_JSON: JSON.stringify(FIX.jwks) }, async () => { throw new Error('offline') })).json()
  assert.equal(v.valid, true); assert.equal(v.pinned, true)
})
