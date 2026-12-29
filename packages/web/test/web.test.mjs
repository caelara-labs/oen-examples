// Offline: a key pair made for the test signs the receipts, and a stand-in answers the calls.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { OenClient, OenError, WALLET_URL, openWallet, sha256, verifyToken } from '../index.mjs'

const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid: 'test-1' }
const b64u = (x) => Buffer.from(x).toString('base64url')
async function token(claims, head = {}) {
  const body = `${b64u(JSON.stringify({ alg: 'EdDSA', kid: 'test-1', ...head }))}.${b64u(JSON.stringify(claims))}`
  return `${body}.${b64u(await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, Buffer.from(body)))}`
}
function network(answers = {}) {
  const calls = []
  return { calls, fetch: async (url, init = {}) => {
    calls.push({ url: String(url), ...init })
    const u = new URL(url), a = u.pathname.endsWith('jwks.json') ? { keys: [jwk] } : answers[u.pathname]
    return a instanceof Response ? a : a ? Response.json(typeof a === 'function' ? await a(JSON.parse(init.body)) : a) : Response.json({ message: 'no' }, { status: 404 })
  } }
}
const RECORD = '{"match":"m1","winner":"blue"}'

test('sign sends only the hash, and the receipt verifies on this device for that record alone', async () => {
  const n = network({ '/v1/provenance/commit': async (b) => ({ receipt_hash: 'a'.repeat(64), signed_receipt: await token({ kind: 'provenance', payload_sha256: b.payload_sha256, iat: 1 }) }) })
  const oen = new OenClient({ apiKey: 'k', builderId: 'b', fetch: n.fetch }), s = await oen.signMatch(RECORD, 'f'.repeat(64))
  assert.deepEqual(JSON.parse(n.calls[0].body), { payload_sha256: await sha256(RECORD), prev_receipt_hash: 'f'.repeat(64) })
  assert.ok(!n.calls[0].body.includes('winner')); assert.equal(n.calls[0].headers['X-Caelara-Key'], 'k'); assert.equal(n.calls[0].headers['X-Builder-Id'], 'b')
  assert.deepEqual([(await oen.verifyMatch(s.receipt, RECORD)).valid, (await oen.verifyMatch(s.receipt)).checked], [true, 'on_device'])
  assert.equal((await oen.verifyMatch(s.receipt, RECORD.replace('blue', 'red'))).reason, 'different_record')
  assert.ok(n.calls.slice(1).every((c) => !c.body && !c.headers), 'the receipt and the key are not sent to be verified'); assert.equal(n.calls.length, 2, 'the key set is read once')
})
test('altered, expired, unknown, revoked and malformed receipts are refused', async () => {
  const t = await token({ a: 1 }), [h, , s] = t.split('.')
  assert.equal((await verifyToken(t, [jwk])).valid, true)
  for (const [x, keys, reason] of [[`${h}.${b64u('{"a":2}')}.${s}`, [jwk], 'bad_signature'], [await token({ exp: 1 }), [jwk], 'expired'], [t, [], 'unknown_key'], [t, [{ ...jwk, revoked: true }], 'revoked_key'], [await token({ iat: 1 }), [{ ...jwk, not_before: '2026-01-01T00:00:00Z' }], 'key_not_valid_then'], [await token({}, { alg: 'none' }), [jwk], 'unsupported_alg'], ['a.b.c', [jwk], 'malformed'], [null, [jwk], 'malformed']]) assert.equal((await verifyToken(x, keys)).reason, reason)
})
test('a handle lookup sends no key, and a 402 is reported, not paid', async () => {
  const n = network({ '/v1/names/resolve': { name: 'alice.oen', registered: true }, '/v1/shield/inspect': Response.json({ accepts: [] }, { status: 402 }) }), oen = new OenClient({ apiKey: 'k', fetch: n.fetch })
  assert.equal((await oen.resolve('@Alice')).registered, true); assert.match(n.calls[0].url, /name=alice\.oen$/); assert.ok(!('X-Caelara-Key' in n.calls[0].headers))
  await assert.rejects(oen.call('/v1/shield/inspect', { url: 'x' }), (e) => e instanceof OenError && e.paymentRequired); assert.equal(n.calls.length, 2)
  await assert.rejects(oen.call('https://elsewhere.example'), /must start with/)
})
test('the wallet opens in a popup, or in this tab when popups are blocked', () => {
  const popup = { opener: 1 }, went = []
  assert.equal(openWallet({ window: { open: () => popup } }), 'popup'); assert.equal(popup.opener, null)
  const blocked = { open: () => null, location: { assign: (u) => went.push(u) } }
  assert.equal(openWallet({ window: blocked, redirect: false }), 'blocked'); assert.equal(openWallet({ window: blocked }), 'redirect'); assert.deepEqual(went, [WALLET_URL])
})
