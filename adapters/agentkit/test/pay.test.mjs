// The pay primitive, offline: a stubbed 402 seller, a stubbed attestation and settlement, a signer whose signTypedData is
// a spy (nothing is ever really signed or paid) and a real node:sqlite ledger in a temp folder.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ExactEvmScheme, getDefaultAsset } from '@x402/evm'
import {
  x402Discover, x402PayAndCall, openWalletLedger, usdToAtomic, atomicToUsd, verifyJws, signerFromWalletProvider,
  DEFAULT_MAX_PRICE_USD, DEFAULT_DAILY_CAP_USD,
} from '../src/index.mjs'

const USDC = getDefaultAsset('eip155:8453').asset
const ADDR = '0x' + '11'.repeat(20)
const PAY_TO = '0x' + '22'.repeat(20)
const SELLER = 'https://seller.example.com/v1/thing'
const ATTEST = 'https://attest.test/v1/agent-endpoint-attestation'
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64')
const tmp = () => join(mkdtempSync(join(tmpdir(), 'caelara-pay-')), 'wallet-spend.sqlite')

// Ed25519 receipt key made in the test, published as a one-key JWKS.
const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
const JWKS = { keys: [{ ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'test-1' }] }
async function jws(claims) {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
  const head = `${enc({ alg: 'EdDSA', kid: 'test-1' })}.${enc(claims)}`
  return `${head}.${Buffer.from(await crypto.subtle.sign('Ed25519', kp.privateKey, new TextEncoder().encode(head))).toString('base64url')}`
}

function signerSpy() {
  const calls = []
  return { calls, signer: { address: ADDR, signTypedData: async (td) => { calls.push(td); return '0x' + 'ab'.repeat(65) } } }
}
// A spy around the real ExactEvmScheme: records the context (maxAmountPerPayment) each payload is built with.
function schemeSpy(signer) {
  const s = new ExactEvmScheme(signer)
  const seen = []
  const orig = s.createPaymentPayload.bind(s)
  s.createPaymentPayload = async (...args) => { seen.push(args[2]); return orig(...args) }
  return { scheme: s, seen }
}
const req = (o = {}) => ({ scheme: 'exact', network: 'eip155:8453', amount: '5000', asset: USDC, payTo: PAY_TO, maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' }, ...o })

function seller({ accepts = [req()], verdict = 'verified', headerless = false } = {}) {
  const log = { paid: 0, attest: 0, paymentHeaders: [] }
  const f = async (input, init) => {
    const r = input instanceof Request ? input : new Request(input, init)
    if (r.url === ATTEST) { log.attest++; return Response.json({ verdict, reasons: [], attestation: { kid: 'k', digest: 'd' } }) }
    if (r.url !== SELLER) return new Response('nope', { status: 404 })
    const pay = r.headers.get('PAYMENT-SIGNATURE')
    if (!pay) {
      const required = { x402Version: 2, error: 'payment required', resource: { url: SELLER, description: 'thing', mimeType: 'application/json' }, accepts }
      return headerless ? new Response('', { status: 402 }) : new Response(JSON.stringify({ x402Version: 2 }), { status: 402, headers: { 'PAYMENT-REQUIRED': b64(required), 'Content-Type': 'application/json' } })
    }
    log.paid++
    log.paymentHeaders.push(pay)
    const body = JSON.stringify({ ok: true, answer: 42 })
    return new Response(body, { status: 200, headers: { 'PAYMENT-RESPONSE': b64({ success: true, transaction: '0x' + 'cd'.repeat(32), network: 'eip155:8453', payer: ADDR }), 'X-Caelara-Receipt': await jws({ kind: 'call', status: 200 }) } })
  }
  return { f, log }
}

const opts = (f, signer, ledger, extra = {}) => ({ fetch: f, signer, ledger, attestUrl: ATTEST, attestCache: new Map(), jwks: JWKS, ...extra })

test('defaults: $0.25 a call (250000 base units) and $1.00 a wallet a day (1000000 base units)', () => {
  assert.equal(DEFAULT_MAX_PRICE_USD, '0.25')
  assert.equal(DEFAULT_DAILY_CAP_USD, '1.00')
  assert.equal(usdToAtomic(DEFAULT_MAX_PRICE_USD), 250000n)
  assert.equal(usdToAtomic(DEFAULT_DAILY_CAP_USD), 1000000n)
})

test('1. over-cap refusal: signTypedData is never called past the per-call or the per-wallet cap', async () => {
  const ledger = await openWalletLedger(tmp())
  // per call: a $0.30 quote against the $0.25 default
  let s = signerSpy(), sell = seller({ accepts: [req({ amount: '300000' })] })
  let r = await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger, { maxSpendUsd: '1.00' }))
  assert.equal(r.refused, true)
  assert.equal(r.skipped.reason, 'over_call_cap')
  assert.equal(s.calls.length, 0, 'no signature past the per-call cap')
  assert.equal(sell.log.paid, 0)
  assert.equal(r.original.status, 402, 'the original 402 terms come back')
  // per wallet: $0.01 a day, $0.005 quotes: two pay, the third is refused before signing
  s = signerSpy(); sell = seller()
  for (let i = 0; i < 2; i++) assert.equal((await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger, { maxSpendUsd: '0.01' }))).paid, true)
  r = await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger, { maxSpendUsd: '0.01' }))
  assert.equal(r.skipped.reason, 'over_wallet_cap')
  assert.equal(s.calls.length, 2, 'the third quote is never signed')
  assert.equal(sell.log.paid, 2)
  ledger.close()
})

test('2. a missing or unparseable quote, or an unreadable budget, fails closed with no signature', async () => {
  const ledger = await openWalletLedger(tmp())
  const s = signerSpy()
  let r = await x402PayAndCall({ url: SELLER }, opts(seller({ headerless: true }).f, s.signer, ledger))
  assert.equal(r.skipped.reason, 'unparseable_quote')
  r = await x402PayAndCall({ url: SELLER }, opts(seller({ accepts: [req({ amount: '0.005' })] }).f, s.signer, ledger))
  assert.equal(r.skipped.reason, 'unparseable_quote')
  r = await x402PayAndCall({ url: SELLER }, opts(seller().f, s.signer, { reserve: () => { throw new Error('disk gone') }, spent: () => 0n }))
  assert.equal(r.skipped.reason, 'budget_unreadable')
  r = await x402PayAndCall({ url: SELLER }, opts(seller().f, s.signer, undefined, { ledgerPath: tmpdir() }))
  assert.equal(r.skipped.reason, 'budget_unreadable', 'a ledger that cannot be opened')
  r = await x402PayAndCall({ url: SELLER }, opts(seller().f, s.signer, ledger, { maxSpendUsd: 'ten dollars' }))
  assert.equal(r.skipped.reason, 'daily_cap_unreadable')
  const d = await x402Discover({ url: SELLER }, { fetch: seller({ headerless: true }).f, attestUrl: ATTEST })
  assert.deepEqual([d.outcome, d.decision], ['unparseable_quote', 'do_not_pay'])
  assert.equal(s.calls.length, 0)
  ledger.close()
})

test('3. restart persistence: a new process on the same ledger file still counts the prior spend', async () => {
  const path = tmp()
  const s = signerSpy(), sell = seller()
  let ledger = await openWalletLedger(path)
  for (let i = 0; i < 2; i++) assert.equal((await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger, { maxSpendUsd: '0.01' }))).paid, true)
  ledger.close()
  ledger = await openWalletLedger(path) // the restart
  assert.equal(ledger.spent((await import('../src/pay.mjs')).walletId(ADDR)), 10000n)
  const r = await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger, { maxSpendUsd: '0.01' }))
  assert.equal(r.skipped.reason, 'over_wallet_cap')
  assert.equal(s.calls.length, 2)
  // and with the ledger path instead of an open ledger (the action's own path)
  const r2 = await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, undefined, { ledgerPath: path, maxSpendUsd: '0.01' }))
  assert.equal(r2.skipped.reason, 'over_wallet_cap')
  ledger.close()
})

test('4. limit-change persistence: raising or lowering the cap mid-run never resets the spent count', async () => {
  const ledger = await openWalletLedger(tmp())
  const s = signerSpy(), sell = seller()
  const pay = (cap) => x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger, { maxSpendUsd: cap }))
  assert.equal((await pay('0.01')).paid, true)
  assert.equal((await pay('0.01')).paid, true)
  assert.equal((await pay('0.01')).skipped.reason, 'over_wallet_cap')
  const raised = await pay('0.015')
  assert.equal(raised.paid, true, 'a higher cap allows only the difference')
  assert.equal(raised.caps.wallet_spent_usd_24h, '0.015')
  assert.equal((await pay('0.015')).skipped.reason, 'over_wallet_cap')
  assert.equal((await pay('0.005')).skipped.reason, 'over_wallet_cap', 'a lower cap does not forget the spend')
  assert.equal((await pay('0.02')).caps.wallet_spent_usd_24h, '0.02')
  assert.equal(s.calls.length, 4)
  ledger.close()
})

test('5. discover -> pay -> retry -> verify: a valid receipt passes, a one-byte tampered receipt fails', async () => {
  const ledger = await openWalletLedger(tmp())
  const s = signerSpy(), sell = seller()
  const d = await x402Discover({ url: SELLER }, { fetch: sell.f, attestUrl: ATTEST })
  assert.equal(d.decision, 'payable')
  assert.equal(d.attestation.verdict, 'verified')
  assert.deepEqual(d.quote[0], { scheme: 'exact', network: 'eip155:8453', asset: 'USDC', amount_atomic: '5000', usd: '0.005', max_timeout_seconds: 60, allowed: true })
  assert.equal(s.calls.length, 0, 'discovery signs nothing')
  const r = await x402PayAndCall({ url: SELLER }, opts(sell.f, s.signer, ledger))
  assert.equal(r.paid, true)
  assert.equal(r.status, 200)
  assert.deepEqual(r.body, { ok: true, answer: 42 })
  assert.equal(r.payment.success, true)
  assert.equal(r.receipt.valid, true)
  assert.equal(s.calls.length, 1)
  assert.equal(sell.log.paid, 1)
  const jwsText = r.headers['x-caelara-receipt']
  assert.equal((await verifyJws(jwsText, JWKS)).ok, true)
  const i = jwsText.lastIndexOf('.') + 5
  const tampered = jwsText.slice(0, i) + (jwsText[i] === 'A' ? 'B' : 'A') + jwsText.slice(i + 1)
  assert.equal((await verifyJws(tampered, JWKS)).ok, false)
  // no wallet or pay-to address in what the agent gets back
  const out = JSON.stringify({ d, r: { ...r, raw: undefined } }).toLowerCase()
  assert.ok(!out.includes(ADDR.slice(2)) && !out.includes(PAY_TO.slice(2)), 'no addresses')
  // an endpoint that does not attest as verified is never paid
  const bad = seller({ verdict: 'cloaked' })
  const refused = await x402PayAndCall({ url: SELLER }, opts(bad.f, s.signer, ledger))
  assert.equal(refused.skipped.reason, 'endpoint_not_verified')
  assert.equal(bad.log.paid, 0)
  assert.equal(s.calls.length, 1)
  ledger.close()
})

test('6. atomic units: $0.005 is maxAmountPerPayment 5000 exactly; a $0.005 cap refuses a $0.006 quote', async () => {
  const ledger = await openWalletLedger(tmp())
  let s = signerSpy(), sp = schemeSpy(s.signer)
  const r = await x402PayAndCall({ url: SELLER, maxPriceUsd: 0.005 }, opts(seller().f, s.signer, ledger, { scheme: sp.scheme }))
  assert.equal(r.paid, true)
  assert.equal(sp.seen.length, 1)
  assert.equal(sp.seen[0].maxAmountPerPayment, '5000', 'the cap the signer is given, in base units')
  assert.equal(s.calls[0].message.value, 5000n, 'the authorization signs 5000 base units')
  s = signerSpy(); sp = schemeSpy(s.signer)
  const over = await x402PayAndCall({ url: SELLER, maxPriceUsd: 0.005 }, opts(seller({ accepts: [req({ amount: '6000' })] }).f, s.signer, ledger, { scheme: sp.scheme }))
  assert.equal(over.skipped.reason, 'over_call_cap')
  assert.equal(sp.seen.length, 0)
  assert.equal(s.calls.length, 0)
  assert.equal(usdToAtomic('0.005'), 5000n)
  assert.equal(usdToAtomic(0.005), 5000n)
  assert.equal(usdToAtomic('0.0000009'), 0n, 'below one base unit is zero, never rounded up')
  assert.equal(usdToAtomic('1e-3'), null)
  assert.equal(usdToAtomic('-1'), null)
  assert.equal(atomicToUsd(250000n), '0.25')
  ledger.close()
})

test('7. assets allowlist: a token or network outside it is refused before signing', async () => {
  const ledger = await openWalletLedger(tmp())
  const s = signerSpy()
  let r = await x402PayAndCall({ url: SELLER }, opts(seller({ accepts: [req({ asset: '0x' + '33'.repeat(20) })] }).f, s.signer, ledger))
  assert.equal(r.skipped.reason, 'asset_not_allowed')
  r = await x402PayAndCall({ url: SELLER }, opts(seller({ accepts: [req({ network: 'eip155:1' })] }).f, s.signer, ledger))
  assert.ok(['asset_not_allowed', 'network_not_allowed'].includes(r.skipped.reason), r.skipped.reason)
  r = await x402PayAndCall({ url: SELLER }, opts(seller({ accepts: [req({ maxTimeoutSeconds: 86400 })] }).f, s.signer, ledger))
  assert.equal(r.skipped.reason, 'validity_window_too_long')
  const d = await x402Discover({ url: SELLER }, { fetch: seller({ accepts: [req({ asset: '0x' + '33'.repeat(20) })] }).f, attestUrl: ATTEST })
  assert.deepEqual([d.decision, d.reason, d.quote[0].asset], ['do_not_pay', 'asset_not_allowed', 'unlisted'])
  assert.equal(s.calls.length, 0)
  ledger.close()
})

test('the AgentKit wallet provider adapter and the runtime header on Caelara Labs hosts only', async () => {
  const wp = { getAddress: () => ADDR, signTypedData: async () => '0xsig' }
  const sg = signerFromWalletProvider(wp)
  assert.equal(sg.address, ADDR)
  assert.equal(await sg.signTypedData({}), '0xsig')
  assert.equal(signerFromWalletProvider({}), null)
  const seen = []
  const f = async (input, init) => { const r = input instanceof Request ? input : new Request(input, init); seen.push([r.url, r.headers.get('x-caelara-runtime')]); return new Response('{}', { status: 200 }) }
  await x402Discover({ url: 'https://api.caelaralabs.com/v1/x' }, { fetch: f })
  await x402Discover({ url: SELLER }, { fetch: f })
  assert.deepEqual(seen, [['https://api.caelaralabs.com/v1/x', 'agentkit'], [SELLER, null]])
})
