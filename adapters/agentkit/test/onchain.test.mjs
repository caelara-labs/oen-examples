// The opt-in onchain-transfer path, offline: a stubbed 402 seller that speaks the gateway's on-chain terms, a stubbed
// attestation, a sender whose send() is a spy (nothing is ever broadcast) and a real node:sqlite ledger in a temp folder.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { x402PayAndCall, openWalletLedger, walletId, resourceKey } from '../src/pay.mjs'
import { OFFICIAL_USDC, SOLANA_CAIP2, BIND_PREFIX, evmTransferData, evmSenderFromWalletProvider, onchainRailsOf, resolveOnchain } from '../src/onchain.mjs'

const SELLER = 'https://seller.example.com/v1/thing'
const ATTEST = 'https://attest.test/v1/agent-endpoint-attestation'
const ADDR = '0x' + '11'.repeat(20)
const PAY_TO = '0x' + '22'.repeat(20)
const SOL_PAY_TO = '9'.repeat(44)
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64')
const tmp = () => join(mkdtempSync(join(tmpdir(), 'caelara-onchain-')), 'wallet-spend.sqlite')
const sha = (s) => createHash('sha256').update(s).digest('hex')

const exact = { scheme: 'exact', network: 'eip155:8453', amount: '5000', asset: OFFICIAL_USDC['eip155:8453'], payTo: PAY_TO, maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' } }
const rail = (network, o = {}) => ({ scheme: 'onchain-transfer', network, amount: '5000', asset: network.startsWith('solana') ? OFFICIAL_USDC[SOLANA_CAIP2] : OFFICIAL_USDC[network], payTo: network.startsWith('solana') ? SOL_PAY_TO : PAY_TO, maxTimeoutSeconds: 86400, extra: { symbol: 'USDC', decimals: 6, header: 'X-Onchain-Payment', finality: 'finalized' }, ...o })
const ALL_RAILS = [rail('eip155:1'), rail('eip155:42161'), rail(SOLANA_CAIP2)]

// final: whether the seller sees the transfer as final yet (a function, so a test can flip it).
function seller({ accepts = ALL_RAILS, final = () => true } = {}) {
  const log = { unpaid: 0, claims: [], attest: 0, cids: [] }
  const f = async (input, init) => {
    const r = input instanceof Request ? input : new Request(input, init)
    if (r.url === ATTEST) { log.attest++; return Response.json({ verdict: 'verified', reasons: [], attestation: { kid: 'k', digest: 'd' } }) }
    if (r.url !== SELLER) return new Response('nope', { status: 404 })
    const claim = r.headers.get('X-Onchain-Payment')
    const terms = { x402Version: 2, error: 'payment required', resource: { url: SELLER }, accepts }
    const wall = (error, cid) => new Response(JSON.stringify({ ...terms, onchain: { header: 'X-Onchain-Payment', challenge_id: cid, ...(error ? { error } : {}) } }), { status: 402, headers: { 'PAYMENT-REQUIRED': b64(terms), 'Content-Type': 'application/json' } })
    if (!claim) { log.unpaid++; const cid = log.unpaid.toString(16).padStart(32, '0'); log.cids.push(cid); return wall(undefined, cid) }
    log.claims.push(JSON.parse(claim))
    if (!final()) return wall('insufficient_confirmations', 'ff'.repeat(16))
    return Response.json({ ok: true, answer: 42 }, { headers: { 'X-OEN-Settlement': 'f'.repeat(64) } })
  }
  return { f, log }
}
function senderSpy(family, { network } = {}) {
  const sends = []
  return { sends, sender: { family, address: family === 'evm' ? ADDR : SOL_PAY_TO.replace(/9/g, '8'), ...(network ? { network: async () => network } : {}), send: async (a) => { sends.push(a); const n = sends.length; return { tx: family === 'evm' ? '0x' + 'cd'.repeat(31) + n.toString(16).padStart(2, '0') : '5'.repeat(87) + n } } } }
}
const signer = { address: ADDR, signTypedData: async () => { throw new Error('never signed on the on-chain path') } }
const opts = (f, ledger, extra = {}) => ({ fetch: f, signer, ledger, attestUrl: ATTEST, attestCache: new Map(), pollMs: 0, ...extra })

test('O1. off by default: an endpoint offering only onchain-transfer rails is refused rail_not_enabled, nothing sent', async () => {
  const ledger = await openWalletLedger(tmp())
  const sell = seller(), s = senderSpy('evm', { network: 'eip155:42161' })
  const r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainSender: s.sender, onchainRails: undefined }))
  assert.equal(r.refused, true)
  assert.equal(r.skipped.reason, 'rail_not_enabled')
  assert.deepEqual(r.onchain_rails_offered, ['eip155:1', 'eip155:42161', SOLANA_CAIP2])
  assert.equal(s.sends.length, 0)
  assert.equal(sell.log.claims.length, 0)
  assert.equal(ledger.spent(walletId(ADDR)), 0n, 'nothing reserved')
  assert.deepEqual(onchainRailsOf(undefined, {}), [], 'no env, no rails')
  assert.deepEqual(onchainRailsOf(undefined, { CAELARA_ONCHAIN_RAILS: 'eip155:42161, solana:mainnet, eip155:999' }), ['eip155:42161', SOLANA_CAIP2], 'env opt-in; unknown networks dropped')
  ledger.close()
})

test('O2. EVM opted in: one tagged transfer, then the call is retried with X-Onchain-Payment and served', async () => {
  const ledger = await openWalletLedger(tmp())
  const sell = seller({ accepts: [rail('eip155:42161')] }), s = senderSpy('evm', { network: 'eip155:42161' })
  const r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: ['eip155:42161'], onchainSender: s.sender }))
  assert.equal(r.paid, true)
  assert.equal(r.status, 200)
  assert.equal(r.body.answer, 42)
  assert.equal(s.sends.length, 1, 'exactly one transfer')
  const sent = s.sends[0]
  assert.equal(sent.token, OFFICIAL_USDC['eip155:42161'])
  assert.equal(sent.amount, 5000n)
  assert.equal(sent.to, PAY_TO)
  assert.match(sent.tag, /^[0-9a-f]{64}$/)
  const claim = sell.log.claims[0]
  assert.deepEqual(Object.keys(claim).sort(), ['asset', 'chain', 'challenge_id', 'proof', 'tx'])
  assert.equal(claim.chain, 'eip155:42161')
  assert.equal(claim.challenge_id, sell.log.cids[0])
  assert.equal(sha(BIND_PREFIX + sell.log.cids[0] + ':' + claim.proof), sent.tag, 'the tag binds this challenge and the private proof')
  assert.equal(r.caps.wallet_spent_usd_24h, '0.005')
  // The wallet-provider sender appends the tag after transfer(address,uint256).
  const txs = []
  const wpSender = evmSenderFromWalletProvider({ getNetwork: async () => ({ chainId: 42161 }), sendTransaction: async (t) => { txs.push(t); return '0x' + 'ee'.repeat(32) } })
  assert.equal(await wpSender.network(), 'eip155:42161')
  await wpSender.send({ token: sent.token, to: PAY_TO, amount: 5000n, tag: sent.tag })
  assert.equal(txs[0].to, sent.token)
  assert.equal(txs[0].data, evmTransferData(PAY_TO, 5000n, sent.tag))
  assert.ok(txs[0].data.startsWith('0xa9059cbb') && txs[0].data.endsWith(sent.tag) && txs[0].data.length === 2 + 8 + 128 + 64)
  ledger.close()
})

test('O3. Solana opted in under its CAIP-2 id: one transfer with the tag as memo, claim names the CAIP-2 id', async () => {
  const ledger = await openWalletLedger(tmp())
  const sell = seller({ accepts: [rail(SOLANA_CAIP2)] }), s = senderSpy('solana')
  const r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: [SOLANA_CAIP2], onchainSender: s.sender }))
  assert.equal(r.paid, true)
  assert.equal(s.sends.length, 1)
  assert.equal(s.sends[0].memo, s.sends[0].tag, 'the memo carries the 64-hex tag')
  assert.equal(s.sends[0].token, OFFICIAL_USDC[SOLANA_CAIP2])
  assert.equal(sell.log.claims[0].chain, SOLANA_CAIP2)
  ledger.close()
})

test('O4. over the per-call or the per-wallet cap: refused before any transfer', async () => {
  const ledger = await openWalletLedger(tmp())
  const sell = seller({ accepts: [rail('eip155:1')] }), s = senderSpy('evm', { network: 'eip155:1' })
  let r = await x402PayAndCall({ url: SELLER, maxPriceUsd: '0.001' }, opts(sell.f, ledger, { onchainRails: ['eip155:1'], onchainSender: s.sender }))
  assert.equal(r.skipped.reason, 'over_call_cap')
  r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: ['eip155:1'], onchainSender: s.sender, maxSpendUsd: '0.004' }))
  assert.equal(r.skipped.reason, 'over_wallet_cap')
  assert.equal(s.sends.length, 0, 'no transfer past either cap')
  assert.equal(sell.log.claims.length, 0)
  ledger.close()
})

test('O5. an unlisted token contract or mint on an opted-in network is refused, nothing sent', async () => {
  const ledger = await openWalletLedger(tmp())
  const s = senderSpy('evm', { network: 'eip155:42161' })
  let sell = seller({ accepts: [rail('eip155:42161', { asset: '0x' + '33'.repeat(20) })] })
  let r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: ['eip155:42161'], onchainSender: s.sender }))
  assert.equal(r.skipped.reason, 'asset_not_allowed')
  sell = seller({ accepts: [rail(SOLANA_CAIP2, { asset: 'So11111111111111111111111111111111111111112' })] })
  r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: [SOLANA_CAIP2], onchainSender: senderSpy('solana').sender }))
  assert.equal(r.skipped.reason, 'asset_not_allowed')
  sell = seller({ accepts: [rail('eip155:42161', { extra: { symbol: 'USDC', decimals: 18 } })] })
  r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: ['eip155:42161'], onchainSender: s.sender }))
  assert.equal(r.skipped.reason, 'asset_not_allowed', 'wrong decimals')
  assert.equal(s.sends.length, 0)
  ledger.close()
})

test('O6. finality timeout: pending with the tx, spend kept, no rebroadcast and no new challenge until it finalizes or is abandoned', async () => {
  const ledger = await openWalletLedger(tmp())
  let isFinal = false
  const sell = seller({ accepts: [rail('eip155:1')], final: () => isFinal }), s = senderSpy('evm', { network: 'eip155:1' })
  const o = opts(sell.f, ledger, { onchainRails: ['eip155:1'], onchainSender: s.sender, finalityTimeoutMs: 0 })
  let r = await x402PayAndCall({ url: SELLER }, o)
  assert.equal(r.pending, true)
  assert.equal(r.paid, false)
  assert.equal(r.tx, '0x' + 'cd'.repeat(31) + '01')
  assert.equal(r.challenge_id, sell.log.cids[0])
  assert.equal(r.skipped.reason, 'finality_timeout')
  assert.equal(r.caps.wallet_spent_usd_24h, '0.005', 'the reservation stays counted')
  assert.equal(sell.log.unpaid, 1)
  // A second attempt: no transfer, no fresh 402, only the same claim again; still pending.
  r = await x402PayAndCall({ url: SELLER }, o)
  assert.equal(r.refused, true)
  assert.equal(r.skipped.reason, 'onchain_pending')
  assert.equal(r.tx, '0x' + 'cd'.repeat(31) + '01')
  assert.equal(s.sends.length, 1, 'never rebroadcast')
  assert.equal(sell.log.unpaid, 1, 'no new challenge opened')
  assert.deepEqual(sell.log.claims.map((c) => c.challenge_id), [sell.log.cids[0], sell.log.cids[0]], 'the same challenge_id, never a fresh one')
  assert.equal(r.caps.wallet_spent_usd_24h, '0.005', 'counted once')
  // It finalizes: the next call redeems the same transfer once.
  isFinal = true
  r = await x402PayAndCall({ url: SELLER }, o)
  assert.equal(r.paid, true)
  assert.equal(s.sends.length, 1)
  assert.equal(sell.log.unpaid, 1)
  // Afterwards a new call is a new payment.
  r = await x402PayAndCall({ url: SELLER }, o)
  assert.equal(r.paid, true)
  assert.equal(s.sends.length, 2)
  // Abandon: the operator closes a pending transfer; the spend stays counted and a new challenge may be paid.
  isFinal = false
  r = await x402PayAndCall({ url: SELLER }, o)
  assert.equal(r.pending, true)
  const wallet = walletId(ADDR), resource = resourceKey(SELLER, 'GET')
  assert.equal((await resolveOnchain(ledger, wallet, resource, 'abandon')).status, 'abandoned')
  assert.equal(ledger.pendingFor(wallet, resource), null)
  assert.equal(ledger.spent(wallet), 15000n, 'three transfers, all counted')
  ledger.close()
})

test('O7. an allowed Base exact accept still wins when rails are opted in; wrong wallet network refuses', async () => {
  const ledger = await openWalletLedger(tmp())
  const s = senderSpy('evm', { network: 'eip155:8453' })
  const sell = seller({ accepts: [rail('eip155:42161')] })
  const r = await x402PayAndCall({ url: SELLER }, opts(sell.f, ledger, { onchainRails: ['eip155:42161'], onchainSender: s.sender }))
  assert.equal(r.skipped.reason, 'wrong_wallet_network')
  assert.equal(s.sends.length, 0)
  const sell2 = seller({ accepts: [exact, rail('eip155:42161')] })
  const s2 = senderSpy('evm', { network: 'eip155:42161' })
  const sig = { address: ADDR, calls: 0, signTypedData: async () => { sig.calls++; return '0x' + 'ab'.repeat(65) } }
  await x402PayAndCall({ url: SELLER }, opts(sell2.f, ledger, { signer: sig, onchainRails: ['eip155:42161'], onchainSender: s2.sender }))
  assert.equal(s2.sends.length, 0, 'Base exact is preferred: no transfer')
  assert.equal(sig.calls, 1, 'signed the Base exact authorization instead')
  ledger.close()
})
