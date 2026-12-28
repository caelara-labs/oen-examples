// Opt-in direct on-chain USDC payment for the gateway's "onchain-transfer" rails (Ethereum, Arbitrum, Solana; Base too when a
// server offers it). Off unless the operator lists the networks (option onchainRails or CAELARA_ONCHAIN_RAILS). A transfer
// cannot be called back, so everything that can refuse runs before it is sent: the endpoint attestation (in pay.mjs), the
// official USDC contract or mint for the network, the per-call cap and the per-wallet rolling 24-hour reservation.
//
// Flow:
//   1. the 402 carries an onchain-transfer accept and onchain.challenge_id
//   2. a random 32-byte proof; tag = SHA-256("oen-onchain-bind:v1:<challenge_id>:<proof>")
//   3. the operator's own sender sends the USDC transfer with the tag (EVM: appended calldata; Solana: a Memo instruction)
//   4. the call is retried with X-Onchain-Payment {chain, asset, tx, challenge_id, proof} until the gateway sees it final
// On a finality timeout the payment is "pending": the transaction and its proof are kept in the ledger, the spend stays
// counted, and the same endpoint is refused for this wallet until the transfer finalizes (a later call redeems it once,
// with no new transfer) or the operator abandons it (resolveOnchain). Nothing is ever sent twice.
import { createHash, randomBytes } from 'node:crypto'

export const ONCHAIN_SCHEME = 'onchain-transfer'
export const ONCHAIN_HEADER = 'X-Onchain-Payment'
export const BIND_PREFIX = 'oen-onchain-bind:v1:'
export const SOLANA_CAIP2 = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
// Circle's USDC per network (6 decimals). Only these are ever paid.
export const OFFICIAL_USDC = {
  'eip155:1': '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
  'eip155:8453': '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
  'eip155:42161': '0xaf88d065e77c8cc2239327c5edb3a432268e5831',
  [SOLANA_CAIP2]: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
}
// How long to keep retrying the redeem before the payment is left pending (Ethereum 12, Arbitrum 60, Base 30 blocks).
export const FINALITY_TIMEOUT_MS = { 'eip155:1': 600_000, 'eip155:42161': 300_000, 'eip155:8453': 300_000, [SOLANA_CAIP2]: 180_000 }
const RETRYABLE = new Set(['insufficient_confirmations', 'tx_not_found', 'rpc_unavailable'])
const familyOf = (network) => (network.startsWith('solana:') ? 'solana' : 'evm')
const canonicalNetwork = (n) => (n === 'solana:mainnet' ? SOLANA_CAIP2 : n)

// The networks the operator opted into: an explicit list, or CAELARA_ONCHAIN_RAILS (comma separated). Empty means off.
export function onchainRailsOf(opt, env = process.env) {
  const raw = opt ?? env.CAELARA_ONCHAIN_RAILS ?? ''
  const list = Array.isArray(raw) ? raw : String(raw).split(',')
  return [...new Set(list.map((s) => canonicalNetwork(String(s).trim())).filter((n) => n in OFFICIAL_USDC))]
}

export const bindingTag = (challenge, proof) => createHash('sha256').update(BIND_PREFIX + challenge + ':' + proof).digest('hex')

// The onchain-transfer accept to pay: on an opted-in network, USDC with 6 decimals at the official contract or mint.
export function pickOnchainAccept(accepts, rails) {
  const offered = (accepts ?? []).filter((a) => a?.scheme === ONCHAIN_SCHEME)
  if (!offered.length) return { reason: 'no_onchain_rail' }
  const enabled = offered.filter((a) => rails.includes(canonicalNetwork(String(a.network))))
  if (!enabled.length) return { reason: 'rail_not_enabled' }
  for (const a of enabled) {
    const network = canonicalNetwork(String(a.network))
    const official = OFFICIAL_USDC[network]
    const token = familyOf(network) === 'evm' ? String(a.asset).toLowerCase() : String(a.asset)
    if (token !== official || (a.extra?.symbol && a.extra.symbol !== 'USDC') || (a.extra?.decimals !== undefined && a.extra.decimals !== 6)) continue
    if (!/^\d{1,30}$/.test(String(a.amount ?? '')) || BigInt(a.amount) === 0n) return { reason: 'unparseable_quote' }
    return { accept: { ...a, network, wireNetwork: String(a.network), amount: BigInt(a.amount) } }
  }
  return { reason: 'asset_not_allowed' }
}

// EVM calldata for transfer(to, amount) with the 32-byte tag appended (standard tokens ignore trailing calldata).
export function evmTransferData(to, amount, tagHex) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(to) || !/^[0-9a-f]{64}$/.test(tagHex)) throw new Error('bad transfer arguments')
  return '0xa9059cbb' + to.slice(2).toLowerCase().padStart(64, '0') + BigInt(amount).toString(16).padStart(64, '0') + tagHex
}

// An AgentKit EvmWalletProvider as an on-chain sender: one sendTransaction on the wallet's own network. Returns null when the
// provider cannot send. The network is checked before anything is reserved or sent.
export function evmSenderFromWalletProvider(wp) {
  if (!wp || typeof wp.sendTransaction !== 'function') return null
  return {
    family: 'evm',
    network: async () => { const n = await wp.getNetwork?.(); return n?.chainId ? `eip155:${String(n.chainId)}` : null },
    send: async ({ token, to, amount, tag }) => ({ tx: String(await wp.sendTransaction({ to: token, data: evmTransferData(to, amount, tag) })) }),
  }
}

/**
 * Pays one onchain-transfer accept and redeems it. ctx: { url, method, headers, body, terms (the 402 body), accept,
 * ledger, wallet, perCallMicro, dailyMicro, sender, fetch, finalityTimeoutMs, pollMs, requestHeaders }.
 */
export async function payOnchain(ctx) {
  const { accept, ledger, wallet, sender } = ctx
  const refuse = (reason, extra = {}) => ({ paid: false, refused: true, skipped: { reason }, ...extra })
  const challenge = String(ctx.terms?.onchain?.challenge_id ?? '').toLowerCase()
  if (!/^[0-9a-f]{32}$/.test(challenge)) return refuse('unparseable_quote')
  if (!sender || sender.family !== familyOf(accept.network)) return refuse('no_sender_for_rail', { network: accept.wireNetwork })
  if (sender.network) {
    let n = null
    try { n = await sender.network() } catch { n = null }
    if (n !== accept.network) return refuse('wrong_wallet_network', { network: accept.wireNetwork })
  }
  // Caps before anything irreversible: USDC has 6 decimals, so base units are micro-dollars.
  const micro = accept.amount
  if (micro > ctx.perCallMicro) return refuse('over_call_cap')
  let r
  try { r = ledger.reserve(wallet, micro, ctx.dailyMicro) } catch { return refuse('budget_unreadable') }
  if (!r.ok) return refuse('over_wallet_cap')

  const proof = randomBytes(32).toString('hex')
  const tag = bindingTag(challenge, proof)
  let tx
  try {
    tx = (await sender.send({ network: accept.network, token: accept.asset, to: accept.payTo, amount: accept.amount, tag, memo: tag }))?.tx
  } catch {
    tx = null
  }
  // The reservation stays: a send that errored may still have reached the chain.
  if (!tx) return refuse('broadcast_failed', { spent_counted: true })
  const pending = { challenge_id: challenge, wallet, resource: ctx.resource, network: accept.network, wire_network: accept.wireNetwork, tx: String(tx), proof, url: ctx.url, method: ctx.method ?? 'GET', body: ctx.body ?? null }
  ledger.addPending(pending)
  return redeem(pending, ctx)
}

// Retries the call with the claim until the gateway sees the transfer final, the timeout passes, or it refuses for good.
export async function redeem(p, ctx, { once = false } = {}) {
  const doFetch = ctx.fetch ?? fetch
  const claim = JSON.stringify({ chain: p.wire_network, asset: 'USDC', tx: p.tx, challenge_id: p.challenge_id, proof: p.proof })
  const until = Date.now() + (ctx.finalityTimeoutMs ?? FINALITY_TIMEOUT_MS[p.network] ?? 300_000)
  const pollMs = ctx.pollMs ?? 15_000
  for (;;) {
    const h = ctx.requestHeaders(p.url, ctx.headers)
    h.set(ONCHAIN_HEADER, claim)
    const res = await doFetch(p.url, { method: p.method, headers: h, body: p.body ?? undefined })
    if (res.status !== 402) {
      ctx.ledger.setPending(p.tx, res.ok ? 'redeemed' : 'served_error')
      return { paid: true, rail: p.wire_network, tx: p.tx, status: res.status, response: res }
    }
    let code = null
    try { code = (await res.json())?.onchain?.error ?? null } catch { code = null }
    if (code && !RETRYABLE.has(code)) {
      ctx.ledger.setPending(p.tx, 'refused')
      return { paid: false, refused: true, skipped: { reason: `onchain_${code}` }, rail: p.wire_network, tx: p.tx, spent_counted: true }
    }
    if (once || Date.now() + pollMs >= until) {
      return { paid: false, pending: true, rail: p.wire_network, tx: p.tx, challenge_id: p.challenge_id, spent_counted: true, skipped: { reason: 'finality_timeout' } }
    }
    await new Promise((r) => setTimeout(r, pollMs))
  }
}

// Operator decision on a pending transfer for this wallet and endpoint: 'retry' redeems once (no new transfer), 'abandon'
// closes it so a new challenge may be paid. Either way the spend stays counted.
export async function resolveOnchain(ledger, wallet, resource, decision, ctx) {
  const p = ledger.pendingFor(wallet, resource)
  if (!p) return { resolved: false, reason: 'nothing_pending' }
  if (decision === 'abandon') { ledger.setPending(p.tx, 'abandoned'); return { resolved: true, status: 'abandoned', tx: p.tx } }
  if (decision === 'retry') return redeem(p, ctx, { once: true })
  return { resolved: false, reason: 'decision must be retry or abandon' }
}
