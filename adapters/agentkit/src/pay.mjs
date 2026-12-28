// Wallet-native x402 v2 payments for AgentKit agents: discover an endpoint's payment terms, attest the endpoint, then pay
// and retry through the official buyer client (@x402/fetch wrapFetchWithPayment over an @x402/core x402Client with spend
// controls, and @x402/evm ExactEvmScheme for the signature). Zero custody: the agent's own wallet provider signs; this
// package never holds a key, never moves funds itself and never prints a wallet address.
//
// Two caps, both enforced before any signature:
//   per call    maxPriceUsd (default DEFAULT_MAX_PRICE_USD): the x402Client spend control maxAmountPerPayment, in the
//               asset's base units (USDC: 6 decimals, so $0.25 = 250000), re-checked in the before-payment hook.
//   per wallet  CAELARA_MAX_SPEND US dollars in any rolling 24 hours (default DEFAULT_DAILY_CAP_USD). Counted per wallet
//               (a salted hash of the address), not per process or key, in one SQLite file (node:sqlite). Each payment is
//               reserved in a single BEGIN IMMEDIATE transaction, so replicas on one host and restarts share one budget.
//               Changing the cap never resets the count: the count is the ledger, the cap is read on every call.
// Fail closed: an unreadable ledger, an unreadable cap, a quote that is not an integer amount, an asset or network outside
// the allowlist, or a validity window longer than maxValiditySeconds refuses the payment with nothing signed.
import { createHash } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { wrapFetchWithPayment, x402Client, x402HTTPClient, decodePaymentResponseHeader } from '@x402/fetch'
import { ONCHAIN_SCHEME, onchainRailsOf, pickOnchainAccept, payOnchain, redeem } from './onchain.mjs'
import { ExactEvmScheme, getDefaultAsset } from '@x402/evm'
import { verifyJws } from './core.mjs'

// Defaults: a Caelara Labs atomic call is $0.005 and a composite $0.025, so $0.25 a call clears any listed call with room
// for third-party prices, and $1.00 a day bounds a runaway loop on one wallet to a dollar.
export const DEFAULT_MAX_PRICE_USD = '0.25' // 250000 USDC base units
export const DEFAULT_DAILY_CAP_USD = '1.00' // 1000000 USDC base units
export const DEFAULT_MAX_VALIDITY_SECONDS = 300
export const WINDOW_MS = 86_400_000
export const ATTEST_URL = 'https://agent.caelaralabs.com/v1/agent-endpoint-attestation'
export const ATTEST_TTL_MS = 3_600_000
export const DEFAULT_ALLOWED_ASSETS = [{ network: 'eip155:8453', symbol: 'USDC' }]
// Sent only to Caelara Labs hosts: the gateway counts these callers as agentkit_payer (lib/caller-class.ts).
export const RUNTIME_HEADER = ['X-Caelara-Runtime', 'agentkit']
const UA = 'CaelaraLabs-Engine/1.0 agentkit-pay'
const USD_DECIMALS = 6 // the ledger counts micro-dollars

const isCaelaraHost = (u) => { try { const h = new URL(u).hostname; return h === 'caelaralabs.com' || h.endsWith('.caelaralabs.com') } catch { return false } }

// A US dollar amount (string or number) as integer base units, with no floating point: "0.005" at 6 decimals is 5000n.
// Digits past `decimals` are dropped (a cap never rounds up). null for anything else (negative, NaN, exponent form).
export function usdToAtomic(usd, decimals = USD_DECIMALS) {
  const s = typeof usd === 'number' ? (Number.isFinite(usd) && usd >= 0 ? String(usd) : '') : String(usd ?? '').trim().replace(/^\$/, '')
  const m = /^(\d{1,12})(?:\.(\d+))?$/.exec(s)
  if (!m) return null
  return BigInt(m[1] + (m[2] ?? '').padEnd(decimals, '0').slice(0, decimals))
}
export const atomicToUsd = (atomic, decimals = USD_DECIMALS) => {
  const s = BigInt(atomic).toString().padStart(decimals + 1, '0')
  return `${s.slice(0, -decimals)}.${s.slice(-decimals)}`.replace(/(\.\d*?[1-9])0+$|\.0+$/, '$1')
}
// Base units of an asset with `decimals` as micro-dollars, rounded up (the ledger never under-counts).
const toMicro = (atomic, decimals) => decimals >= USD_DECIMALS
  ? (atomic + 10n ** BigInt(decimals - USD_DECIMALS) - 1n) / 10n ** BigInt(decimals - USD_DECIMALS)
  : atomic * 10n ** BigInt(USD_DECIMALS - decimals)

// The wallet as the ledger knows it: a hash of the lower-cased address. The address itself is never stored or returned.
export const walletId = (address) => createHash('sha256').update(`caelara-wallet/1:${String(address).toLowerCase()}`).digest('hex').slice(0, 32)

// Allowlist entries: { network, symbol } for a network's default asset (USDC on Base), or { network, asset, decimals }.
// Only USD stablecoins belong here: the daily cap counts every allowed asset as dollars.
export function resolveAllowedAssets(list = DEFAULT_ALLOWED_ASSETS) {
  return list.map((e) => {
    if (e.asset && Number.isInteger(e.decimals)) return { network: e.network, asset: String(e.asset).toLowerCase(), decimals: e.decimals, symbol: e.symbol ?? 'token' }
    const d = getDefaultAsset(e.network)
    if (!d || (e.symbol && d.symbol !== e.symbol)) throw new Error(`no default ${e.symbol ?? 'asset'} on ${e.network}`)
    return { network: e.network, asset: d.asset.toLowerCase(), decimals: d.decimals, symbol: d.symbol }
  })
}

// What a requirement asks for, against the allowlist and the validity limit. No pay-to address or asset address is kept.
export function requirementInfo(req, allowed, maxValiditySeconds = DEFAULT_MAX_VALIDITY_SECONDS) {
  const amount = String(req?.amount ?? req?.maxAmountRequired ?? '')
  const entry = allowed.find((a) => a.network === req?.network && a.asset === String(req?.asset ?? '').toLowerCase())
  const parseable = /^\d{1,30}$/.test(amount)
  const timeout = Number(req?.maxTimeoutSeconds)
  return {
    scheme: req?.scheme, network: req?.network, asset: entry ? entry.symbol : 'unlisted',
    amount_atomic: parseable ? amount : null,
    usd: entry && parseable ? atomicToUsd(BigInt(amount), entry.decimals) : null,
    max_timeout_seconds: Number.isFinite(timeout) ? timeout : null,
    allowed: !!entry, parseable, validity_ok: Number.isFinite(timeout) && timeout > 0 && timeout <= maxValiditySeconds,
    entry,
  }
}
const publicInfo = ({ entry, parseable, validity_ok, ...rest }) => rest

// ------------------------------------------------------------------------------------------------ per-wallet ledger
export const defaultLedgerPath = () => process.env.CAELARA_WALLET_LEDGER || join(homedir(), '.caelaralabs', 'wallet-spend.sqlite')

export async function openWalletLedger(path = defaultLedgerPath()) {
  const { DatabaseSync } = await import('node:sqlite')
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true })
  const db = new DatabaseSync(path, { timeout: 5000 })
  db.exec(`PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS wallet_spend (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      wallet TEXT NOT NULL,
      at INTEGER NOT NULL,
      usd_micro INTEGER NOT NULL CHECK (usd_micro > 0)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS wallet_spend_wallet_at ON wallet_spend (wallet, at);
    CREATE TABLE IF NOT EXISTS onchain_pending (
      challenge_id TEXT NOT NULL,
      wallet TEXT NOT NULL,
      resource TEXT NOT NULL,
      network TEXT NOT NULL,
      wire_network TEXT NOT NULL,
      tx TEXT PRIMARY KEY,
      proof TEXT NOT NULL,
      url TEXT NOT NULL,
      method TEXT NOT NULL,
      body TEXT,
      status TEXT NOT NULL,
      at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS onchain_pending_open ON onchain_pending (wallet, resource, status);`)
  const sum = db.prepare('SELECT COALESCE(SUM(usd_micro), 0) AS s FROM wallet_spend WHERE wallet = ? AND at > ?')
  sum.setReadBigInts(true)
  const insert = db.prepare('INSERT INTO wallet_spend (wallet, at, usd_micro) VALUES (?, ?, ?)')
  const spentAt = (wallet, now) => BigInt(sum.get(wallet, now - WINDOW_MS).s)
  return {
    path,
    spent: (wallet, now = Date.now()) => spentAt(wallet, now),
    // One write transaction: read the rolling sum, refuse past the cap, otherwise record the payment.
    reserve(wallet, usdMicro, capMicro, now = Date.now()) {
      db.exec('BEGIN IMMEDIATE')
      try {
        const spent = spentAt(wallet, now)
        if (spent + usdMicro > capMicro) { db.exec('ROLLBACK'); return { ok: false, spent } }
        insert.run(wallet, now, usdMicro)
        db.exec('COMMIT')
        return { ok: true, spent: spent + usdMicro }
      } catch (e) {
        try { db.exec('ROLLBACK') } catch { /* already closed */ }
        throw e
      }
    },
    // On-chain transfers sent but not yet redeemed. The proof stays in this local file only: it is what redeems the
    // transfer, so a pending payment can be finished later without sending anything again.
    addPending(p, now = Date.now()) {
      db.prepare('INSERT OR REPLACE INTO onchain_pending (challenge_id, wallet, resource, network, wire_network, tx, proof, url, method, body, status, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(p.challenge_id, p.wallet, p.resource, p.network, p.wire_network, p.tx, p.proof, p.url, p.method, p.body == null ? null : String(p.body), 'pending', now)
    },
    setPending(tx, status) { db.prepare('UPDATE onchain_pending SET status = ? WHERE tx = ?').run(status, tx) },
    pendingFor(wallet, resource) {
      return db.prepare("SELECT * FROM onchain_pending WHERE wallet = ? AND resource = ? AND status = 'pending' ORDER BY at LIMIT 1").get(wallet, resource) ?? null
    },
    close: () => db.close(),
  }
}

// One endpoint per wallet for the pending guard: method, origin and path (the query string is part of the call).
export const resourceKey = (url, method = 'GET') => { const u = new URL(url); return `${String(method).toUpperCase()} ${u.origin}${u.pathname}${u.search}` }

// ------------------------------------------------------------------------------------------------ discover
function requestHeaders(url, extra = {}) {
  const h = new Headers(extra)
  if (!h.has('user-agent')) h.set('User-Agent', UA)
  if (isCaelaraHost(url)) h.set(...RUNTIME_HEADER)
  return h
}
function checkUrl(url) {
  let u
  try { u = new URL(String(url)) } catch { throw new Error('url must be an absolute https URL') }
  if (u.protocol !== 'https:') throw new Error('url must be an absolute https URL')
  return u
}

// Payment terms from a 402: the PAYMENT-REQUIRED header (v2) or the body (v1), read by the same client code the wrapper uses.
export async function readQuote(res) {
  let body
  try { const t = await res.text(); body = t ? JSON.parse(t) : undefined } catch { body = undefined }
  try {
    const q = new x402HTTPClient(new x402Client()).getPaymentRequiredResponse((n) => res.headers.get(n), body)
    return Array.isArray(q?.accepts) && q.accepts.length ? q : null
  } catch {
    return null
  }
}

// The pre-execution screen: POST /v1/agent-endpoint-attestation on the endpoint before any payment decision.
export async function attestEndpoint(url, o = {}) {
  const doFetch = o.fetch ?? fetch
  const attestUrl = o.attestUrl ?? ATTEST_URL
  const h = requestHeaders(attestUrl, { 'Content-Type': 'application/json', ...(o.key ? { 'X-Caelara-Key': o.key } : {}) })
  try {
    const r = await doFetch(attestUrl, { method: 'POST', headers: h, body: JSON.stringify({ url: String(url), probe_x402: true }) })
    let j = null
    try { j = await r.json() } catch { /* not JSON */ }
    return { status: r.status, verdict: r.status === 200 ? (j?.verdict ?? null) : null, reasons: j?.reasons ?? [], kid: j?.attestation?.kid ?? null, digest: j?.attestation?.digest ?? null }
  } catch {
    return { status: 0, verdict: null, reasons: ['attestation_unreachable'], kid: null, digest: null }
  }
}

export async function x402Discover({ url, method = 'GET', body, headers } = {}, o = {}) {
  const target = checkUrl(url)
  const doFetch = o.fetch ?? fetch
  const allowed = resolveAllowedAssets(o.allowedAssets)
  const maxValidity = o.maxValiditySeconds ?? DEFAULT_MAX_VALIDITY_SECONDS
  const capCall = usdToAtomic(o.maxPriceUsd ?? DEFAULT_MAX_PRICE_USD)
  const r = await doFetch(target.href, { method, headers: requestHeaders(target.href, headers), body })
  if (r.status !== 402) return { outcome: r.ok ? 'no_payment_required' : 'not_payable', status: r.status, quote: null, attestation: null, decision: 'do_not_pay' }
  const q = await readQuote(r)
  if (!q) return { outcome: 'unparseable_quote', status: 402, quote: null, attestation: null, decision: 'do_not_pay', reason: 'unparseable_quote' }
  const accepts = q.accepts.map((a) => requirementInfo(a, allowed, maxValidity))
  const attestation = await attestEndpoint(target.href, o)
  const fits = accepts.find((a) => a.allowed && a.parseable && a.validity_ok && capCall !== null && toMicro(BigInt(a.amount_atomic), a.entry.decimals) <= capCall)
  const reason = attestation.verdict !== 'verified' ? 'endpoint_not_verified'
    : !accepts.some((a) => a.allowed) ? 'asset_not_allowed'
    : !accepts.some((a) => a.allowed && a.parseable) ? 'unparseable_quote'
    : !accepts.some((a) => a.allowed && a.validity_ok) ? 'validity_window_too_long'
    : !fits ? 'over_call_cap' : null
  return {
    outcome: 'payment_required', status: 402, x402_version: q.x402Version,
    quote: accepts.map(publicInfo), attestation,
    decision: reason ? 'do_not_pay' : 'payable', ...(reason ? { reason } : {}),
    caps: { max_price_usd: capCall === null ? null : atomicToUsd(capCall), max_validity_seconds: maxValidity },
  }
}

// ------------------------------------------------------------------------------------------------ pay and call
const KEEP = ['x-oen-request-hash', 'x-oen-response-hash', 'x-oen-receipt', 'x-oen-receipt-version', 'x-caelara-receipt', 'payment-response']
const kept = (h) => Object.fromEntries(KEEP.filter((k) => h.get(k) !== null).map((k) => [k, h.get(k)]))

function refusalOf(err, policyReason) {
  const m = String(err?.message ?? err)
  const aborted = /Payment creation aborted: ([a-z_]+)/.exec(m)
  if (aborted) return aborted[1]
  if (/Failed to parse payment requirements/.test(m)) return 'unparseable_quote'
  if (/maxAmountPerPayment/.test(m)) return 'over_call_cap'
  if (/only default assets|allowedAssets/.test(m)) return 'asset_not_allowed'
  if (/filtered out by policies/.test(m)) return policyReason ?? 'asset_not_allowed'
  if (/No client registered|No network\/scheme registered/.test(m)) return 'network_not_allowed'
  if (/Payment already attempted/.test(m)) return 'payment_already_attempted'
  return 'payment_error'
}

/**
 * Pays one x402 quote from the agent's own wallet and retries the call, within both caps.
 * o.signer      { address, signTypedData(typedData) } (an AgentKit EvmWalletProvider through signerFromWalletProvider)
 * o.ledger      a ledger from openWalletLedger(), or o.ledgerPath; unreadable means no payment
 * o.maxSpendUsd the per-wallet rolling 24-hour cap (CAELARA_MAX_SPEND, default DEFAULT_DAILY_CAP_USD)
 * maxPriceUsd   the per-call cap (default DEFAULT_MAX_PRICE_USD)
 */
export async function x402PayAndCall({ url, method = 'GET', body, headers, maxPriceUsd } = {}, o = {}) {
  const refuse = (reason, extra = {}) => ({ paid: false, refused: true, skipped: { reason }, ...extra })
  let target
  try { target = checkUrl(url) } catch { return refuse('bad_url') }
  const perCallMicro = usdToAtomic(maxPriceUsd ?? o.maxPriceUsd ?? DEFAULT_MAX_PRICE_USD)
  if (perCallMicro === null) return refuse('max_price_unreadable')
  if (perCallMicro === 0n) return refuse('paying_off')
  const dailyRaw = o.maxSpendUsd ?? process.env.CAELARA_MAX_SPEND
  const dailyMicro = usdToAtomic(dailyRaw === undefined || String(dailyRaw).trim() === '' ? DEFAULT_DAILY_CAP_USD : dailyRaw)
  if (dailyMicro === null) return refuse('daily_cap_unreadable')
  if (dailyMicro === 0n) return refuse('paying_off')
  const signer = o.signer
  const rails = onchainRailsOf(o.onchainRails)
  const sender = o.onchainSender ?? null
  const hasSigner = signer && typeof signer.address === 'string' && typeof signer.signTypedData === 'function'
  if (!hasSigner && !(rails.length && sender && typeof sender.address === 'string')) return refuse('no_wallet')
  let allowed
  try { allowed = resolveAllowedAssets(o.allowedAssets) } catch { return refuse('asset_not_allowed') }
  const maxValidity = o.maxValiditySeconds ?? DEFAULT_MAX_VALIDITY_SECONDS

  // The pre-execution screen first: no verified attestation, no payment.
  if (o.requireVerified !== false) {
    const cache = o.attestCache
    const hit = cache?.get(target.origin)
    const now = Date.now()
    const att = hit && now - hit.at < ATTEST_TTL_MS ? hit.att : await attestEndpoint(target.href, o)
    if (att.verdict === 'verified') cache?.set(target.origin, { at: hit?.at && now - hit.at < ATTEST_TTL_MS ? hit.at : now, att })
    else return refuse('endpoint_not_verified', { attestation: att })
  }

  let ledger = o.ledger
  try { ledger ??= await openWalletLedger(o.ledgerPath) } catch { return refuse('budget_unreadable') }
  const wallet = walletId(hasSigner ? signer.address : sender.address)
  const caps = (spent) => ({ max_price_usd: atomicToUsd(perCallMicro), wallet_cap_usd_24h: atomicToUsd(dailyMicro), wallet_spent_usd_24h: atomicToUsd(spent), wallet_remaining_usd_24h: atomicToUsd(dailyMicro > spent ? dailyMicro - spent : 0n) })
  const doFetch = o.fetch ?? fetch
  const resource = resourceKey(target.href, method)
  const onchainCtx = { url: target.href, method, body, headers, ledger, wallet, resource, perCallMicro, dailyMicro, sender, fetch: doFetch, requestHeaders, finalityTimeoutMs: o.finalityTimeoutMs, pollMs: o.pollMs }
  const settleOnchain = async (r) => {
    const { response, ...rest } = r
    const out = { ...rest, caps: caps(ledger.spent(wallet)) }
    if (!response) return out
    const raw = await response.text()
    let json = null
    try { json = JSON.parse(raw) } catch { /* not JSON */ }
    return { ...out, body: json, raw, headers: kept(response.headers) }
  }

  // A transfer already sent to this endpoint and not yet redeemed: redeem it once with its own challenge_id and proof.
  // Nothing new is sent and no new challenge is opened until it finalizes or the operator abandons it.
  const open = ledger.pendingFor?.(wallet, resource)
  if (open) {
    const r = await redeem(open, onchainCtx, { once: true })
    return settleOnchain(r.pending ? { ...r, refused: true, skipped: { reason: 'onchain_pending' } } : r)
  }

  // Opted-in on-chain rails: read the terms once; an allowed x402 exact accept still wins, otherwise pay on chain.
  if (rails.length) {
    const first = await doFetch(target.href, { method, headers: requestHeaders(target.href, headers), body })
    if (first.status !== 402) return settleOnchain({ paid: false, status: first.status, response: first })
    let terms = null
    try { terms = await first.clone().json() } catch { terms = null }
    const q = await readQuote(first)
    const accepts = terms?.accepts ?? q?.accepts ?? []
    const exactOk = hasSigner && accepts.some((a) => a?.scheme === 'exact' && requirementInfo(a, allowed, maxValidity).allowed)
    if (!exactOk) {
      const pick = pickOnchainAccept(accepts, rails)
      if (!pick.accept) return refuse(pick.reason)
      return settleOnchain(await payOnchain({ ...onchainCtx, terms, accept: pick.accept }))
    }
  }
  let policyReason = null
  let reserved = null

  const client = new x402Client()
  const scheme = o.scheme ?? new ExactEvmScheme(signer)
  for (const net of new Set(allowed.map((a) => a.network))) client.register(net, scheme)
  // Per-call cap and asset allowlist in the client's own spend controls (base units of each asset).
  client.setSpendControls({
    maxAmountPerPayment: `$${atomicToUsd(perCallMicro)}`,
    allowedAssets: allowed.map((a) => ({ network: a.network, asset: a.asset, maxAmountPerPayment: (perCallMicro * 10n ** BigInt(a.decimals) / 10n ** BigInt(USD_DECIMALS)).toString() })),
  })
  // Only allowlisted assets with a short validity window (the signed authorization expires after maxTimeoutSeconds).
  client.registerPolicy((_v, reqs) => {
    const ok = reqs.filter((r) => { const i = requirementInfo(r, allowed, maxValidity); return i.allowed && i.validity_ok })
    if (!ok.length) policyReason = reqs.some((r) => requirementInfo(r, allowed, maxValidity).allowed) ? 'validity_window_too_long' : 'asset_not_allowed'
    return ok
  })
  // Last check before the signature: a parseable amount within the per-call cap, then the per-wallet reservation.
  client.onBeforePaymentCreation(async ({ selectedRequirements: req }) => {
    const i = requirementInfo(req, allowed, maxValidity)
    if (!i.parseable) return { abort: true, reason: 'unparseable_quote' }
    if (!i.allowed) return { abort: true, reason: 'asset_not_allowed' }
    const micro = toMicro(BigInt(i.amount_atomic), i.entry.decimals)
    if (micro === 0n) return { abort: true, reason: 'unparseable_quote' }
    if (micro > perCallMicro) return { abort: true, reason: 'over_call_cap' }
    let r
    try { r = ledger.reserve(wallet, micro, dailyMicro) } catch { return { abort: true, reason: 'budget_unreadable' } }
    if (!r.ok) return { abort: true, reason: 'over_wallet_cap' }
    reserved = { micro, spent: r.spent }
  })

  // The first 402 is kept so a refusal hands back the original terms.
  let original = null
  let offeredOnchain = []
  const tracking = async (req) => {
    const res = await doFetch(req)
    if (res.status === 402 && !req.headers.has('PAYMENT-SIGNATURE') && !req.headers.has('X-PAYMENT') && !original) {
      const q = await readQuote(res.clone())
      original = { status: 402, quote: q ? q.accepts.map((a) => publicInfo(requirementInfo(a, allowed, maxValidity))) : null }
      offeredOnchain = (q?.accepts ?? []).filter((a) => a?.scheme === ONCHAIN_SCHEME).map((a) => String(a.network))
    }
    return res
  }
  const payFetch = wrapFetchWithPayment(tracking, client)
  let res
  try {
    res = await payFetch(target.href, { method, headers: requestHeaders(target.href, headers), body })
  } catch (e) {
    // A quote whose amounts are not integers is unparseable, whichever check stopped it first.
    const unparseable = original?.quote?.length && original.quote.every((a) => a.amount_atomic === null)
    // Only on-chain rails offered and none opted in: say so, with the networks, so the operator can decide.
    if (!unparseable && offeredOnchain.length && !rails.length) return refuse('rail_not_enabled', { original, onchain_rails_offered: offeredOnchain })
    return refuse(unparseable ? 'unparseable_quote' : refusalOf(e, policyReason), { original })
  }
  const raw = await res.text()
  let json = null
  try { json = JSON.parse(raw) } catch { /* not JSON */ }
  const h = kept(res.headers)
  let payment = null
  try {
    const pr = res.headers.get('PAYMENT-RESPONSE') ?? res.headers.get('X-PAYMENT-RESPONSE')
    if (pr) { const { payer, ...rest } = decodePaymentResponseHeader(pr); payment = rest }
  } catch { payment = null }
  let receipt = null
  if (h['x-caelara-receipt'] && o.jwks) {
    const v = await verifyJws(h['x-caelara-receipt'], o.jwks)
    receipt = { valid: v.ok, ...(v.ok ? { kid: v.kid } : { reason: v.reason }) }
  }
  const spent = reserved ? reserved.spent : ledger.spent(wallet)
  return {
    paid: reserved !== null,
    status: res.status,
    body: json, raw, headers: h, payment, receipt,
    // A signed payment stays counted even when the retry fails: the authorization can still settle until it expires.
    caps: caps(spent),
  }
}

// An AgentKit EvmWalletProvider as the signer @x402/evm expects ({ address, signTypedData }).
export function signerFromWalletProvider(wp) {
  if (!wp || typeof wp.getAddress !== 'function' || typeof wp.signTypedData !== 'function') return null
  return { address: wp.getAddress(), signTypedData: (td) => wp.signTypedData(td) }
}
