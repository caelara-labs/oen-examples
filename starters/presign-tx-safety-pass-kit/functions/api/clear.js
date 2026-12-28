// POST /api/clear
//   { "token": "...", "hash": "...", "chain": "base", "destination": "...",            Shield pre-signing screen (any of token/hash)
//     "amount": 25, "currency": "USDC", "merchant_domain": "shop.example.com",         your spend rules (amount + domain or destination)
//     "category": "...", "initiator": "agent", "rules": { "max_per_tx": 100, ... } }
// Returns one clearance verdict (allow, review or block) before a wallet or bot signs anything. Read-only: this kit never
// signs, never holds keys and never moves funds. The destination is sent to the spend check only as its SHA-256.
import { callCaelara, gate, json, readJsonBody } from '../../lib/proxy.js'

export const SHIELD_HOST = 'https://shield.caelaralabs.com'
export const GUARD_HOST = 'https://api.caelaralabs.com'
const CHAINS = new Set(['base', 'ethereum', 'arbitrum', 'optimism', 'solana'])
const RULES = new Set(['max_per_tx', 'daily_cap', 'spent_today', 'allow_domains', 'block_categories', 'require_hitl_above'])
const RANK = { allow: 0, review: 1, block: 2 }
const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : null)
const str = (v, n) => (typeof v === 'string' && v.trim() && v.trim().length <= n ? v.trim() : null)
const hex = async (t) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)))].map((x) => x.toString(16).padStart(2, '0')).join('')

// Spend check words (allow, escalate, block) map onto the same three-step scale as the Shield screen.
export const fromSpend = (v) => (v === 'allow' ? 'allow' : v === 'block' ? 'block' : 'review')
export const worst = (...vs) => vs.filter(Boolean).reduce((a, b) => (RANK[b] > RANK[a] ? b : a), 'allow')

export function parseClear(b) {
  const token = str(b.token, 128), hash = str(b.hash, 80), destination = str(b.destination, 128)
  const chain = b.chain === undefined ? 'base' : CHAINS.has(b.chain) ? b.chain : null
  if (!chain) return { error: 'chain must be base, ethereum, arbitrum, optimism or solana.' }
  const wantsSpend = b.amount !== undefined
  if (!token && !hash && !wantsSpend) return { error: 'Send a token or transaction hash to screen, an amount to check against your rules, or both.' }
  let spend = null
  if (wantsSpend) {
    if (typeof b.amount !== 'number' || !Number.isFinite(b.amount) || b.amount <= 0 || b.amount > 1e12) return { error: 'amount must be a number greater than 0.' }
    if (typeof b.currency !== 'string' || !/^[A-Za-z][A-Za-z0-9]{1,9}$/.test(b.currency.trim())) return { error: 'currency must be a code such as USD or USDC.' }
    const merchant = str(b.merchant_domain, 253)
    if (!merchant && !destination) return { error: 'With an amount, send merchant_domain or destination.' }
    const rules = b.rules === undefined ? {} : b.rules
    if (!rules || typeof rules !== 'object' || Array.isArray(rules) || Object.keys(rules).some((k) => !RULES.has(k))) return { error: `rules may hold only ${[...RULES].join(', ')}.` }
    spend = { amount: b.amount, currency: b.currency.trim().toUpperCase(), merchant, category: str(b.category, 64), initiator: b.initiator === 'human' ? 'human' : 'agent', rules }
  }
  return { token, hash, destination, chain, spend }
}

export async function handleClear(request, env, fetcher = fetch) {
  if (request.method !== 'POST') return json({ error: 'Send a POST with the action to clear.' }, 405, { Allow: 'POST' })
  const blocked = gate(request, env)
  if (blocked) return blocked
  const b = await readJsonBody(request, 16384)
  if (b.error) return json({ error: b.error }, 400)
  const p = parseClear(b.value)
  if (p.error) return json({ error: p.error }, 400)
  const key = env.CAELARA_API_KEY
  const jobs = []
  if (p.token || p.hash) {
    jobs.push(callCaelara(fetcher, `${SHIELD_HOST}/v1/shield/tx`, key, { method: 'POST', body: { chain: p.chain, ...(p.token ? { token: p.token } : {}), ...(p.hash ? { hash: p.hash } : {}), ...(p.destination ? { destination: p.destination } : {}) } }))
  } else jobs.push(null)
  if (p.spend) {
    const s = p.spend
    const body = { amount: s.amount, currency: s.currency, initiator: s.initiator, rules: s.rules, ...(s.merchant ? { merchant_domain: s.merchant } : { destination_hash: await hex(p.destination.toLowerCase()) }), ...(s.category ? { category: s.category } : {}) }
    jobs.push(callCaelara(fetcher, `${GUARD_HOST}/v1/guard/spend-check`, key, { method: 'POST', body }))
  } else jobs.push(null)
  const [tx, sp] = await Promise.all(jobs)
  for (const r of [tx, sp]) if (r && !r.ok) return json({ error: r.error }, r.status)
  const t = tx && tx.body, s = sp && sp.body
  const screen = t ? (['allow', 'review', 'block'].includes(t.verdict) ? t.verdict : 'review') : null
  const policy = s ? fromSpend(s.verdict) : null
  return json({
    verdict: worst(screen, policy),
    screen: t ? {
      verdict: screen,
      risk_score: typeof t.risk_score === 'number' ? t.risk_score : null,
      findings: (Array.isArray(t.findings) ? t.findings : []).slice(0, 25).map((f) => ({ id: clip(f?.id, 80), severity: clip(f?.severity, 20), detail: clip(f?.detail, 300) })),
      receipt_hash: clip(t.audit_receipt?.hash, 64),
    } : null,
    policy: s ? {
      verdict: policy,
      reasons: (Array.isArray(s.reasons) ? s.reasons : []).slice(0, 20).map((r) => (typeof r === 'string' ? r.slice(0, 200) : clip(r?.detail ?? r?.code, 200))),
      clearance_receipt: clip(s.spend_clearance_receipt, 4096),
      receipt_hash: clip(s.receipt_hash, 64),
      jwks_uri: clip(s.jwks_uri, 200),
      expires_at: typeof s.expires_at === 'number' ? s.expires_at : null,
      approval: s.approval && typeof s.approval === 'object' ? { url: clip(s.approval.url, 300) } : null,
    } : null,
    note: 'Read-only, heuristic screening: nothing was signed or sent. Verify the clearance receipt offline against the published keys before you sign.',
  })
}

export const onRequest = ({ request, env }) => handleClear(request, env)
