// Caelara Labs actions for Coinbase AgentKit: pre-execution screening, disposable-email and token-safety checks, and
// offline receipt verification. Zero custody: the package never touches the agent wallet and signs nothing. A call is paid
// with the caller's own X-Caelara-Key, or with an x402 v2 payment header the caller already signed (PAYMENT-SIGNATURE). No
// key or payment header is ever returned, logged or put in an error message.

export const API = 'https://api.caelaralabs.com'
export const SUITES = ['api', 'agent', 'compliance', 'crypto', 'docs', 'ecom', 'geo', 'media', 'seo', 'social']
export const JWKS_URL = `${API}/.well-known/jwks.json`
const UA = 'CaelaraLabs-Engine/1.0'

const enc = new TextEncoder()
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('')
export const sha256Hex = async (bytes) => hex(await crypto.subtle.digest('SHA-256', typeof bytes === 'string' ? enc.encode(bytes) : bytes))
const b64urlBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0))

// The credentials of one call: a Caelara key or a signed x402 v2 payment header, never both shown back.
function authHeaders({ key, paymentHeader } = {}) {
  if (key) return { 'X-Caelara-Key': key }
  if (paymentHeader) return { 'PAYMENT-SIGNATURE': paymentHeader }
  return {}
}

// Response headers worth returning: the oen-m2m/1 receipt, the signed receipt and the payment terms. Nothing else.
const KEEP = ['x-oen-request-hash', 'x-oen-response-hash', 'x-oen-receipt', 'x-oen-receipt-version', 'x-caelara-receipt', 'payment-required', 'payment-response']
const keptHeaders = (h) => Object.fromEntries(KEEP.filter((k) => h.get(k) !== null).map((k) => [k, h.get(k)]))

// shield_screen: POST /v1/shield/inspect. Returns the verdict body, the receipt headers and the raw body text (for receipt checks).
export async function shieldScreen(input, opts = {}) {
  const { text, url, source = 'unknown' } = input ?? {}
  if (!text && !url) throw new Error('shield_screen needs text or url')
  const body = JSON.stringify({ ...(text ? { text } : {}), ...(url ? { url } : {}), source })
  const doFetch = opts.fetch ?? fetch
  const r = await doFetch(`${opts.base ?? API}/v1/shield/inspect`, { method: 'POST', headers: { 'User-Agent': UA, 'Content-Type': 'application/json', ...authHeaders(opts) }, body })
  const raw = await r.text()
  let json = null
  try { json = JSON.parse(raw) } catch { /* not JSON */ }
  return { status: r.status, body: json, raw, headers: keptHeaders(r.headers), request: { method: 'POST', path: '/v1/shield/inspect', query: '', body } }
}

const words = (s) => (s.toLowerCase().match(/[a-z0-9]+/g) ?? []).filter((w) => w.length > 2)

// oen_discover: reads each suite's /.well-known/ard.json (agent route descriptions) and ranks routes by word overlap between the
// intent and each route's name, description and representative queries. Free: discovery files are never metered.
export async function oenDiscover(intent, opts = {}) {
  const want = new Set(words(String(intent ?? '')))
  if (!want.size) throw new Error('oen_discover needs an intent of a few words')
  const doFetch = opts.fetch ?? fetch
  const hosts = opts.hosts ?? SUITES.map((s) => `https://${s}.caelaralabs.com`)
  const lists = await Promise.all(hosts.map(async (h) => {
    try {
      const r = await doFetch(`${h}/.well-known/ard.json`, { headers: { 'User-Agent': UA } })
      return r.ok ? ((await r.json()).resources ?? []) : []
    } catch { return [] }
  }))
  const scored = lists.flat().map((e) => {
    const text = [e.name, e.description, ...(e.representativeQueries ?? [])].join(' ')
    const have = new Set(words(text))
    let score = 0
    for (const w of want) if (have.has(w)) score++
    return { id: e.id, url: e.url, method: e.method, description: e.description, mcp_tool: e.mcp_tool, payment: e.payment, score: score / want.size }
  })
  return scored.filter((x) => x.score > 0).sort((a, b) => b.score - a.score || a.url.localeCompare(b.url)).slice(0, opts.limit ?? 5)
}

// oen-m2m/1: the hash-only receipt every machine answer carries. Recomputed from what the caller sent and got back.
export function sortedQuery(search) {
  const pairs = [...new URLSearchParams(search)].sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
  return pairs.map(([k, v]) => new URLSearchParams([[k, v]]).toString()).join('&')
}
export async function m2mReceipt({ method, path, query = '', body = '', responseBody = '', status }) {
  const reqBytes = typeof body === 'string' ? enc.encode(body) : body
  const head = enc.encode(`${method.toUpperCase()}\n${path}\n${sortedQuery(query)}\n`)
  const pre = new Uint8Array(head.length + reqBytes.length)
  pre.set(head, 0)
  pre.set(reqBytes, head.length)
  const request_hash = await sha256Hex(pre)
  const response_hash = await sha256Hex(typeof responseBody === 'string' ? enc.encode(responseBody) : responseBody)
  const receipt = await sha256Hex(JSON.stringify({ request_hash, response_hash, route: path, status }))
  return { request_hash, response_hash, receipt }
}

// A signed receipt (X-Caelara-Receipt): an Ed25519 compact JWS checked against a published key set the caller supplies.
export async function verifyJws(jws, jwks) {
  const parts = String(jws ?? '').split('.')
  if (parts.length !== 3) return { ok: false, reason: 'not a compact JWS' }
  let header, claims
  try { header = JSON.parse(new TextDecoder().decode(b64urlBytes(parts[0]))); claims = JSON.parse(new TextDecoder().decode(b64urlBytes(parts[1]))) } catch { return { ok: false, reason: 'unreadable JWS' } }
  if (header.alg !== 'EdDSA') return { ok: false, reason: `unexpected alg ${header.alg}` }
  const jwk = (jwks?.keys ?? []).find((k) => k.kid === header.kid && k.kty === 'OKP' && k.crv === 'Ed25519')
  if (!jwk) return { ok: false, reason: `no published key ${header.kid}` }
  const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, { name: 'Ed25519' }, false, ['verify'])
  const ok = await crypto.subtle.verify('Ed25519', key, b64urlBytes(parts[2]), enc.encode(`${parts[0]}.${parts[1]}`))
  return ok ? { ok: true, kid: header.kid, claims } : { ok: false, reason: 'signature does not verify' }
}

// oen_verify_receipt: offline. Checks the oen-m2m/1 headers against the request and answer, and, when present, the signed
// receipt against the key set. Nothing goes over the network; fetch the key set once with fetchJwks() and pass it in.
export async function verifyReceipt({ request, status, responseBody, headers = {}, jwks }) {
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))
  const checks = []
  if (h['x-oen-receipt']) {
    const got = await m2mReceipt({ ...request, responseBody, status })
    checks.push({ name: 'request_hash', ok: got.request_hash === h['x-oen-request-hash'] })
    checks.push({ name: 'response_hash', ok: got.response_hash === h['x-oen-response-hash'] })
    checks.push({ name: 'oen-m2m/1', ok: got.receipt === h['x-oen-receipt'] && (h['x-oen-receipt-version'] ?? 'oen-m2m/1') === 'oen-m2m/1' })
  }
  const jws = h['x-caelara-receipt']
  let claims = null
  if (jws) {
    if (!jwks) checks.push({ name: 'signature', ok: false, detail: 'pass jwks (fetchJwks()) to check the signed receipt' })
    else {
      const v = await verifyJws(jws, jwks)
      claims = v.claims ?? null
      checks.push({ name: 'signature', ok: v.ok, detail: v.ok ? v.kid : v.reason })
    }
  }
  if (!checks.length) checks.push({ name: 'receipt_present', ok: false, detail: 'no X-OEN-Receipt or X-Caelara-Receipt header' })
  return { valid: checks.every((c) => c.ok), checks, claims }
}

export async function fetchJwks(opts = {}) {
  const r = await (opts.fetch ?? fetch)(opts.url ?? JWKS_URL, { headers: { 'User-Agent': UA } })
  if (!r.ok) throw new Error(`key set answered ${r.status}`)
  return r.json()
}

// A GET on a suite route with the caller's own credentials. Returns status, body, receipt headers and the request (for
// oen_verify_receipt). A keyless call to a payable route answers 402 with the payment terms; nothing is paid here.
export async function suiteGet(suite, path, params, opts = {}) {
  if (!SUITES.includes(suite)) throw new Error(`unknown suite ${suite}`)
  const query = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, String(v)])).toString()
  const doFetch = opts.fetch ?? fetch
  const base = opts.hosts?.[suite] ?? `https://${suite}.caelaralabs.com`
  const r = await doFetch(`${base}${path}${query ? '?' + query : ''}`, { method: 'GET', headers: { 'User-Agent': UA, Accept: 'application/json', ...authHeaders(opts) } })
  const raw = await r.text()
  let json = null
  try { json = JSON.parse(raw) } catch { /* not JSON */ }
  return { status: r.status, body: json, raw, headers: keptHeaders(r.headers), request: { method: 'GET', path, query, body: '' } }
}

// disposable_email_check: GET compliance /v1/disposable-email-db?email=
export const disposableEmailCheck = ({ email }, opts) => {
  if (!email || typeof email !== 'string') throw new Error('disposable_email_check needs an email address or domain')
  return suiteGet('compliance', '/v1/disposable-email-db', { email }, opts)
}

// token_safety_check: GET crypto /v1/token-safety-composite?address=&chain=
export const tokenSafetyCheck = ({ address, chain }, opts) => {
  if (!address || typeof address !== 'string') throw new Error('token_safety_check needs a token contract or mint address')
  return suiteGet('crypto', '/v1/token-safety-composite', { address, chain }, opts)
}
