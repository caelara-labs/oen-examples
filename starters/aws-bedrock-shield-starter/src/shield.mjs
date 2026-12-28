// Caelara Shield pre-execution gate and hash-only receipts. No dependencies: runs on Node 20+, Cloudflare Workers and
// AWS Lambda (WebCrypto and fetch only). Powered by Caelara Labs.
//
//   gate(call)        local screens (secret leak, SSRF) + Caelara Shield's prompt screen -> allow | review | block
//   makeReceipt(...)  SHA-256 of the exact request and response bytes, bound with the tool, verdict and time
//   verifyReceipt(...) recomputes every hash offline; no network, no trust in the issuer
//
// Fail-closed: if Shield cannot be reached the verdict is "review" and the call is held, never run.

export const SHIELD_BASE = 'https://shield.caelaralabs.com'
export const RECEIPT_VERSION = 'caelara-receipt/1'
// The MCP servers this starter is tested against (pinned).
export const MCP_SERVERS = {
  'caelara-shield': { command: 'npx', args: ['-y', '@caelaralabs/shield-mcp@1.6.3'] },
  'caelara-labs': { command: 'npx', args: ['-y', '@caelaralabs/mcp@1.3.4'] },
}

const enc = new TextEncoder()
const RANK = { allow: 0, review: 1, block: 2 }
export const worst = (a, b) => (RANK[b] > RANK[a] ? b : a)

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? enc.encode(data) : data
  const d = await crypto.subtle.digest('SHA-256', bytes)
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('')
}
/** Stable JSON: object keys sorted at every depth, so the same value always hashes the same. */
export function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']'
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}'
  return JSON.stringify(v ?? null)
}

// ---------------------------------------------------------------- local screens
const SECRET_PATTERNS = [
  [/\bck_(?:live|trial|edge|pass)_[A-Za-z0-9]{8,}/, 'Caelara key'],
  [/\bsk_live_[A-Za-z0-9]{8,}/, 'payment provider secret key'],
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, 'cloud access key id'],
  [/\bghp_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}/, 'code host token'],
  [/\bnvapi-[A-Za-z0-9_-]{20,}/, 'model API key'],
  [/\bxox[abps]-[A-Za-z0-9-]{10,}/, 'chat workspace token'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key'],
  [/\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']?[^\s"']{8,}/i, 'credential assignment'],
]
/** Secrets in any string inside a value (tool arguments, prompts, outputs). */
export function scanSecrets(value) {
  const out = []
  for (const s of strings(value)) for (const [re, what] of SECRET_PATTERNS) if (re.test(s)) out.push({ id: 'secret', severity: 'high', detail: `contains a ${what}` })
  return dedupe(out)
}

const BLOCKED_HOST = /(?:^|\.)(?:localhost|localdomain|local|internal|intranet|lan|home|corp|test|invalid|onion|arpa)$/i
/** Private, loopback, link-local, metadata, carrier-grade NAT and reserved IPv4 ranges. */
function privateV4(h) {
  const p = h.split('.').map(Number)
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const [a, b] = p
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224
}
/** SSRF screen for every URL inside a value: scheme, credentials, private and reserved hosts, encoded IP forms. */
export function scanUrls(value) {
  const out = []
  for (const s of strings(value)) {
    for (const m of s.matchAll(/\b([a-z][a-z0-9+.-]*):\/\/[^\s"'<>]+/gi)) {
      let u
      try { u = new URL(m[0]) } catch { out.push({ id: 'ssrf', severity: 'high', detail: 'unparsable URL' }); continue }
      if (!/^https?:$/.test(u.protocol)) { out.push({ id: 'ssrf', severity: 'high', detail: `scheme ${u.protocol} is not allowed` }); continue }
      if (u.username || u.password) out.push({ id: 'ssrf', severity: 'high', detail: 'credentials in a URL' })
      const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '')
      if (h.includes(':')) { if (h === '::1' || h === '::' || /^f[cd]|^fe[89ab]|^::ffff:/i.test(h)) out.push({ id: 'ssrf', severity: 'high', detail: `private IPv6 host ${h}` }); continue }
      if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h) || /^0\d/.test(h)) { out.push({ id: 'ssrf', severity: 'high', detail: 'encoded IP host' }); continue }
      if (privateV4(h)) { out.push({ id: 'ssrf', severity: 'high', detail: `private or reserved host ${h}` }); continue }
      if (!h.includes('.') || BLOCKED_HOST.test(h)) out.push({ id: 'ssrf', severity: 'high', detail: `internal host ${h}` })
    }
  }
  return dedupe(out)
}
export function localScreen(value) {
  const findings = [...scanSecrets(value), ...scanUrls(value)]
  return { verdict: findings.length ? 'block' : 'allow', findings }
}

// ---------------------------------------------------------------- Caelara Shield (remote)
/**
 * Screen text with Caelara Shield. surface "prompt" screens inbound text (POST /v1/shield/prompt); "output" screens text
 * an agent is about to emit (POST /v1/shield/output). The key stays server-side; without one only local screens run.
 */
export async function shieldScreen(text, { key, surface = 'prompt', base = SHIELD_BASE, fetchImpl = fetch, timeoutMs = 8000 } = {}) {
  if (!key) return { verdict: 'allow', findings: [], source: 'local-only' }
  const path = surface === 'output' ? '/v1/shield/output' : '/v1/shield/prompt'
  const body = surface === 'output' ? { output: text } : { text }
  try {
    const r = await fetchImpl(base + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Caelara-Key': key, 'User-Agent': 'CaelaraLabs-Starter/1.0' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    })
    const j = await r.json().catch(() => null)
    if (!r.ok || !j || !(j.verdict in RANK)) return { verdict: 'review', findings: [{ id: 'shield_unavailable', severity: 'medium', detail: `Shield answered ${r.status}` }], source: 'fail-closed' }
    return { verdict: j.verdict, risk_score: j.risk_score, findings: Array.isArray(j.findings) ? j.findings : [], source: 'shield' }
  } catch {
    return { verdict: 'review', findings: [{ id: 'shield_unreachable', severity: 'medium', detail: 'Shield could not be reached' }], source: 'fail-closed' }
  }
}

/** The pre-execution gate for one tool call: local screens first (no network on a hard block), then Shield. */
export async function gate(call, opts = {}) {
  const local = localScreen(call.arguments)
  if (local.verdict === 'block') return { verdict: 'block', findings: local.findings, source: 'local' }
  const remote = await shieldScreen(`tool ${call.name} ${canonical(call.arguments ?? {})}`, opts)
  return { verdict: worst(local.verdict, remote.verdict), findings: [...local.findings, ...remote.findings], source: remote.source }
}

// ---------------------------------------------------------------- receipts (hash-only: no payload is stored)
export async function makeReceipt({ tool, request, response, verdict, at = new Date().toISOString() }) {
  const body = { version: RECEIPT_VERSION, tool, verdict, at, request_sha256: await sha256Hex(canonical(request)), response_sha256: await sha256Hex(canonical(response ?? null)) }
  return { ...body, receipt_sha256: await sha256Hex(canonical(body)) }
}
/** Offline verification: recompute the request, response and receipt hashes from the bytes you hold. */
export async function verifyReceipt(receipt, { request, response }) {
  const { receipt_sha256, ...body } = receipt ?? {}
  const checks = {
    version: body.version === RECEIPT_VERSION,
    request: body.request_sha256 === await sha256Hex(canonical(request)),
    response: body.response_sha256 === await sha256Hex(canonical(response ?? null)),
    receipt: receipt_sha256 === await sha256Hex(canonical(body)),
  }
  return { ok: Object.values(checks).every(Boolean), checks }
}

/**
 * Run one tool call through the gate. Allowed calls run and get a receipt; held calls never run and get a receipt of
 * the refusal, so the audit trail covers both.
 */
export async function guardedCall(call, run, opts = {}) {
  const decision = await gate(call, opts)
  const request = { tool: call.name, arguments: call.arguments ?? {} }
  if (decision.verdict !== 'allow') {
    const response = { held: true, verdict: decision.verdict, findings: decision.findings.map((f) => f.detail ?? f.id) }
    return { ran: false, decision, response, receipt: await makeReceipt({ tool: call.name, request, response, verdict: decision.verdict }) }
  }
  let response
  try { response = await run(call.arguments ?? {}) } catch (e) { response = { error: String(e?.message ?? e).slice(0, 300) } }
  if (opts.screenOutput && opts.key) {
    const out = await shieldScreen(typeof response === 'string' ? response : canonical(response), { ...opts, surface: 'output' })
    if (out.verdict !== 'allow') {
      const held = { held: true, verdict: out.verdict, stage: 'output', findings: out.findings.map((f) => f.detail ?? f.id) }
      return { ran: true, decision: { ...decision, verdict: out.verdict, output: out }, response: held, receipt: await makeReceipt({ tool: call.name, request, response: held, verdict: out.verdict }) }
    }
  }
  return { ran: true, decision, response, receipt: await makeReceipt({ tool: call.name, request, response, verdict: 'allow' }) }
}

function strings(v, out = []) {
  if (typeof v === 'string') out.push(v)
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out))
  else if (v && typeof v === 'object') Object.values(v).forEach((x) => strings(x, out))
  return out
}
function dedupe(list) { const seen = new Set(); return list.filter((f) => { const k = f.id + f.detail; if (seen.has(k)) return false; seen.add(k); return true }) }
