// Cloudflare Worker in front of AI Gateway: every request is screened at the edge before it leaves (secret leak, SSRF
// targets in the body, Caelara Shield's prompt screen); allowed requests go to your gateway, held ones never do. Every
// answer carries a hash-only receipt in headers. Powered by Caelara Labs.
//
//   POST /gateway/<provider>/<path>   ->  https://gateway.ai.cloudflare.com/v1/<CF_ACCOUNT_ID>/<CF_GATEWAY_ID>/<provider>/<path>
//
// Settings (wrangler.toml [vars]): CF_ACCOUNT_ID, CF_GATEWAY_ID, ALLOWED_PROVIDERS (comma list), SCREEN_OUTPUT.
// Secrets (wrangler secret put): PROXY_TOKEN (callers send it as a bearer), CAELARA_KEY, UPSTREAM_AUTHORIZATION (the
// provider's Authorization value), CF_AIG_TOKEN (only for an authenticated gateway).
import { canonical, localScreen, makeReceipt, shieldScreen, worst } from './shield.mjs'
export * from './shield.mjs'

export const GATEWAY_BASE = 'https://gateway.ai.cloudflare.com/v1'
export const MAX_BODY = 1_000_000
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/
const SEG_RE = /^[A-Za-z0-9._~@:-]+$/

const json = (body, status, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers } })

/** Constant-time comparison of two strings (no early exit on the first differing byte). */
export function sameToken(a, b) {
  const x = new TextEncoder().encode(String(a ?? '')), y = new TextEncoder().encode(String(b ?? ''))
  let d = x.length ^ y.length
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] ?? 0) ^ (y[i] ?? 0)
  return d === 0 && x.length > 0
}

/** Every human-readable text in a chat-style body: messages[].content (string or parts), prompt, input. */
export function textsOf(body) {
  const out = []
  const push = (v) => { if (typeof v === 'string') out.push(v); else if (Array.isArray(v)) v.forEach((p) => push(typeof p === 'string' ? p : p?.text)) }
  for (const m of Array.isArray(body?.messages) ? body.messages : []) push(m?.content)
  push(body?.prompt); push(body?.input)
  return out.join('\n')
}

export function gatewayUrl(env, provider, rest) {
  if (!ID_RE.test(env.CF_ACCOUNT_ID ?? '') || !ID_RE.test(env.CF_GATEWAY_ID ?? '')) return null
  const allowed = String(env.ALLOWED_PROVIDERS ?? 'workers-ai').split(',').map((s) => s.trim()).filter(Boolean)
  if (!allowed.includes(provider)) return null
  const segs = rest.split('/').filter(Boolean)
  if (!segs.length || !segs.every((s) => SEG_RE.test(s) && s !== '..' && s !== '.')) return null
  return `${GATEWAY_BASE}/${env.CF_ACCOUNT_ID}/${env.CF_GATEWAY_ID}/${provider}/${segs.join('/')}`
}

export async function handle(request, env, { fetchImpl = fetch } = {}) {
  const url = new URL(request.url)
  if (url.pathname === '/health') return json({ ok: true }, 200)
  const m = url.pathname.match(/^\/gateway\/([a-z0-9-]{1,40})\/(.+)$/)
  if (!m) return json({ error: 'not_found' }, 404)
  if (request.method !== 'POST') return json({ error: 'method_not_allowed' }, 405, { Allow: 'POST' })
  const bearer = (request.headers.get('Authorization') ?? '').replace(/^Bearer\s+/i, '')
  if (!sameToken(bearer, env.PROXY_TOKEN)) return json({ error: 'unauthorized' }, 401, { 'WWW-Authenticate': 'Bearer' })
  const target = gatewayUrl(env, m[1], m[2])
  if (!target) return json({ error: 'provider_or_path_not_allowed' }, 400)

  const raw = await request.text()
  if (raw.length > MAX_BODY) return json({ error: 'body_too_large', max_bytes: MAX_BODY }, 413)
  let body
  try { body = JSON.parse(raw) } catch { return json({ error: 'body_must_be_json' }, 400) }
  if (body?.stream === true) return json({ error: 'streaming_not_screened', detail: 'Send stream: false so the answer can be screened and receipted.' }, 400)

  // Pre-execution: local screens over the whole body, then Shield over the prompt text.
  const local = localScreen(body)
  let verdict = local.verdict, findings = local.findings
  if (verdict !== 'block') {
    const remote = await shieldScreen(textsOf(body) || canonical(body), { key: env.CAELARA_KEY, fetchImpl })
    verdict = worst(verdict, remote.verdict); findings = [...findings, ...remote.findings]
  }
  const request_ = { provider: m[1], path: m[2], body }
  if (verdict !== 'allow') {
    const response = { held: true, verdict, findings: findings.map((f) => f.detail ?? f.id) }
    const receipt = await makeReceipt({ tool: `gateway:${m[1]}`, request: request_, response, verdict })
    return json({ error: 'held_by_pre_execution_gate', ...response, receipt }, 403, receiptHeaders(receipt))
  }

  const headers = { 'Content-Type': 'application/json' }
  if (env.UPSTREAM_AUTHORIZATION) headers.Authorization = env.UPSTREAM_AUTHORIZATION
  if (env.CF_AIG_TOKEN) headers['cf-aig-authorization'] = `Bearer ${env.CF_AIG_TOKEN}`
  let up
  try { up = await fetchImpl(target, { method: 'POST', headers, body: raw }) } catch { return json({ error: 'gateway_unreachable' }, 502) }
  const text = await up.text()
  let answer; try { answer = JSON.parse(text) } catch { answer = text }

  let outVerdict = 'allow'
  if (String(env.SCREEN_OUTPUT ?? '').toLowerCase() === 'true' && up.ok) {
    const out = await shieldScreen(typeof answer === 'string' ? answer : canonical(answer), { key: env.CAELARA_KEY, surface: 'output', fetchImpl })
    outVerdict = out.verdict
    if (outVerdict !== 'allow') {
      const response = { held: true, stage: 'output', verdict: outVerdict, findings: out.findings.map((f) => f.detail ?? f.id) }
      const receipt = await makeReceipt({ tool: `gateway:${m[1]}`, request: request_, response, verdict: outVerdict })
      return json({ error: 'answer_held_by_output_screen', ...response, receipt }, 403, receiptHeaders(receipt))
    }
  }
  const receipt = await makeReceipt({ tool: `gateway:${m[1]}`, request: request_, response: answer, verdict: 'allow' })
  return new Response(text, { status: up.status, headers: { 'Content-Type': up.headers.get('Content-Type') ?? 'application/json', 'Cache-Control': 'no-store', ...receiptHeaders(receipt) } })
}

const receiptHeaders = (r) => ({ 'X-Caelara-Verdict': r.verdict, 'X-Caelara-Receipt': r.receipt_sha256, 'X-Caelara-Request-Hash': r.request_sha256, 'X-Caelara-Response-Hash': r.response_sha256, 'X-Caelara-Receipt-At': r.at })

export default { fetch: (request, env) => handle(request, env) }
