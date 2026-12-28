// The four-step governance pipeline, each step one Caelara Labs call, in front of an action your system is about to take:
//   1. screen the inbound prompt or link          POST https://shield.caelaralabs.com/v1/shield/prompt
//   2. policy guard with a spend cap               POST https://api.caelaralabs.com/v1/guard/eval
//   3. human approval with a before and after diff POST https://api.caelaralabs.com/v1/hitl/escalate (when the guard says review)
//   4. redact the output and keep the receipt      POST https://shield.caelaralabs.com/v1/shield/output
// It stops at the first block. Only digests leave this function for step 2; the payload itself never does.
import { callCaelara } from './proxy.js'

export const SHIELD = 'https://shield.caelaralabs.com'
export const API = 'https://api.caelaralabs.com'
export const LIMITS = { prompt: 20000, payload: 100000, output: 50000, action: 120, changes: 20 }

const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('')
export const sha256Hex = async (s) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s))))
const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : null)
const verdictOf = (v, allowed = ['allow', 'review', 'block']) => (allowed.includes(v) ? v : 'review')

export function validate(b) {
  if (typeof b.prompt !== 'string' || !b.prompt.trim() || b.prompt.length > LIMITS.prompt) return `prompt must be 1 to ${LIMITS.prompt} characters`
  if (typeof b.action_type !== 'string' || !/^[a-z0-9_.:-]{1,120}$/i.test(b.action_type)) return 'action_type must be a short name such as message.send'
  if (typeof b.payload !== 'string' || b.payload.length > LIMITS.payload) return `payload must be text up to ${LIMITS.payload} characters`
  if (b.output !== undefined && (typeof b.output !== 'string' || b.output.length > LIMITS.output)) return `output must be text up to ${LIMITS.output} characters`
  if (b.changes !== undefined && (!Array.isArray(b.changes) || b.changes.length < 1 || b.changes.length > LIMITS.changes)) return `changes must hold 1 to ${LIMITS.changes} rows`
  return null
}

export async function govern(b, env, fetcher = fetch) {
  const key = env.CAELARA_API_KEY
  const steps = []
  const stop = (verdict) => ({ verdict, steps })

  // 1. Inbound screen
  const s1 = await callCaelara(fetcher, `${SHIELD}/v1/shield/prompt`, key, { method: 'POST', body: { text: b.prompt, redact: true } })
  if (!s1.ok) return { error: s1.error, status: s1.status, steps }
  const v1 = verdictOf(s1.body.verdict)
  steps.push({ step: 1, name: 'inbound_screen', verdict: v1, findings: (s1.body.findings ?? []).length, receipt_hash: clip(s1.body.audit_receipt?.hash, 64) })
  if (v1 === 'block') return stop('block')

  // 2. Policy guard: only the payload's SHA-256 is sent; the cap is bound into the signed pass.
  const cap = Number(env.SPEND_CAP_EGU)
  const s2 = await callCaelara(fetcher, `${API}/v1/guard/eval`, key, { method: 'POST', body: { action_type: b.action_type, payload_sha256: await sha256Hex(b.payload), ...(Number.isInteger(cap) && cap > 0 ? { spend_cap_egu: cap } : {}) } })
  if (!s2.ok) return { error: s2.error, status: s2.status, steps }
  const v2 = verdictOf(s2.body.verdict)
  steps.push({ step: 2, name: 'policy_guard', verdict: v2, signed_pass: clip(s2.body.signed_pass, 4096), receipt_hash: clip(s2.body.receipt_hash, 64) })
  if (v2 === 'block') return stop('block')

  // 3. Human approval when the guard asks for review: the reviewer sees the before and after rows.
  if (v2 === 'review') {
    if (!env.APPROVAL_WEBHOOK_URL) { steps.push({ step: 3, name: 'human_approval', verdict: 'review', status: 'not_configured' }); return stop('review') }
    const s3 = await callCaelara(fetcher, `${API}/v1/hitl/escalate`, key, { method: 'POST', body: { action_sha256: await sha256Hex(`${b.action_type}\n${b.payload}`), summary: `Approve ${b.action_type}`.slice(0, 280), channel: 'webhook', target: env.APPROVAL_WEBHOOK_URL, ttl_seconds: 600, ...(b.changes ? { changes: b.changes } : {}) } })
    if (!s3.ok) return { error: s3.error, status: s3.status, steps }
    steps.push({ step: 3, name: 'human_approval', verdict: 'review', status: 'pending', escalation_id: clip(s3.body.escalation_id, 64), changes_sha256: clip(s3.body.changes_sha256, 64) })
    return stop('review')
  }

  // 4. Output redaction and receipt
  if (b.output !== undefined) {
    const s4 = await callCaelara(fetcher, `${SHIELD}/v1/shield/output`, key, { method: 'POST', body: { output: b.output, redact: true } })
    if (!s4.ok) return { error: s4.error, status: s4.status, steps }
    const v4 = verdictOf(s4.body.verdict)
    steps.push({ step: 4, name: 'output_redaction', verdict: v4, redacted_output: v4 === 'block' ? null : clip(s4.body.redacted_output, LIMITS.output), receipt_hash: clip(s4.body.audit_receipt?.hash, 64) })
    if (v4 === 'block') return stop('block')
    if (v4 === 'review') return stop('review')
  }
  return stop('allow')
}
