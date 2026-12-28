// POST /api/vault   { "output": "...", "system_prompt": "..." (optional) }
// Wraps one outbound model answer: Caelara Shield checks it for leaked secrets, personal data, exfiltration links and active
// content and returns a redacted copy. The vault then logs digests only (an oen-receipt/1 record and the Shield audit
// receipt hash). The answer itself is never stored, logged or sent anywhere else.
import { callCaelara, gate, json, readJsonBody } from '../../lib/proxy.js'
import { oenReceipt, sha256Hex } from '../../lib/receipt.js'

export const SHIELD_HOST = 'https://shield.caelaralabs.com'
export const OUTPUT_PATH = '/v1/shield/output'
export const MAX_OUTPUT = 50000
const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : null)
const HEX64 = /^[0-9a-f]{64}$/

// The vault record: hashes, a verdict and a timestamp. Nothing in it can be turned back into the text.
export async function vaultRecord(output, d, ts) {
  const receipt = await oenReceipt({ method: 'POST', path: OUTPUT_PATH, status: 200, type: 'application/json', body: JSON.stringify(d), ts })
  const shieldHash = typeof d?.audit_receipt?.hash === 'string' && HEX64.test(d.audit_receipt.hash) ? d.audit_receipt.hash : null
  return {
    ...receipt,
    output_sha256: await sha256Hex(output),
    shield_receipt_hash: shieldHash,
    verify_url: shieldHash ? `https://caelaralabs.com/v1/shield/receipt/${shieldHash}` : null,
    verdict: ['allow', 'review', 'block'].includes(d?.verdict) ? d.verdict : 'review',
  }
}

// Optional KV binding VAULT_LOG keeps the digest records (key = Merkle root) for VAULT_RETENTION_DAYS (default 30).
// Without the binding the record is returned to the caller and written to the Function log as one JSON line.
async function keep(env, record) {
  const line = JSON.stringify(record)
  if (env.VAULT_LOG && typeof env.VAULT_LOG.put === 'function') {
    const days = Math.min(Math.max(Number(env.VAULT_RETENTION_DAYS) || 30, 1), 3650)
    await env.VAULT_LOG.put(`oen:${record.merkle_root}`, line, { expirationTtl: days * 86400 })
    return 'kv'
  }
  console.log(line)
  return 'log'
}

export async function handleVault(request, env, fetcher = fetch) {
  if (request.method !== 'POST') return json({ error: 'Send a POST with {"output": "..."}.' }, 405, { Allow: 'POST' })
  const blocked = gate(request, env)
  if (blocked) return blocked
  const b = await readJsonBody(request, MAX_OUTPUT * 4 + 8192)
  if (b.error) return json({ error: b.error }, 400)
  const output = b.value.output
  if (typeof output !== 'string' || !output.trim() || output.length > MAX_OUTPUT) return json({ error: `output must be 1 to ${MAX_OUTPUT} characters.` }, 400)
  const sp = b.value.system_prompt
  if (sp !== undefined && (typeof sp !== 'string' || sp.length > 20000)) return json({ error: 'system_prompt must be text of at most 20000 characters.' }, 400)
  const r = await callCaelara(fetcher, SHIELD_HOST + OUTPUT_PATH, env.CAELARA_API_KEY, { method: 'POST', body: { output, redact: true, ...(sp ? { system_prompt: sp } : {}) } })
  if (!r.ok) return json({ error: r.error }, r.status)
  const d = r.body
  const record = await vaultRecord(output, d)
  const stored = await keep(env, record)
  return json({
    verdict: record.verdict,
    risk_score: typeof d.risk_score === 'number' ? d.risk_score : null,
    findings: (Array.isArray(d.findings) ? d.findings : []).slice(0, 25).map((f) => ({ id: clip(f?.id, 80), category: clip(f?.category, 40), severity: clip(f?.severity, 20), detail: clip(f?.detail, 300) })),
    redacted_output: record.verdict === 'block' ? null : typeof d.redacted_output === 'string' ? d.redacted_output : null,
    vault: { stored, record },
    partial: d.partial === true,
    note: 'Heuristic screening: a clean verdict is not proof that an answer is safe. The vault keeps digests only, never the text.',
  })
}

export const onRequest = ({ request, env }) => handleVault(request, env)
