// POST /api/verify  { "receipt": "<compact JWS>" }
// Offline Ed25519 verification against the pinned key set (JWKS_JSON), or the published key set when nothing is pinned.
// Free of Caelara calls once pinned: no key is needed and nothing is sent anywhere.
import { json, readJsonBody } from '../../lib/proxy.js'
import { loadKeys, verifyReceipt } from '../../lib/receipt.js'

export async function handleVerify(request, env, fetcher = fetch) {
  if (request.method !== 'POST') return json({ error: 'Send a POST with {"receipt": "..."}.' }, 405, { Allow: 'POST' })
  const b = await readJsonBody(request, 20_000)
  if (b.error) return json({ error: b.error }, 400)
  if (typeof b.value.receipt !== 'string' || !b.value.receipt.trim()) return json({ error: 'receipt is required' }, 400)
  let keys
  try { keys = await loadKeys(env, fetcher) } catch { return json({ error: 'The public keys could not be loaded. Pin them in JWKS_JSON.' }, 503) }
  const r = await verifyReceipt(b.value.receipt, keys)
  return json({ ...r, pinned: !!env.JWKS_JSON })
}

export const onRequest = ({ request, env }) => handleVerify(request, env)
