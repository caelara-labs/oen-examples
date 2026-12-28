// Offline receipt verification: a compact JWS signed with Ed25519 (alg EdDSA) checked against a key set you pin. Pure
// WebCrypto, no network once the key set is pinned, so it runs on an air-gapped machine as well as at the edge.
const enc = new TextEncoder()
const dec = new TextDecoder()

export function b64uToBytes(s) {
  const b = atob(String(s).replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(String(s).length / 4) * 4, '='))
  return Uint8Array.from(b, (c) => c.charCodeAt(0))
}
const part = (s) => JSON.parse(dec.decode(b64uToBytes(s)))

// Pinned key set: JWKS_JSON in the environment (copied once from https://api.caelaralabs.com/.well-known/jwks.json), or a
// fetch of that URL when nothing is pinned.
export const JWKS_URL = 'https://api.caelaralabs.com/.well-known/jwks.json'
export async function loadKeys(env = {}, fetcher = fetch) {
  if (env.JWKS_JSON) return JSON.parse(env.JWKS_JSON).keys ?? []
  const r = await fetcher(JWKS_URL, { headers: { Accept: 'application/json' } })
  if (!r.ok) throw new Error('could not load the public keys')
  return (await r.json()).keys ?? []
}

// Returns { valid, kid, claims, reason }. Never throws on a bad receipt; a malformed one is simply not valid.
export async function verifyReceipt(jws, keys, now = Date.now()) {
  const parts = typeof jws === 'string' ? jws.trim().split('.') : []
  if (parts.length !== 3) return { valid: false, reason: 'malformed' }
  let header, claims
  try { header = part(parts[0]); claims = part(parts[1]) } catch { return { valid: false, reason: 'malformed' } }
  if (header.alg !== 'EdDSA') return { valid: false, reason: 'unsupported_alg', kid: header.kid }
  const jwk = (keys ?? []).find((k) => k.kid === header.kid && k.kty === 'OKP' && k.crv === 'Ed25519')
  if (!jwk) return { valid: false, reason: 'unknown_key', kid: header.kid }
  try {
    const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, { name: 'Ed25519' }, false, ['verify'])
    const ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, b64uToBytes(parts[2]), enc.encode(`${parts[0]}.${parts[1]}`))
    if (!ok) return { valid: false, reason: 'bad_signature', kid: header.kid }
  } catch {
    return { valid: false, reason: 'bad_signature', kid: header.kid }
  }
  if (typeof claims.exp === 'number' && claims.exp * 1000 < now) return { valid: false, reason: 'expired', kid: header.kid, claims }
  return { valid: true, kid: header.kid, claims }
}
