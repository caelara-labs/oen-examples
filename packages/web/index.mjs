// Open Edge Network in the browser, for Phaser, Three.js, Construct 3 or a plain page. No dependencies.
// Only the SHA-256 of a match record is sent, never the record or player data. Nothing here pays or signs a payment.

// https://edge.caelaralabs.com/v1 redirects here. Calling it directly keeps the key on one host.
export const API = 'https://api.caelaralabs.com'
export const JWKS_URL = 'https://edge.caelaralabs.com/.well-known/jwks.json'
export const WALLET_URL = 'https://edge.caelaralabs.com/wallet'
const KEYS_FOR_MS = 60 * 60 * 1000

export class OenError extends Error {
  constructor(message, status = 0, answer = null) { super(message); this.name = 'OenError'; this.status = status; this.answer = answer }
  /** The free calls are used or the key is empty. Nothing was charged. */
  get paymentRequired() { return this.status === 402 }
}

const utf8 = (s) => new TextEncoder().encode(s)
const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('')
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const part = (s) => JSON.parse(new TextDecoder().decode(fromB64u(s)))

/** SHA-256 of a text as UTF-8, in lowercase hex. Needs a secure page (https or localhost). */
export const sha256 = async (text) => hex(await crypto.subtle.digest('SHA-256', utf8(text)))

/** Checks a compact Ed25519 token against a key set, on this device. Never throws for a bad receipt. */
export async function verifyToken(token, keys, now = Date.now()) {
  const no = (reason, kid = null) => ({ valid: false, kid, reason, claims: null })
  const p = String(token ?? '').trim().split('.')
  let head, claims, signature
  try { head = part(p[0]); claims = part(p[1]); signature = fromB64u(p[2]) } catch { return no('malformed') }
  if (p.length !== 3 || !head || !claims || typeof claims !== 'object') return no('malformed')
  const kid = typeof head.kid === 'string' ? head.kid : null
  if (head.alg !== 'EdDSA') return no('unsupported_alg', kid)
  const k = (keys ?? []).find((x) => x.kid === kid && x.kty === 'OKP' && x.crv === 'Ed25519')
  if (!k) return no('unknown_key', kid)
  if (k.revoked) return no('revoked_key', kid)
  const at = typeof claims.iat === 'number' ? claims.iat * 1000 : null
  if (at !== null && ((k.not_before && at < Date.parse(k.not_before)) || (k.not_after && at > Date.parse(k.not_after)))) return no('key_not_valid_then', kid)
  const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: k.x }, { name: 'Ed25519' }, false, ['verify'])
  if (!(await crypto.subtle.verify({ name: 'Ed25519' }, key, signature, utf8(`${p[0]}.${p[1]}`)))) return no('bad_signature', kid)
  if (typeof claims.exp === 'number' && claims.exp * 1000 < now) return { ...no('expired', kid), claims }
  return { valid: true, kid, reason: null, claims }
}

export class OenClient {
  #apiKey; #builderId; #fetch; #keys = null; #keysAt = 0
  /** Leave apiKey out in a public page: every visitor could read it. Use it on a server or in a private tool. */
  constructor({ apiKey = '', builderId = '', fetch: f = globalThis.fetch } = {}) { this.#apiKey = apiKey.trim(); this.#builderId = builderId.trim(); this.#fetch = (...a) => f(...a) }

  async #send(method, path, body, metered) {
    if (!/^\/v1\//.test(path)) throw new OenError('The path must start with /v1/.')
    const headers = { Accept: 'application/json' }
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    if (metered && this.#apiKey) headers['X-Caelara-Key'] = this.#apiKey
    if (metered && this.#builderId) headers['X-Builder-Id'] = this.#builderId
    let r
    try { r = await this.#fetch(API + path, { method, headers, redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(20_000), ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }) } catch { throw new OenError('No answer from Open Edge Network.') }
    const answer = await r.json().catch(() => null)
    if (r.status === 402) throw new OenError('The 3 free live calls are used, or the key is empty. $1 buys 5,000 EGU once: https://caelaralabs.com/pass/', 402, answer)
    if (!r.ok || !answer) throw new OenError(answer?.message ?? `HTTP ${r.status}`, r.status, answer)
    return answer
  }

  /** Any metered POST route. */
  call(path, body = {}) { return this.#send('POST', path, body, true) }

  /** Looks up a .oen handle. Free; no key is sent. */
  resolve(handle) {
    const h = String(handle ?? '').trim().replace(/^@/, '').toLowerCase()
    return this.#send('GET', `/v1/names/resolve?name=${encodeURIComponent(h.endsWith('.oen') ? h : h + '.oen')}`, undefined, false)
  }

  /** Signs a match record, a text you keep exactly as it is. Pass the previous receiptHash to chain rounds. */
  async signMatch(record, previousReceiptHash) {
    if (typeof record !== 'string') throw new OenError('The match record must be a text, for example JSON.stringify(result).')
    const a = await this.call('/v1/provenance/commit', { payload_sha256: await sha256(record), ...(previousReceiptHash ? { prev_receipt_hash: previousReceiptHash } : {}) })
    return { receipt: a.signed_receipt, receiptHash: a.receipt_hash }
  }

  /**
   * Checks a receipt on this device with WebCrypto; the receipt is not sent. In a browser without Ed25519 support the network
   * checks it instead, and `checked` says "online". With a record, the receipt must be for exactly that text.
   */
  async verifyMatch(receipt, record) {
    let r
    try { r = { ...(await verifyToken(receipt, await this.#publicKeys())), checked: 'on_device' } } catch (e) {
      if (e?.name !== 'NotSupportedError') throw e
      const a = await this.#send('POST', '/v1/execution/verify', { receipt: String(receipt).trim() }, false)
      r = { valid: a.valid === true, kid: null, reason: a.valid === true ? null : 'not_valid', claims: a.claims ?? null, checked: 'online' }
    }
    if (r.valid && record !== undefined && r.claims?.payload_sha256 !== (await sha256(record))) return { ...r, valid: false, reason: 'different_record' }
    return r
  }

  async #publicKeys() {
    if (this.#keys && Date.now() - this.#keysAt < KEYS_FOR_MS) return this.#keys
    let set = null
    try { const r = await this.#fetch(JWKS_URL, { credentials: 'omit', signal: AbortSignal.timeout(20_000) }); set = r.ok ? await r.json() : null } catch { /* reported below */ }
    if (!Array.isArray(set?.keys) || !set.keys.length) throw new OenError('The public keys could not be read.')
    this.#keysAt = Date.now()
    return (this.#keys = set.keys)
  }
}

/**
 * Opens the player's passkey wallet page in a popup, or in this tab when popups are blocked. Call it from a click. The page
 * belongs to the player and reports nothing back to the game: use resolve() to look up their handle.
 */
export function openWallet({ window: w = globalThis.window, redirect = true } = {}) {
  const popup = w.open(WALLET_URL, 'oen-wallet', 'popup,width=440,height=760')
  if (popup) { try { popup.opener = null } catch { /* already another site */ } return 'popup' }
  if (!redirect) return 'blocked'
  w.location.assign(WALLET_URL)
  return 'redirect'
}
