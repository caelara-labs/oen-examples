// oen-receipt/1 over an upstream answer: SHA-256 of the body plus an RFC 6962 Merkle root over six fixed leaves, the same
// construction the Open Edge Network publishes. Pure WebCrypto; it hashes, it never keeps the text.
//   Leaves (UTF-8, in order): "oen.v=1", "req=<METHOD> <path>", "status=<code>", "type=<content-type>",
//   "body=<SHA-256 hex of the body>", "ts=<RFC 3339 UTC to the second>"
export const OEN_RECEIPT_FORMAT = 'oen-receipt/1'
const enc = new TextEncoder()
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('')
const sha = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b))
const cat = (...parts) => {
  const o = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let i = 0
  for (const p of parts) { o.set(p, i); i += p.length }
  return o
}

export const sha256Hex = async (text) => hex(await sha(enc.encode(String(text))))

export async function merkleRoot(leaves) {
  const hs = await Promise.all(leaves.map((l) => sha(cat(new Uint8Array([0]), enc.encode(l)))))
  const mth = async (a) => {
    if (a.length === 1) return a[0]
    let k = 1
    while (k * 2 < a.length) k *= 2
    return sha(cat(new Uint8Array([1]), await mth(a.slice(0, k)), await mth(a.slice(k))))
  }
  return hs.length ? hex(await mth(hs)) : hex(await sha(new Uint8Array(0)))
}

export const stampOf = (d = new Date()) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')

export async function oenReceipt({ method, path, status, type, body, ts = stampOf() }) {
  const bodyHash = await sha256Hex(body)
  const root = await merkleRoot(['oen.v=1', `req=${method.toUpperCase()} ${path}`, `status=${status}`, `type=${type}`, `body=${bodyHash}`, `ts=${ts}`])
  return { format: OEN_RECEIPT_FORMAT, req: `${method.toUpperCase()} ${path}`, status, type, body_sha256: bodyHash, ts, merkle_root: root }
}
