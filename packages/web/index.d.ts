export declare const API: string
export declare const JWKS_URL: string
export declare const WALLET_URL: string

export interface Jwk { kid?: string; kty?: string; crv?: string; x?: string; revoked?: boolean; not_before?: string | null; not_after?: string | null }
export interface TokenCheck { valid: boolean; kid: string | null; reason: string | null; claims: Record<string, unknown> | null }
export interface MatchCheck extends TokenCheck { checked: 'on_device' | 'online' }
export interface SignedMatch { receipt: string; receiptHash: string }
export interface OenHandle {
  name: string
  registered: boolean
  available: boolean
  state?: string
  display_name?: string
  wallets?: { network: string; address: string; proven_by: string }[]
  web?: { address: string }
  reputation?: { score: number; confidence: number }
  [field: string]: unknown
}

export declare class OenError extends Error {
  status: number
  answer: unknown
  get paymentRequired(): boolean
}
export declare class OenClient {
  constructor(options?: { apiKey?: string; builderId?: string; fetch?: typeof fetch })
  call(path: string, body?: Record<string, unknown>): Promise<Record<string, any>>
  resolve(handle: string): Promise<OenHandle>
  signMatch(record: string, previousReceiptHash?: string): Promise<SignedMatch>
  verifyMatch(receipt: string, record?: string): Promise<MatchCheck>
}
export declare function sha256(text: string): Promise<string>
export declare function verifyToken(token: string, keys: Jwk[], now?: number): Promise<TokenCheck>
export declare function openWallet(options?: { window?: Window; redirect?: boolean }): 'popup' | 'redirect' | 'blocked'
