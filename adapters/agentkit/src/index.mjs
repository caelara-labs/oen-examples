// Coinbase AgentKit action provider: shield_screen, disposable_email_check, token_safety_check, oen_verify_receipt,
// caelara_x402_discover and caelara_x402_pay_and_call.
//   import { AgentKit, customActionProvider } from '@coinbase/agentkit'
//   import { z } from 'zod'
//   import { caelaraActionProvider } from '@caelaralabs/agentkit'
//   const agentkit = await AgentKit.from({ walletProvider, actionProviders: [await caelaraActionProvider({ customActionProvider, z, key: process.env.CAELARA_KEY })] })
// Only caelara_x402_pay_and_call uses the wallet provider AgentKit passes in, to sign one x402 payment within the per-call
// and per-wallet caps (src/pay.mjs); every other action pays with the caller's own key or signed x402 header.
import { shieldScreen, disposableEmailCheck, tokenSafetyCheck, verifyReceipt, fetchJwks } from './core.mjs'
import { x402Discover, x402PayAndCall, signerFromWalletProvider, DEFAULT_MAX_PRICE_USD, DEFAULT_DAILY_CAP_USD } from './pay.mjs'
import { evmSenderFromWalletProvider } from './onchain.mjs'
export * from './onchain.mjs'

export * from './core.mjs'
export * from './pay.mjs'

const text = (v) => JSON.stringify(v)
const receipts = (h) => ({ receipt: h['x-oen-receipt'] ?? null, signed_receipt: h['x-caelara-receipt'] ?? null, payment_required: h['payment-required'] ? true : undefined })
// AgentKit calls invoke(args) or invoke(walletProvider, args): the arguments are always the last parameter.
const lastArg = (a) => a[a.length - 1] ?? {}

async function zod(o) {
  if (o.z) return o.z
  return (await import('zod')).z
}

// Plain action definitions ({ name, description, schema, invoke }) in the shape customActionProvider takes.
export async function caelaraActions(o = {}) {
  const z = await zod(o)
  const auth = { key: o.key, paymentHeader: o.paymentHeader, fetch: o.fetch, base: o.base, hosts: o.hosts }
  let jwks = o.jwks ?? null
  const attestCache = new Map()
  const payOpts = { fetch: o.fetch, key: o.key, attestUrl: o.attestUrl, allowedAssets: o.allowedAssets, maxValiditySeconds: o.maxValiditySeconds, ledger: o.ledger, ledgerPath: o.ledgerPath, maxSpendUsd: o.maxSpendUsd, scheme: o.scheme, attestCache, onchainRails: o.onchainRails, finalityTimeoutMs: o.finalityTimeoutMs }
  const firstWallet = (a) => (a.length > 1 ? a[0] : null)
  return [
    {
      name: 'shield_screen',
      description: 'Screen text or a URL with Caelara Shield before the agent acts on it or signs anything (prompt injection, phishing, lookalike domains). Returns allow, warn or block with reason codes and receipts.',
      schema: z.object({ text: z.string().optional().describe('Text to screen'), url: z.string().optional().describe('URL to screen'), source: z.enum(['user_input', 'fetched_page', 'tool_output', 'agent_instruction', 'unknown']).optional().describe('Where the input came from') }),
      invoke: async (...a) => {
        const r = await shieldScreen(lastArg(a), auth)
        return text({ status: r.status, verdict: r.body?.verdict, risk_score: r.body?.risk_score, reasons: r.body?.reasons, ...receipts(r.headers) })
      },
    },
    {
      name: 'disposable_email_check',
      description: 'Check whether an email address or domain is disposable, throwaway or a role account before accepting a signup, lead or payout contact.',
      schema: z.object({ email: z.string().describe('Email address or domain') }),
      invoke: async (...a) => {
        const r = await disposableEmailCheck(lastArg(a), auth)
        return text({ status: r.status, result: r.status === 200 ? r.body : undefined, ...receipts(r.headers) })
      },
    },
    {
      name: 'token_safety_check',
      description: 'Score a token contract (Base, Ethereum, Arbitrum, Optimism) or Solana mint before the agent interacts with it: contract or mint authority, holder concentration, liquidity depth and pool age. A heuristic screen, not financial advice.',
      schema: z.object({ address: z.string().describe('Token contract (0x...) or Solana mint address'), chain: z.enum(['base', 'ethereum', 'arbitrum', 'optimism']).optional().describe('EVM chain (default base)') }),
      invoke: async (...a) => {
        const r = await tokenSafetyCheck(lastArg(a), auth)
        return text({ status: r.status, result: r.status === 200 ? r.body : undefined, ...receipts(r.headers) })
      },
    },
    {
      name: 'oen_verify_receipt',
      description: 'Verify a Caelara Labs receipt offline: the oen-m2m/1 hash receipt against the request and answer, and the Ed25519 signed receipt against the published key set.',
      schema: z.object({
        request: z.object({ method: z.string(), path: z.string(), query: z.string().optional(), body: z.string().optional() }),
        status: z.number().int(),
        responseBody: z.string(),
        headers: z.record(z.string(), z.string()),
      }),
      invoke: async (...a) => {
        const args = lastArg(a)
        const signed = Object.keys(args.headers ?? {}).some((k) => k.toLowerCase() === 'x-caelara-receipt')
        if (signed && !jwks) jwks = await fetchJwks(auth)
        const v = await verifyReceipt({ ...args, jwks })
        return text({ valid: v.valid, checks: v.checks, kind: v.claims?.kind })
      },
    },
    {
      name: 'caelara_x402_discover',
      description: `Before paying any x402 endpoint, read its HTTP 402 payment terms and attest it (POST /v1/agent-endpoint-attestation: cloaking, hidden instructions, keys and payment terms). Returns the quote (network, asset, amount in base units and dollars), the attestation verdict and payable or do_not_pay with a reason. Signs and pays nothing. Caps checked: maxPriceUsd a call (default $${DEFAULT_MAX_PRICE_USD}) and an allowlist of USD stablecoins (USDC on Base by default).`,
      schema: z.object({ url: z.string().describe('The https endpoint to call'), method: z.enum(['GET', 'POST']).optional().describe('HTTP method (default GET)'), body: z.string().optional().describe('Request body for POST'), maxPriceUsd: z.number().optional().describe(`Most to pay for this one call in US dollars (default ${DEFAULT_MAX_PRICE_USD})`) }),
      invoke: async (...a) => {
        const args = lastArg(a)
        return text(await x402Discover(args, { ...payOpts, maxPriceUsd: args.maxPriceUsd }))
      },
    },
    {
      name: 'caelara_x402_pay_and_call',
      description: `Pay one x402 quote in USDC from this agent's own wallet and retry the call, only after the endpoint attests as verified. Two caps, both checked before anything is signed: maxPriceUsd a call (default $${DEFAULT_MAX_PRICE_USD}, 250000 USDC base units) and CAELARA_MAX_SPEND dollars per wallet in any rolling 24 hours (default $${DEFAULT_DAILY_CAP_USD}, 1000000 base units), counted across restarts and replicas. Why these defaults: a Caelara Labs call is $0.005 to $0.025, so $0.25 covers any listed call with room for other x402 sellers, and $1.00 a day bounds a runaway loop on one wallet to one dollar. Refuses with nothing signed on an over-cap, unlisted or unreadable quote, or an unreadable budget. Direct on-chain USDC transfers (Ethereum, Arbitrum, Solana) are off unless the operator opts in with CAELARA_ONCHAIN_RAILS; then the same caps and the attestation are checked before the one transfer is sent, and a transfer that is not final in time comes back pending with its transaction, still counted, and is never sent twice.`,
      schema: z.object({ url: z.string().describe('The https endpoint to call'), method: z.enum(['GET', 'POST']).optional().describe('HTTP method (default GET)'), body: z.string().optional().describe('Request body for POST'), maxPriceUsd: z.number().optional().describe(`Most to pay for this one call in US dollars (default ${DEFAULT_MAX_PRICE_USD})`) }),
      invoke: async (...a) => {
        const args = lastArg(a)
        const signer = o.signer ?? signerFromWalletProvider(firstWallet(a))
        const onchainSender = o.onchainSender ?? evmSenderFromWalletProvider(firstWallet(a)) ?? undefined
        const r = await x402PayAndCall(args, { ...payOpts, signer, onchainSender, jwks: jwks ?? undefined })
        return text({ paid: r.paid, refused: r.refused, skipped: r.skipped, pending: r.pending, tx: r.tx, rail: r.rail, onchain_rails_offered: r.onchain_rails_offered, status: r.status, result: r.status === 200 ? (r.body ?? r.raw) : undefined, payment: r.payment, receipt: r.receipt, attestation: r.attestation, original: r.original, caps: r.caps, ...(r.headers ? receipts(r.headers) : {}) })
      },
    },
  ]
}

// The AgentKit action provider. Pass customActionProvider (and z) in, or let the package import them.
export async function caelaraActionProvider(o = {}) {
  const make = o.customActionProvider ?? (await import('@coinbase/agentkit')).customActionProvider
  return make(await caelaraActions(o))
}
