// LangChain tools: shield_screen, oen_discover and oen_verify_receipt as DynamicStructuredTool instances.
//   import { DynamicStructuredTool } from '@langchain/core/tools'
//   import { z } from 'zod'
//   const tools = caelaraTools({ DynamicStructuredTool, z, key: process.env.CAELARA_KEY })
// Pass the classes in (or let the package import them): the core needs neither, so it is testable on its own.
import { shieldScreen, oenDiscover, verifyReceipt, fetchJwks } from './core.mjs'

export * from './core.mjs'

async function deps(o) {
  if (o.DynamicStructuredTool && o.z) return { DynamicStructuredTool: o.DynamicStructuredTool, z: o.z }
  const [{ DynamicStructuredTool }, { z }] = await Promise.all([import('@langchain/core/tools'), import('zod')])
  return { DynamicStructuredTool, z }
}

// The tool result is text for the model: the useful fields only, never credentials.
const text = (v) => JSON.stringify(v)

export async function caelaraTools(o = {}) {
  const { DynamicStructuredTool, z } = await deps(o)
  const auth = { key: o.key, paymentHeader: o.paymentHeader, fetch: o.fetch, base: o.base }
  let jwks = o.jwks ?? null
  return [
    new DynamicStructuredTool({
      name: 'shield_screen',
      description: 'Screen text or a URL with Caelara Shield before an agent acts on it (prompt injection, phishing, lookalike domains). Returns allow, warn or block with reason codes and receipts.',
      schema: z.object({ text: z.string().optional().describe('Text to screen'), url: z.string().optional().describe('URL to screen'), source: z.enum(['user_input', 'fetched_page', 'tool_output', 'agent_instruction', 'unknown']).optional().describe('Where the text came from; fetched_page and tool_output block on any injection finding') }),
      func: async (input) => {
        const r = await shieldScreen(input, auth)
        return text({ status: r.status, verdict: r.body?.verdict, risk_score: r.body?.risk_score, reasons: r.body?.reasons, receipt: r.headers['x-oen-receipt'] ?? null, signed_receipt: r.headers['x-caelara-receipt'] ?? null, payment_required: r.status === 402 })
      },
    }),
    new DynamicStructuredTool({
      name: 'oen_discover',
      description: 'Find the Open Edge Network route that fits an intent, from the published agent route descriptions. Free; returns the URL, method and payment mode.',
      schema: z.object({ intent: z.string().describe('What the agent wants to do, in a few words'), limit: z.number().int().min(1).max(10).optional() }),
      func: async ({ intent, limit }) => text(await oenDiscover(intent, { fetch: o.fetch, hosts: o.hosts, limit })),
    }),
    new DynamicStructuredTool({
      name: 'oen_verify_receipt',
      description: 'Verify an Open Edge Network answer offline: recompute the oen-m2m/1 hashes from the request and the answer, and check the Ed25519 signed receipt against the published key set.',
      schema: z.object({
        request: z.object({ method: z.string(), path: z.string(), query: z.string().optional(), body: z.string().optional() }),
        status: z.number().int(),
        responseBody: z.string(),
        headers: z.record(z.string()),
      }),
      func: async (input) => {
        if (!jwks && input.headers && Object.keys(input.headers).some((k) => k.toLowerCase() === 'x-caelara-receipt')) jwks = await fetchJwks({ fetch: o.fetch })
        return text(await verifyReceipt({ ...input, jwks }))
      },
    }),
  ]
}
