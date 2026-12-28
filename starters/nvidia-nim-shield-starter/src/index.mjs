// NVIDIA NIM / NeMo tool-calling agents behind a Caelara Shield pre-execution gate, with a hash-only receipt for every
// tool call (allowed or held). NIM serves the chat-completions tool_calls format; this adapter works on that format and
// has no dependencies. Powered by Caelara Labs.
import { guardedCall } from './shield.mjs'
export * from './shield.mjs'

export const NIM_BASE_URL = 'https://integrate.api.nvidia.com/v1'

/** A minimal NIM chat client (hosted NIM by default; pass your self-hosted NIM base URL to use your own). */
export function createNimClient({ apiKey, baseUrl = NIM_BASE_URL, fetchImpl = fetch } = {}) {
  return {
    async chat(body) {
      const r = await fetchImpl(`${baseUrl.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(body),
      })
      if (!r.ok) throw new Error(`NIM answered ${r.status}`)
      return r.json()
    },
  }
}

/**
 * Gate every tool call in one assistant message. Returns the tool messages to append (one per call, in order) and the
 * receipts. A held call is answered with a refusal the model can read; its tool never runs.
 */
export async function guardToolCalls(message, tools, opts = {}) {
  const messages = [], receipts = [], held = []
  for (const tc of message?.tool_calls ?? []) {
    const name = tc.function?.name
    let args
    try { args = JSON.parse(tc.function?.arguments || '{}') } catch { args = { _unparsed: String(tc.function?.arguments ?? '') } }
    const run = tools[name] ?? (async () => { throw new Error(`unknown tool ${name}`) })
    const r = await guardedCall({ name, arguments: args }, run, opts)
    receipts.push(r.receipt)
    if (!r.ran || r.response?.held) held.push({ id: tc.id, name, verdict: r.receipt.verdict })
    messages.push({ role: 'tool', tool_call_id: tc.id, content: typeof r.response === 'string' ? r.response : JSON.stringify(r.response) })
  }
  return { messages, receipts, held }
}

/**
 * A complete agent turn: ask the model, gate and run its tool calls, feed the results back, repeat until it answers
 * without tools or maxSteps is reached.
 */
export async function runAgent({ client, model, messages, toolSpecs, tools, gateOptions = {}, maxSteps = 4 }) {
  const history = [...messages], receipts = [], held = []
  for (let step = 0; step < maxSteps; step++) {
    const res = await client.chat({ model, messages: history, tools: toolSpecs, tool_choice: 'auto' })
    const msg = res?.choices?.[0]?.message
    if (!msg) throw new Error('no message in the NIM answer')
    history.push(msg)
    if (!msg.tool_calls?.length) return { answer: msg.content ?? '', messages: history, receipts, held }
    const g = await guardToolCalls(msg, tools, gateOptions)
    history.push(...g.messages); receipts.push(...g.receipts); held.push(...g.held)
  }
  return { answer: null, stopped: 'max_steps', messages: history, receipts, held }
}
