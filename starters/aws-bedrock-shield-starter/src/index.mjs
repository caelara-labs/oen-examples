// Amazon Bedrock agents behind a Caelara Shield pre-execution gate, with a hash-only compliance receipt per tool call.
// Two integration points, no SDK dependency (bring your own Bedrock client):
//   1. Converse API: gate the toolUse blocks of a response and build the toolResult message to send back.
//   2. Bedrock Agents action groups: a Lambda handler that gates each function call before your code runs.
// Powered by Caelara Labs.
import { canonical, guardedCall } from './shield.mjs'
export * from './shield.mjs'

const asText = (v) => (typeof v === 'string' ? v : JSON.stringify(v))

/**
 * Converse: gate every toolUse block in a response (output.message.content). Returns the user message carrying one
 * toolResult per toolUse, in order. A held call gets status "error" with the reason; its tool never runs.
 */
export async function guardConverseToolUse(converseResponse, tools, opts = {}) {
  const blocks = (converseResponse?.output?.message?.content ?? []).filter((b) => b?.toolUse)
  const content = [], receipts = [], held = []
  for (const { toolUse } of blocks) {
    const run = tools[toolUse.name] ?? (async () => { throw new Error(`unknown tool ${toolUse.name}`) })
    const r = await guardedCall({ name: toolUse.name, arguments: toolUse.input ?? {} }, run, opts)
    receipts.push(r.receipt)
    const blocked = !r.ran || r.response?.held
    if (blocked) held.push({ toolUseId: toolUse.toolUseId, name: toolUse.name, verdict: r.receipt.verdict })
    const json = r.response && typeof r.response === 'object' && !Array.isArray(r.response) ? r.response : { result: r.response }
    content.push({ toolResult: { toolUseId: toolUse.toolUseId, content: [{ json }], status: blocked || r.response?.error ? 'error' : 'success' } })
  }
  return { message: { role: 'user', content }, receipts, held }
}

/**
 * Converse loop with any client exposing converse(input) -> response (for example a thin wrapper over the AWS SDK's
 * ConverseCommand). Stops when the model ends its turn without asking for a tool, or at maxSteps.
 */
export async function runConverseAgent({ client, modelId, messages, toolConfig, tools, gateOptions = {}, maxSteps = 4 }) {
  const history = [...messages], receipts = [], held = []
  for (let step = 0; step < maxSteps; step++) {
    const res = await client.converse({ modelId, messages: history, toolConfig })
    const msg = res?.output?.message
    if (!msg) throw new Error('no message in the Converse answer')
    history.push(msg)
    if (res.stopReason !== 'tool_use') return { answer: (msg.content ?? []).map((b) => b.text ?? '').join(''), messages: history, receipts, held }
    const g = await guardConverseToolUse(res, tools, gateOptions)
    history.push(g.message); receipts.push(...g.receipts); held.push(...g.held)
  }
  return { answer: null, stopped: 'max_steps', messages: history, receipts, held }
}

/**
 * Bedrock Agents action group (function details) Lambda handler. Parameters arrive as [{ name, type, value }]; a held
 * call answers with responseState REPROMPT and the reason, so the agent can ask again or explain. The receipt hash is
 * returned in the session attributes for your audit log. Set CAELARA_KEY in the function's environment (or fetch it
 * from your secret store at cold start).
 */
export function bedrockActionHandler(functions, { key = globalThis.process?.env?.CAELARA_KEY, ...opts } = {}) {
  return async (event) => {
    const name = event.function
    const args = Object.fromEntries((event.parameters ?? []).map((p) => [p.name, coerce(p.type, p.value)]))
    const run = functions[name] ?? (async () => { throw new Error(`unknown function ${name}`) })
    const r = await guardedCall({ name, arguments: args }, run, { key, ...opts })
    const blocked = !r.ran || r.response?.held
    const functionResponse = { responseBody: { TEXT: { body: asText(r.response) } } }
    if (blocked) functionResponse.responseState = 'REPROMPT'
    return {
      messageVersion: '1.0',
      response: { actionGroup: event.actionGroup, function: name, functionResponse },
      sessionAttributes: { ...(event.sessionAttributes ?? {}), caelara_receipt_sha256: r.receipt.receipt_sha256, caelara_verdict: r.receipt.verdict },
      promptSessionAttributes: event.promptSessionAttributes ?? {},
    }
  }
}

function coerce(type, value) {
  if (type === 'integer' || type === 'number') { const n = Number(value); return Number.isFinite(n) ? n : value }
  if (type === 'boolean') return String(value).toLowerCase() === 'true'
  if (type === 'array') { try { return JSON.parse(value) } catch { return value } }
  return value
}

/** One audit line per receipt (hash-only), ready for CloudWatch Logs or any append-only store. */
export const auditLine = (receipt) => canonical(receipt)
