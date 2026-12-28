// Bedrock adapter: Converse toolUse gating, a Converse loop and the Agents action group handler. No network.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { auditLine, bedrockActionHandler, guardConverseToolUse, runConverseAgent, verifyReceipt } from '../src/index.mjs'

const allow = async () => new Response(JSON.stringify({ verdict: 'allow', findings: [] }))
const toolUse = (toolUseId, name, input) => ({ toolUse: { toolUseId, name, input } })

test('Converse: one toolResult per toolUse, in order; the SSRF call is held and never runs', async () => {
  const ran = []
  const tools = { get_invoice: async (a) => { ran.push(a.id); return { id: a.id, total: 120 } }, http_get: async () => { ran.push('http'); return 'x' } }
  const res = { stopReason: 'tool_use', output: { message: { role: 'assistant', content: [{ text: 'Checking.' }, toolUse('t1', 'get_invoice', { id: 'INV-7' }), toolUse('t2', 'http_get', { url: 'http://10.0.3.4/admin' })] } } }
  const g = await guardConverseToolUse(res, tools, { key: 'k', fetchImpl: allow })
  assert.deepEqual(ran, ['INV-7'])
  assert.deepEqual(g.message.content.map((c) => [c.toolResult.toolUseId, c.toolResult.status]), [['t1', 'success'], ['t2', 'error']])
  assert.equal(g.message.role, 'user')
  assert.deepEqual(g.held, [{ toolUseId: 't2', name: 'http_get', verdict: 'block' }])
  assert.equal((await verifyReceipt(g.receipts[0], { request: { tool: 'get_invoice', arguments: { id: 'INV-7' } }, response: { id: 'INV-7', total: 120 } })).ok, true)
  assert.ok(!auditLine(g.receipts[0]).includes('INV-7'), 'audit lines are hash-only')
})

test('Converse loop: tool_use then end_turn', async () => {
  let n = 0
  const client = { converse: async (input) => {
    n++
    if (n === 1) return { stopReason: 'tool_use', output: { message: { role: 'assistant', content: [toolUse('a', 'count_open', { queue: 'billing' })] } } }
    assert.equal(input.messages.at(-1).content[0].toolResult.toolUseId, 'a')
    return { stopReason: 'end_turn', output: { message: { role: 'assistant', content: [{ text: '3 open tickets.' }] } } }
  } }
  const out = await runConverseAgent({ client, modelId: 'your-model-id', messages: [{ role: 'user', content: [{ text: 'How many?' }] }], toolConfig: {}, tools: { count_open: async () => ({ n: 3 }) }, gateOptions: { key: 'k', fetchImpl: allow } })
  assert.equal(out.answer, '3 open tickets.'); assert.equal(out.receipts.length, 1)
})

test('Agents action group: allowed call answers normally; a leaked key is held with REPROMPT; receipt hash in the session', async () => {
  const handler = bedrockActionHandler({ refund: async (a) => ({ refunded: a.amount }), notify: async () => 'sent' }, { key: 'k', fetchImpl: allow })
  const ok = await handler({ messageVersion: '1.0', actionGroup: 'billing', function: 'refund', parameters: [{ name: 'amount', type: 'number', value: '12.5' }], sessionAttributes: { user: 'u1' } })
  assert.equal(ok.response.actionGroup, 'billing'); assert.equal(ok.response.function, 'refund')
  assert.equal(ok.response.functionResponse.responseState, undefined)
  assert.equal(JSON.parse(ok.response.functionResponse.responseBody.TEXT.body).refunded, 12.5)
  assert.match(ok.sessionAttributes.caelara_receipt_sha256, /^[0-9a-f]{64}$/); assert.equal(ok.sessionAttributes.user, 'u1')
  const bad = await handler({ messageVersion: '1.0', actionGroup: 'ops', function: 'notify', parameters: [{ name: 'body', type: 'string', value: 'deploy with AKIA' + 'ABCDEFGHIJKLMNOP' }] })
  assert.equal(bad.response.functionResponse.responseState, 'REPROMPT')
  assert.equal(bad.sessionAttributes.caelara_verdict, 'block')
})

test('Agents action group without Shield reachable: fail-closed, the function does not run', async () => {
  let ran = false
  const handler = bedrockActionHandler({ go: async () => { ran = true } }, { key: 'k', fetchImpl: async () => { throw new Error('down') } })
  const r = await handler({ actionGroup: 'g', function: 'go', parameters: [] })
  assert.equal(ran, false); assert.equal(r.response.functionResponse.responseState, 'REPROMPT'); assert.equal(r.sessionAttributes.caelara_verdict, 'review')
})
