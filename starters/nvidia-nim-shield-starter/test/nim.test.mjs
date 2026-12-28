// NIM adapter: tool_calls gating and a full agent loop against a fake NIM and a fake Shield. No network.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { NIM_BASE_URL, createNimClient, guardToolCalls, runAgent, verifyReceipt } from '../src/index.mjs'

const allowShield = async () => new Response(JSON.stringify({ verdict: 'allow', findings: [] }))
const call = (id, name, args) => ({ id, type: 'function', function: { name, arguments: JSON.stringify(args) } })

test('guardToolCalls answers every call in order and never runs a held one', async () => {
  const ran = []
  const tools = { get_weather: async (a) => { ran.push('w'); return { city: a.city, c: 21 } }, fetch_url: async () => { ran.push('f'); return 'secret page' } }
  const msg = { role: 'assistant', tool_calls: [call('a', 'get_weather', { city: 'Oslo' }), call('b', 'fetch_url', { url: 'http://169.254.169.254/latest/meta-data/iam' })] }
  const g = await guardToolCalls(msg, tools, { key: 'k', fetchImpl: allowShield })
  assert.deepEqual(ran, ['w'])
  assert.deepEqual(g.messages.map((m) => m.tool_call_id), ['a', 'b'])
  assert.match(g.messages[1].content, /"held":true/)
  assert.deepEqual(g.held.map((h) => [h.name, h.verdict]), [['fetch_url', 'block']])
  const v = await verifyReceipt(g.receipts[0], { request: { tool: 'get_weather', arguments: { city: 'Oslo' } }, response: { city: 'Oslo', c: 21 } })
  assert.equal(v.ok, true)
})

test('runAgent: model asks for a tool, the gate allows it, the model answers; the NIM call is well formed', async () => {
  const seen = []
  let turn = 0
  const nim = async (url, init) => {
    if (url.includes('shield.caelaralabs.com')) return allowShield()
    seen.push({ url, init })
    turn++
    const message = turn === 1 ? { role: 'assistant', content: null, tool_calls: [call('t1', 'lookup_sku', { sku: 'H100-80G' })] } : { role: 'assistant', content: 'In stock: 4 units.' }
    return new Response(JSON.stringify({ choices: [{ message }] }))
  }
  const client = createNimClient({ apiKey: 'nim-test', fetchImpl: nim })
  const out = await runAgent({ client, model: 'your-nim-model', messages: [{ role: 'user', content: 'Is the H100 in stock?' }], toolSpecs: [], tools: { lookup_sku: async () => ({ units: 4 }) }, gateOptions: { key: 'k', fetchImpl: nim } })
  assert.equal(out.answer, 'In stock: 4 units.')
  assert.equal(out.receipts.length, 1)
  assert.equal(seen[0].url, NIM_BASE_URL + '/chat/completions')
  assert.equal(seen[0].init.headers.Authorization, 'Bearer nim-test')
  assert.equal(JSON.parse(seen[1].init.body).messages.at(-1).role, 'tool')
})

test('runAgent stops at maxSteps when the model keeps calling tools', async () => {
  const nim = async (url) => url.includes('shield') ? allowShield() : new Response(JSON.stringify({ choices: [{ message: { role: 'assistant', tool_calls: [call('x', 'noop', {})] } }] }))
  const out = await runAgent({ client: createNimClient({ apiKey: 'k', fetchImpl: nim }), model: 'm', messages: [], toolSpecs: [], tools: { noop: async () => 1 }, gateOptions: { key: 'k', fetchImpl: nim }, maxSteps: 2 })
  assert.equal(out.stopped, 'max_steps'); assert.equal(out.receipts.length, 2)
})
