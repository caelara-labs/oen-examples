// POST /api/govern  { "prompt": "...", "action_type": "message.send", "payload": "...", "changes"?: [...], "output"?: "..." }
// Runs the four-step pipeline (lib/pipeline.js) and returns one verdict with each step's result and receipt hash.
import { gate, json, readJsonBody } from '../../lib/proxy.js'
import { govern, validate } from '../../lib/pipeline.js'

export async function handleGovern(request, env, fetcher = fetch) {
  if (request.method !== 'POST') return json({ error: 'Send a POST with the action to govern.' }, 405, { Allow: 'POST' })
  const blocked = gate(request, env)
  if (blocked) return blocked
  const b = await readJsonBody(request, 300_000)
  if (b.error) return json({ error: b.error }, 400)
  const problem = validate(b.value)
  if (problem) return json({ error: problem }, 400)
  const r = await govern(b.value, env, fetcher)
  if (r.error) return json({ error: r.error, steps: r.steps }, r.status)
  return json({ ...r, note: 'Heuristic screening will miss some attacks. Nothing here stores your text; each step returns a receipt hash.' })
}

export const onRequest = ({ request, env }) => handleGovern(request, env)
