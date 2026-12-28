[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# NVIDIA NIM Shield Starter

A pre-execution security gate for NVIDIA NIM and NeMo tool-calling agents. Every tool call the model asks for is screened
before your code runs it, and every call, allowed or held, leaves a hash-only SHA-256 receipt you can verify offline.

No dependencies. Node 20+. MIT.

## Architecture

```
 user ──▶ NIM /chat/completions ──▶ assistant message with tool_calls
                                          │
                          ┌───────────────▼────────────────┐
                          │ Pre-execution gate (per call)  │
                          │ 1. secret-leak screen (local)  │
                          │ 2. SSRF screen on every URL    │
                          │ 3. Caelara Shield prompt screen│
                          └───────┬───────────────┬────────┘
                             allow│               │review / block
                                  ▼               ▼
                           run your tool     tool never runs; the model
                                  │          receives the refusal reason
                                  ▼               │
                     receipt: SHA-256(request), SHA-256(response),
                     tool, verdict, time ─▶ receipt_sha256 (no payload kept)
```

- Fail-closed: if Shield cannot be reached the verdict is `review` and the call is held.
- Local screens run first, so an obvious leak or a metadata-endpoint URL is stopped without a network call.
- Optional output screen (`screenOutput: true`) checks the tool result before the model sees it.

## Quick start

```js
import { createNimClient, runAgent } from './src/index.mjs'

const client = createNimClient({ apiKey: process.env.NIM_API_KEY })          // or baseUrl: your self-hosted NIM
const out = await runAgent({
  client,
  model: 'your-nim-model',
  messages: [{ role: 'user', content: 'Is SKU H100-80G in stock?' }],
  toolSpecs,                                                                // your tools, chat-completions format
  tools: { lookup_sku: async ({ sku }) => inventory.lookup(sku) },
  gateOptions: { key: process.env.CAELARA_KEY },
})
console.log(out.answer, out.held, out.receipts)
```

Already running your own loop? Call `guardToolCalls(message, tools, { key })` on each assistant message and append the
returned `messages`.

## Verify a receipt offline

```js
import { verifyReceipt } from './src/index.mjs'
const { ok, checks } = await verifyReceipt(receipt, { request: { tool, arguments }, response })
```

`checks` reports `version`, `request`, `response` and `receipt` separately. Change one byte of the stored request or
response and verification fails. Receipts hold hashes only, so they can go to any log store without carrying payloads.

## MCP

`mcp.json` pins the two Caelara Labs MCP servers this starter is tested against:

```
npx -y @caelaralabs/shield-mcp@1.6.3
npx -y @caelaralabs/mcp@1.3.4
```

## Keys

- `CAELARA_KEY`: server-side only; sent as the `X-Caelara-Key` header to `https://shield.caelaralabs.com`. Without it
  only the local screens run.
- `NIM_API_KEY`: your NIM key.

Copy `env.example`, fill in values outside version control. Neither key is ever written into a receipt.

## Test

```
npm test
```

Runs entirely offline against a fake NIM and a fake Shield.

NVIDIA, NIM and NeMo are trademarks of NVIDIA Corporation. This starter is an independent integration by Caelara Labs and
is not affiliated with or endorsed by NVIDIA.
