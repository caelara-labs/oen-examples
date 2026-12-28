[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# Amazon Bedrock Shield Starter

A pre-execution guardrail for Amazon Bedrock agents. Tool calls from the Converse API and function calls from Bedrock
Agents action groups are screened before your code runs them, and each one leaves a hash-only compliance receipt.

No dependencies (bring your own AWS SDK client). Node 20+. MIT.

## Architecture

```
 Converse API                                Bedrock Agents
 ─────────────                               ──────────────
 response.stopReason = tool_use              action group (function details)
 content[].toolUse {toolUseId,name,input}    Lambda event {function, parameters[]}
            │                                           │
            └──────────────┬────────────────────────────┘
                           ▼
            Pre-execution gate (per call)
            1. secret-leak screen (local)
            2. SSRF screen on every URL in the input
            3. Caelara Shield prompt screen (fail-closed)
                  │ allow                     │ review / block
                  ▼                           ▼
            run your tool              tool never runs
                  │                    Converse: toolResult status "error"
                  │                    Agents:   responseState "REPROMPT"
                  ▼                           │
            receipt: SHA-256(request), SHA-256(response), tool, verdict, time
            ─▶ receipt_sha256 (hash-only; safe for CloudWatch Logs or any append-only store)
```

## Converse

```js
import { runConverseAgent } from './src/index.mjs'
import { BedrockRuntimeClient, ConverseCommand } from '@aws-sdk/client-bedrock-runtime'

const sdk = new BedrockRuntimeClient({ region: 'us-east-1' })
const client = { converse: (input) => sdk.send(new ConverseCommand(input)) }
const out = await runConverseAgent({
  client, modelId: 'your-model-id', toolConfig,
  messages: [{ role: 'user', content: [{ text: 'Refund invoice INV-7' }] }],
  tools: { get_invoice: async ({ id }) => billing.get(id) },
  gateOptions: { key: process.env.CAELARA_KEY },
})
```

Or gate a single response with `guardConverseToolUse(response, tools, { key })` and send back the returned `message`.

## Bedrock Agents action group (Lambda)

```js
import { bedrockActionHandler } from './src/index.mjs'
export const handler = bedrockActionHandler({
  refund: async ({ amount }) => billing.refund(amount),
})
```

`CAELARA_KEY` is read from the function environment (or load it from your secret store at cold start). The receipt hash
and verdict are returned in `sessionAttributes` (`caelara_receipt_sha256`, `caelara_verdict`) for your audit trail.

## Verify a receipt offline

```js
import { verifyReceipt } from './src/index.mjs'
const { ok, checks } = await verifyReceipt(receipt, { request: { tool, arguments }, response })
```

## MCP

`mcp.json` pins the servers this starter is tested against: `npx -y @caelaralabs/shield-mcp@1.6.3` and
`npx -y @caelaralabs/mcp@1.3.4`.

## Keys

`CAELARA_KEY` stays server-side and is sent only as the `X-Caelara-Key` header to `https://shield.caelaralabs.com`.
Without it only the local screens run. It never appears in a receipt.

## Test

```
npm test
```

Offline: a fake Converse client, fake Lambda events and a fake Shield.

Amazon Web Services, AWS and Amazon Bedrock are trademarks of Amazon.com, Inc. or its affiliates. This starter is an
independent integration by Caelara Labs and is not affiliated with or endorsed by Amazon.
