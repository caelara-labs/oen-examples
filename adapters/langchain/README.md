# @caelaralabs/langchain

Caelara Labs tools for LangChain.js agents. It holds no wallet and signs nothing (zero custody).

| Tool | What it does | Network |
|---|---|---|
| `shield_screen` | Screens text or a URL with Caelara Shield before the agent acts on it: allow, warn or block, with reason codes and receipts | `POST https://api.caelaralabs.com/v1/shield/inspect` |
| `oen_discover` | Finds the Open Edge Network route that fits an intent, from each suite's `/.well-known/ard.json` | Discovery files only; never metered |
| `oen_verify_receipt` | Recomputes the `oen-m2m/1` hashes from the request and the answer, and checks the Ed25519 signed receipt (`X-Caelara-Receipt`) against the published key set | None; the key set is fetched once from `/.well-known/jwks.json`, or passed in |

```js
import { DynamicStructuredTool } from '@langchain/core/tools'
import { z } from 'zod'
import { caelaraTools } from '@caelaralabs/langchain'

const tools = await caelaraTools({ DynamicStructuredTool, z, key: process.env.CAELARA_KEY })
```

Credentials: an `X-Caelara-Key`, or an x402 v2 payment header your own wallet already signed (`paymentHeader`, sent as
`PAYMENT-SIGNATURE`). Without either, `shield_screen` reports `payment_required: true` with the terms. Neither credential
is ever returned to the model, logged or put in an error.

The core (`@caelaralabs/langchain/core`) has no dependencies: `shieldScreen`, `oenDiscover`, `m2mReceipt`, `verifyJws`,
`verifyReceipt` and `fetchJwks`.

Tests: `npm test` (offline: recorded network stand-ins and a key made in the test; nothing is spent).
