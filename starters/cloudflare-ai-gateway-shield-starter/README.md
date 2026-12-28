[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# Cloudflare AI Gateway Shield Starter

A Cloudflare Worker that sits in front of AI Gateway and applies pre-execution policy at the edge: secret-leak and SSRF
screening on the whole request body plus Caelara Shield's prompt screen. Held requests never leave the edge; allowed
ones are forwarded to your gateway, and every answer carries a hash-only receipt in response headers.

No runtime dependencies. MIT.

## Architecture

```
 caller ──Bearer PROXY_TOKEN──▶ Worker  POST /gateway/<provider>/<path>
                                   │
                 ┌─────────────────▼──────────────────┐
                 │ guards: auth, method, 1 MB body,   │
                 │ JSON only, no streaming, provider  │
                 │ allow-list, safe path segments     │
                 ├────────────────────────────────────┤
                 │ 1. secret-leak screen (whole body) │
                 │ 2. SSRF screen (every URL in body) │
                 │ 3. Caelara Shield prompt screen    │
                 └───────┬──────────────────┬─────────┘
                    allow│                  │review / block → 403 + receipt
                         ▼
   https://gateway.ai.cloudflare.com/v1/<account>/<gateway>/<provider>/<path>
                         │
             optional output screen (SCREEN_OUTPUT = "true")
                         ▼
   answer + X-Caelara-Verdict, X-Caelara-Receipt, X-Caelara-Request-Hash,
            X-Caelara-Response-Hash, X-Caelara-Receipt-At
```

Fail-closed: if Shield is unreachable the request is held with verdict `review`.

## Deploy

```
npm install
npx wrangler secret put PROXY_TOKEN             # what your callers send as Bearer
npx wrangler secret put CAELARA_KEY             # Caelara Shield key, server-side only
npx wrangler secret put UPSTREAM_AUTHORIZATION  # the provider's Authorization value, e.g. "Bearer ..."
npx wrangler secret put CF_AIG_TOKEN            # only for an authenticated gateway
npm run deploy
```

Set `CF_ACCOUNT_ID`, `CF_GATEWAY_ID` and `ALLOWED_PROVIDERS` in `wrangler.toml`. For local development copy
`dev.vars.example` to `.dev.vars` (ignored by git).

## Call it

```
curl -s https://<your-worker>/gateway/workers-ai/@cf/<model> \
  -H "Authorization: Bearer $PROXY_TOKEN" -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"Summarise the incident report."}]}' -D -
```

## Verify a receipt offline

Rebuild the receipt from the response headers and check it against the request you sent and the body you received:

```js
import { verifyReceipt } from './src/index.mjs'
const receipt = { version: 'caelara-receipt/1', tool: 'gateway:workers-ai', verdict: h['x-caelara-verdict'],
  at: h['x-caelara-receipt-at'], request_sha256: h['x-caelara-request-hash'],
  response_sha256: h['x-caelara-response-hash'], receipt_sha256: h['x-caelara-receipt'] }
const { ok } = await verifyReceipt(receipt, { request: { provider, path, body }, response: answer })
```

## MCP

`mcp.json` pins `npx -y @caelaralabs/shield-mcp@1.6.3` and `npx -y @caelaralabs/mcp@1.3.4` for agents and IDEs that
should apply the same screens before they call this Worker.

## Test

```
npm test
```

Offline: a fake gateway and a fake Shield.

Cloudflare and AI Gateway are trademarks of Cloudflare, Inc. This starter is an independent integration by Caelara Labs
and is not affiliated with or endorsed by Cloudflare.
