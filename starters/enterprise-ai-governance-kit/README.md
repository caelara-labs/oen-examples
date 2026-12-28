[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# AI Governance Gateway (enterprise and public-sector reference kit)

A small Cloudflare Pages site and API that puts four checks in front of any AI action, in order, and stops at the first
block. It is reference middleware: copy the pipeline into your own Worker, gateway or service.

| Step | Check | Route |
|---|---|---|
| 1 | Inbound prompt or link screen | `POST https://shield.caelaralabs.com/v1/shield/prompt` |
| 2 | Policy guard, with an optional spend cap bound into the signed pass | `POST https://api.caelaralabs.com/v1/guard/eval` |
| 3 | Human approval with a before and after diff, when the guard says review | `POST https://api.caelaralabs.com/v1/hitl/escalate` |
| 4 | Output redaction and receipt | `POST https://shield.caelaralabs.com/v1/shield/output` |

Plus an offline verifier: `POST /api/verify` checks any network-signed receipt or pass (compact JWS, Ed25519) against a key
set you pin, so audits need no access to Caelara Labs.

## Architectural properties

- No request text is retained by Caelara Labs: screening keeps SHA-256 digests and the verdict. Step 2 sends only the
  SHA-256 of your payload.
- No custody: Caelara Labs never holds your keys or funds and never signs or moves anything for you.
- Receipts verify offline with Ed25519 against `https://api.caelaralabs.com/.well-known/jwks.json`; pin a copy in
  `JWKS_JSON` and verification needs no network at all.
- Caelara Labs makes no certification claims. These are properties your own review can confirm.

## One-click deploy

Deploy to your own Cloudflare account: `npm install`, then `npm run deploy` ([kit details](https://caelaralabs.com/kits/#kits)).

## Set up

1. Get a key at https://caelaralabs.com/?ref=kit:enterprise-ai-governance-kit#trial, or a one-time prepaid pack at
   https://caelaralabs.com/pass/?src=enterprise (pay as you go, nothing recurring).
2. `npm install`, then `npx wrangler login`.
3. Optional settings in `wrangler.toml`: `SPEND_CAP_EGU`, `APPROVAL_WEBHOOK_URL`, `JWKS_JSON`.
4. `npm run deploy`, then `npx wrangler pages secret put CAELARA_API_KEY --project-name ai-governance-gateway`.

Local run: copy `dev.vars.example` to `.dev.vars`, fill in the key, then `npm run dev`.

## Call it from your own service

```bash
curl -s https://YOUR-SITE.pages.dev/api/govern -H "Content-Type: application/json" \
  -d '{"prompt":"Summarise this ticket","action_type":"ticket.update","payload":"{\"id\":42,\"status\":\"closed\"}","changes":[{"field":"status","before":"open","after":"closed"}],"output":"Closed ticket 42."}'

curl -s https://YOUR-SITE.pages.dev/api/verify -H "Content-Type: application/json" -d '{"receipt":"<compact JWS>"}'
```

The answer is one verdict (allow, review or block) with each step's result and receipt hash. On review, step 3 sends the
approval request with the before and after rows to your webhook; the approval pass binds those rows.

## Security notes

- The Caelara key is read only inside the Pages Functions and is never returned in a response.
- Input is validated before any paid call is made.
- Every value from the API is shown with `textContent`, never as HTML, and the page ships a strict Content-Security-Policy.
- By default only pages served by the same site may call `/api/govern`. To call it from your own server, set
  `ALLOW_DIRECT_CALLS=true` and put your own authentication in front of it first.
- Screening is heuristic and will miss some attacks.

## Files

| File | What it does |
|---|---|
| `lib/pipeline.js` | The four steps, stopping at the first block |
| `lib/receipt.js` | Offline Ed25519 verification of compact JWS receipts against a pinned key set |
| `functions/api/govern.js` | POST /api/govern |
| `functions/api/verify.js` | POST /api/verify |
| `lib/proxy.js` | Shared helpers: caller check, key gate, upstream call |
| `public/` | The static page, script and styles |
| `test/` | Unit tests: `npm test` |

## License

MIT. See `LICENSE`.
