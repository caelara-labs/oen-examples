[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# Pre-Sign Safety Pass (white-label starter)

A small Cloudflare Pages site and API that clears an on-chain action before a wallet, a bot or an agent signs it. Caelara
Shield screens the token, the transaction and the destination (honeypot, tax and contract flags, mint and freeze authority,
unlimited approvals and lookalike destinations), your own spend rules run as a pre-spend check, and you get one verdict:
allow, review or block, with the reasons and a signed clearance receipt.

It is strictly read-only and non-custodial: it never signs, never holds keys, never moves funds and never builds a
transaction. The destination reaches the spend check only as its SHA-256.

## One-click deploy

Deploy to your own Cloudflare account: `npm install`, then `npm run deploy` ([kit details](https://caelaralabs.com/kits/#kits)).

## Set up in about five minutes

1. Get a key: a trial key is one click away at https://caelaralabs.com/?ref=kit:presign-tx-safety-pass-kit#trial.
   For more volume, buy a one-time prepaid pack at https://caelaralabs.com/pass/ (pay as you go, nothing recurring).
2. Install and log in to Cloudflare:
   ```bash
   npm install
   npx wrangler login
   ```
3. Set your brand name in `wrangler.toml` (`NEXT_PUBLIC_BRAND_NAME`).
4. Deploy and add the key as a secret:
   ```bash
   npm run deploy
   npx wrangler pages secret put CAELARA_API_KEY --project-name presign-safety-pass
   ```
5. Open the `*.pages.dev` address Wrangler prints. Add your own domain under Pages > Custom domains.

Local run: copy `dev.vars.example` to `.dev.vars`, fill in the key, then `npm run dev`.

## How the verdict is built

| Check | When it runs | Verdict |
|---|---|---|
| `POST https://shield.caelaralabs.com/v1/shield/tx` | you send `token` and/or `hash` | allow, review or block, with an audit receipt hash |
| `POST https://api.caelaralabs.com/v1/guard/spend-check` | you send `amount`, `currency` and `merchant_domain` or `destination` | allow, escalate (shown as review, with a one-tap approval link) or block, with an Ed25519-signed clearance receipt |

The strictest verdict wins. Verify the clearance receipt offline against `https://api.caelaralabs.com/.well-known/jwks.json`
before you sign, and treat review as "ask a person".

Spend rules (all optional): `max_per_tx`, `daily_cap`, `spent_today`, `allow_domains`, `block_categories`,
`require_hitl_above`.

## What it costs

One clearance is one or two calls (the Shield screen and the spend check). Calls on a key draw from your prepaid EGU
balance; see https://caelaralabs.com/pass/ for packs.

## Call it from your own app

```bash
curl -s https://YOUR-SITE.pages.dev/api/clear -H "Content-Type: application/json" \
  -d '{"token":"<token contract>","chain":"base","destination":"<address you will pay>","amount":25,"currency":"USDC","rules":{"max_per_tx":100}}'
```

```ts
const r = await fetch('https://YOUR-SITE.pages.dev/api/clear', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ token, chain: 'base', destination, amount, currency: 'USDC', rules: { max_per_tx: 100 } }),
})
const pass = await r.json()
if (pass.verdict !== 'allow') return holdForReview(pass)
await wallet.sign(action) // your signer, unchanged: this kit never touches it
```

Results are heuristic. A clean result is not a guarantee of anything, and the page says so.

## Files

| File | What it does |
|---|---|
| `functions/api/clear.js` | POST /api/clear: validates the action, runs the needed checks with your key, returns one verdict |
| `functions/api/config.js` | Brand and form settings for the page |
| `lib/proxy.js` | Shared helpers: caller check, key gate, upstream call |
| `lib/spec.js` | The form and result settings for the page |
| `public/` | The static page, script and styles |
| `test/` | Unit tests: `npm test` |

## Security notes

- The Caelara key is read only inside the Pages Functions and is never returned in a response.
- Input is validated before any paid call is made.
- Every value from the API is shown with `textContent`, never as HTML, and the page ships a strict Content-Security-Policy.
- By default only pages served by the same site may call the API. To call it from your own server, set
  `ALLOW_DIRECT_CALLS=true` in `wrangler.toml` and put your own authentication in front of it first.
- No secret, wallet or key is stored in this repository. `.dev.vars` is git-ignored.

## License

MIT. See `LICENSE`.
