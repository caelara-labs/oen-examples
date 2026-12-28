[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# Compliance Vault (white-label starter)

A small Cloudflare Pages site and API that checks every outbound model answer with Caelara Shield before it reaches a user
or a tool, returns a redacted copy, and keeps an audit trail made of SHA-256 digests only. The answer itself is never stored.

Each check records an `oen-receipt/1` entry: the SHA-256 of the Shield answer, an RFC 6962 Merkle root over six fixed leaves
(`oen.v=1`, request, status, content type, body digest, timestamp), the SHA-256 of the model answer and the Shield audit
receipt hash, which anyone can verify at `https://caelaralabs.com/v1/shield/receipt/<hash>`. Keep the answer on your side
and you can later prove exactly which text was checked, and with which verdict, by hashing it again.

## One-click deploy

Deploy to your own Cloudflare account: `npm install`, then `npm run deploy` ([kit details](https://caelaralabs.com/kits/#kits)).

## Set up in about five minutes

1. Get a key: a trial key is one click away at https://caelaralabs.com/?ref=kit:zero-retention-compliance-vault-kit#trial.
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
   npx wrangler pages secret put CAELARA_API_KEY --project-name compliance-vault
   ```
5. Open the `*.pages.dev` address Wrangler prints. Add your own domain under Pages > Custom domains.

Local run: copy `dev.vars.example` to `.dev.vars`, fill in the key, then `npm run dev`.

## Where records go

- With a Workers KV binding named `VAULT_LOG` (see the commented block in `wrangler.toml`), each record is stored under
  `oen:<merkle_root>` and expires after `VAULT_RETENTION_DAYS` (default 30).
- Without it, the record is written to the Function log as one JSON line and returned to the caller.
- Either way, the record holds digests, a verdict and a timestamp. The tests check that no part of the text reaches it.

## What it costs

One check is one call to the Shield output endpoint (scan tier). Calls on a key draw from your prepaid EGU balance; see
https://caelaralabs.com/pass/ for packs.

## Endpoints used

| Call | Purpose |
|---|---|
| `POST https://shield.caelaralabs.com/v1/shield/output` | Secret and personal-data leakage, exfiltration links, active content and shell patterns, with a redacted copy |

Results are heuristic. A clean result is not a guarantee of anything, and the page says so.

## Call it from your own app

```bash
curl -s https://YOUR-SITE.pages.dev/api/vault -H "Content-Type: application/json" \
  -d '{"output":"Your order ships Monday. Contact jane@example.org with questions."}'
```

```ts
const r = await fetch('https://YOUR-SITE.pages.dev/api/vault', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ output: modelAnswer }),
})
const { verdict, redacted_output, vault } = await r.json()
if (verdict === 'block') throw new Error('Answer held back: ' + vault.record.merkle_root)
send(redacted_output ?? modelAnswer)
```

## Files

| File | What it does |
|---|---|
| `functions/api/vault.js` | POST /api/vault: validates the answer, calls Shield with your key, records digests, returns the verdict |
| `functions/api/config.js` | Brand and form settings for the page |
| `lib/receipt.js` | `oen-receipt/1`: body digest and Merkle root (WebCrypto only) |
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
