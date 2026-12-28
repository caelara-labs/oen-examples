# @caelaralabs/agentkit

Caelara Labs actions for Coinbase AgentKit agents. Zero custody: only `caelara_x402_pay_and_call` uses the agent's own
wallet provider, to sign one x402 payment within its caps; no other action touches the wallet, and nothing is held here.

| Action | What it does | Network |
|---|---|---|
| `shield_screen` | Screens text or a URL with Caelara Shield before the agent acts on it or signs anything: allow, warn or block, with reason codes and receipts | `POST https://api.caelaralabs.com/v1/shield/inspect` |
| `disposable_email_check` | Flags disposable, throwaway and role email addresses or domains | `GET https://compliance.caelaralabs.com/v1/disposable-email-db` |
| `token_safety_check` | Scores a token contract or Solana mint (authority, holder concentration, liquidity depth, pool age) before the agent interacts with it; a heuristic screen, not financial advice | `GET https://crypto.caelaralabs.com/v1/token-safety-composite` |
| `oen_verify_receipt` | Recomputes the `oen-m2m/1` hashes from the request and the answer, and checks the Ed25519 signed receipt against the published key set | None; the key set is fetched once from `/.well-known/jwks.json` |
| `caelara_x402_discover` | Reads an endpoint's HTTP 402 terms and attests it before any payment decision; signs nothing | The endpoint, then `POST https://agent.caelaralabs.com/v1/agent-endpoint-attestation` |
| `caelara_x402_pay_and_call` | Pays one quote in USDC on Base from the agent's wallet and retries, through `@x402/fetch` `wrapFetchWithPayment` with spend controls | The endpoint |

### Paying with the agent's wallet

`caelara_x402_pay_and_call` pays only an endpoint that attests as `verified`, and only within two caps checked before
anything is signed:

- **Per call:** `maxPriceUsd` (default `0.25`, 250000 USDC base units), the client's `maxAmountPerPayment`.
- **Per wallet:** `CAELARA_MAX_SPEND` dollars in any rolling 24 hours (default `1.00`, 1000000 base units), counted per
  wallet in one SQLite file (`CAELARA_WALLET_LEDGER`, default `~/.caelaralabs/wallet-spend.sqlite`, Node 22.13 or later).
  Restarts and replicas on one host share the count, and changing the cap never resets it.

Why these defaults: a Caelara Labs call is $0.005 to $0.025, so $0.25 covers any listed call with room for other x402
sellers, and $1.00 a day bounds a runaway loop on one wallet to one dollar. Anything it cannot read (the quote, the cap,
the ledger) refuses the payment with nothing signed, and the original 402 terms come back with the reason. Only USDC on
Base is allowed by default (`allowedAssets`), with a validity window of at most 300 seconds.

```js
import { AgentKit, customActionProvider } from '@coinbase/agentkit'
import { z } from 'zod'
import { caelaraActionProvider } from '@caelaralabs/agentkit'

const agentkit = await AgentKit.from({
  walletProvider,
  actionProviders: [await caelaraActionProvider({ customActionProvider, z, key: process.env.CAELARA_KEY })],
})
```

### Direct on-chain transfers (opt-in)

Caelara Labs endpoints also accept a direct USDC transfer on Ethereum (`eip155:1`), Arbitrum (`eip155:42161`) or Solana
(`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`), offered in the 402 as scheme `onchain-transfer`. A transfer cannot be called
back, so this is off unless the operator lists the networks: `CAELARA_ONCHAIN_RAILS=eip155:42161,eip155:1` (or the
`onchainRails` option). A Base `exact` quote is still paid by signature first when one is offered.

When it pays on chain, it checks, in order and before anything is sent: the endpoint attestation, Circle's USDC contract or
mint for that network (6 decimals), the per-call cap, and then reserves the amount against `CAELARA_MAX_SPEND`. It sends one
transfer that carries the 32-byte tag binding the 402's `challenge_id` to a private proof (appended calldata on EVM, a
Memo on Solana), waits for finality and retries the call with `X-Onchain-Payment`. EVM transfers go through the AgentKit
wallet provider on its own network. For Solana, pass an `onchainSender` (`{ family: 'solana', address, send }`).

If the transfer is not final in time, the action returns `pending` with the transaction hash. The spend stays counted. Later
calls to that endpoint only retry the same claim: nothing is sent again and no new challenge is opened, until the transfer
finalizes or the operator abandons it (`resolveOnchain(ledger, wallet, resource, 'abandon')`).

Credentials: an `X-Caelara-Key`, or an x402 v2 payment header your own wallet already signed (`paymentHeader`, sent as
`PAYMENT-SIGNATURE`). Without either, a payable action reports `payment_required: true` and the call is not paid. Neither
credential is ever returned to the model, logged or put in an error.

Tests: `npm test` (offline: recorded network stand-ins and a key made in the test; nothing is spent).
