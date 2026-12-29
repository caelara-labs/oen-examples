# Open Edge Network examples

[![OEN Verified](https://github.com/caelara-labs/oen-examples/actions/workflows/oen-trust-audit.yml/badge.svg)](https://caelaralabs.com/audit/)

Installable game engine packages and working code you can copy: starter kits, a browser extension and framework adapters for Open Edge Network and Caelara Shield.
Each folder stands alone, with its own README and tests.

Caelara Labs is the company. Open Edge Network (OEN) is the non-custodial Universal Trust Infrastructure created by Caelara Labs.

## Game engine packages

Sign match results, verify receipts and resolve `.oen` handles from your engine. Only the SHA-256 of a match record is sent:
0 bytes of player data are retained.

| Engine | Install |
|---|---|
| [Unity](packages/unity) | Package Manager → **Add package from git URL**: `https://github.com/caelara-labs/oen-examples.git?path=/packages/unity` |
| [Godot 4](packages/godot) | `npx degit caelara-labs/oen-examples/packages/godot/addons/oen_sdk addons/oen_sdk`, then enable the plugin |
| [Unreal Engine 5](packages/unreal) | `npx degit caelara-labs/oen-examples/packages/unreal/OenSDK Plugins/OenSDK`, then reopen the project |
| [Web: Phaser, Three.js, Construct 3](packages/web) | `import { OenClient } from 'https://cdn.jsdelivr.net/gh/caelara-labs/oen-examples@main/packages/web/index.mjs'` |

Verifying a receipt and resolving a handle are free. Your first 3 live calls cost `$0`; after that, pay as you go from `$1` =
`5,000 EGU`, one time, or by `x402` in USDC on Base. With a public builder ID, sent as `X-Builder-Id`, an enabled builder
account is credited a 10% EGU rebate on paid calls made with other accounts' keys.

## Starter kits

| Kit | What you get |
|---|---|
| [ai-seo-auditor-kit](starters/ai-seo-auditor-kit) | A site audit page for search and answer engines |
| [b2b-lead-enrichment-kit](starters/b2b-lead-enrichment-kit) | Email and company lookups for a lead |
| [invoice-json-extractor-kit](starters/invoice-json-extractor-kit) | Invoices to typed JSON |
| [prompt-firewall-proxy-kit](starters/prompt-firewall-proxy-kit) | Prompt screening in front of your own model |
| [enterprise-ai-governance-kit](starters/enterprise-ai-governance-kit) | Policy checks with signed receipts |
| [zero-retention-compliance-vault-kit](starters/zero-retention-compliance-vault-kit) | Output screening that keeps hashes, not text |
| [onchain-safety-scanner-kit](starters/onchain-safety-scanner-kit) | Token contract checks |
| [presign-tx-safety-pass-kit](starters/presign-tx-safety-pass-kit) | A transaction check before anything is signed |
| [solana-mint-guard-bot](starters/solana-mint-guard-bot) | A mint check for bots |
| [nvidia-nim-shield-starter](starters/nvidia-nim-shield-starter) | A tool-call gate for NIM agents |
| [aws-bedrock-shield-starter](starters/aws-bedrock-shield-starter) | A tool-use gate for Bedrock agents |
| [cloudflare-ai-gateway-shield-starter](starters/cloudflare-ai-gateway-shield-starter) | A Worker that screens requests to a model gateway |

## Browser extension

[caelara-shield-browser-extension](caelara-shield-browser-extension) is the source of the Caelara Shield extension. It screens
links and text on your device before you act on them. `engine.js` and `lib/url.js` are the built, minified files the extension
ships.

## Framework adapters

| Adapter | For |
|---|---|
| [adapters/langchain](adapters/langchain) | LangChain.js |
| [adapters/crewai](adapters/crewai) | CrewAI |
| [adapters/agentkit](adapters/agentkit) | Coinbase AgentKit |
| [adapters/python](adapters/python) | LangChain, CrewAI and AutoGen, in Python |

## Run the tests

They are offline and need no key.

```bash
cd starters/prompt-firewall-proxy-kit && npm test        # any kit, the extension or the LangChain adapter
cd adapters/agentkit && npm ci && npm test
cd packages/web && npm test
cd adapters/python && python -m unittest discover -s tests
cd adapters/crewai && pip install cryptography pydantic && python -m unittest discover -s tests
```

## Keys

Live calls need a Caelara key: 3 free live calls to test, then pay as you go from $1 (no subscription), at
https://caelaralabs.com/pass/. Keep keys on the server and out of version control. Screening is heuristic: a clean result is not
proof that something is safe.

To report a vulnerability, see [SECURITY.md](SECURITY.md). License: MIT.
