# Open Edge Network examples

Working code you can copy: starter kits, a browser extension and framework adapters for Open Edge Network and Caelara Shield.
Each folder stands alone, with its own README and tests.

Caelara Labs is the company. Open Edge Network (OEN) is the non-custodial Universal Trust Infrastructure created by Caelara Labs.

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
cd adapters/python && python -m unittest discover -s tests
cd adapters/crewai && pip install cryptography pydantic && python -m unittest discover -s tests
```

## Keys

Live calls need a Caelara key: 3 free live calls to test, then pay as you go from $1 (no subscription), at
https://caelaralabs.com/pass/. Keep keys on the server and out of version control. Screening is heuristic: a clean result is not
proof that something is safe.

To report a vulnerability, see [SECURITY.md](SECURITY.md). License: MIT.
