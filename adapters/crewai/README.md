# caelara-crewai

Caelara Labs tools for CrewAI agents. It holds no wallet and signs nothing (zero custody).

| Tool | What it does | Network |
|---|---|---|
| `shield_screen` | Screens text or a URL with Caelara Shield before the agent acts on it: allow, warn or block, with reason codes and receipts | `POST https://api.caelaralabs.com/v1/shield/inspect` |
| `oen_discover` | Finds the Open Edge Network route that fits an intent, from each suite's `/.well-known/ard.json` | Discovery files only; never metered |
| `oen_verify_receipt` | Recomputes the `oen-m2m/1` hashes from the request and the answer, and checks the Ed25519 signed receipt (`X-Caelara-Receipt`) against the published key set | None; the key set is fetched once from `/.well-known/jwks.json`, or passed in |

```python
import os
from crewai import Agent
from caelara_crewai import caelara_tools

agent = Agent(role="Researcher", goal="...", backstory="...", tools=caelara_tools(key=os.environ["CAELARA_KEY"]))
```

Credentials: an `X-Caelara-Key`, or an x402 v2 payment header your own wallet already signed (`payment_header`, sent as
`PAYMENT-SIGNATURE`). The credential is kept in a private attribute: it is not in the tool's schema, repr or serialized
form, and it is never returned to the model.

The functions in `caelara_crewai.core` work without CrewAI: `shield_screen`, `oen_discover`, `m2m_receipt`, `verify_jws`,
`verify_receipt` and `fetch_jwks`. Requires `cryptography` and `pydantic`; install CrewAI with `pip install "caelara-crewai[crewai]"`.

Tests: `python -m unittest discover -s tests` (offline: recorded network stand-ins and a key made in the test; nothing is spent).
