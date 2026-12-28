# open-edge-network (Python)

Open Edge Network tools for Python agent frameworks: LangChain, CrewAI and AutoGen. Tool definitions are read from the
live network, so they always match the deployed routes. The client itself uses only the standard library.

```
pip install open-edge-network                 # client only
pip install "open-edge-network[langchain]"    # or [crewai], [autogen], [x402]
```

## LangChain

```python
import os
from open_edge_network import OpenEdgeClient, langchain_tools

edge = OpenEdgeClient(api_key=os.environ.get("OPEN_EDGE_API_KEY"), persona="compute")
tools = langchain_tools(edge)                  # sandbox__eval, guard__eval, bounties__post, ...
# agent = create_react_agent(model, tools)
```

## CrewAI

```python
from crewai import Agent
from open_edge_network import OpenEdgeClient, crewai_tools

edge = OpenEdgeClient(api_key=os.environ.get("OPEN_EDGE_API_KEY"), persona="security")
analyst = Agent(role="Gatekeeper", goal="Check every action before it runs", backstory="...", tools=crewai_tools(edge))
```

## AutoGen

```python
from autogen_agentchat.agents import AssistantAgent
from open_edge_network import OpenEdgeClient, autogen_tools

edge = OpenEdgeClient(api_key=os.environ.get("OPEN_EDGE_API_KEY"), persona="compute")
agent = AssistantAgent("worker", model_client=model_client, tools=autogen_tools(edge))
```

## Sub-keys for sub-agents

```python
with edge.sub_key(max_egu=500, ttl_seconds=3600, allowed_suites=["shield", "sandbox", "bounties"]) as sub:
    tools = langchain_tools(sub)               # the sub-agent can never spend more than 500 EGU
# revoked on exit; unspent units return to your key
```

## Paying per call without a key

```python
from open_edge_network import OpenEdgeClient, eth_account_payer

payer = eth_account_payer(os.environ["X402_WALLET_PRIVATE_KEY"], max_usd_per_call=0.025, max_usd_session=0.10)
edge = OpenEdgeClient(payer=payer)             # needs the [x402] extra
```

The payer signs one EIP-3009 authorization per paid call for exactly the quoted amount, only for USDC on Base, and only
within both caps. Use a dedicated wallet holding a small balance.

Without a key or payer, atomic calls use the free daily allowance (20 a day per network). Every pass and receipt the
tools return verifies offline against `https://open-edge-network.pages.dev/.well-known/jwks.json`.

Tests: `python -m unittest discover -s tests`

Powered by Caelara Labs
