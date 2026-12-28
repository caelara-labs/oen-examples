"""Open Edge Network for Python agent frameworks.

    from open_edge_network import OpenEdgeClient, langchain_tools
    edge = OpenEdgeClient(api_key=os.environ.get("OPEN_EDGE_API_KEY"), persona="compute")
    tools = langchain_tools(edge)
"""
from .client import PERSONAS, OpenEdgeClient, SubKeyClient, ToolDef
from .frameworks import autogen_tools, crewai_tools, langchain_tools
from .x402 import Payer, eth_account_payer

__all__ = ["PERSONAS", "OpenEdgeClient", "SubKeyClient", "ToolDef", "langchain_tools", "crewai_tools", "autogen_tools", "Payer", "eth_account_payer"]
__version__ = "0.1.0"
