"""CrewAI tools: shield_screen, oen_discover and oen_verify_receipt as crewai.tools.BaseTool subclasses.

    from caelara_crewai import caelara_tools
    agent = Agent(role="...", tools=caelara_tools(key=os.environ["CAELARA_KEY"]))
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from . import core


def caelara_tools(key: Optional[str] = None, payment_header: Optional[str] = None, jwks: Optional[Dict[str, Any]] = None,
                  transport: core.Transport = core.urllib_transport) -> List[Any]:
    from crewai.tools import BaseTool
    from pydantic import BaseModel, Field, PrivateAttr

    class ScreenArgs(BaseModel):
        text: Optional[str] = Field(None, description="Text to screen")
        url: Optional[str] = Field(None, description="URL to screen")
        source: str = Field("unknown", description="user_input, fetched_page, tool_output, agent_instruction or unknown; fetched_page and tool_output block on any injection finding")

    class DiscoverArgs(BaseModel):
        intent: str = Field(..., description="What the agent wants to do, in a few words")
        limit: int = Field(5, ge=1, le=10)

    class VerifyArgs(BaseModel):
        request: Dict[str, Any] = Field(..., description="method, path, query and body of the request that was sent")
        status: int
        response_body: str
        headers: Dict[str, str]

    class ShieldScreen(BaseTool):
        name: str = "shield_screen"
        description: str = ("Screen text or a URL with Caelara Shield before an agent acts on it (prompt injection, phishing, lookalike "
                            "domains). Returns allow, warn or block with reason codes and receipts.")
        args_schema: type = ScreenArgs
        _cred: Dict[str, Any] = PrivateAttr(default_factory=dict)

        def _run(self, text: Optional[str] = None, url: Optional[str] = None, source: str = "unknown") -> str:
            r = core.shield_screen(text, url, source, transport=transport, **self._cred)
            b = r["body"] or {}
            return json.dumps({"status": r["status"], "verdict": b.get("verdict"), "risk_score": b.get("risk_score"), "reasons": b.get("reasons"),
                               "receipt": r["headers"].get("x-oen-receipt"), "signed_receipt": r["headers"].get("x-caelara-receipt"),
                               "payment_required": r["status"] == 402})

    class OenDiscover(BaseTool):
        name: str = "oen_discover"
        description: str = "Find the Open Edge Network route that fits an intent, from the published agent route descriptions. Free; returns the URL, method and payment mode."
        args_schema: type = DiscoverArgs

        def _run(self, intent: str, limit: int = 5) -> str:
            return json.dumps(core.oen_discover(intent, limit=limit, transport=transport))

    class OenVerifyReceipt(BaseTool):
        name: str = "oen_verify_receipt"
        description: str = ("Verify an Open Edge Network answer offline: recompute the oen-m2m/1 hashes from the request and the answer, and "
                            "check the Ed25519 signed receipt against the published key set.")
        args_schema: type = VerifyArgs
        _jwks: Optional[Dict[str, Any]] = PrivateAttr(default=None)

        def _run(self, request: Dict[str, Any], status: int, response_body: str, headers: Dict[str, str]) -> str:
            if self._jwks is None and any(k.lower() == "x-caelara-receipt" for k in headers):
                self._jwks = core.fetch_jwks(transport=transport)
            return json.dumps(core.verify_receipt(request, status, response_body, headers, self._jwks))

    shield = ShieldScreen()
    # The credential lives in a private attribute: not a model field, so it is not in the tool's schema, repr or serialized form.
    shield._cred = {"key": key, "payment_header": payment_header}
    verify = OenVerifyReceipt()
    verify._jwks = jwks
    return [shield, OenDiscover(), verify]
