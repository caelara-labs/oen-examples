"""Zero-dependency client for the Open Edge Network (standard library only).

Tool definitions come from the live persona MCP endpoints, so they always match the deployed routes. Calls go through the
same endpoints and the same metering. A 402 is paid once within the payer's caps when a payer is set and no key is.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional

PERSONAS = ("security", "onchain", "web-intel", "compute")
DEFAULT_HOST = "https://api.caelaralabs.com"
USER_AGENT = "open-edge-network-python/0.1.0"

Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], "tuple[int, bytes]"]


def _urllib_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> "tuple[int, bytes]":
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": USER_AGENT, **headers})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            return res.status, res.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@dataclass
class ToolDef:
    name: str
    description: str
    input_schema: Dict[str, Any] = field(default_factory=lambda: {"type": "object"})


class OpenEdgeClient:
    """Client for one host and one persona (or all four)."""

    def __init__(self, api_key: Optional[str] = None, host: str = DEFAULT_HOST, persona: str = "all",
                 payer: Optional[Any] = None, transport: Optional[Transport] = None):
        if persona != "all" and persona not in PERSONAS:
            raise ValueError(f"persona must be all or one of {', '.join(PERSONAS)}")
        self.api_key = api_key
        self.host = host.rstrip("/")
        self.persona = persona
        self.payer = payer
        self._transport = transport or _urllib_transport
        self._route: Dict[str, str] = {}
        self._tools: Optional[List[ToolDef]] = None

    # ------------------------------------------------------------------ transport
    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_key:
            h["X-Caelara-Key"] = self.api_key
        h.update(extra or {})
        return h

    def _rpc(self, persona: str, method: str, params: Any, extra: Optional[Dict[str, str]] = None) -> Any:
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        _, raw = self._transport("POST", f"{self.host}/mcp/{persona}", self._headers(extra), payload)
        body = json.loads(raw or b"{}")
        if body.get("error"):
            raise RuntimeError(body["error"].get("message", "MCP error"))
        return body.get("result")

    def _rest(self, method: str, path: str, data: Optional[Dict[str, Any]] = None) -> "tuple[int, Dict[str, Any]]":
        status, raw = self._transport(method, f"{self.host}{path}", self._headers(), json.dumps(data).encode() if data is not None else None)
        try:
            return status, json.loads(raw or b"{}")
        except ValueError:
            return status, {"raw": raw.decode(errors="replace")}

    # ------------------------------------------------------------------ tools
    def list_tools(self) -> List[ToolDef]:
        if self._tools is not None:
            return self._tools
        seen: Dict[str, ToolDef] = {}
        for p in (PERSONAS if self.persona == "all" else (self.persona,)):
            for t in (self._rpc(p, "tools/list", {}) or {}).get("tools", []):
                if t["name"] not in seen:
                    seen[t["name"]] = ToolDef(t["name"], t.get("description") or t["name"], t.get("inputSchema") or {"type": "object"})
                    self._route[t["name"]] = p
        self._tools = list(seen.values())
        return self._tools

    def call(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Any:
        """Calls a tool and returns its JSON result, or {"error": ...} when it failed or needs payment."""
        args = arguments or {}
        if name not in self._route:
            self.list_tools()
        persona = self._route.get(name)
        if persona is None:
            return {"error": "unknown_tool", "message": f"Unknown tool: {name}"}
        result = self._rpc(persona, "tools/call", {"name": name, "arguments": args})
        if (result or {}).get("_meta", {}).get("paymentRequired") and self.payer and not self.api_key:
            terms = _terms_from(result)
            if terms:
                try:
                    header = self.payer.pay(terms)
                except Exception as e:  # cap or terms refused
                    return {"error": "payment_not_made", "message": str(e)}
                result = self._rpc(persona, "tools/call", {"name": name, "arguments": args}, {"X-PAYMENT": header})
        text = ((result or {}).get("content") or [{}])[0].get("text", "")
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = {"text": text}
        if (result or {}).get("_meta", {}).get("paymentRequired"):
            return {"error": "payment_required", "terms": parsed}
        return parsed

    # ------------------------------------------------------------------ sub-keys
    def delegate(self, max_egu: int, ttl_seconds: int, allowed_suites: Optional[List[str]] = None,
                 require_prev_receipt_hash: bool = False) -> "SubKeyClient":
        """Mints a scoped sub-key from this client's key and returns a client bound to it."""
        if not self.api_key:
            raise RuntimeError("delegate() needs a client created with api_key")
        body: Dict[str, Any] = {"max_egu": max_egu, "ttl_seconds": ttl_seconds}
        if allowed_suites:
            body["allowed_suites"] = allowed_suites
        if require_prev_receipt_hash:
            body["require_prev_receipt_hash"] = True
        status, out = self._rest("POST", "/v1/keys/delegate", body)
        if status != 200:
            raise RuntimeError(f"delegate failed ({status}): {out.get('error', '')} {out.get('message', '')}".strip())
        return SubKeyClient(self, out)

    @contextmanager
    def sub_key(self, max_egu: int, ttl_seconds: int, allowed_suites: Optional[List[str]] = None,
                require_prev_receipt_hash: bool = False) -> Iterator["SubKeyClient"]:
        """Context manager: a scoped sub-key that is always revoked on exit (unspent units return to this key)."""
        sub = self.delegate(max_egu, ttl_seconds, allowed_suites, require_prev_receipt_hash)
        try:
            yield sub
        finally:
            try:
                sub.revoke()
            except Exception:
                pass


class SubKeyClient(OpenEdgeClient):
    def __init__(self, parent: OpenEdgeClient, minted: Dict[str, Any]):
        super().__init__(api_key=minted["key"], host=parent.host, persona=parent.persona, transport=parent._transport)
        self.parent = parent
        self.key_id: str = minted["key_id"]
        self.genesis_receipt_hash: str = minted.get("genesis_receipt_hash", "")

    def revoke(self) -> Dict[str, Any]:
        _, out = self.parent._rest("DELETE", f"/v1/keys/delegate/{self.key_id}")
        return out


def _terms_from(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    try:
        body = json.loads(((result.get("content") or [{}])[0]).get("text", ""))
    except ValueError:
        return None
    for t in body.get("accepts", []) if isinstance(body, dict) else []:
        if t.get("scheme") == "exact" and t.get("network") == "base":
            return t
    return None
