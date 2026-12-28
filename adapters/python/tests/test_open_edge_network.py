"""open-edge-network: client, sub-keys, payment hand-off and framework wrappers.

Run: python -m unittest discover -s tests
Framework tests use the real libraries when installed and small stand-ins otherwise.
"""
import asyncio
import base64
import importlib
import inspect
import json
import sys
import types
import unittest

sys.path.insert(0, __file__.rsplit("tests", 1)[0])
from open_edge_network import OpenEdgeClient, Payer, autogen_tools, crewai_tools, langchain_tools  # noqa: E402

TOOLS = {"compute": ["sandbox__eval", "guard__eval"], "security": ["guard__eval", "kya__attest"], "onchain": ["kya__attest"], "web-intel": ["company_intel_composite"]}
SCHEMA = {"type": "object", "properties": {"code": {"type": "string", "description": "source"}, "timeout_ms": {"type": "integer"}}, "required": ["code"]}


class FakeNetwork:
    def __init__(self, pay_required=False):
        self.log = []
        self.pay_required = pay_required

    def __call__(self, method, url, headers, body):
        path = url.split("api.test", 1)[1]
        data = json.loads(body) if body else None
        self.log.append({"method": method, "path": path, "key": headers.get("X-Caelara-Key"), "payment": headers.get("X-PAYMENT"), "body": data})
        if path == "/v1/keys/delegate":
            return 200, json.dumps({"key": "ck_edge_sub_" + "a" * 48, "key_id": "dk_" + "1" * 16, "genesis_receipt_hash": "f" * 64}).encode()
        if path.startswith("/v1/keys/delegate/"):
            return 200, json.dumps({"status": "revoked", "refunded_egu": "9"}).encode()
        persona = path.split("/mcp/", 1)[1]
        if data["method"] == "tools/list":
            tools = [{"name": n, "description": f"does {n}", "inputSchema": SCHEMA} for n in TOOLS[persona]]
            return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}).encode()
        if self.pay_required and not headers.get("X-PAYMENT") and not headers.get("X-Caelara-Key"):
            terms = {"x402Version": 1, "accepts": [{"scheme": "exact", "network": "base", "maxAmountRequired": "5000", "payTo": "0x" + "2" * 40, "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "extra": {"name": "USD Coin", "version": "2"}}]}
            return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps(terms)}], "_meta": {"paymentRequired": True}}}).encode()
        out = {"tool": data["params"]["name"], "args": data["params"]["arguments"], "persona": persona}
        return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps(out)}]}}).encode()


def client(**kw):
    net = kw.pop("net", FakeNetwork())
    return OpenEdgeClient(host="https://api.test", transport=net, **kw), net


class ClientTests(unittest.TestCase):
    def test_lists_live_tools_and_routes_calls(self):
        c, _ = client()
        self.assertEqual(sorted(t.name for t in c.list_tools()), ["company_intel_composite", "guard__eval", "kya__attest", "sandbox__eval"])
        self.assertEqual(c.call("company_intel_composite", {"domain": "example.com"})["persona"], "web-intel")
        self.assertEqual(c.call("nope")["error"], "unknown_tool")
        with self.assertRaises(ValueError):
            OpenEdgeClient(persona="everything")

    def test_sub_key_mint_use_and_revoke(self):
        c, net = client(api_key="ck_edge_parent", persona="compute")
        with c.sub_key(500, 3600, ["shield", "sandbox", "bounties"]) as sub:
            self.assertEqual(sub.key_id, "dk_" + "1" * 16)
            self.assertEqual(sub.call("sandbox__eval", {"code": "1"})["tool"], "sandbox__eval")
        mint = next(l for l in net.log if l["path"] == "/v1/keys/delegate")
        self.assertEqual(mint["key"], "ck_edge_parent")
        self.assertEqual(mint["body"], {"max_egu": 500, "ttl_seconds": 3600, "allowed_suites": ["shield", "sandbox", "bounties"]})
        self.assertTrue(any(l["path"].startswith("/mcp/") and l["key"] == "ck_edge_sub_" + "a" * 48 for l in net.log))
        self.assertTrue(any(l["method"] == "DELETE" and l["key"] == "ck_edge_parent" for l in net.log))
        with self.assertRaises(RuntimeError):
            client()[0].delegate(1, 60)

    def test_payment_required_then_paid_within_caps(self):
        free, _ = client(net=FakeNetwork(pay_required=True), persona="compute")
        self.assertEqual(free.call("sandbox__eval", {"code": "1"})["error"], "payment_required")
        signed = []
        payer = Payer("0x" + "3" * 40, lambda typed: signed.append(typed) or "0x" + "ab" * 65, max_usd_per_call=0.01, max_usd_session=0.008)
        net = FakeNetwork(pay_required=True)
        paying, _ = client(net=net, persona="compute", payer=payer)
        self.assertEqual(paying.call("sandbox__eval", {"code": "1"})["tool"], "sandbox__eval")
        header = json.loads(base64.b64decode(next(l for l in net.log if l["payment"])["payment"]))
        self.assertEqual((header["scheme"], header["network"], header["payload"]["authorization"]["value"]), ("exact", "base", "5000"))
        self.assertEqual(signed[0]["domain"]["chainId"], 8453)
        self.assertEqual(paying.call("sandbox__eval", {"code": "2"})["error"], "payment_not_made", "session cap")
        bad = Payer("0x" + "3" * 40, lambda t: "0x")
        with self.assertRaises(ValueError):
            bad.pay({"scheme": "exact", "network": "base", "maxAmountRequired": "5000", "payTo": "0x" + "2" * 40, "asset": "0x" + "4" * 40})


def stub(module_path, **attrs):
    parts = module_path.split(".")
    for i in range(1, len(parts) + 1):
        name = ".".join(parts[:i])
        sys.modules.setdefault(name, types.ModuleType(name))
    for k, v in attrs.items():
        setattr(sys.modules[module_path], k, v)


def have(mod):
    try:
        importlib.import_module(mod)
        return True
    except ImportError:
        return False


class FrameworkTests(unittest.TestCase):
    def test_langchain(self):
        if not have("langchain_core"):
            class StructuredTool:
                @classmethod
                def from_function(cls, func, name, description, args_schema):
                    t = cls(); t.func, t.name, t.description, t.args_schema = func, name, description, args_schema; t.invoke = lambda args: func(**args); return t
            stub("langchain_core.tools", StructuredTool=StructuredTool)
        c, _ = client(persona="compute")
        tools = langchain_tools(c)
        self.assertEqual([t.name for t in tools], ["sandbox__eval", "guard__eval"])
        self.assertEqual(json.loads(tools[0].invoke({"code": "6*7"}))["args"], {"code": "6*7"})

    def test_crewai(self):
        if not have("crewai"):
            class BaseTool:
                def run(self, **kw):
                    return self._run(**self.args_schema(**kw).model_dump())
            stub("crewai.tools", BaseTool=BaseTool)
        c, _ = client(persona="security")
        tools = crewai_tools(c)
        self.assertEqual([t.name for t in tools], ["guard__eval", "kya__attest"])
        self.assertEqual(json.loads(tools[0].run(code="x"))["args"], {"code": "x"}, "unset optional fields are dropped")

    def test_autogen(self):
        if not have("autogen_core"):
            class FunctionTool:
                def __init__(self, func, description, name):
                    self.func, self.description, self.name = func, description, name
            stub("autogen_core.tools", FunctionTool=FunctionTool)
        c, _ = client(persona="compute")
        tools = autogen_tools(c, include=["sandbox__eval"])
        self.assertEqual([t.name for t in tools], ["sandbox__eval"])
        func = getattr(tools[0], "func", None) or getattr(tools[0], "_func")
        sig = inspect.signature(func)
        self.assertEqual(list(sig.parameters), ["code", "timeout_ms"])
        self.assertIs(sig.parameters["code"].default, inspect.Parameter.empty)
        self.assertEqual(json.loads(asyncio.run(func(code="1")))["args"], {"code": "1"})


if __name__ == "__main__":
    unittest.main()


class RealSigningTests(unittest.TestCase):
    @unittest.skipUnless(have("eth_account"), "eth-account not installed")
    def test_eth_account_signature_recovers_to_the_payer(self):
        from eth_account import Account
        from eth_account.messages import encode_typed_data
        from open_edge_network import eth_account_payer

        pk = "0x" + "1" * 64
        payer = eth_account_payer(pk, max_usd_per_call=0.01, max_usd_session=0.01)
        terms = {"scheme": "exact", "network": "base", "maxAmountRequired": "5000", "payTo": "0x" + "2" * 40, "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "extra": {"name": "USD Coin", "version": "2"}}
        header = json.loads(base64.b64decode(payer.pay(terms)))
        a = header["payload"]["authorization"]
        typed = {
            "types": {
                "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                "TransferWithAuthorization": [{"name": "from", "type": "address"}, {"name": "to", "type": "address"}, {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"}, {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}],
            },
            "primaryType": "TransferWithAuthorization",
            "domain": {"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": terms["asset"]},
            "message": {**a, "value": int(a["value"]), "validAfter": int(a["validAfter"]), "validBefore": int(a["validBefore"]), "nonce": bytes.fromhex(a["nonce"][2:])},
        }
        signer = Account.recover_message(encode_typed_data(full_message=typed), signature=header["payload"]["signature"])
        self.assertEqual(signer, Account.from_key(pk).address)
        self.assertEqual(a["from"], signer)
