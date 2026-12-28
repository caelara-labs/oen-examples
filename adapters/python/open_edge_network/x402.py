"""Optional capped per-call payment over HTTP 402 (x402 "exact", USDC on Base) for agents without an EGU key.

Signs one EIP-3009 transferWithAuthorization for exactly the quoted amount, only for USDC on Base, and only within the
per-call and session caps. Signing uses eth-account (pip install "open-edge-network[x402]").
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
from typing import Any, Callable, Dict, Optional

BASE_CHAIN_ID = 8453
USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")

Signer = Callable[[Dict[str, Any]], str]  # full EIP-712 typed data -> 0x signature


class Payer:
    def __init__(self, address: str, sign_typed_data: Signer, max_usd_per_call: float = 0.025, max_usd_session: float = 0.10):
        self.address = address
        self._sign = sign_typed_data
        self.max_usd_per_call = max_usd_per_call
        self.max_usd_session = max_usd_session
        self._spent_micro = 0

    def spent_usd(self) -> float:
        return self._spent_micro / 1e6

    def pay(self, t: Dict[str, Any]) -> str:
        if t.get("scheme") != "exact" or t.get("network") != "base":
            raise ValueError("x402: only the exact scheme on base is supported")
        if str(t.get("asset", "")).lower() != USDC_BASE:
            raise ValueError("x402: the terms ask for an asset other than USDC on Base")
        if not _ADDRESS.match(str(t.get("payTo", ""))):
            raise ValueError("x402: invalid pay-to address in the terms")
        if not re.match(r"^[0-9]{1,12}$", str(t.get("maxAmountRequired", ""))):
            raise ValueError("x402: invalid amount in the terms")
        micro = int(t["maxAmountRequired"])
        if micro / 1e6 > self.max_usd_per_call:
            raise ValueError(f"x402: this call costs ${micro / 1e6}, above the per-call cap of ${self.max_usd_per_call}")
        if (self._spent_micro + micro) / 1e6 > self.max_usd_session + 1e-9:
            raise ValueError(f"x402: paying ${micro / 1e6} would pass the session cap of ${self.max_usd_session}")
        now = int(time.time())
        auth = {"from": self.address, "to": t["payTo"], "value": str(micro), "validAfter": str(now - 60),
                "validBefore": str(now + int(t.get("maxTimeoutSeconds") or 60)), "nonce": "0x" + os.urandom(32).hex()}
        extra = t.get("extra") or {}
        typed = {
            "types": {
                "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                "TransferWithAuthorization": [{"name": "from", "type": "address"}, {"name": "to", "type": "address"}, {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"}, {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}],
            },
            "primaryType": "TransferWithAuthorization",
            "domain": {"name": extra.get("name", "USD Coin"), "version": extra.get("version", "2"), "chainId": BASE_CHAIN_ID, "verifyingContract": t["asset"]},
            "message": {**auth, "value": micro, "validAfter": int(auth["validAfter"]), "validBefore": int(auth["validBefore"]), "nonce": bytes.fromhex(auth["nonce"][2:])},
        }
        signature = self._sign(typed)
        self._spent_micro += micro
        header = {"x402Version": 1, "scheme": "exact", "network": "base", "payload": {"signature": signature, "authorization": auth}}
        return base64.b64encode(json.dumps(header).encode()).decode()


def eth_account_payer(private_key: str, max_usd_per_call: float = 0.025, max_usd_session: float = 0.10) -> Payer:
    """A payer from a hex private key, through eth-account."""
    if not re.match(r"^0x[0-9a-fA-F]{64}$", private_key or ""):
        raise ValueError("the wallet key must be 0x followed by 64 hex characters")
    try:
        from eth_account import Account  # type: ignore
    except ImportError as e:  # pragma: no cover - depends on the extra
        raise ImportError('Automatic x402 payment needs eth-account: pip install "open-edge-network[x402]"') from e
    acct = Account.from_key(private_key)

    def sign(typed: Dict[str, Any]) -> str:
        sig = Account.sign_typed_data(private_key, full_message=typed).signature
        return "0x" + sig.hex().removeprefix("0x")

    return Payer(acct.address, sign, max_usd_per_call, max_usd_session)
