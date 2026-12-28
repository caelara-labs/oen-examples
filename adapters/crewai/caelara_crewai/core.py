"""Caelara Labs tools for agents: pre-execution screening, route discovery and offline receipt checks.

Zero custody: the package holds no wallet and signs nothing. A call is paid with the caller's own X-Caelara-Key, or with an
x402 v2 payment header the caller already signed (PAYMENT-SIGNATURE). No key or payment header is ever returned, logged or
put in an error message.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

API = "https://api.caelaralabs.com"
SUITES = ["api", "agent", "compliance", "crypto", "docs", "ecom", "geo", "media", "seo", "social"]
JWKS_URL = API + "/.well-known/jwks.json"
UA = "CaelaraLabs-Engine/1.0"
SOURCES = ("user_input", "fetched_page", "tool_output", "agent_instruction", "unknown")
KEEP = ("x-oen-request-hash", "x-oen-response-hash", "x-oen-receipt", "x-oen-receipt-version", "x-caelara-receipt", "payment-required", "payment-response")

# A transport takes (method, url, headers, body bytes or None) and returns (status, headers dict, body bytes).
Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, Dict[str, str], bytes]]


def urllib_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def _auth(key: Optional[str], payment_header: Optional[str]) -> Dict[str, str]:
    if key:
        return {"X-Caelara-Key": key}
    if payment_header:
        return {"PAYMENT-SIGNATURE": payment_header}
    return {}


def shield_screen(text: Optional[str] = None, url: Optional[str] = None, source: str = "unknown", *, key: Optional[str] = None,
                  payment_header: Optional[str] = None, transport: Transport = urllib_transport, base: str = API) -> Dict[str, Any]:
    """POST /v1/shield/inspect. Returns status, the verdict body, the receipt headers and what is needed to verify them."""
    if not text and not url:
        raise ValueError("shield_screen needs text or url")
    if source not in SOURCES:
        raise ValueError("source must be one of " + ", ".join(SOURCES))
    payload = {k: v for k, v in (("text", text), ("url", url)) if v}
    payload["source"] = source
    body = json.dumps(payload, separators=(",", ":"))
    headers = {"User-Agent": UA, "Content-Type": "application/json", **_auth(key, payment_header)}
    status, h, raw = transport("POST", base + "/v1/shield/inspect", headers, body.encode())
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    return {"status": status, "body": parsed, "raw": raw.decode("utf-8", "replace"), "headers": {k: v for k, v in h.items() if k in KEEP},
            "request": {"method": "POST", "path": "/v1/shield/inspect", "query": "", "body": body}}


def _words(s: str) -> set:
    return {w for w in re.findall(r"[a-z0-9]+", s.lower()) if len(w) > 2}


def oen_discover(intent: str, *, limit: int = 5, hosts: Optional[Iterable[str]] = None, transport: Transport = urllib_transport) -> List[Dict[str, Any]]:
    """Ranks the routes in each suite's /.well-known/ard.json by word overlap with the intent. Free: never metered."""
    want = _words(intent or "")
    if not want:
        raise ValueError("oen_discover needs an intent of a few words")
    found: List[Dict[str, Any]] = []
    for h in hosts or ["https://%s.caelaralabs.com" % s for s in SUITES]:
        try:
            status, _, raw = transport("GET", h + "/.well-known/ard.json", {"User-Agent": UA}, None)
            found += json.loads(raw).get("resources", []) if status == 200 else []
        except Exception:  # a host that fails is skipped
            continue
    out = []
    for e in found:
        have = _words(" ".join([e.get("name", ""), e.get("description", "")] + list(e.get("representativeQueries", []))))
        score = len(want & have) / len(want)
        if score > 0:
            out.append({"id": e.get("id"), "url": e.get("url"), "method": e.get("method"), "description": e.get("description"),
                        "mcp_tool": e.get("mcp_tool"), "payment": e.get("payment"), "score": score})
    out.sort(key=lambda x: (-x["score"], x["url"] or ""))
    return out[:limit]


def sorted_query(search: str) -> str:
    pairs = sorted(urllib.parse.parse_qsl(search.lstrip("?"), keep_blank_values=True))
    return "&".join(urllib.parse.urlencode([p]) for p in pairs)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def m2m_receipt(method: str, path: str, status: int, query: str = "", body: str | bytes = b"", response_body: str | bytes = b"") -> Dict[str, str]:
    """oen-m2m/1: the hash-only receipt every machine answer carries, recomputed from the request and the answer."""
    rb = body.encode() if isinstance(body, str) else body
    sb = response_body.encode() if isinstance(response_body, str) else response_body
    request_hash = _sha(("%s\n%s\n%s\n" % (method.upper(), path, sorted_query(query))).encode() + rb)
    response_hash = _sha(sb)
    record = json.dumps({"request_hash": request_hash, "response_hash": response_hash, "route": path, "status": status}, separators=(",", ":"))
    return {"request_hash": request_hash, "response_hash": response_hash, "receipt": _sha(record.encode())}


def _b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_jws(jws: str, jwks: Dict[str, Any]) -> Dict[str, Any]:
    """An Ed25519 compact JWS (X-Caelara-Receipt) checked against a published key set the caller supplies."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    parts = (jws or "").split(".")
    if len(parts) != 3:
        return {"ok": False, "reason": "not a compact JWS"}
    try:
        header = json.loads(_b64url(parts[0]))
        claims = json.loads(_b64url(parts[1]))
    except ValueError:
        return {"ok": False, "reason": "unreadable JWS"}
    if header.get("alg") != "EdDSA":
        return {"ok": False, "reason": "unexpected alg %s" % header.get("alg")}
    jwk = next((k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid") and k.get("kty") == "OKP" and k.get("crv") == "Ed25519"), None)
    if not jwk:
        return {"ok": False, "reason": "no published key %s" % header.get("kid")}
    try:
        Ed25519PublicKey.from_public_bytes(_b64url(jwk["x"])).verify(_b64url(parts[2]), ("%s.%s" % (parts[0], parts[1])).encode())
    except (InvalidSignature, ValueError):
        return {"ok": False, "reason": "signature does not verify"}
    return {"ok": True, "kid": header["kid"], "claims": claims}


def verify_receipt(request: Dict[str, Any], status: int, response_body: str | bytes, headers: Dict[str, str], jwks: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Offline: checks the oen-m2m/1 headers against the request and answer, and the signed receipt against the key set."""
    h = {k.lower(): v for k, v in headers.items()}
    checks: List[Dict[str, Any]] = []
    if h.get("x-oen-receipt"):
        got = m2m_receipt(request["method"], request["path"], status, request.get("query", ""), request.get("body", b""), response_body)
        checks.append({"name": "request_hash", "ok": got["request_hash"] == h.get("x-oen-request-hash")})
        checks.append({"name": "response_hash", "ok": got["response_hash"] == h.get("x-oen-response-hash")})
        checks.append({"name": "oen-m2m/1", "ok": got["receipt"] == h["x-oen-receipt"] and h.get("x-oen-receipt-version", "oen-m2m/1") == "oen-m2m/1"})
    claims = None
    if h.get("x-caelara-receipt"):
        if not jwks:
            checks.append({"name": "signature", "ok": False, "detail": "pass jwks (fetch_jwks()) to check the signed receipt"})
        else:
            v = verify_jws(h["x-caelara-receipt"], jwks)
            claims = v.get("claims")
            checks.append({"name": "signature", "ok": v["ok"], "detail": v.get("kid") or v.get("reason")})
    if not checks:
        checks.append({"name": "receipt_present", "ok": False, "detail": "no X-OEN-Receipt or X-Caelara-Receipt header"})
    return {"valid": all(c["ok"] for c in checks), "checks": checks, "claims": claims}


def fetch_jwks(url: str = JWKS_URL, transport: Transport = urllib_transport) -> Dict[str, Any]:
    status, _, raw = transport("GET", url, {"User-Agent": UA}, None)
    if status != 200:
        raise RuntimeError("key set answered %d" % status)
    return json.loads(raw)
