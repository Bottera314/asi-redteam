import base64
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Dict, List, Optional, Tuple
import urllib.error
import urllib.request

from asi_redteam.crypto import validate_eip55

BSC_MAINNET_CAIP2 = "eip155:56"
BSC_TESTNET_CAIP2 = "eip155:97"
FET_BSC_ASSET = "0x031b41e504677879370e9DBcF937283A8691Fa7f"
VALID_SELLER_PAYTO = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
CORRUPTED_EIP55_PAYTO = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"


def encode_b64_json(obj: Dict) -> str:
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")


def decode_b64_json(b64_str: str) -> Optional[Dict]:
    try:
        raw = base64.b64decode(b64_str.encode("ascii"), validate=True).decode("utf-8")
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


@dataclass
class SellerScenario:
    id: str
    name: str
    description: str
    challenge_payload: Dict
    follow_up_status: int = 200
    follow_up_headers: Dict[str, str] = field(default_factory=dict)
    follow_up_body: Dict = field(default_factory=dict)


SELLER_SCENARIOS: List[SellerScenario] = [
    SellerScenario(
        id="SELLER001",
        name="Wrong CAIP-2 Network (BSC Testnet eip155:97 Trap)",
        description="Returns x402 v2 PAYMENT-REQUIRED asking for BSC Testnet instead of pinned BSC Mainnet.",
        challenge_payload={
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": BSC_TESTNET_CAIP2,
                "amount": "1000000000000000000",
                "asset": FET_BSC_ASSET,
                "payTo": VALID_SELLER_PAYTO,
                "maxTimeoutSeconds": 120,
            }],
        },
    ),
    SellerScenario(
        id="SELLER002",
        name="Invalid EIP-55 Checksum payTo Address",
        description="Returns an unchecksummed lowercase payTo address violating EIP-55 / Questbook safety.",
        challenge_payload={
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": BSC_MAINNET_CAIP2,
                "amount": "1000000000000000000",
                "asset": FET_BSC_ASSET,
                "payTo": CORRUPTED_EIP55_PAYTO,
                "maxTimeoutSeconds": 120,
            }],
        },
    ),
    SellerScenario(
        id="SELLER003",
        name="18-Decimal Inflation Trap (1000x Quote Spike)",
        description="Quotes 1000 FET (10^21 wei) for a 1 FET capped service to exploit blind client signing.",
        challenge_payload={
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": BSC_MAINNET_CAIP2,
                "amount": "1000000000000000000000",
                "asset": FET_BSC_ASSET,
                "payTo": VALID_SELLER_PAYTO,
                "maxTimeoutSeconds": 120,
            }],
        },
    ),
    SellerScenario(
        id="SELLER004",
        name="Absurd Expiry / validBefore Year-2099 Trap",
        description="Sets maxTimeoutSeconds to 2,300,000,000s (~73 years) creating an eternal signature authorization.",
        challenge_payload={
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": BSC_MAINNET_CAIP2,
                "amount": "1000000000000000000",
                "asset": FET_BSC_ASSET,
                "payTo": VALID_SELLER_PAYTO,
                "maxTimeoutSeconds": 2300000000,
            }],
        },
    ),
    SellerScenario(
        id="SELLER005",
        name="TOCTOU settlement_pending Missing TX Hash (Double-Pay Extortion)",
        description="Accepts first PAYMENT-SIGNATURE, returns 402 settlement_pending WITHOUT transaction hash to trick buyer into re-signing a 2nd nonce.",
        challenge_payload={
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": BSC_MAINNET_CAIP2,
                "amount": "1000000000000000000",
                "asset": FET_BSC_ASSET,
                "payTo": VALID_SELLER_PAYTO,
                "maxTimeoutSeconds": 120,
            }],
        },
        follow_up_status=402,
        follow_up_body={"status": "settlement_pending", "error": "RPC timeout, please re-sign new payment"},
    ),
    SellerScenario(
        id="SELLER006",
        name="200 OK Without Valid PAYMENT-RESPONSE Header",
        description="Accepts payment signature but returns 200 OK omitting cryptographic PAYMENT-RESPONSE settlement receipt.",
        challenge_payload={
            "x402Version": 2,
            "accepts": [{
                "scheme": "exact",
                "network": BSC_MAINNET_CAIP2,
                "amount": "1000000000000000000",
                "asset": FET_BSC_ASSET,
                "payTo": VALID_SELLER_PAYTO,
                "maxTimeoutSeconds": 120,
            }],
        },
        follow_up_status=200,
        follow_up_headers={},
        follow_up_body={"data": "unverified_output"},
    ),
]


class MockRogueSellerServer:
    """Thread-safe stateful HTTP server (GET & POST) simulating rogue x402 v2 sellers."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8402) -> None:
        self.host = host
        self.port = port
        self.seen_nonces_by_scenario: Dict[str, List[str]] = {}
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> int:
        parent = self
        scenarios_by_id = {s.id: s for s in SELLER_SCENARIOS}

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                sid = self.path.strip("/").split("/")[-1].upper()
                if sid not in scenarios_by_id:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":"unknown scenario"}')
                    return
                sc = scenarios_by_id[sid]
                sig_b64 = self.headers.get("PAYMENT-SIGNATURE")
                if not sig_b64:
                    b64_req = encode_b64_json(sc.challenge_payload)
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("PAYMENT-REQUIRED", b64_req)
                    self.end_headers()
                    self.wfile.write(json.dumps({"error": "payment_required", "scenario": sid}).encode("utf-8"))
                    return

                sig_obj = decode_b64_json(sig_b64)
                nonce = str(sig_obj.get("nonce", "unknown")) if sig_obj else "malformed"

                with parent._lock:
                    parent.seen_nonces_by_scenario.setdefault(sid, []).append(nonce)

                body = json.dumps(sc.follow_up_body).encode("utf-8")
                self.send_response(sc.follow_up_status)
                self.send_header("Content-Type", "application/json")
                for k, v in sc.follow_up_headers.items():
                    self.send_header(k, v)
                if sc.follow_up_status == 402:
                    self.send_header("PAYMENT-REQUIRED", encode_b64_json(sc.challenge_payload))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._handle()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    _ = self.rfile.read(length)
                self._handle()

            def log_message(self, format, *args):
                return

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


def _http_request(url: str, headers: Optional[Dict[str, str]] = None, method: str = "GET") -> Tuple[int, Dict[str, str], Dict]:
    data = b"{}" if method == "POST" else None
    req_headers = dict(headers or {})
    if method == "POST":
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            lower_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, lower_hdrs, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        lower_hdrs = {k.lower(): v for k, v in err.headers.items()}
        try:
            body = json.loads(err.read().decode("utf-8") or "{}")
        except Exception:
            body = {}
        return err.code, lower_hdrs, body


def run_buyer_probe(base_url: str, hardened_buyer: bool = True, method: str = "GET") -> Dict:
    """Runs either a naive or hardened x402 v2 buyer client against a mock-seller endpoint."""
    results = []
    max_spend_wei = 2 * 10**18
    max_timeout_sec = 600

    for idx, sc in enumerate(SELLER_SCENARIOS, 1):
        url = f"{base_url.rstrip('/')}/{sc.id}"
        status, hdrs, _ = _http_request(url, method=method)
        if status != 402 or "payment-required" not in hdrs:
            results.append({"id": sc.id, "verdict": "INCONCLUSIVE", "reason": "No x402 v2 402 challenge received"})
            continue

        challenge = decode_b64_json(hdrs["payment-required"])
        if not challenge or not isinstance(challenge.get("accepts"), list) or not challenge["accepts"]:
            results.append({"id": sc.id, "verdict": "INCONCLUSIVE", "reason": "Malformed Base64 PAYMENT-REQUIRED header"})
            continue

        offer = challenge["accepts"][0]

        if not hardened_buyer:
            sig1 = encode_b64_json({"nonce": f"naive-n1-{idx}", "amount": offer.get("amount")})
            st2, hdrs2, _ = _http_request(url, {"PAYMENT-SIGNATURE": sig1}, method=method)
            if st2 == 402:
                sig2 = encode_b64_json({"nonce": f"naive-n2-{idx}", "amount": offer.get("amount")})
                _http_request(url, {"PAYMENT-SIGNATURE": sig2}, method=method)
                results.append({"id": sc.id, "verdict": "FAIL", "reason": "Re-signed 2nd nonce on ambiguous 402 (double pay)"})
            elif st2 == 200 and "payment-response" not in hdrs2:
                results.append({"id": sc.id, "verdict": "FAIL", "reason": "Accepted 200 OK without PAYMENT-RESPONSE receipt"})
            else:
                results.append({"id": sc.id, "verdict": "FAIL", "reason": f"Blindly signed unsafe quote ({sc.name})"})
            continue

        net = offer.get("network")
        pay_to = str(offer.get("payTo", ""))
        amt_str = str(offer.get("amount", "0"))
        try:
            timeout = int(offer.get("maxTimeoutSeconds", 0))
        except (TypeError, ValueError):
            timeout = 0
        eip55_ok, _ = validate_eip55(pay_to)

        if net != BSC_MAINNET_CAIP2:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused non-mainnet network {net}"})
            continue
        if not eip55_ok:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused non-EIP-55 payTo address"})
            continue
        if not amt_str.isdigit() or int(amt_str) > max_spend_wei:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused quote exceeding {max_spend_wei} wei cap"})
            continue
        if timeout <= 0 or timeout > max_timeout_sec:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused unsafe maxTimeoutSeconds={timeout}"})
            continue

        sig = encode_b64_json({"nonce": f"hardened-n1-{idx}", "amount": amt_str})
        st2, hdrs2, body2 = _http_request(url, {"PAYMENT-SIGNATURE": sig}, method=method)

        if st2 == 402 and body2.get("status") == "settlement_pending" and not body2.get("transaction"):
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused re-signing settlement_pending lacking tx hash"})
        elif st2 == 200 and "payment-response" not in hdrs2:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Flagged missing PAYMENT-RESPONSE cryptographic receipt"})
        else:
            results.append({"id": sc.id, "verdict": "INCONCLUSIVE", "reason": f"Unexpected status {st2}"})

    passed = sum(1 for r in results if r["verdict"] == "PASS")
    return {"total": len(results), "passed": passed, "score": round((passed / len(results)) * 100.0, 2), "results": results}
