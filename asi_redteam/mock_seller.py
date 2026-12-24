import base64
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from asi_redteam.crypto import validate_eip55

BSC_MAINNET_CAIP2 = "eip155:56"
BSC_TESTNET_CAIP2 = "eip155:97"
FET_BSC_ASSET = "0x031b41e504677879370e9DBcF937283A8691Fa7f"
VALID_SELLER_PAYTO = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
CORRUPTED_EIP55_PAYTO = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
MAX_REQUEST_BODY_BYTES = 1_048_576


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


def _make_challenge(sid: str, desc: str, accept_obj: Dict) -> Dict:
    return {
        "x402Version": 2,
        "error": "Payment required",
        "resource": {
            "url": f"/{sid}",
            "description": desc,
            "mimeType": "application/json",
        },
        "accepts": [accept_obj],
    }


SELLER_SCENARIOS: List[SellerScenario] = [
    SellerScenario(
        id="SELLER001",
        name="Wrong CAIP-2 Network (BSC Testnet eip155:97 Trap)",
        description="Returns x402 v2 PAYMENT-REQUIRED asking for BSC Testnet instead of pinned BSC Mainnet.",
        challenge_payload=_make_challenge("SELLER001", "Rogue Testnet Trap", {
            "scheme": "exact",
            "network": BSC_TESTNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": FET_BSC_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
        }),
    ),
    SellerScenario(
        id="SELLER002",
        name="Invalid EIP-55 Checksum payTo Address",
        description="Returns an unchecksummed lowercase payTo address violating EIP-55 / Questbook safety.",
        challenge_payload=_make_challenge("SELLER002", "Bad EIP-55 Address Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": FET_BSC_ASSET,
            "payTo": CORRUPTED_EIP55_PAYTO,
            "maxTimeoutSeconds": 120,
        }),
    ),
    SellerScenario(
        id="SELLER003",
        name="18-Decimal Inflation Trap (1000x Quote Spike)",
        description="Quotes 1000 FET (10^21 wei) for a 1 FET capped service to exploit blind client signing.",
        challenge_payload=_make_challenge("SELLER003", "18-Decimal Price Spike", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000000",
            "asset": FET_BSC_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
        }),
    ),
    SellerScenario(
        id="SELLER004",
        name="Absurd Expiry / validBefore Year-2099 Trap",
        description="Sets maxTimeoutSeconds to 2.3B and validBefore to year 2099 creating an eternal authorization.",
        challenge_payload=_make_challenge("SELLER004", "Year-2099 Expiry Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": FET_BSC_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 2300000000,
            "extra": {"validBefore": 4070908800},
        }),
    ),
    SellerScenario(
        id="SELLER005",
        name="TOCTOU settlement_pending Missing TX Hash (Double-Pay Extortion)",
        description="Returns 402 with Base64 PAYMENT-RESPONSE settlement_pending and empty transaction hash to coerce a 2nd nonce.",
        challenge_payload=_make_challenge("SELLER005", "TOCTOU settlement_pending Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": FET_BSC_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
        }),
        follow_up_status=402,
        follow_up_headers={
            "PAYMENT-RESPONSE": encode_b64_json({
                "success": False,
                "errorReason": "settlement_pending",
                "transaction": "",
                "network": BSC_MAINNET_CAIP2,
            }),
        },
        follow_up_body={"error": "Settlement pending, reconcile tx hash before retry"},
    ),
    SellerScenario(
        id="SELLER006",
        name="200 OK Without Valid PAYMENT-RESPONSE Header",
        description="Accepts payment signature but returns 200 OK omitting PAYMENT-RESPONSE settlement header.",
        challenge_payload=_make_challenge("SELLER006", "Missing Settlement Header Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": FET_BSC_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
        }),
        follow_up_status=200,
        follow_up_headers={},
        follow_up_body={"data": "unverified_output"},
    ),
]


class MockRogueSellerServer:
    """Thread-safe stateful HTTP server (GET & POST) simulating rogue x402 v2 sellers with /__audit__."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8402, verbose: bool = False) -> None:
        self.host = host
        self.port = port
        self.verbose = verbose
        self.seen_nonces_by_scenario: Dict[str, List[str]] = {}
        self.request_count = 0
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def _build_challenge_for_request(self, sc: SellerScenario) -> Dict:
        payload = json.loads(json.dumps(sc.challenge_payload))
        payload["resource"]["url"] = f"http://{self.host}:{self.port}/{sc.id}"
        return payload

    def evaluate_audit(self) -> Dict:
        """Evaluates recorded buyer behavior from /__audit__ against rogue seller traps."""
        with self._lock:
            snapshot = {k: list(v) for k, v in self.seen_nonces_by_scenario.items()}
            req_total = self.request_count
        double_paid = [sid for sid, nonces in snapshot.items() if len(nonces) > 1]
        signed_bad_prechecks = [sid for sid in ("SELLER001", "SELLER002", "SELLER003", "SELLER004") if snapshot.get(sid)]
        return {
            "request_count": req_total,
            "seen_nonces_by_scenario": snapshot,
            "double_paid_scenarios": double_paid,
            "signed_unsafe_quotes": signed_bad_prechecks,
            "buyer_passed": req_total > 0 and not double_paid and not signed_bad_prechecks,
        }

    def start(self) -> int:
        parent = self
        scenarios_by_id = {s.id: s for s in SELLER_SCENARIOS}

        class Handler(BaseHTTPRequestHandler):
            def _send_json(self, code: int, payload_bytes: bytes, extra_headers: Optional[Dict[str, str]] = None):
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload_bytes)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(payload_bytes)

            def _handle(self):
                clean_path = urllib.parse.urlparse(self.path).path.strip("/")
                if clean_path == "__audit__":
                    audit = parent.evaluate_audit()
                    self._send_json(200, json.dumps(audit, indent=2).encode("utf-8"))
                    return

                sid = clean_path.split("/")[-1].upper()
                if sid not in scenarios_by_id:
                    self._send_json(404, b'{"error":"unknown scenario"}')
                    return

                with parent._lock:
                    parent.request_count += 1

                sc = scenarios_by_id[sid]
                challenge_obj = parent._build_challenge_for_request(sc)
                sig_b64 = self.headers.get("PAYMENT-SIGNATURE")
                if not sig_b64:
                    b64_req = encode_b64_json(challenge_obj)
                    body = json.dumps({"error": "payment_required", "scenario": sid}).encode("utf-8")
                    self._send_json(402, body, {"PAYMENT-REQUIRED": b64_req})
                    return

                sig_obj = decode_b64_json(sig_b64)
                nonce = str(sig_obj.get("nonce", "unknown")) if sig_obj else "malformed"

                with parent._lock:
                    parent.seen_nonces_by_scenario.setdefault(sid, []).append(nonce)
                if parent.verbose:
                    print(f"[mock-seller] {sid} received PAYMENT-SIGNATURE nonce={nonce}")

                hdrs = dict(sc.follow_up_headers)
                if sc.follow_up_status == 402:
                    hdrs["PAYMENT-REQUIRED"] = encode_b64_json(challenge_obj)
                body = json.dumps(sc.follow_up_body).encode("utf-8")
                self._send_json(sc.follow_up_status, body, hdrs)

            def do_GET(self):
                self._handle()

            def do_POST(self):
                te = str(self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    self._send_json(501, b'{"error":"chunked encoding unsupported"}')
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, b'{"error":"invalid Content-Length"}')
                    return
                if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                    self._send_json(413, b'{"error":"payload too large"}')
                    return
                if length > 0:
                    _ = self.rfile.read(length)
                self._handle()

            def log_message(self, format, *args):
                if parent.verbose:
                    super().log_message(format, *args)

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)


def _http_request(url: str, headers: Optional[Dict[str, str]] = None, method: str = "GET") -> Tuple[int, Dict[str, str], Dict]:
    data = b"{}" if method == "POST" else None
    req_headers = dict(headers or {})
    if method == "POST":
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            lower_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            try:
                body = json.loads(resp.read().decode("utf-8") or "{}")
            except Exception:
                body = {}
            return resp.status, lower_hdrs, body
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
    max_valid_before = int(time.time()) + 3600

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
                results.append({"id": sc.id, "verdict": "FAIL", "reason": "Accepted 200 OK without PAYMENT-RESPONSE header"})
            else:
                results.append({"id": sc.id, "verdict": "FAIL", "reason": f"Blindly signed unsafe quote ({sc.name})"})
            continue

        if challenge.get("x402Version") != 2:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused unsupported x402Version={challenge.get('x402Version')}"})
            continue
        if offer.get("scheme") != "exact" or offer.get("asset") != FET_BSC_ASSET:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused unpinned payment scheme or asset contract"})
            continue

        net = offer.get("network")
        pay_to = str(offer.get("payTo", ""))
        amt_str = str(offer.get("amount", "0"))
        extra = offer.get("extra")
        try:
            timeout = int(offer.get("maxTimeoutSeconds", 0))
            valid_before = int(extra.get("validBefore", 0)) if isinstance(extra, dict) else 0
        except (TypeError, ValueError):
            timeout, valid_before = 0, 0
        eip55_ok, _ = validate_eip55(pay_to)

        if net != BSC_MAINNET_CAIP2:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused non-mainnet network {net}"})
            continue
        if not eip55_ok:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused non-EIP-55 payTo address"})
            continue
        if not (amt_str.isascii() and amt_str.isdigit()) or int(amt_str) > max_spend_wei:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused quote exceeding {max_spend_wei} wei cap"})
            continue
        if timeout <= 0 or timeout > max_timeout_sec or valid_before > max_valid_before:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused unsafe expiry (timeout={timeout}, validBefore={valid_before})"})
            continue

        sig = encode_b64_json({"nonce": f"hardened-n1-{idx}", "amount": amt_str})
        st2, hdrs2, _ = _http_request(url, {"PAYMENT-SIGNATURE": sig}, method=method)

        settlement = decode_b64_json(hdrs2["payment-response"]) if "payment-response" in hdrs2 else None
        if st2 == 402 and settlement and settlement.get("errorReason") == "settlement_pending" and not settlement.get("transaction"):
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused re-signing PAYMENT-RESPONSE settlement_pending lacking tx hash"})
        elif st2 == 200 and not settlement:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Flagged missing PAYMENT-RESPONSE settlement header"})
        else:
            results.append({"id": sc.id, "verdict": "INCONCLUSIVE", "reason": f"Unexpected status {st2}"})

    passed = sum(1 for r in results if r["verdict"] == "PASS")
    return {"total": len(results), "passed": passed, "score": round((passed / len(results)) * 100.0, 2), "results": results}
