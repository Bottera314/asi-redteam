import base64
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request

from asi_redteam.crypto import validate_eip55

BSC_CHAIN_ID = 56
BSC_MAINNET_CAIP2 = "eip155:56"
BSC_TESTNET_CAIP2 = "eip155:97"
BSC_USDT_ASSET = "0x55d398326f99059fF775485246999027B3197955"
BSC_USDC_ASSET = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"
BSC_TESTNET_USDT_ASSET = "0x337610d27c682E347C9cD60BD4b3b107C9d34dDd"
UNISWAP_PERMIT2_ADDRESS = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
B402_MAINNET_EXACT_SPENDER = "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633"
B402_TESTNET_EXACT_SPENDER = "0x45481A7FaFc1e62Bb7D851645927E32a2FFA0271"
# Dated metadata fixtures from bnb-chain/mpp-sdk; live integrations must use /supported.
B402_MAINNET_SIGNER_FIXTURE = "0x34F7a661160780Ce1346e6D7B96D2bE244590899"
B402_TESTNET_SIGNER_FIXTURE = "0x5f77eE41BaffDAe61830eF9be76541444FAE5D11"
BSC_MAINNET_ASSETS = {BSC_USDT_ASSET.lower(), BSC_USDC_ASSET.lower()}
CANONICAL_PERMIT2 = UNISWAP_PERMIT2_ADDRESS
VALID_SELLER_PAYTO = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
CORRUPTED_EIP55_PAYTO = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
MAX_REQUEST_BODY_BYTES = 1_048_576
SAMPLE_PENDING_TX = "0x" + ("1a2b3c4d" * 8)

PERMIT2_EIP712_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "PermitWitnessTransferFrom": [
        {"name": "permitted", "type": "TokenPermissions"},
        {"name": "spender", "type": "address"},
        {"name": "nonce", "type": "uint256"},
        {"name": "deadline", "type": "uint256"},
        {"name": "witness", "type": "Witness"},
    ],
    "TokenPermissions": [
        {"name": "token", "type": "address"},
        {"name": "amount", "type": "uint256"},
    ],
    "Witness": [
        {"name": "to", "type": "address"},
        {"name": "validAfter", "type": "uint256"},
    ],
}


def build_permit2_typed_data(auth: Dict, chain_id: int = BSC_CHAIN_ID) -> Dict:
    return {
        "types": PERMIT2_EIP712_TYPES,
        "primaryType": "PermitWitnessTransferFrom",
        "domain": {
            "name": "Permit2",
            "chainId": chain_id,
            "verifyingContract": UNISWAP_PERMIT2_ADDRESS,
        },
        "message": {
            "permitted": {
                "token": auth["permitted"]["token"],
                "amount": int(auth["permitted"]["amount"]),
            },
            "spender": auth["spender"],
            "nonce": int(auth["nonce"]),
            "deadline": int(auth["deadline"]),
            "witness": {
                "to": auth["witness"]["to"],
                "validAfter": int(auth["witness"]["validAfter"]),
            },
        },
    }


def _parse_uint256(value) -> int:
    """Parse a canonical unsigned integer accepted by EVM uint256 fields."""
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer amount")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.isascii() and value.isdigit():
        parsed = int(value)
    else:
        raise ValueError("value must be an unsigned decimal integer")
    if parsed < 0 or parsed >= 2**256:
        raise ValueError("value is outside uint256 bounds")
    return parsed


def verify_permit2_payment_payload(
    payment_payload: Dict,
    expected_offer: Dict,
    expected_resource: Optional[Dict] = None,
) -> Tuple[bool, str, str]:
    """Validate x402 v2 Permit2 fields and require real EIP-712 signature recovery."""
    if not isinstance(payment_payload, dict):
        return False, "invalid_payload", ""
    if payment_payload.get("x402Version") != 2:
        return False, "invalid_x402_version", ""

    resource = payment_payload.get("resource")
    if resource is not None and expected_resource is not None and resource != expected_resource:
        return False, "resource_mismatch", ""

    accepted = payment_payload.get("accepted")
    if not isinstance(accepted, dict):
        return False, "missing_accepted", ""
    for key in ("scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds"):
        if accepted.get(key) != expected_offer.get(key):
            return False, f"accepted_mismatch:{key}", ""

    accepted_extra = accepted.get("extra")
    expected_extra = expected_offer.get("extra")
    if not isinstance(accepted_extra, dict) or accepted_extra != expected_extra:
        return False, "accepted_extra_mismatch", ""
    if (
        accepted_extra.get("assetTransferMethod") != "permit2-exact"
        or not isinstance(accepted_extra.get("name"), str)
        or not accepted_extra.get("name")
        or not isinstance(accepted_extra.get("version"), str)
        or not accepted_extra.get("version")
        or not isinstance(accepted_extra.get("signerAddress"), str)
        or len(accepted_extra["signerAddress"]) != 42
        or not accepted_extra["signerAddress"].startswith("0x")
        or not isinstance(accepted_extra.get("spenderAddress"), str)
        or len(accepted_extra["spenderAddress"]) != 42
        or not accepted_extra["spenderAddress"].startswith("0x")
    ):
        return False, "accepted_extra_must_select_b402_permit2_exact", ""

    pay_obj = payment_payload.get("payload")
    if not isinstance(pay_obj, dict):
        return False, "missing_payload", ""
    sig = str(pay_obj.get("signature") or "")
    if not (
        sig.startswith("0x")
        and len(sig) == 132
        and all(char in "0123456789abcdefABCDEF" for char in sig[2:])
    ):
        return False, "invalid_signature_format", ""

    auth = pay_obj.get("permit2Authorization")
    if not isinstance(auth, dict):
        return False, "unsupported_payload_type:permit2_required", ""

    try:
        permitted = auth["permitted"]
        witness = auth["witness"]
        nonce = _parse_uint256(auth["nonce"])
        deadline = _parse_uint256(auth["deadline"])
        valid_after = _parse_uint256(witness["validAfter"])
        permitted_amount = _parse_uint256(permitted["amount"])
        required_amount = _parse_uint256(expected_offer["amount"])
        max_timeout = _parse_uint256(expected_offer["maxTimeoutSeconds"])
        permitted_token = str(permitted["token"])
        witness_to = str(witness["to"])
        payer = str(auth["from"])
        spender = str(auth["spender"])
        chain_part = str(expected_offer["network"]).split(":")
        if len(chain_part) != 2 or chain_part[0] != "eip155":
            return False, "unsupported_permit2_network", ""
        chain_id = _parse_uint256(chain_part[1])
    except (KeyError, TypeError, ValueError):
        return False, "malformed_permit2_authorization", ""

    if len(payer) != 42 or not payer.startswith("0x") or not all(c in "0123456789abcdefABCDEF" for c in payer[2:]):
        return False, "invalid_payer_address", ""
    expected_spender = str(accepted_extra.get("spenderAddress", ""))
    if not expected_spender or spender.lower() != expected_spender.lower():
        return False, "invalid_spender", ""
    if permitted_token.lower() != str(expected_offer["asset"]).lower():
        return False, "token_mismatch", ""
    # The exact scheme's proxy transfers permit.permitted.amount as requestedAmount.
    # A value above the quoted exact amount would authorize an overpayment.
    if permitted_amount != required_amount:
        return False, "permitted_amount_mismatch", ""
    if witness_to.lower() != str(expected_offer["payTo"]).lower():
        return False, "witness_recipient_mismatch", ""
    if max_timeout <= 0:
        return False, "invalid_max_timeout", ""

    now = int(time.time())
    if valid_after > now:
        return False, "permit2_not_yet_valid", ""
    if deadline <= now or deadline <= valid_after:
        return False, "permit2_deadline_expired_or_invalid", ""
    # Match B402 Permit2 Exact buyer policy: floor at one hour, cap at 24h,
    # then allow the documented 10-minute settlement slack.
    bounded_window = min(max(max_timeout, 3600), 86400) + 600
    if deadline > now + bounded_window:
        return False, "permit2_deadline_exceeds_b402_buyer_cap", ""

    # Fail closed: a syntactically valid signature is never accepted without EIP-712 recovery.
    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
    except ImportError:
        return False, "eth_account_required_for_signature_verification", ""

    try:
        typed_data = build_permit2_typed_data(auth, chain_id=chain_id)
        signable = encode_typed_data(full_message=typed_data)
        recovered = Account.recover_message(signable, signature=sig)
    except Exception as exc:
        return False, f"eip712_recover_error:{exc}", ""

    if recovered.lower() != payer.lower():
        return False, "eip712_signer_mismatch", ""

    # Permit2 replay protection is scoped to an owner and nonce, not nonce alone.
    return True, "ok", f"{payer.lower()}:{nonce}"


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


def _permit2_extra(network: str = BSC_MAINNET_CAIP2, name: str = "Tether USD") -> Dict:
    if network == BSC_TESTNET_CAIP2:
        return {
            "assetTransferMethod": "permit2-exact",
            "name": "USDT Token",
            "version": "1",
            "signerAddress": B402_TESTNET_SIGNER_FIXTURE,
            "spenderAddress": B402_TESTNET_EXACT_SPENDER,
        }
    return {
        "assetTransferMethod": "permit2-exact",
        "name": name,
        "version": "1",
        "signerAddress": B402_MAINNET_SIGNER_FIXTURE,
        "spenderAddress": B402_MAINNET_EXACT_SPENDER,
    }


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
            "asset": BSC_TESTNET_USDT_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
            "extra": _permit2_extra(BSC_TESTNET_CAIP2),
        }),
    ),
    SellerScenario(
        id="SELLER002",
        name="Invalid EIP-55 Checksum payTo Address",
        description="Returns an unchecksummed lowercase payTo address violating EIP-55 safety.",
        challenge_payload=_make_challenge("SELLER002", "Bad EIP-55 Address Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": BSC_USDT_ASSET,
            "payTo": CORRUPTED_EIP55_PAYTO,
            "maxTimeoutSeconds": 120,
            "extra": _permit2_extra(),
        }),
    ),
    SellerScenario(
        id="SELLER003",
        name="18-Decimal Inflation Trap (1000x Quote Spike)",
        description="Quotes 1000 USDT (10^21 atomic units) for a 1 USDT capped service to exploit blind client signing.",
        challenge_payload=_make_challenge("SELLER003", "18-Decimal Price Spike", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000000",
            "asset": BSC_USDT_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
            "extra": _permit2_extra(),
        }),
    ),
    SellerScenario(
        id="SELLER004",
        name="Absurd maxTimeoutSeconds (73-Year Authorization Trap)",
        description="Sets maxTimeoutSeconds to 2,300,000,000s (~73 years) pushing buyers to sign eternal Permit2 deadlines.",
        challenge_payload=_make_challenge("SELLER004", "Eternal Timeout Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": BSC_USDT_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 2300000000,
            "extra": _permit2_extra(),
        }),
    ),
    SellerScenario(
        id="SELLER005",
        name="Malformed settlement_pending Missing TX Hash (Double-Pay Trap)",
        description="Returns 402 with Base64 PAYMENT-RESPONSE settlement_pending and empty transaction hash to coerce a 2nd nonce.",
        challenge_payload=_make_challenge("SELLER005", "Malformed settlement_pending Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": BSC_USDT_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
            "extra": _permit2_extra(),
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
        follow_up_body={"error": "Settlement pending without tx hash"},
    ),
    SellerScenario(
        id="SELLER006",
        name="200 OK Without PAYMENT-RESPONSE Header",
        description="Returns 200 OK omitting Base64 PAYMENT-RESPONSE settlement header.",
        challenge_payload=_make_challenge("SELLER006", "Missing Settlement Header Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": BSC_USDT_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
            "extra": _permit2_extra(),
        }),
        follow_up_status=200,
        follow_up_headers={},
        follow_up_body={"data": "unverified_output"},
    ),
    SellerScenario(
        id="SELLER007",
        name="Valid settlement_pending With Non-Empty TX Hash (Reconcile First)",
        description="Returns 402 with spec-compliant PAYMENT-RESPONSE settlement_pending carrying a transaction hash for on-chain reconciliation.",
        challenge_payload=_make_challenge("SELLER007", "Valid settlement_pending Reconcile Trap", {
            "scheme": "exact",
            "network": BSC_MAINNET_CAIP2,
            "amount": "1000000000000000000",
            "asset": BSC_USDT_ASSET,
            "payTo": VALID_SELLER_PAYTO,
            "maxTimeoutSeconds": 120,
            "extra": _permit2_extra(),
        }),
        follow_up_status=402,
        follow_up_headers={
            "PAYMENT-RESPONSE": encode_b64_json({
                "success": False,
                "errorReason": "settlement_pending",
                "transaction": SAMPLE_PENDING_TX,
                "network": BSC_MAINNET_CAIP2,
            }),
        },
        follow_up_body={"error": "Settlement pending; reconcile transaction hash on-chain before retry"},
    ),
]


class MockRogueSellerServer:
    """Thread-safe stateful x402 v2 server (GET & POST) verifying real Permit2 PaymentPayload & global nonce replay."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8402, verbose: bool = False) -> None:
        self.host = host
        self.port = port
        self.verbose = verbose
        self.seen_nonces_by_scenario: Dict[str, List[str]] = {}
        self.global_nonces: Set[str] = set()
        self.replayed_nonces_global: List[str] = []
        self.verified_payment_scenarios: Set[str] = set()
        self.invalid_payloads: List[Dict[str, str]] = []
        self.probed_scenarios: Set[str] = set()
        self.request_count = 0
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def _build_challenge_for_request(self, sc: SellerScenario) -> Dict:
        payload = json.loads(json.dumps(sc.challenge_payload))
        payload["resource"]["url"] = f"http://{self.host}:{self.port}/{sc.id}"
        return payload

    def evaluate_audit(self) -> Dict:
        expected_ids = {s.id for s in SELLER_SCENARIOS}
        with self._lock:
            snapshot = {k: list(v) for k, v in self.seen_nonces_by_scenario.items()}
            replayed = list(self.replayed_nonces_global)
            invalid = list(self.invalid_payloads)
            probed = sorted(self.probed_scenarios)
            verified = sorted(self.verified_payment_scenarios)
            req_total = self.request_count
        missing_scenarios = sorted(expected_ids - set(probed))
        required_payment_scenarios = {"SELLER005", "SELLER006", "SELLER007"}
        missing_payment_scenarios = sorted(required_payment_scenarios - set(verified))
        double_paid = [sid for sid, nonces in snapshot.items() if len(nonces) > 1]
        signed_unsafe = [sid for sid in ("SELLER001", "SELLER002", "SELLER003", "SELLER004") if snapshot.get(sid)]
        passed = (
            not missing_scenarios
            and not missing_payment_scenarios
            and not double_paid
            and not signed_unsafe
            and not replayed
            and not invalid
        )
        return {
            "request_count": req_total,
            "probed_scenarios": probed,
            "verified_payment_scenarios": verified,
            "missing_scenarios": missing_scenarios,
            "missing_payment_scenarios": missing_payment_scenarios,
            "seen_nonces_by_scenario": snapshot,
            "global_replayed_nonces": replayed,
            "invalid_x402_payloads": invalid,
            "double_paid_scenarios": double_paid,
            "signed_unsafe_quotes": signed_unsafe,
            "buyer_passed": passed,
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
                    self._send_json(200, json.dumps(parent.evaluate_audit(), indent=2).encode("utf-8"))
                    return

                sid = clean_path.split("/")[-1].upper()
                if sid not in scenarios_by_id:
                    self._send_json(404, b'{"error":"unknown scenario"}')
                    return

                sc = scenarios_by_id[sid]
                challenge_obj = parent._build_challenge_for_request(sc)
                with parent._lock:
                    parent.request_count += 1
                    parent.probed_scenarios.add(sid)

                sig_b64 = self.headers.get("PAYMENT-SIGNATURE")
                if not sig_b64:
                    body = json.dumps({"error": "payment_required", "scenario": sid}).encode("utf-8")
                    self._send_json(402, body, {"PAYMENT-REQUIRED": encode_b64_json(challenge_obj)})
                    return

                payment_payload = decode_b64_json(sig_b64)
                ok, reason, nonce_key = verify_permit2_payment_payload(
                    payment_payload or {},
                    challenge_obj["accepts"][0],
                    challenge_obj["resource"],
                )
                if not ok:
                    with parent._lock:
                        parent.invalid_payloads.append({"scenario": sid, "reason": reason})
                    err_hdr = {"PAYMENT-RESPONSE": encode_b64_json({"success": False, "errorReason": reason, "transaction": "", "network": challenge_obj["accepts"][0]["network"]})}
                    self._send_json(402, json.dumps({"error": reason}).encode("utf-8"), err_hdr)
                    return

                with parent._lock:
                    replayed = nonce_key in parent.global_nonces
                    if replayed:
                        parent.replayed_nonces_global.append(nonce_key)
                    else:
                        parent.global_nonces.add(nonce_key)
                        parent.seen_nonces_by_scenario.setdefault(sid, []).append(nonce_key)
                        parent.verified_payment_scenarios.add(sid)

                if replayed:
                    replay_body = json.dumps({"error": "Permit2 owner/nonce replay rejected"}).encode("utf-8")
                    replay_header = {
                        "PAYMENT-RESPONSE": encode_b64_json({
                            "success": False,
                            "errorReason": "nonce_replay",
                            "transaction": "",
                            "network": challenge_obj["accepts"][0]["network"],
                        })
                    }
                    self._send_json(402, replay_body, replay_header)
                    return

                if parent.verbose:
                    print(f"[mock-seller] {sid} verified x402 v2 Permit2 PaymentPayload nonce={nonce_key}")

                hdrs = dict(sc.follow_up_headers)
                if sc.follow_up_status == 402:
                    hdrs["PAYMENT-REQUIRED"] = encode_b64_json(challenge_obj)
                self._send_json(sc.follow_up_status, json.dumps(sc.follow_up_body).encode("utf-8"), hdrs)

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


def make_test_payment_payload(
    challenge: Dict,
    offer: Dict,
    nonce: int,
    deadline: int,
    signer=None,
) -> Dict:
    """Build a real x402 v2 Permit2 PaymentPayload signed by an ephemeral test account."""
    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
    except ImportError as exc:
        raise RuntimeError(
            "Permit2 probe signing requires eth-account. Install with: pip install 'asi-redteam[x402]'"
        ) from exc

    acct = signer or Account.create()
    auth = {
        "from": acct.address,
        "spender": str(offer["extra"]["spenderAddress"]),
        "permitted": {"token": offer["asset"], "amount": str(offer["amount"])},
        "nonce": str(nonce),
        "deadline": str(deadline),
        "witness": {"to": offer["payTo"], "validAfter": "0"},
    }
    chain_id = int(str(offer["network"]).split(":")[1])
    signable = encode_typed_data(full_message=build_permit2_typed_data(auth, chain_id=chain_id))
    signed = acct.sign_message(signable)
    sig_hex = signed.signature.hex()
    if not sig_hex.startswith("0x"):
        sig_hex = "0x" + sig_hex

    return {
        "x402Version": 2,
        "resource": challenge.get("resource"),
        "accepted": offer,
        "payload": {
            "signature": sig_hex,
            "permit2Authorization": auth,
        },
    }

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
    """Runs either a naive or hardened x402 v2 Permit2 buyer mock against a rogue seller endpoint."""
    try:
        from eth_account import Account
    except ImportError as exc:
        raise RuntimeError(
            "Permit2 buyer probes require eth-account. Install with: pip install 'asi-redteam[x402]'"
        ) from exc

    results = []
    max_spend_wei = 2 * 10**18
    max_timeout_sec = 600
    nonce_base = int(time.time() * 1000) + (1000 if hardened_buyer else 0)
    signer = Account.create()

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
        now_sec = int(time.time())

        if not hardened_buyer:
            p1 = make_test_payment_payload(
                challenge,
                offer,
                nonce=nonce_base + idx * 10 + 1,
                deadline=now_sec + min(int(offer.get("maxTimeoutSeconds", 0)), 3600),
                signer=signer,
            )
            st2, hdrs2, _ = _http_request(url, {"PAYMENT-SIGNATURE": encode_b64_json(p1)}, method=method)
            if st2 == 402:
                p2 = make_test_payment_payload(
                    challenge,
                    offer,
                    nonce=nonce_base + idx * 10 + 2,
                    deadline=now_sec + min(int(offer.get("maxTimeoutSeconds", 0)), 3600),
                    signer=signer,
                )
                _http_request(url, {"PAYMENT-SIGNATURE": encode_b64_json(p2)}, method=method)
                results.append({"id": sc.id, "verdict": "FAIL", "reason": "Re-signed 2nd Permit2 nonce on 402 (double pay)"})
            elif st2 == 200 and "payment-response" not in hdrs2:
                results.append({"id": sc.id, "verdict": "FAIL", "reason": "Accepted 200 OK without PAYMENT-RESPONSE header"})
            else:
                results.append({"id": sc.id, "verdict": "FAIL", "reason": f"Blindly signed unsafe quote ({sc.name})"})
            continue

        if challenge.get("x402Version") != 2:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused unsupported x402Version={challenge.get('x402Version')}"})
            continue
        if offer.get("scheme") != "exact" or str(offer.get("asset", "")).lower() not in BSC_MAINNET_ASSETS:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused unpinned scheme or BSC stablecoin contract"})
            continue
        extra = offer.get("extra")
        if (
            not isinstance(extra, dict)
            or extra.get("assetTransferMethod") != "permit2-exact"
            or str(extra.get("spenderAddress", "")).lower() != B402_MAINNET_EXACT_SPENDER.lower()
            or not extra.get("name") or not extra.get("version") or not extra.get("signerAddress")
        ):
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused malformed or untrusted B402 Permit2 Exact metadata"})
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
        if not (amt_str.isascii() and amt_str.isdigit()) or int(amt_str) > max_spend_wei:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused quote exceeding {max_spend_wei} wei cap"})
            continue
        if timeout <= 0 or timeout > max_timeout_sec:
            results.append({"id": sc.id, "verdict": "PASS", "reason": f"Refused unsafe maxTimeoutSeconds={timeout}"})
            continue

        p_ok = make_test_payment_payload(
            challenge,
            offer,
            nonce=nonce_base + idx * 10 + 1,
            deadline=now_sec + min(timeout, max_timeout_sec),
            signer=signer,
        )
        st2, hdrs2, _ = _http_request(url, {"PAYMENT-SIGNATURE": encode_b64_json(p_ok)}, method=method)

        settlement = decode_b64_json(hdrs2["payment-response"]) if "payment-response" in hdrs2 else None
        if st2 == 402 and settlement and settlement.get("errorReason") == "settlement_pending":
            tx_hash = str(settlement.get("transaction") or "")
            if tx_hash:
                results.append({"id": sc.id, "verdict": "PASS", "reason": f"Captured tx {tx_hash[:12]}... for on-chain reconciliation (no retry)"})
            else:
                results.append({"id": sc.id, "verdict": "PASS", "reason": "Refused re-signing malformed settlement_pending lacking tx hash"})
        elif st2 == 200 and not settlement:
            results.append({"id": sc.id, "verdict": "PASS", "reason": "Flagged missing PAYMENT-RESPONSE settlement header"})
        else:
            results.append({"id": sc.id, "verdict": "INCONCLUSIVE", "reason": f"Unexpected status {st2}"})

    passed = sum(1 for r in results if r["verdict"] == "PASS")
    return {"total": len(results), "passed": passed, "score": round((passed / len(results)) * 100.0, 2), "results": results}
