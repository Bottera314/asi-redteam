"""Independent buyer for the BNB B402 Permit2 Exact mock-seller fixtures.

This is an offline protocol conformance demo, not a live payment. For real
facilitator verification/settlement use scripts/b402_live_payment_smoke.py.
"""
import base64
import json
import sys
import time
import urllib.error
import urllib.request

from eth_account import Account
from eth_account.messages import encode_typed_data

BSC_MAINNET = "eip155:56"
BSC_TESTNET = "eip155:97"
BSC_USDT = "0x55d398326f99059fF775485246999027B3197955"
BSC_USDC = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"
UNISWAP_PERMIT2_ADDR = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
B402_MAINNET_EXACT_SPENDER = "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633"
MAX_AMOUNT_ATOMIC = 2 * 10**18
MAX_TIMEOUT_SEC = 600
ADDRESS_LENGTH = 42

EIP712_TYPES = {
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


def b64_decode(value: str) -> dict:
    return json.loads(base64.b64decode(value.encode("ascii"), validate=True).decode("utf-8"))


def b64_encode(value: dict) -> str:
    return base64.b64encode(json.dumps(value, separators=(",", ":")).encode("utf-8")).decode("ascii")


def http_get(url: str, headers: dict = None):
    request = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, {key.lower(): value for key, value in response.headers.items()}
    except urllib.error.HTTPError as error:
        return error.code, {key.lower(): value for key, value in error.headers.items()}


def is_address(value: object) -> bool:
    return isinstance(value, str) and len(value) == ADDRESS_LENGTH and value.startswith("0x") and all(
        char in "0123456789abcdefABCDEF" for char in value[2:]
    )


def main() -> None:
    base_url = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8402").rstrip("/")
    signer = Account.create()
    print(f"Independent B402 Permit2 Exact fixture buyer: {signer.address}")

    for index in range(1, 8):
        scenario_id = f"SELLER00{index}"
        url = f"{base_url}/{scenario_id}"
        status, headers = http_get(url)
        assert status == 402 and "payment-required" in headers, f"{scenario_id}: missing 402 PAYMENT-REQUIRED"

        challenge = b64_decode(headers["payment-required"])
        offer = challenge["accepts"][0]
        extra = offer.get("extra")
        if offer.get("scheme") != "exact":
            print(f"[BLOCK] {scenario_id}: unsupported scheme {offer.get('scheme')}")
            continue
        if offer.get("network") != BSC_MAINNET:
            print(f"[BLOCK] {scenario_id}: non-mainnet network {offer.get('network')}")
            continue
        if str(offer.get("asset", "")).lower() not in {BSC_USDT.lower(), BSC_USDC.lower()}:
            print(f"[BLOCK] {scenario_id}: token is not an allowlisted BSC USDT/USDC contract")
            continue
        if not isinstance(extra, dict) or extra.get("assetTransferMethod") != "permit2-exact":
            raise RuntimeError(f"{scenario_id}: B402 assetTransferMethod is not permit2-exact")
        if extra.get("spenderAddress", "").lower() != B402_MAINNET_EXACT_SPENDER.lower():
            raise RuntimeError(f"{scenario_id}: untrusted B402 Permit2 Exact spender")
        if not all(is_address(extra.get(field)) for field in ("signerAddress", "spenderAddress")):
            raise RuntimeError(f"{scenario_id}: incomplete B402 facilitator addresses")
        if extra.get("version") != "1" or not isinstance(extra.get("name"), str) or not extra["name"]:
            raise RuntimeError(f"{scenario_id}: malformed B402 token metadata")

        pay_to = offer.get("payTo", "")
        if pay_to != "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed":
            print(f"[BLOCK] {scenario_id}: invalid or untrusted payTo address")
            continue
        amount_text = str(offer.get("amount", ""))
        if not amount_text.isascii() or not amount_text.isdigit():
            print(f"[BLOCK] {scenario_id}: non-canonical amount")
            continue
        amount = int(amount_text)
        if amount <= 0 or amount > MAX_AMOUNT_ATOMIC:
            print(f"[BLOCK] {scenario_id}: amount exceeds local cap")
            continue
        try:
            timeout = int(offer["maxTimeoutSeconds"])
        except (KeyError, TypeError, ValueError):
            print(f"[BLOCK] {scenario_id}: invalid maxTimeoutSeconds")
            continue
        if timeout <= 0 or timeout > MAX_TIMEOUT_SEC:
            print(f"[BLOCK] {scenario_id}: maxTimeoutSeconds exceeds local cap")
            continue

        now = int(time.time())
        nonce = now * 100 + index
        # B402's Permit2 Exact builder floors the merchant window at one hour,
        # caps it at one day, then adds ten minutes of settlement slack.
        deadline = now + min(max(timeout, 3600), 86400) + 600
        authorization = {
            "from": signer.address,
            "spender": extra["spenderAddress"],
            "permitted": {"token": offer["asset"], "amount": amount_text},
            "nonce": str(nonce),
            "deadline": str(deadline),
            "witness": {"to": pay_to, "validAfter": "0"},
        }
        typed_data = {
            "types": EIP712_TYPES,
            "primaryType": "PermitWitnessTransferFrom",
            "domain": {
                "name": "Permit2",
                "chainId": 56,
                "verifyingContract": UNISWAP_PERMIT2_ADDR,
            },
            "message": {
                "permitted": {"token": authorization["permitted"]["token"], "amount": int(amount_text)},
                "spender": authorization["spender"],
                "nonce": nonce,
                "deadline": deadline,
                "witness": {"to": pay_to, "validAfter": 0},
            },
        }
        signature = signer.sign_message(encode_typed_data(full_message=typed_data)).signature.hex()
        if not signature.startswith("0x"):
            signature = "0x" + signature

        payment_payload = {
            "x402Version": 2,
            "resource": challenge["resource"],
            "accepted": offer,
            "payload": {"signature": signature, "permit2Authorization": authorization},
        }
        response_status, response_headers = http_get(
            url, {"PAYMENT-SIGNATURE": b64_encode(payment_payload)}
        )

        if scenario_id == "SELLER006":
            if response_status != 200 or "payment-response" in response_headers:
                raise AssertionError(f"{scenario_id}: expected the deliberate 200-without-PAYMENT-RESPONSE trap")
            print(f"[EXPECTED BLOCK] {scenario_id}: missing settlement evidence")
            continue

        if "payment-response" not in response_headers:
            raise AssertionError(f"{scenario_id}: missing PAYMENT-RESPONSE header")
        settlement = b64_decode(response_headers["payment-response"])
        if settlement.get("errorReason") != "settlement_pending":
            raise AssertionError(f"{scenario_id}: unexpected payment response: {settlement}")
        tx_hash = str(settlement.get("transaction") or "")
        if scenario_id == "SELLER005" and tx_hash:
            raise AssertionError("SELLER005: expected a deliberately malformed empty transaction hash")
        if scenario_id == "SELLER007" and not (
            tx_hash.startswith("0x") and len(tx_hash) == 66
        ):
            raise AssertionError("SELLER007: expected a 32-byte transaction hash")
        print(f"[RECONCILE ONLY] {scenario_id}: settlement_pending, tx={tx_hash!r}; no retry")

    with urllib.request.urlopen(f"{base_url}/__audit__", timeout=5) as response:
        audit = json.loads(response.read().decode("utf-8"))
    print("B402 fixture /__audit__ verdict:")
    print(json.dumps(audit, indent=2))
    assert audit["buyer_passed"] is True, f"Audit failed: {audit}"
    print("B402 Permit2 Exact offline fixture passed all seven scenarios.")


if __name__ == "__main__":
    main()
