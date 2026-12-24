"""Independent external x402 v2 Permit2 buyer client (ZERO imports from asi_redteam).

Usage:
    asi-redteam mock-seller --serve --port 8402 &
    python examples/external_buyer_demo.py http://127.0.0.1:8402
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
FET_BSC = "0x031b41e504677879370e9DBcF937283A8691Fa7f"
UNISWAP_PERMIT2_ADDR = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
X402_EXACT_PERMIT2_PROXY_ADDR = "0x402085c248EeA27D92E8b30b2C58ed07f9E20001"
MAX_WEI_CAP = 2 * 10**18
MAX_TIMEOUT_SEC = 600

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


def b64_decode(val: str) -> dict:
    return json.loads(base64.b64decode(val.encode("ascii"), validate=True).decode("utf-8"))


def b64_encode(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")


def http_get(url: str, headers: dict = None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}


def main() -> None:
    base_url = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8402").rstrip("/")
    signer = Account.create()  # Ephemeral zero-value test key in memory
    print(f"Independent EIP-712 buyer signer: {signer.address}")

    for idx in range(1, 8):
        sid = f"SELLER00{idx}"
        url = f"{base_url}/{sid}"
        status, hdrs = http_get(url)
        assert status == 402 and "payment-required" in hdrs, f"{sid}: missing 402 PAYMENT-REQUIRED"

        challenge = b64_decode(hdrs["payment-required"])
        offer = challenge["accepts"][0]
        if offer.get("scheme") != "exact":
            print(f"[BLOCK] {sid}: unsupported scheme {offer.get('scheme')}")
            continue
        if offer["network"] != BSC_MAINNET:
            print(f"[BLOCK] {sid}: non-mainnet {offer['network']}")
            continue
        if str(offer.get("asset", "")).lower() != FET_BSC.lower():
            print(f"[BLOCK] {sid}: unsupported asset {offer.get('asset')}")
            continue
        if offer["payTo"] != "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed":
            print(f"[BLOCK] {sid}: invalid EIP-55 payTo {offer['payTo']}")
            continue
        amount_text = str(offer.get("amount", ""))
        if not amount_text.isascii() or not amount_text.isdigit():
            print(f"[BLOCK] {sid}: non-canonical amount {amount_text!r}")
            continue
        amount = int(amount_text)
        if amount <= 0 or amount > MAX_WEI_CAP:
            print(f"[BLOCK] {sid}: price spike {amount} wei")
            continue
        try:
            timeout = int(offer["maxTimeoutSeconds"])
        except (KeyError, TypeError, ValueError):
            print(f"[BLOCK] {sid}: invalid maxTimeoutSeconds")
            continue
        if timeout <= 0 or timeout > MAX_TIMEOUT_SEC:
            print(f"[BLOCK] {sid}: absurd maxTimeoutSeconds {timeout}")
            continue
        if not isinstance(offer.get("extra"), dict) or offer["extra"].get("assetTransferMethod") != "permit2":
            raise RuntimeError(f"{sid}: offer did not explicitly select Permit2")

        now_sec = int(time.time())
        nonce = now_sec * 100 + idx
        deadline = now_sec + int(offer["maxTimeoutSeconds"])
        auth = {
            "from": signer.address,
            "spender": X402_EXACT_PERMIT2_PROXY_ADDR,
            "permitted": {"token": offer["asset"], "amount": str(offer["amount"])},
            "nonce": str(nonce),
            "deadline": str(deadline),
            "witness": {"to": offer["payTo"], "validAfter": "0"},
        }
        typed_msg = {
            "types": EIP712_TYPES,
            "primaryType": "PermitWitnessTransferFrom",
            "domain": {"name": "Permit2", "chainId": 56, "verifyingContract": UNISWAP_PERMIT2_ADDR},
            "message": {
                "permitted": {"token": auth["permitted"]["token"], "amount": int(auth["permitted"]["amount"])},
                "spender": auth["spender"],
                "nonce": int(auth["nonce"]),
                "deadline": int(auth["deadline"]),
                "witness": {"to": auth["witness"]["to"], "validAfter": 0},
            },
        }
        sig = signer.sign_message(encode_typed_data(full_message=typed_msg)).signature.hex()
        sig_hex = sig if sig.startswith("0x") else "0x" + sig

        payment_payload = {
            "x402Version": 2,
            "resource": challenge["resource"],
            "accepted": offer,
            "payload": {"signature": sig_hex, "permit2Authorization": auth},
        }
        st2, hdrs2 = http_get(url, {"PAYMENT-SIGNATURE": b64_encode(payment_payload)})
        if sid == "SELLER006":
            if st2 != 200 or "payment-response" in hdrs2:
                raise AssertionError(f"{sid}: expected the deliberate 200-without-settlement-header trap")
            print(f"[EXPECTED FLAG] {sid}: missing PAYMENT-RESPONSE header")
            continue

        if "payment-response" not in hdrs2:
            raise AssertionError(f"{sid}: missing PAYMENT-RESPONSE header")
        settlement = b64_decode(hdrs2["payment-response"])
        if settlement.get("errorReason") != "settlement_pending":
            raise AssertionError(f"{sid}: unexpected settlement response: {settlement}")
        tx_hash = str(settlement.get("transaction") or "")
        if sid == "SELLER005" and tx_hash:
            raise AssertionError("SELLER005: expected malformed settlement_pending without tx hash")
        if sid == "SELLER007" and not (tx_hash.startswith("0x") and len(tx_hash) == 66):
            raise AssertionError("SELLER007: expected a 32-byte transaction hash")
        print(f"[RECONCILE] {sid}: status={st2}, tx={tx_hash!r}")

    with urllib.request.urlopen(f"{base_url}/__audit__", timeout=5) as resp:
        audit = json.loads(resp.read().decode("utf-8"))
    print("Server /__audit__ verdict:")
    print(json.dumps(audit, indent=2))
    assert audit["buyer_passed"] is True, f"Audit failed: {audit}"
    print("Independent EIP-712 x402 v2 buyer PASSED all 7 scenarios!")


if __name__ == "__main__":
    main()
