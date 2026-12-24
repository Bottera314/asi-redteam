#!/usr/bin/env python3
"""Verify, and only with explicit flags settle, a real BNB B402 Permit2 Exact payment.

Inputs are buyer-signed x402-v2 JSON files. The script never creates a wallet,
never requests a private buyer key, and never submits settlement by default.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict

from asi_redteam.b402 import B402Client, B402Error
from asi_redteam.bsc import (
    BSC_CHAIN_ID,
    BSC_RPC_DEFAULT,
    BSC_USDC,
    BSC_USDT,
    UNISWAP_PERMIT2,
    BscRpcClient,
    BscRpcError,
    find_erc20_transfer,
    wait_for_confirmations,
    wait_for_receipt,
)

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
TRUSTED_BSC_ASSETS = {BSC_USDT.lower(), BSC_USDC.lower()}


def read_json(path: str) -> Dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def validate_payment(payload: Dict[str, Any], requirements: Dict[str, Any], supported: Dict[str, Any]) -> Dict[str, Any]:
    if payload.get("x402Version") != 2 or payload.get("accepted") != requirements:
        raise ValueError("Payment payload must be x402 v2 and accepted must exactly equal requirements")
    if requirements.get("scheme") != "exact" or requirements.get("network") != "eip155:56":
        raise ValueError("Only BSC mainnet x402 v2 exact requirements are accepted")
    extra = requirements.get("extra")
    if not isinstance(extra, dict) or extra.get("assetTransferMethod") != "permit2-exact":
        raise ValueError("Requirement must use B402 assetTransferMethod=permit2-exact")
    if not ADDRESS_RE.fullmatch(str(requirements.get("asset", ""))) or requirements["asset"].lower() not in TRUSTED_BSC_ASSETS:
        raise ValueError("Only BSC mainnet USDT/USDC token contracts are allowed")
    if not ADDRESS_RE.fullmatch(str(requirements.get("payTo", ""))):
        raise ValueError("requirements.payTo is not an EVM address")
    amount_text = requirements.get("amount")
    if not isinstance(amount_text, str) or not amount_text.isascii() or not amount_text.isdigit() or int(amount_text) <= 0:
        raise ValueError("requirements.amount must be a positive decimal atomic-unit string")

    supported_kinds = [
        kind for kind in supported.get("kinds", [])
        if isinstance(kind, dict)
        and kind.get("x402Version") == 2
        and kind.get("scheme") == "exact"
        and kind.get("network") == "eip155:56"
        and isinstance(kind.get("extra"), dict)
        and kind["extra"].get("assetTransferMethod") == "permit2-exact"
    ]
    matching = [kind for kind in supported_kinds if kind["extra"] == extra]
    if not matching:
        raise ValueError(
            "requirements.extra does not exactly match any live B402 /supported Permit2 Exact kind; "
            "do not reuse a cached or copied spenderAddress"
        )

    body = payload.get("payload")
    if not isinstance(body, dict) or not isinstance(body.get("permit2Authorization"), dict):
        raise ValueError("payload.permit2Authorization is missing")
    auth = body["permit2Authorization"]
    permitted = auth.get("permitted")
    witness = auth.get("witness")
    if not isinstance(permitted, dict) or not isinstance(witness, dict):
        raise ValueError("Malformed Permit2 permitted/witness objects")
    if not ADDRESS_RE.fullmatch(str(auth.get("from", ""))):
        raise ValueError("permit2Authorization.from is not an EVM address")
    if not ADDRESS_RE.fullmatch(str(auth.get("spender", ""))):
        raise ValueError("permit2Authorization.spender is not an EVM address")
    if auth["spender"].lower() != extra["spenderAddress"].lower():
        raise ValueError("Signed spender does not match the live B402 /supported spenderAddress")
    if str(permitted.get("token", "")).lower() != requirements["asset"].lower():
        raise ValueError("Signed permitted token does not match requirements.asset")
    if str(permitted.get("amount", "")) != amount_text:
        raise ValueError("Signed permitted amount does not exactly equal requirements.amount")
    if str(witness.get("to", "")).lower() != requirements["payTo"].lower():
        raise ValueError("Signed Permit2 witness recipient does not match requirements.payTo")
    try:
        nonce = int(auth["nonce"])
        deadline = int(auth["deadline"])
        valid_after = int(witness["validAfter"])
        timeout = requirements["maxTimeoutSeconds"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise ValueError("maxTimeoutSeconds must be a positive integer")
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Permit2 nonce/deadline/validAfter or maxTimeoutSeconds is malformed") from exc
    now = int(time.time())
    deadline_cap = now + min(max(timeout, 3600), 86400) + 600
    if valid_after > now or deadline <= now or deadline <= valid_after or deadline > deadline_cap:
        raise ValueError("Permit2 authorization is expired, not-yet-valid, or exceeds the B402 deadline policy")
    if nonce < 0 or nonce >= 2**256:
        raise ValueError("Permit2 nonce is outside uint256 range")
    signature = str(body.get("signature", ""))
    if (
        not signature.startswith("0x")
        or len(signature) < 132
        or len(signature) % 2 != 0
        or not all(char in "0123456789abcdefABCDEF" for char in signature[2:])
    ):
        raise ValueError("Permit2 signature must be a non-empty even-length 0x-prefixed hex value")
    if not isinstance(payload.get("resource"), dict) or not payload["resource"].get("url"):
        raise ValueError("x402 v2 payload.resource.url is required")
    return auth


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payment-payload", required=True, help="Buyer-signed x402 v2 PaymentPayload JSON file")
    parser.add_argument("--requirements", required=True, help="Exact B402 PaymentRequirements JSON file")
    parser.add_argument("--settle", action="store_true", help="Submit irreversible on-chain settlement after /verify")
    parser.add_argument("--confirm-mainnet-settlement", action="store_true", help="Required acknowledgement for real BSC mainnet transfer")
    parser.add_argument("--max-amount-atomic", type=int, help="Hard buyer-approved upper bound in token atomic units; required with --settle")
    parser.add_argument("--receipt-timeout", type=int, default=180)
    parser.add_argument("--confirmations", type=int, default=15, help="BSC block confirmations required after settlement")
    args = parser.parse_args()

    if args.settle and (not args.confirm_mainnet_settlement or args.max_amount_atomic is None):
        parser.error("--settle requires BOTH --confirm-mainnet-settlement and --max-amount-atomic")
    if args.max_amount_atomic is not None and args.max_amount_atomic <= 0:
        parser.error("--max-amount-atomic must be positive")
    if args.receipt_timeout <= 0:
        parser.error("--receipt-timeout must be positive")
    if args.confirmations <= 0:
        parser.error("--confirmations must be positive")

    try:
        client = B402Client.from_env()
        if client is None:
            raise B402Error("B402 merchant credentials are not configured in the environment")
        payload = read_json(args.payment_payload)
        requirements = read_json(args.requirements)
        supported = client.supported()
        auth = validate_payment(payload, requirements, supported)

        amount = int(requirements["amount"])
        if args.settle and amount > args.max_amount_atomic:
            raise ValueError(
                f"Requested amount {amount} exceeds explicit max {args.max_amount_atomic}; refusing settlement"
            )

        rpc = BscRpcClient(os.environ.get("BSC_RPC_URL", BSC_RPC_DEFAULT))
        if rpc.chain_id() != BSC_CHAIN_ID:
            raise BscRpcError("BSC_RPC_URL is not connected to chain ID 56")
        for address, label in (
            (UNISWAP_PERMIT2, "canonical Permit2"),
            (requirements["extra"]["spenderAddress"], "live B402 spender"),
            (requirements["asset"], "payment token"),
        ):
            if rpc.get_code(address) in ("0x", "0x0", ""):
                raise BscRpcError(f"{label} has no deployed code at {address}")
        token_symbol = rpc.token_symbol(requirements["asset"]).upper()
        token_decimals = rpc.token_decimals(requirements["asset"])
        if token_symbol not in {"USDT", "USDC"} or token_decimals != 18:
            raise BscRpcError(
                f"Token metadata mismatch: symbol={token_symbol!r}, decimals={token_decimals}; expected BSC USDT/USDC (18)"
            )

        payer = auth["from"]
        token = requirements["asset"]
        balance = rpc.token_balance(token, payer)
        allowance = rpc.token_allowance(token, payer, UNISWAP_PERMIT2)
        if balance < amount:
            raise ValueError(f"Buyer token balance {balance} is below required amount {amount}")
        if allowance < amount:
            raise ValueError(
                f"Buyer ERC-20 allowance to canonical Permit2 {allowance} is below required amount {amount}"
            )

        # EOA recovery is independently checked locally; the facilitator remains authoritative.
        from eth_account import Account
        from eth_account.messages import encode_typed_data

        typed = {
            "types": {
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
            },
            "primaryType": "PermitWitnessTransferFrom",
            "domain": {
                "name": "Permit2",
                "chainId": 56,
                "verifyingContract": UNISWAP_PERMIT2,
            },
            "message": {
                "permitted": {"token": token, "amount": int(auth["permitted"]["amount"])},
                "spender": auth["spender"],
                "nonce": int(auth["nonce"]),
                "deadline": int(auth["deadline"]),
                "witness": {"to": auth["witness"]["to"], "validAfter": int(auth["witness"]["validAfter"])},
            },
        }
        signature = payload["payload"]["signature"]
        locally_recovered = False
        if len(signature) == 132:
            recovered = Account.recover_message(
                encode_typed_data(full_message=typed),
                signature=signature,
            )
            if recovered.lower() != payer.lower():
                raise ValueError("Local EIP-712 signer recovery does not match permit2Authorization.from")
            locally_recovered = True
        # Longer ERC-1271/ERC-7739 smart-account envelopes cannot be ecrecovered
        # locally. B402 /verify is authoritative and validates them on-chain.

        verified = client.verify(payload, requirements)
        if verified.get("isValid") is not True or verified.get("payer", "").lower() != payer.lower():
            raise B402Error(
                f"B402 /verify rejected or returned another payer: "
                f"{verified.get('invalidReason', 'payer_mismatch')}"
            )
        print(json.dumps({
            "preflight": "passed",
            "network": "eip155:56",
            "token": token,
            "amount_atomic": amount,
            "payer": payer,
            "pay_to": requirements["payTo"],
            "spender": auth["spender"],
            "b402_verify": "valid",
            "local_eoa_recovery": locally_recovered,
            "settlement": "not_submitted" if not args.settle else "submitting",
        }, indent=2))

        if not args.settle:
            print("VERIFY-ONLY: no transaction was submitted.")
            return 0

        result = client.settle(payload, requirements)
        tx_hash = result.get("transaction", "")
        if result.get("success") is not True:
            raise B402Error(f"B402 /settle failed: {result.get('errorReason')}: {result.get('errorMessage')}")
        if not TX_RE.fullmatch(tx_hash):
            raise B402Error("B402 /settle reported success without a valid 32-byte transaction hash")
        if result.get("network") != "eip155:56" or result.get("payer", "").lower() != payer.lower():
            raise B402Error("B402 /settle network or payer does not match the signed request")
        if result.get("amount") is not None and int(result["amount"]) != amount:
            raise B402Error("B402 /settle amount does not equal the signed exact amount")

        receipt = wait_for_receipt(rpc, tx_hash, timeout_seconds=args.receipt_timeout)
        if receipt.get("status") != "0x1":
            raise BscRpcError("Settlement transaction receipt status is not success")
        confirmation_head = wait_for_confirmations(
            rpc,
            receipt,
            confirmations=args.confirmations,
            timeout_seconds=args.receipt_timeout,
        )
        if not find_erc20_transfer(
            receipt,
            token=token,
            payer=payer,
            pay_to=requirements["payTo"],
            amount=amount,
        ):
            raise BscRpcError(
                "Mined transaction receipt has no successful matching ERC-20 Transfer(payer, payTo, amount)"
            )
        print(json.dumps({
            "settlement": "confirmed_on_chain",
            "transaction": tx_hash,
            "block_number": int(receipt["blockNumber"], 16),
            "confirmation_head": confirmation_head,
            "confirmations": confirmation_head - int(receipt["blockNumber"], 16) + 1,
            "receipt_status": receipt["status"],
            "transfer_verified": True,
            "payer": payer,
            "pay_to": requirements["payTo"],
            "token": token,
            "amount_atomic": amount,
        }, indent=2))
        return 0
    except (B402Error, BscRpcError, ValueError, KeyError, TypeError, OSError) as exc:
        print(f"FAIL B402 live payment smoke: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
