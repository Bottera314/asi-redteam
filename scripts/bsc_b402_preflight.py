#!/usr/bin/env python3
"""Read-only BSC mainnet preflight for the official Binance B402 Permit2 Exact path.

Without B402 merchant credentials this checks deployed contracts and token
metadata only. With credentials it also calls the authenticated /supported
endpoint and verifies the live Permit2 Exact spender on-chain.
"""
from __future__ import annotations

import json
import os
import sys

from asi_redteam.b402 import B402Client, B402Error
from asi_redteam.bsc import (
    B402_EXACT_SPENDER_BSC,
    BSC_CHAIN_ID,
    BSC_RPC_DEFAULT,
    BSC_USDC,
    BSC_USDT,
    UNISWAP_PERMIT2,
    BscRpcClient,
    BscRpcError,
)


def require_code(rpc: BscRpcClient, address: str, label: str) -> None:
    code = rpc.get_code(address)
    if code in ("0x", "0x0", ""):
        raise RuntimeError(f"{label} has no deployed runtime bytecode at {address}")
    print(f"OK contract {label}: {address} ({(len(code) - 2) // 2} runtime bytes)")


def main() -> int:
    rpc_url = os.environ.get("BSC_RPC_URL", BSC_RPC_DEFAULT)
    report = {"network": "eip155:56", "rpc_url": rpc_url, "contracts": [], "tokens": []}
    try:
        rpc = BscRpcClient(rpc_url)
        chain_id = rpc.chain_id()
        if chain_id != BSC_CHAIN_ID:
            raise RuntimeError(f"RPC chain ID is {chain_id}; expected BSC mainnet chain ID 56")
        print("OK RPC chain ID: 56 (BSC mainnet)")

        require_code(rpc, UNISWAP_PERMIT2, "canonical Uniswap Permit2")
        report["contracts"].append({"label": "canonical Permit2", "address": UNISWAP_PERMIT2})
        require_code(rpc, B402_EXACT_SPENDER_BSC, "B402 exact Permit2 proxy fixture")
        report["contracts"].append({"label": "B402 exact proxy fixture", "address": B402_EXACT_SPENDER_BSC})

        for token, expected_symbol in ((BSC_USDT, "USDT"), (BSC_USDC, "USDC")):
            require_code(rpc, token, expected_symbol)
            symbol = rpc.token_symbol(token)
            decimals = rpc.token_decimals(token)
            if symbol.upper() != expected_symbol:
                raise RuntimeError(f"Token at {token} reports symbol {symbol!r}, expected {expected_symbol}")
            if decimals != 18:
                raise RuntimeError(f"{expected_symbol} at {token} has {decimals} decimals, expected 18 on BSC")
            report["tokens"].append(
                {"symbol": symbol, "address": token, "decimals": decimals, "runtime_code": True}
            )
            print(f"OK token {symbol}: decimals={decimals}, contract={token}")

        client = B402Client.from_env()
        if client is None:
            report["facilitator"] = "SKIPPED: merchant B402 credentials are not configured"
            print("SKIP live B402 /supported: B402_BASE_URL / credentials not configured")
            print("Read-only BSC contract preflight passed; facilitator discovery was not exercised.")
        else:
            supported = client.supported()
            exact_kinds = [
                kind for kind in supported["kinds"]
                if kind.get("x402Version") == 2
                and kind.get("scheme") == "exact"
                and kind.get("network") == "eip155:56"
                and isinstance(kind.get("extra"), dict)
                and kind["extra"].get("assetTransferMethod") == "permit2-exact"
            ]
            if not exact_kinds:
                raise RuntimeError("B402 /supported does not advertise x402 v2 exact/permit2-exact on eip155:56")
            live_spenders = set()
            for kind in exact_kinds:
                extra = kind["extra"]
                spender = extra.get("spenderAddress")
                signer = extra.get("signerAddress")
                if not isinstance(spender, str) or len(spender) != 42 or not spender.startswith("0x"):
                    raise RuntimeError("B402 /supported returned an invalid Permit2 Exact spenderAddress")
                if not isinstance(signer, str) or len(signer) != 42 or not signer.startswith("0x"):
                    raise RuntimeError("B402 /supported returned an invalid facilitator signerAddress")
                require_code(rpc, spender, "live B402 Exact spender from /supported")
                live_spenders.add(spender.lower())
            report["facilitator"] = {
                "status": "verified",
                "permit2_exact_kinds": len(exact_kinds),
                "spenders": sorted(live_spenders),
            }
            print(f"OK live B402 /supported: {len(exact_kinds)} mainnet Permit2 Exact kind(s)")
        print(json.dumps(report, indent=2))
        return 0
    except (B402Error, BscRpcError, RuntimeError, ValueError) as exc:
        report["error"] = str(exc)
        print(f"FAIL BSC/B402 preflight: {exc}", file=sys.stderr)
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
