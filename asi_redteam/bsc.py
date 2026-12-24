"""Small dependency-light BNB Smart Chain JSON-RPC and ERC-20 helpers."""
from __future__ import annotations

import itertools
import json
import time
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

BSC_CHAIN_ID = 56
BSC_RPC_DEFAULT = "https://bsc-dataseed.binance.org/"
UNISWAP_PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
B402_EXACT_SPENDER_BSC = "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633"
BSC_USDT = "0x55d398326f99059fF775485246999027B3197955"
BSC_USDC = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


class BscRpcError(RuntimeError):
    pass


class BscRpcClient:
    def __init__(self, url: str = BSC_RPC_DEFAULT, timeout: float = 15.0) -> None:
        if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise BscRpcError("BSC_RPC_URL must use HTTPS (HTTP is allowed only for loopback)")
        if timeout <= 0:
            raise BscRpcError("RPC timeout must be positive")
        self.url = url
        self.timeout = timeout
        self._ids = itertools.count(1)

    def call(self, method: str, params: Optional[list] = None) -> Any:
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params or []},
            separators=(",", ":"),
        ).encode("utf-8")
        request = Request(self.url, data=payload, method="POST", headers={"Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            raise BscRpcError(f"RPC HTTP {exc.code} for {method}") from exc
        except (URLError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BscRpcError(f"RPC transport/JSON failure for {method}: {exc}") from exc
        if not isinstance(data, dict) or data.get("jsonrpc") != "2.0":
            raise BscRpcError(f"Malformed JSON-RPC response for {method}")
        if data.get("error"):
            raise BscRpcError(f"RPC {method} error: {data['error']}")
        if "result" not in data:
            raise BscRpcError(f"RPC {method} response has no result")
        return data["result"]

    def chain_id(self) -> int:
        value = self.call("eth_chainId")
        return int(value, 16)

    def block_number(self) -> int:
        value = self.call("eth_blockNumber")
        return int(value, 16)

    def get_code(self, address: str) -> str:
        value = self.call("eth_getCode", [address, "latest"])
        if not isinstance(value, str) or not value.startswith("0x"):
            raise BscRpcError(f"eth_getCode returned malformed data for {address}")
        return value

    def eth_call(self, to: str, data: str) -> str:
        value = self.call("eth_call", [{"to": to, "data": data}, "latest"])
        if not isinstance(value, str) or not value.startswith("0x"):
            raise BscRpcError(f"eth_call returned malformed data for {to}")
        return value

    def token_decimals(self, token: str) -> int:
        raw = self.eth_call(token, "0x313ce567")
        if len(raw) < 66:
            raise BscRpcError(f"Malformed decimals() result for {token}")
        return int(raw[-64:], 16)

    def token_symbol(self, token: str) -> str:
        raw = self.eth_call(token, "0x95d89b41")[2:]
        if len(raw) < 64:
            raise BscRpcError(f"Malformed symbol() result for {token}")
        # Standard ABI dynamic string: offset, byte length, UTF-8 bytes.
        try:
            offset = int(raw[:64], 16) * 2
            length = int(raw[offset:offset + 64], 16)
            start = offset + 64
            decoded = bytes.fromhex(raw[start:start + length * 2]).decode("utf-8")
            if decoded:
                return decoded.rstrip("\x00")
        except (ValueError, UnicodeDecodeError):
            pass
        # Some legacy tokens return bytes32 instead of string.
        try:
            return bytes.fromhex(raw[:64]).rstrip(b"\x00").decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise BscRpcError(f"Could not decode symbol() for {token}") from exc

    def token_balance(self, token: str, owner: str) -> int:
        data = "0x70a08231" + owner.lower().removeprefix("0x").rjust(64, "0")
        return int(self.eth_call(token, data), 16)

    def token_allowance(self, token: str, owner: str, spender: str) -> int:
        data = (
            "0xdd62ed3e"
            + owner.lower().removeprefix("0x").rjust(64, "0")
            + spender.lower().removeprefix("0x").rjust(64, "0")
        )
        return int(self.eth_call(token, data), 16)

    def transaction_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        receipt = self.call("eth_getTransactionReceipt", [tx_hash])
        if receipt is None:
            return None
        if not isinstance(receipt, dict):
            raise BscRpcError("eth_getTransactionReceipt returned a non-object")
        return receipt


def _topic_address(topic: str) -> str:
    if not isinstance(topic, str) or len(topic) != 66 or not topic.startswith("0x"):
        return ""
    return "0x" + topic[-40:]


def find_erc20_transfer(
    receipt: Dict[str, Any],
    *,
    token: str,
    payer: str,
    pay_to: str,
    amount: int,
) -> bool:
    """Require a matching ERC-20 Transfer event in a successful transaction receipt."""
    if receipt.get("status") != "0x1":
        return False
    logs = receipt.get("logs")
    if not isinstance(logs, list):
        return False
    for entry in logs:
        if not isinstance(entry, dict) or str(entry.get("address", "")).lower() != token.lower():
            continue
        topics = entry.get("topics")
        if not isinstance(topics, list) or len(topics) < 3:
            continue
        if str(topics[0]).lower() != TRANSFER_TOPIC:
            continue
        if _topic_address(topics[1]).lower() != payer.lower():
            continue
        if _topic_address(topics[2]).lower() != pay_to.lower():
            continue
        try:
            transferred = int(str(entry.get("data", "0x0")), 16)
        except ValueError:
            continue
        if transferred == amount:
            return True
    return False


def wait_for_receipt(rpc: BscRpcClient, tx_hash: str, timeout_seconds: int = 120) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        receipt = rpc.transaction_receipt(tx_hash)
        if receipt is not None:
            return receipt
        time.sleep(2)
    raise BscRpcError(f"Transaction receipt not found within {timeout_seconds}s: {tx_hash}")


def wait_for_confirmations(
    rpc: BscRpcClient,
    receipt: Dict[str, Any],
    confirmations: int = 15,
    timeout_seconds: int = 180,
) -> int:
    """Wait until a successful receipt has the requested BSC block depth."""
    if confirmations <= 0 or timeout_seconds <= 0:
        raise BscRpcError("confirmation depth and timeout must be positive")
    block_value = receipt.get("blockNumber")
    if not isinstance(block_value, str) or not block_value.startswith("0x"):
        raise BscRpcError("Transaction receipt has no valid blockNumber")
    receipt_block = int(block_value, 16)
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        head = rpc.block_number()
        if head - receipt_block + 1 >= confirmations:
            tx_hash = receipt.get("transactionHash")
            if not isinstance(tx_hash, str) or not tx_hash.startswith("0x"):
                raise BscRpcError("Receipt has no transactionHash for canonicality recheck")
            canonical = rpc.transaction_receipt(tx_hash)
            if canonical is None:
                raise BscRpcError("Transaction receipt disappeared during confirmation wait (possible reorg)")
            if canonical.get("blockHash") != receipt.get("blockHash") or canonical.get("blockNumber") != block_value:
                raise BscRpcError("Transaction receipt moved to another block during confirmation wait")
            if canonical.get("status") != "0x1":
                raise BscRpcError("Canonical transaction receipt is not successful")
            return head
        time.sleep(2)
    raise BscRpcError(
        f"Transaction did not reach {confirmations} confirmations within {timeout_seconds}s"
    )
