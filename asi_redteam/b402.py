"""Authenticated Binance B402 facilitator client (read-only until settle() is called).

Implements the public B402 v2 merchant transport contract:
RSA-SHA256(json_body + millisecond_timestamp), Tesla headers, and the
{code, message, data} response envelope. No payment is sent by this module
unless the caller explicitly invokes settle().
"""
from __future__ import annotations

import base64
import json
import os
import time
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


class B402Error(RuntimeError):
    """Transport, authentication, or response-contract error from B402."""


def load_rsa_private_key(value: str) -> RSA.RsaKey:
    """Load the Base64 PKCS#8 DER, Base64 PEM, or raw PEM issued at onboarding."""
    if not isinstance(value, str) or not value.strip():
        raise B402Error("B402 private key is empty")
    candidate = value.strip()
    try:
        if "-----BEGIN" in candidate:
            key = RSA.import_key(candidate)
        else:
            decoded = base64.b64decode(candidate, validate=True)
            key = RSA.import_key(decoded)
    except (ValueError, TypeError) as exc:
        raise B402Error("B402 private key must be raw PEM or Base64-encoded PKCS#8/PEM") from exc
    if not key.has_private():
        raise B402Error("B402 private key material does not contain a private RSA key")
    if key.size_in_bits() < 1024:
        raise B402Error("B402 RSA key is smaller than the 1024-bit minimum required by B402")
    return key


def _is_loopback(hostname: str) -> bool:
    return hostname in {"localhost", "127.0.0.1", "::1", "[::1]"}


class B402Client:
    """Small strict client for the merchant-authenticated B402 v2 API."""

    def __init__(
        self,
        *,
        base_url: str,
        client_id: str,
        access_token: str,
        private_key: str,
        timeout: float = 20.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "https" and not (parsed.scheme == "http" and _is_loopback(parsed.hostname or "")):
            raise B402Error("B402_BASE_URL must be HTTPS; HTTP is permitted only for loopback test servers")
        if not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise B402Error("B402_BASE_URL must be an origin URL without credentials, query, or fragment")
        if not client_id or not access_token:
            raise B402Error("B402_CLIENT_ID and B402_ACCESS_TOKEN are required")
        if timeout <= 0:
            raise B402Error("B402 timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self.client_id = client_id
        self.access_token = access_token
        self.private_key = load_rsa_private_key(private_key)
        self.timeout = timeout

    @classmethod
    def from_env(cls, env: Optional[Dict[str, str]] = None) -> Optional["B402Client"]:
        values = os.environ if env is None else env
        private_key = values.get("B402_PRIVATE_KEY") or values.get("B402_PRIVATE_KEY_B64")
        fields = {
            "B402_BASE_URL": values.get("B402_BASE_URL"),
            "B402_CLIENT_ID": values.get("B402_CLIENT_ID"),
            "B402_ACCESS_TOKEN": values.get("B402_ACCESS_TOKEN"),
            "B402_PRIVATE_KEY (or B402_PRIVATE_KEY_B64)": private_key,
        }
        present = {name: bool(value and value.strip()) for name, value in fields.items()}
        if not any(present.values()):
            return None
        missing = [name for name, is_present in present.items() if not is_present]
        if missing:
            raise B402Error("Partial B402 configuration; missing: " + ", ".join(missing))
        return cls(
            base_url=fields["B402_BASE_URL"] or "",
            client_id=fields["B402_CLIENT_ID"] or "",
            access_token=fields["B402_ACCESS_TOKEN"] or "",
            private_key=private_key or "",
        )

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        # Serialize once. The exact bytes sent are the bytes covered by RSA.
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        timestamp = str(int(time.time() * 1000))
        signed = (body + timestamp).encode("utf-8")
        signature = base64.b64encode(
            pkcs1_15.new(self.private_key).sign(SHA256.new(signed))
        ).decode("ascii")
        request = Request(
            self.base_url + path,
            data=body.encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Tesla-ClientId": self.client_id,
                "X-Tesla-SignAccessToken": self.access_token,
                "X-Tesla-Timestamp": timestamp,
                "X-Tesla-Signature": signature,
            },
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                status = response.status
        except HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", errors="replace")
            raise B402Error(f"B402 {path} returned HTTP {exc.code}: {detail}") from exc
        except URLError as exc:
            raise B402Error(f"B402 {path} transport error: {exc.reason}") from exc
        if not 200 <= status < 300:
            raise B402Error(f"B402 {path} returned HTTP {status}")
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise B402Error(f"B402 {path} returned non-JSON data") from exc
        if not isinstance(envelope, dict):
            raise B402Error(f"B402 {path} response envelope is not an object")
        if envelope.get("code") != "000000":
            raise B402Error(
                f"B402 {path} application error {envelope.get('code')!r}: "
                f"{envelope.get('message', 'no message')}"
            )
        data = envelope.get("data")
        if not isinstance(data, dict):
            raise B402Error(f"B402 {path} successful envelope has no object data")
        return data

    def supported(self) -> Dict[str, Any]:
        data = self._post("/papi/v2/b402/supported", {})
        if not isinstance(data.get("kinds"), list):
            raise B402Error("B402 /supported data.kinds must be an array")
        if not isinstance(data.get("extensions"), list):
            raise B402Error("B402 /supported data.extensions must be an array")
        if not isinstance(data.get("signers"), dict):
            raise B402Error("B402 /supported data.signers must be an object")
        for index, kind in enumerate(data["kinds"]):
            if not isinstance(kind, dict):
                raise B402Error(f"B402 /supported kinds[{index}] is not an object")
            if kind.get("scheme") == "exact":
                extra = kind.get("extra")
                if not isinstance(extra, dict):
                    raise B402Error(f"B402 /supported kinds[{index}].extra is not an object")
        return data

    @staticmethod
    def _payment_request(payment_payload: Dict[str, Any], payment_requirements: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(payment_payload, dict) or payment_payload.get("x402Version") != 2:
            raise B402Error("B402 paymentPayload must be an x402 v2 object")
        if not isinstance(payment_requirements, dict):
            raise B402Error("B402 paymentRequirements must be an object")
        if payment_payload.get("accepted") != payment_requirements:
            raise B402Error("paymentPayload.accepted must exactly equal paymentRequirements")
        return {
            "x402Version": 2,
            "paymentPayload": payment_payload,
            "paymentRequirements": payment_requirements,
        }

    def verify(self, payment_payload: Dict[str, Any], payment_requirements: Dict[str, Any]) -> Dict[str, Any]:
        data = self._post(
            "/papi/v2/b402/verify",
            self._payment_request(payment_payload, payment_requirements),
        )
        if not isinstance(data.get("isValid"), bool) or not isinstance(data.get("payer"), str):
            raise B402Error("B402 /verify response must contain boolean isValid and string payer")
        return data

    def settle(self, payment_payload: Dict[str, Any], payment_requirements: Dict[str, Any]) -> Dict[str, Any]:
        data = self._post(
            "/papi/v2/b402/settle",
            self._payment_request(payment_payload, payment_requirements),
        )
        required = ("success", "transaction", "payer", "network")
        if not isinstance(data.get("success"), bool) or any(not isinstance(data.get(k), str) for k in required[1:]):
            raise B402Error("B402 /settle response has an invalid success/transaction/payer/network shape")
        if data.get("amount") is not None and not isinstance(data.get("amount"), str):
            raise B402Error("B402 /settle amount must be a decimal string when present")
        return data
