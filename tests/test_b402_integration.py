import base64
import json
import time

import pytest
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from asi_redteam.b402 import B402Client, B402Error, load_rsa_private_key
from asi_redteam.bsc import TRANSFER_TOPIC, find_erc20_transfer


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


def make_client():
    key = RSA.generate(2048)
    private_b64 = base64.b64encode(key.export_key(format="DER", pkcs=8)).decode("ascii")
    client = B402Client(
        base_url="https://b402.example.test",
        client_id="merchant-id",
        access_token="access-token",
        private_key=private_b64,
    )
    return client, key.public_key()


def test_load_rsa_private_key_accepts_pkcs8_and_rejects_public_key():
    key = RSA.generate(2048)
    der = key.export_key(format="DER", pkcs=8)
    parsed = load_rsa_private_key(base64.b64encode(der).decode("ascii"))
    assert parsed.has_private()
    with pytest.raises(B402Error):
        load_rsa_private_key(base64.b64encode(key.public_key().export_key(format="DER")).decode("ascii"))


def test_b402_from_env_none_partial_and_complete():
    assert B402Client.from_env({}) is None
    with pytest.raises(B402Error, match="Partial B402 configuration"):
        B402Client.from_env({"B402_BASE_URL": "https://b402.example.test"})
    key = RSA.generate(2048)
    private_b64 = base64.b64encode(key.export_key(format="DER", pkcs=8)).decode("ascii")
    client = B402Client.from_env({
        "B402_BASE_URL": "https://b402.example.test",
        "B402_CLIENT_ID": "client",
        "B402_ACCESS_TOKEN": "token",
        "B402_PRIVATE_KEY_B64": private_b64,
    })
    assert isinstance(client, B402Client)


def test_b402_requires_https_except_loopback():
    key = RSA.generate(2048).export_key(format="PEM", pkcs=8).decode("ascii")
    with pytest.raises(B402Error, match="HTTPS"):
        B402Client(
            base_url="http://b402.example.test",
            client_id="id",
            access_token="token",
            private_key=key,
        )
    assert B402Client(
        base_url="http://127.0.0.1:9999",
        client_id="id",
        access_token="token",
        private_key=key,
    )


def test_supported_request_uses_tesla_signature_and_parses_b402_envelope(monkeypatch):
    client, public_key = make_client()
    calls = []
    supported = {
        "kinds": [{
            "x402Version": 2,
            "scheme": "exact",
            "network": "eip155:56",
            "extra": {
                "assetTransferMethod": "permit2-exact",
                "name": "Tether USD",
                "version": "1",
                "signerAddress": "0x34F7a661160780Ce1346e6D7B96D2bE244590899",
                "spenderAddress": "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633",
            },
        }],
        "extensions": [],
        "signers": {"eip155:56": ["0x34F7a661160780Ce1346e6D7B96D2bE244590899"]},
    }

    def fake_urlopen(request, timeout):
        body = request.data.decode("utf-8")
        headers = {key.lower(): value for key, value in request.header_items()}
        timestamp = headers["x-tesla-timestamp"]
        signature = base64.b64decode(headers["x-tesla-signature"])
        pkcs1_15.new(public_key).verify(SHA256.new((body + timestamp).encode("utf-8")), signature)
        calls.append((request.full_url, json.loads(body), timeout))
        return FakeResponse({"code": "000000", "message": "success", "data": supported})

    monkeypatch.setattr("asi_redteam.b402.urlopen", fake_urlopen)
    result = client.supported()
    assert result == supported
    assert calls == [("https://b402.example.test/papi/v2/b402/supported", {}, 20.0)]


def test_verify_requires_exact_accepted_echo_and_checks_response(monkeypatch):
    client, _ = make_client()
    extra = {
        "assetTransferMethod": "permit2-exact",
        "name": "Tether USD",
        "version": "1",
        "signerAddress": "0x34F7a661160780Ce1346e6D7B96D2bE244590899",
        "spenderAddress": "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633",
    }
    requirements = {
        "scheme": "exact",
        "network": "eip155:56",
        "amount": "1000000000000000000",
        "asset": "0x55d398326f99059fF775485246999027B3197955",
        "payTo": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "maxTimeoutSeconds": 120,
        "extra": extra,
    }
    payload = {"x402Version": 2, "accepted": requirements, "payload": {}}
    with pytest.raises(B402Error, match="exactly equal"):
        client.verify(payload, {**requirements, "amount": "1"})

    monkeypatch.setattr(
        "asi_redteam.b402.urlopen",
        lambda request, timeout: FakeResponse({
            "code": "000000", "message": "success",
            "data": {"isValid": True, "payer": "0x1111111111111111111111111111111111111111"},
        }),
    )
    response = client.verify(payload, requirements)
    assert response["isValid"] is True


def test_b402_rejects_non_success_envelope(monkeypatch):
    client, _ = make_client()
    monkeypatch.setattr(
        "asi_redteam.b402.urlopen",
        lambda request, timeout: FakeResponse({"code": "100001", "message": "unauthorized", "data": {}}),
    )
    with pytest.raises(B402Error, match="application error"):
        client.supported()



def test_b402_settle_parses_success_envelope(monkeypatch):
    client, _ = make_client()
    monkeypatch.setattr(
        "asi_redteam.b402.urlopen",
        lambda request, timeout: FakeResponse({
            "code": "000000",
            "message": "success",
            "data": {
                "success": True,
                "transaction": "0x" + ("a" * 64),
                "payer": "0x1111111111111111111111111111111111111111",
                "network": "eip155:56",
                "amount": "1000000000000000000",
            },
        }),
    )
    requirements = {
        "scheme": "exact",
        "network": "eip155:56",
        "amount": "1000000000000000000",
        "asset": "0x55d398326f99059fF775485246999027B3197955",
        "payTo": "0x2222222222222222222222222222222222222222",
        "maxTimeoutSeconds": 120,
        "extra": {
            "assetTransferMethod": "permit2-exact",
            "name": "Tether USD",
            "version": "1",
            "signerAddress": "0x34F7a661160780Ce1346e6D7B96D2bE244590899",
            "spenderAddress": "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633",
        },
    }
    payload = {"x402Version": 2, "accepted": requirements, "payload": {}}
    result = client.settle(payload, requirements)
    assert result["success"] is True
    assert result["network"] == "eip155:56"
    assert len(result["transaction"]) == 66

def _topic(address):
    return "0x" + "0" * 24 + address[2:].lower()


def test_find_erc20_transfer_requires_exact_token_from_to_amount():
    token = "0x55d398326f99059fF775485246999027B3197955"
    payer = "0x1111111111111111111111111111111111111111"
    pay_to = "0x2222222222222222222222222222222222222222"
    amount = 10**18
    receipt = {
        "status": "0x1",
        "logs": [{
            "address": token,
            "topics": [TRANSFER_TOPIC, _topic(payer), _topic(pay_to)],
            "data": hex(amount),
        }],
    }
    assert find_erc20_transfer(receipt, token=token, payer=payer, pay_to=pay_to, amount=amount)
    assert not find_erc20_transfer(receipt, token=token, payer=payer, pay_to=pay_to, amount=amount + 1)
    failed = {**receipt, "status": "0x0"}
    assert not find_erc20_transfer(failed, token=token, payer=payer, pay_to=pay_to, amount=amount)
