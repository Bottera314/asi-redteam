import copy
import importlib.util
import time
from pathlib import Path

import pytest

from asi_redteam.bsc import BSC_USDT

_SMOKE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "b402_live_payment_smoke.py"
_SPEC = importlib.util.spec_from_file_location("b402_live_payment_smoke", _SMOKE_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Could not load B402 live payment smoke validation module")
_SMOKE_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_SMOKE_MODULE)
validate_payment = _SMOKE_MODULE.validate_payment


SPENDER = "0x3038f7ac3b4D1a3fe886BdCB5cD01e9f6BDd8633"
SIGNER = "0x34F7a661160780Ce1346e6D7B96D2bE244590899"
PAYER = "0x1111111111111111111111111111111111111111"
PAY_TO = "0x2222222222222222222222222222222222222222"

EXTRA = {
    "assetTransferMethod": "permit2-exact",
    "name": "Tether USD",
    "version": "1",
    "signerAddress": SIGNER,
    "spenderAddress": SPENDER,
}


def make_payment():
    now = int(time.time())
    requirements = {
        "scheme": "exact",
        "network": "eip155:56",
        "amount": "1000000000000000000",
        "asset": BSC_USDT,
        "payTo": PAY_TO,
        "maxTimeoutSeconds": 120,
        "extra": dict(EXTRA),
    }
    payload = {
        "x402Version": 2,
        "resource": {"url": "https://merchant.example.test/resource"},
        "accepted": copy.deepcopy(requirements),
        "payload": {
            "signature": "0x" + ("11" * 65),
            "permit2Authorization": {
                "from": PAYER,
                "spender": SPENDER,
                "permitted": {"token": BSC_USDT, "amount": requirements["amount"]},
                "nonce": "123456789",
                "deadline": str(now + 3600),
                "witness": {"to": PAY_TO, "validAfter": "0"},
            },
        },
    }
    supported = {
        "kinds": [{
            "x402Version": 2,
            "scheme": "exact",
            "network": "eip155:56",
            "extra": dict(EXTRA),
        }],
        "extensions": [],
        "signers": {"eip155:56": [SIGNER]},
    }
    return payload, requirements, supported


def test_live_smoke_accepts_only_exact_live_supported_b402_metadata():
    payload, requirements, supported = make_payment()
    auth = validate_payment(payload, requirements, supported)
    assert auth["spender"] == SPENDER
    assert auth["from"] == PAYER


def test_live_smoke_rejects_stale_or_hostile_spender():
    payload, requirements, supported = make_payment()
    payload["payload"]["permit2Authorization"]["spender"] = "0x" + ("33" * 20)
    with pytest.raises(ValueError, match="Signed spender"):
        validate_payment(payload, requirements, supported)


def test_live_smoke_rejects_forged_requirement_extra_not_advertised():
    payload, requirements, supported = make_payment()
    requirements["extra"]["signerAddress"] = "0x" + ("44" * 20)
    payload["accepted"] = copy.deepcopy(requirements)
    with pytest.raises(ValueError, match="does not exactly match"):
        validate_payment(payload, requirements, supported)


def test_live_smoke_rejects_unallowlisted_asset_and_wrong_amount():
    payload, requirements, supported = make_payment()
    requirements["asset"] = "0x" + ("55" * 20)
    payload["accepted"] = copy.deepcopy(requirements)
    payload["payload"]["permit2Authorization"]["permitted"]["token"] = requirements["asset"]
    with pytest.raises(ValueError, match="USDT/USDC"):
        validate_payment(payload, requirements, supported)

    payload, requirements, supported = make_payment()
    payload["payload"]["permit2Authorization"]["permitted"]["amount"] = str(int(requirements["amount"]) + 1)
    with pytest.raises(ValueError, match="does not exactly equal"):
        validate_payment(payload, requirements, supported)


def test_live_smoke_rejects_expired_or_overlong_permit():
    payload, requirements, supported = make_payment()
    payload["payload"]["permit2Authorization"]["deadline"] = str(int(time.time()) - 1)
    with pytest.raises(ValueError, match="expired"):
        validate_payment(payload, requirements, supported)

    payload, requirements, supported = make_payment()
    payload["payload"]["permit2Authorization"]["deadline"] = str(int(time.time()) + 86401)
    with pytest.raises(ValueError, match="deadline policy"):
        validate_payment(payload, requirements, supported)


def test_live_smoke_requires_resource_and_real_signature_shape():
    payload, requirements, supported = make_payment()
    payload["resource"] = {}
    with pytest.raises(ValueError, match="resource.url"):
        validate_payment(payload, requirements, supported)

    payload, requirements, supported = make_payment()
    payload["payload"]["signature"] = "0x1234"
    with pytest.raises(ValueError, match="signature"):
        validate_payment(payload, requirements, supported)
